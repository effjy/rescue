#include "rescue/observation_archive.hpp"

#include "rescue/baseline.hpp"
#include "rescue/observation.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

std::int64_t unixMillisecondsNow() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string jsonEscapeLocal(const std::string& input) {
    std::ostringstream output;
    for (const char rawCharacter : input) {
        const auto character = static_cast<unsigned char>(rawCharacter);
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20U) {
                    output << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                           << static_cast<unsigned int>(character) << std::dec;
                } else {
                    output << static_cast<char>(character);
                }
                break;
        }
    }
    return output.str();
}

std::string segmentFileName(std::uint64_t index) {
    std::ostringstream output;
    output << "events-" << std::setw(6) << std::setfill('0') << index << ".jsonl.gz";
    return output.str();
}

std::uint64_t fileSize(const std::string& path) {
    std::error_code error;
    const auto size = fs::file_size(path, error);
    return error ? 0U : static_cast<std::uint64_t>(size);
}

} // namespace

ObservationArchive::ObservationArchive(ObservationArchiveOptions options)
    : options_(std::move(options)) {
    health_.enabled = options_.enabled;
}

ObservationArchive::~ObservationArchive() {
    std::string ignored;
    (void)finalize(ignored);
}

bool ObservationArchive::start(const std::string& host, const std::string& version,
                               std::int64_t startedUnixMs, std::string& error) {
    if (!options_.enabled) return true;
    if (health_.active || !health_.sessionDirectory.empty()) return true;

    host_ = host;
    version_ = version;
    startedUnixMs_ = startedUnixMs;

    std::error_code filesystemError;
    fs::create_directories(options_.rootDirectory, filesystemError);
    if (filesystemError) {
        error = "could not create archive root directory: " + filesystemError.message();
        health_.lastError = error;
        ++health_.writeFailures;
        return false;
    }

    const std::string sessionName = "rescue-session-" + nowFileStamp() + "-" +
        std::to_string(static_cast<long long>(::getpid()));
    const fs::path sessionPath = fs::path(options_.rootDirectory) / sessionName;
    fs::create_directory(sessionPath, filesystemError);
    if (filesystemError) {
        error = "could not create observation archive session directory: " +
            filesystemError.message();
        health_.lastError = error;
        ++health_.writeFailures;
        return false;
    }
    if (::chmod(sessionPath.c_str(), 0700U) != 0) {
        error = "could not set observation archive directory permissions: " +
            std::string(std::strerror(errno));
        health_.lastError = error;
        ++health_.writeFailures;
        return false;
    }

    health_.sessionDirectory = sessionPath.string();
    health_.active = true;
    if (!writeManifest(false, error)) {
        health_.active = false;
        return false;
    }
    return true;
}

bool ObservationArchive::shouldRotate(const Observation& observation,
                                      std::size_t encodedBytes) const {
    if (!stream_) return false;
    if (current_.records > 0U &&
        current_.uncompressedBytes + static_cast<std::uint64_t>(encodedBytes) >
            options_.segmentUncompressedBytes) return true;
    if (options_.segmentSeconds > 0 && current_.records > 0U) {
        const auto observationMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            observation.wallTime.time_since_epoch()).count();
        if (observationMs - current_.openedUnixMs >=
            static_cast<std::int64_t>(options_.segmentSeconds) * 1000LL) return true;
    }
    return false;
}

bool ObservationArchive::openSegment(const Observation& firstObservation, std::string& error) {
    current_ = {};
    current_.index = segments_.size();
    current_.fileName = segmentFileName(current_.index);
    current_.firstSequence = firstObservation.sequence;
    current_.lastSequence = firstObservation.sequence;
    current_.openedUnixMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        firstObservation.wallTime.time_since_epoch()).count();

    const std::string path = (fs::path(health_.sessionDirectory) / current_.fileName).string();
    const std::string mode = "wb" + std::to_string(options_.compressionLevel);
    stream_ = ::gzopen(path.c_str(), mode.c_str());
    if (!stream_) {
        error = "could not open compressed observation segment: " + path;
        health_.lastError = error;
        ++health_.writeFailures;
        return false;
    }
    (void)::chmod(path.c_str(), 0600U);

    std::ostringstream header;
    header << "{\"format\":\"rescue-observation-archive\",\"schema_version\":"
           << kObservationArchiveSchemaVersion << ",\"rescue_version\":\""
           << jsonEscapeLocal(version_) << "\",\"host\":\"" << jsonEscapeLocal(host_)
           << "\",\"session_started_unix_ms\":" << startedUnixMs_
           << ",\"segment_index\":" << current_.index
           << ",\"first_sequence\":" << firstObservation.sequence << "}\n";
    const std::string text = header.str();
    const int written = ::gzwrite(stream_, text.data(), static_cast<unsigned int>(text.size()));
    if (written != static_cast<int>(text.size())) {
        int zlibError = Z_OK;
        const char* message = ::gzerror(stream_, &zlibError);
        error = "could not write observation segment header: " +
            std::string(message ? message : "zlib error");
        health_.lastError = error;
        ++health_.writeFailures;
        (void)::gzclose(stream_);
        stream_ = nullptr;
        return false;
    }
    current_.uncompressedBytes = static_cast<std::uint64_t>(text.size());
    return true;
}

bool ObservationArchive::closeSegment(std::string& error) {
    if (!stream_) return true;
    const std::string path = (fs::path(health_.sessionDirectory) / current_.fileName).string();
    const int closeResult = ::gzclose(stream_);
    stream_ = nullptr;
    if (closeResult != Z_OK) {
        error = "could not finalize compressed observation segment: " + path;
        health_.lastError = error;
        ++health_.writeFailures;
        return false;
    }
    current_.closedUnixMs = unixMillisecondsNow();
    current_.compressedBytes = fileSize(path);
    current_.sha256 = sha256File(path);
    health_.compressedBytes += current_.compressedBytes;
    health_.segments = segments_.size() + 1U;
    segments_.push_back(current_);
    current_ = {};
    if (!writeManifest(false, error)) return false;
    return true;
}

std::uint64_t ObservationArchive::directoryCompressedBytes() const {
    std::uint64_t total = health_.compressedBytes;
    if (stream_ && !current_.fileName.empty()) {
        total += fileSize((fs::path(health_.sessionDirectory) / current_.fileName).string());
    }
    return total;
}

bool ObservationArchive::append(const Observation& observation, std::string& error) {
    if (!options_.enabled) return true;
    if (!health_.active) {
        error = health_.lastError.empty() ? "observation archive is not active" : health_.lastError;
        return false;
    }

    std::string encoded = observationToJson(observation);
    encoded.push_back('\n');
    if (shouldRotate(observation, encoded.size())) {
        if (!closeSegment(error)) return false;
        ++health_.rotations;
    }
    if (!stream_ && !openSegment(observation, error)) return false;

    if (options_.maximumCompressedBytes > 0U &&
        directoryCompressedBytes() >= options_.maximumCompressedBytes) {
        health_.stoppedByLimit = true;
        health_.active = false;
        health_.lastError = "observation archive reached configured maximum compressed bytes";
        error = health_.lastError;
        ++health_.writeFailures;
        std::string ignored;
        (void)closeSegment(ignored);
        (void)writeManifest(false, ignored);
        return false;
    }

    const int written = ::gzwrite(stream_, encoded.data(),
                                  static_cast<unsigned int>(encoded.size()));
    if (written != static_cast<int>(encoded.size())) {
        int zlibError = Z_OK;
        const char* message = ::gzerror(stream_, &zlibError);
        error = "could not append observation archive record: " +
            std::string(message ? message : "zlib error");
        health_.lastError = error;
        ++health_.writeFailures;
        health_.active = false;
        return false;
    }

    current_.lastSequence = observation.sequence;
    ++current_.records;
    current_.uncompressedBytes += static_cast<std::uint64_t>(encoded.size());
    ++health_.records;
    health_.uncompressedBytes += static_cast<std::uint64_t>(encoded.size());
    health_.currentSegmentRecords = current_.records;
    health_.currentSegmentBytes = current_.uncompressedBytes;

    if (options_.flushRecords > 0U && current_.records % options_.flushRecords == 0U) {
        if (::gzflush(stream_, Z_SYNC_FLUSH) != Z_OK) {
            error = "could not flush compressed observation archive";
            health_.lastError = error;
            ++health_.writeFailures;
            health_.active = false;
            return false;
        }
    }
    return true;
}

bool ObservationArchive::flush(std::string& error) {
    if (!stream_) return true;
    if (::gzflush(stream_, Z_SYNC_FLUSH) != Z_OK) {
        error = "could not flush compressed observation archive";
        health_.lastError = error;
        ++health_.writeFailures;
        return false;
    }
    return writeManifest(false, error);
}

bool ObservationArchive::sealForCheckpoint(std::string& error) {
    if (!stream_) return writeManifest(false, error);
    if (!closeSegment(error)) return false;
    ++health_.rotations;
    return writeManifest(false, error);
}

bool ObservationArchive::finalize(std::string& error) {
    if (!options_.enabled || health_.sessionDirectory.empty()) return true;
    bool ok = true;
    if (stream_ && !closeSegment(error)) ok = false;
    finalizedUnixMs_ = unixMillisecondsNow();
    health_.active = false;
    std::string manifestError;
    if (!writeManifest(true, manifestError)) {
        if (error.empty()) error = manifestError;
        ok = false;
    }
    return ok;
}

std::string ObservationArchive::manifestPath() const {
    if (health_.sessionDirectory.empty()) return {};
    return (fs::path(health_.sessionDirectory) / "session.json").string();
}

bool ObservationArchive::writeManifest(bool final, std::string& error) const {
    if (health_.sessionDirectory.empty()) return true;
    std::ostringstream output;
    output << "{\n"
           << "  \"format\": \"rescue-observation-session\",\n"
           << "  \"schema_version\": " << kObservationArchiveSchemaVersion << ",\n"
           << "  \"rescue_version\": \"" << jsonEscapeLocal(version_) << "\",\n"
           << "  \"host\": \"" << jsonEscapeLocal(host_) << "\",\n"
           << "  \"started_unix_ms\": " << startedUnixMs_ << ",\n"
           << "  \"finalized_unix_ms\": " << (final ? finalizedUnixMs_ : 0) << ",\n"
           << "  \"state\": \"" << (final ? "finalized" : (health_.active ? "active" : "stopped")) << "\",\n"
           << "  \"records\": " << health_.records << ",\n"
           << "  \"segments\": " << (segments_.size() + (stream_ ? 1U : 0U)) << ",\n"
           << "  \"rotations\": " << health_.rotations << ",\n"
           << "  \"write_failures\": " << health_.writeFailures << ",\n"
           << "  \"stopped_by_limit\": " << (health_.stoppedByLimit ? "true" : "false") << ",\n"
           << "  \"maximum_compressed_bytes\": " << options_.maximumCompressedBytes << ",\n"
           << "  \"segment_uncompressed_bytes\": " << options_.segmentUncompressedBytes << ",\n"
           << "  \"segment_seconds\": " << options_.segmentSeconds << ",\n"
           << "  \"compression\": \"gzip\",\n"
           << "  \"compression_level\": " << options_.compressionLevel << ",\n"
           << "  \"last_error\": \"" << jsonEscapeLocal(health_.lastError) << "\",\n"
           << "  \"segment_files\": [\n";

    bool first = true;
    auto emitSegment = [&](const ObservationArchiveSegment& segment, bool current) {
        if (!first) output << ",\n";
        first = false;
        output << "    {\"index\":" << segment.index
               << ",\"file\":\"" << jsonEscapeLocal(segment.fileName)
               << "\",\"first_sequence\":" << segment.firstSequence
               << ",\"last_sequence\":" << segment.lastSequence
               << ",\"records\":" << segment.records
               << ",\"uncompressed_bytes\":" << segment.uncompressedBytes
               << ",\"compressed_bytes\":" << segment.compressedBytes
               << ",\"opened_unix_ms\":" << segment.openedUnixMs
               << ",\"closed_unix_ms\":" << segment.closedUnixMs
               << ",\"sha256\":\"" << jsonEscapeLocal(segment.sha256)
               << "\",\"current\":" << (current ? "true" : "false") << "}";
    };
    for (const auto& segment : segments_) emitSegment(segment, false);
    if (stream_) {
        ObservationArchiveSegment current = current_;
        current.compressedBytes = fileSize(
            (fs::path(health_.sessionDirectory) / current.fileName).string());
        emitSegment(current, true);
    }
    output << "\n  ]\n}\n";
    return atomicWriteFile(manifestPath(), output.str(), 0600U, true, error);
}

} // namespace rescue
