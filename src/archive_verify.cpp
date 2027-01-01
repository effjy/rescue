#include "rescue/archive_verify.hpp"

#include "rescue/observation.hpp"
#include "rescue/observation_archive.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

constexpr std::uint64_t kMaximumManifestBytes = 8U * 1024U * 1024U;
constexpr std::size_t kMaximumArchiveLineBytes = 2U * 1024U * 1024U;

struct ManifestSegment {
    std::uint64_t index{0};
    std::string fileName;
    std::uint64_t firstSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t records{0};
    std::uint64_t uncompressedBytes{0};
    std::uint64_t compressedBytes{0};
    std::int64_t openedUnixMs{0};
    std::int64_t closedUnixMs{0};
    std::string sha256;
    bool current{false};
};

struct Manifest {
    std::string format;
    std::uint64_t schemaVersion{0};
    std::string rescueVersion;
    std::string host;
    std::int64_t startedUnixMs{0};
    std::int64_t finalizedUnixMs{0};
    std::string state;
    std::uint64_t records{0};
    std::uint64_t segments{0};
    std::uint64_t rotations{0};
    std::uint64_t writeFailures{0};
    bool stoppedByLimit{false};
    std::string compression;
    std::string lastError;
    std::vector<ManifestSegment> segmentFiles;
};

void addError(ArchiveVerificationResult& result, const std::string& error) {
    result.errors.push_back(error);
}

bool isPrivateMode(const fs::path& path, bool directory, std::string& error) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        error = "could not stat '" + path.string() + "': " + std::strerror(errno);
        return false;
    }
    if (S_ISLNK(status.st_mode)) {
        error = "symlinks are not allowed in observation archives: " + path.string();
        return false;
    }
    if (directory ? !S_ISDIR(status.st_mode) : !S_ISREG(status.st_mode)) {
        error = std::string(directory ? "expected directory: " : "expected regular file: ") + path.string();
        return false;
    }
    if ((status.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        std::ostringstream message;
        message << "archive path is accessible by group/other (mode " << std::oct
                << (status.st_mode & 07777) << std::dec << "): " << path.string();
        error = message.str();
        return false;
    }
    return true;
}

std::optional<std::string_view> fieldValue(std::string_view line, std::string_view key) {
    const std::string marker = "\"" + std::string(key) + "\"";
    const std::size_t keyPosition = line.find(marker);
    if (keyPosition == std::string_view::npos) return std::nullopt;
    const std::size_t colon = line.find(':', keyPosition + marker.size());
    if (colon == std::string_view::npos) return std::nullopt;
    std::size_t begin = colon + 1U;
    while (begin < line.size() && std::isspace(static_cast<unsigned char>(line[begin]))) ++begin;
    std::size_t end = begin;
    if (begin < line.size() && line[begin] == '"') {
        bool escaped = false;
        ++end;
        for (; end < line.size(); ++end) {
            const char character = line[end];
            if (escaped) {
                escaped = false;
                continue;
            }
            if (character == '\\') {
                escaped = true;
                continue;
            }
            if (character == '"') {
                ++end;
                break;
            }
        }
    } else {
        while (end < line.size() && line[end] != ',' && line[end] != '}' && line[end] != ']') ++end;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(line[end - 1U]))) --end;
    return line.substr(begin, end - begin);
}

int hexValue(char character) {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

bool parseHexCodeUnit(std::string_view text, std::size_t begin, std::uint32_t& codeUnit) {
    if (begin + 4U > text.size()) return false;
    codeUnit = 0U;
    for (std::size_t offset = 0U; offset < 4U; ++offset) {
        const int value = hexValue(text[begin + offset]);
        if (value < 0) return false;
        codeUnit = (codeUnit << 4U) | static_cast<std::uint32_t>(value);
    }
    return true;
}

bool appendUtf8(std::uint32_t codePoint, std::string& value) {
    if (codePoint > 0x10ffffU || (codePoint >= 0xd800U && codePoint <= 0xdfffU)) return false;
    if (codePoint <= 0x7fU) {
        value.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7ffU) {
        value.push_back(static_cast<char>(0xc0U | (codePoint >> 6U)));
        value.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    } else if (codePoint <= 0xffffU) {
        value.push_back(static_cast<char>(0xe0U | (codePoint >> 12U)));
        value.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3fU)));
        value.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    } else {
        value.push_back(static_cast<char>(0xf0U | (codePoint >> 18U)));
        value.push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3fU)));
        value.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3fU)));
        value.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    }
    return true;
}

bool parseJsonString(std::string_view text, std::string& value) {
    if (text.size() < 2U || text.front() != '"' || text.back() != '"') return false;
    value.clear();
    for (std::size_t index = 1U; index + 1U < text.size(); ++index) {
        const char character = text[index];
        if (character != '\\') {
            if (static_cast<unsigned char>(character) < 0x20U) return false;
            value.push_back(character);
            continue;
        }
        if (++index + 1U >= text.size()) return false;
        const char escaped = text[index];
        switch (escaped) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                std::uint32_t first = 0U;
                if (!parseHexCodeUnit(text, index + 1U, first)) return false;
                index += 4U;
                std::uint32_t codePoint = first;
                if (first >= 0xd800U && first <= 0xdbffU) {
                    if (index + 6U >= text.size() || text[index + 1U] != '\\' ||
                        text[index + 2U] != 'u') return false;
                    std::uint32_t second = 0U;
                    if (!parseHexCodeUnit(text, index + 3U, second) ||
                        second < 0xdc00U || second > 0xdfffU) return false;
                    codePoint = 0x10000U + ((first - 0xd800U) << 10U) + (second - 0xdc00U);
                    index += 6U;
                } else if (first >= 0xdc00U && first <= 0xdfffU) {
                    return false;
                }
                if (!appendUtf8(codePoint, value)) return false;
                break;
            }
            default: return false;
        }
    }
    return true;
}

template <typename Integer>
bool parseInteger(std::string_view text, Integer& value) {
    if (text.empty()) return false;
    Integer parsed{};
    const char* begin = text.data();
    const char* end = text.data() + text.size();
    const auto conversion = std::from_chars(begin, end, parsed, 10);
    if (conversion.ec != std::errc{} || conversion.ptr != end) return false;
    value = parsed;
    return true;
}

bool extractString(std::string_view line, std::string_view key, std::string& value) {
    const auto field = fieldValue(line, key);
    return field && parseJsonString(*field, value);
}

template <typename Integer>
bool extractInteger(std::string_view line, std::string_view key, Integer& value) {
    const auto field = fieldValue(line, key);
    return field && parseInteger(*field, value);
}

bool extractBool(std::string_view line, std::string_view key, bool& value) {
    const auto field = fieldValue(line, key);
    if (!field) return false;
    if (*field == "true") { value = true; return true; }
    if (*field == "false") { value = false; return true; }
    return false;
}

bool parseSegmentLine(const std::string& line, ManifestSegment& segment, std::string& error) {
    if (!extractInteger(line, "index", segment.index) ||
        !extractString(line, "file", segment.fileName) ||
        !extractInteger(line, "first_sequence", segment.firstSequence) ||
        !extractInteger(line, "last_sequence", segment.lastSequence) ||
        !extractInteger(line, "records", segment.records) ||
        !extractInteger(line, "uncompressed_bytes", segment.uncompressedBytes) ||
        !extractInteger(line, "compressed_bytes", segment.compressedBytes) ||
        !extractInteger(line, "opened_unix_ms", segment.openedUnixMs) ||
        !extractInteger(line, "closed_unix_ms", segment.closedUnixMs) ||
        !extractString(line, "sha256", segment.sha256) ||
        !extractBool(line, "current", segment.current)) {
        error = "malformed segment entry in session manifest";
        return false;
    }
    return true;
}

bool parseManifest(const fs::path& path, Manifest& manifest, std::string& error) {
    std::error_code sizeError;
    const std::uintmax_t size = fs::file_size(path, sizeError);
    if (sizeError) { error = "could not determine manifest size: " + sizeError.message(); return false; }
    if (size == 0U || size > kMaximumManifestBytes) {
        error = "archive manifest size is outside the 1-byte to 8-MiB safety bound";
        return false;
    }
    std::ifstream input(path);
    if (!input) { error = "could not open archive manifest: " + std::string(std::strerror(errno)); return false; }

    bool inSegments = false;
    bool sawSegmentArray = false;
    std::set<std::string> required;
    std::string line;
    while (std::getline(input, line)) {
        if (line.size() > kMaximumArchiveLineBytes) { error = "archive manifest line exceeds the 2-MiB safety bound"; return false; }
        const std::string stripped = trim(line);
        if (stripped.find("\"segment_files\"") != std::string::npos) {
            inSegments = true;
            sawSegmentArray = true;
            continue;
        }
        if (inSegments) {
            if (stripped == "]" || stripped == "],") { inSegments = false; continue; }
            if (!stripped.empty() && stripped.front() == '{') {
                ManifestSegment segment;
                if (!parseSegmentLine(stripped, segment, error)) return false;
                manifest.segmentFiles.push_back(std::move(segment));
            }
            continue;
        }
        auto stringField = [&](const char* key, std::string& destination) {
            if (stripped.find("\"" + std::string(key) + "\"") != std::string::npos) {
                if (!extractString(stripped, key, destination)) return false;
                required.insert(key);
            }
            return true;
        };
        auto uintField = [&](const char* key, std::uint64_t& destination) {
            if (stripped.find("\"" + std::string(key) + "\"") != std::string::npos) {
                if (!extractInteger(stripped, key, destination)) return false;
                required.insert(key);
            }
            return true;
        };
        auto intField = [&](const char* key, std::int64_t& destination) {
            if (stripped.find("\"" + std::string(key) + "\"") != std::string::npos) {
                if (!extractInteger(stripped, key, destination)) return false;
                required.insert(key);
            }
            return true;
        };
        if (!stringField("format", manifest.format) ||
            !uintField("schema_version", manifest.schemaVersion) ||
            !stringField("rescue_version", manifest.rescueVersion) ||
            !stringField("host", manifest.host) ||
            !intField("started_unix_ms", manifest.startedUnixMs) ||
            !intField("finalized_unix_ms", manifest.finalizedUnixMs) ||
            !stringField("state", manifest.state) ||
            !uintField("records", manifest.records) ||
            !uintField("segments", manifest.segments) ||
            !uintField("rotations", manifest.rotations) ||
            !uintField("write_failures", manifest.writeFailures) ||
            !stringField("compression", manifest.compression) ||
            !stringField("last_error", manifest.lastError)) {
            error = "malformed scalar field in session manifest";
            return false;
        }
        if (stripped.find("\"stopped_by_limit\"") != std::string::npos) {
            if (!extractBool(stripped, "stopped_by_limit", manifest.stoppedByLimit)) {
                error = "malformed stopped_by_limit field in session manifest";
                return false;
            }
            required.insert("stopped_by_limit");
        }
    }
    if (input.bad()) { error = "could not read archive manifest"; return false; }
    const std::set<std::string> expected = {
        "format", "schema_version", "rescue_version", "host", "started_unix_ms",
        "finalized_unix_ms", "state", "records", "segments", "rotations",
        "write_failures", "stopped_by_limit", "compression", "last_error"
    };
    if (required != expected || !sawSegmentArray) {
        error = "archive manifest is missing one or more required schema-v1 fields";
        return false;
    }
    return true;
}

bool readGzipLine(gzFile stream, std::string& line, std::string& error) {
    line.clear();
    char buffer[16384];
    while (true) {
        char* read = ::gzgets(stream, buffer, static_cast<int>(sizeof(buffer)));
        if (!read) {
            int code = Z_OK;
            const char* message = ::gzerror(stream, &code);
            if (code != Z_OK && code != Z_STREAM_END) {
                error = std::string("gzip read failure: ") + (message ? message : "unknown zlib error");
                return false;
            }
            return !line.empty();
        }
        line += buffer;
        if (!line.empty() && line.back() == '\n') return true;
        if (line.size() > kMaximumArchiveLineBytes) {
            error = "archive line exceeds the 2-MiB verification safety bound";
            return false;
        }
    }
}

std::string expectedSegmentName(std::uint64_t index) {
    std::ostringstream output;
    output << "events-" << std::setw(6) << std::setfill('0') << index << ".jsonl.gz";
    return output.str();
}

bool isLowerHexSha256(const std::string& value) {
    return value.size() == 64U && std::all_of(value.begin(), value.end(), [](char character) {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
    });
}

std::set<std::string> archiveSegmentNames(const fs::path& directory, std::string& error) {
    std::set<std::string> names;
    std::error_code filesystemError;
    for (fs::directory_iterator iterator(directory, fs::directory_options::skip_permission_denied, filesystemError), end;
         iterator != end && !filesystemError; iterator.increment(filesystemError)) {
        const std::string name = iterator->path().filename().string();
        if (name.rfind("events-", 0U) == 0U && name.size() > 9U &&
            name.compare(name.size() - 9U, 9U, ".jsonl.gz") == 0) names.insert(name);
    }
    if (filesystemError) error = "could not enumerate archive directory: " + filesystemError.message();
    return names;
}

void verifySegment(const fs::path& directory, const Manifest& manifest,
                   const ManifestSegment& segment, std::uint64_t expectedSequence,
                   ArchiveVerificationResult& result, std::uint64_t& nextSequence) {
    const std::string expectedName = expectedSegmentName(segment.index);
    if (segment.fileName != expectedName || fs::path(segment.fileName).filename() != segment.fileName) {
        addError(result, "segment " + std::to_string(segment.index) + " has an invalid or non-canonical file name");
    }
    if (segment.current) addError(result, "finalized manifest marks segment " + std::to_string(segment.index) + " as current");
    if (segment.openedUnixMs <= 0 || segment.closedUnixMs <= 0) {
        addError(result, "segment " + std::to_string(segment.index) + " has invalid open/close timestamps");
    }
    if (!isLowerHexSha256(segment.sha256)) addError(result, "segment " + std::to_string(segment.index) + " has an invalid SHA-256 field");
    if (segment.records == 0U || segment.firstSequence == 0U || segment.lastSequence < segment.firstSequence ||
        segment.lastSequence - segment.firstSequence + 1U != segment.records) {
        addError(result, "segment " + std::to_string(segment.index) + " has inconsistent manifest sequence/count metadata");
    }
    if (segment.firstSequence != expectedSequence) {
        addError(result, "segment " + std::to_string(segment.index) + " does not continue the expected sequence");
    }

    const fs::path path = directory / segment.fileName;
    std::string privacyError;
    if (!isPrivateMode(path, false, privacyError)) { addError(result, privacyError); return; }
    std::error_code sizeError;
    const std::uintmax_t actualSize = fs::file_size(path, sizeError);
    if (sizeError || actualSize != segment.compressedBytes) addError(result, "segment " + segment.fileName + " compressed size does not match manifest");
    if (sha256File(path.string()) != segment.sha256) addError(result, "segment " + segment.fileName + " SHA-256 does not match manifest");

    gzFile stream = ::gzopen(path.c_str(), "rb");
    if (!stream) { addError(result, "could not open archive segment: " + path.string()); return; }
    std::string readError;
    std::string line;
    std::uint64_t uncompressedBytes = 0U;
    std::uint64_t records = 0U;
    std::uint64_t firstSequence = 0U;
    std::uint64_t lastSequence = 0U;
    bool firstLine = true;
    while (readGzipLine(stream, line, readError)) {
        uncompressedBytes += static_cast<std::uint64_t>(line.size());
        if (firstLine) {
            firstLine = false;
            std::string format;
            std::string version;
            std::string host;
            std::uint64_t schema = 0U;
            std::uint64_t segmentIndex = 0U;
            std::uint64_t headerFirstSequence = 0U;
            std::int64_t startedUnixMs = 0;
            if (!extractString(line, "format", format) || !extractInteger(line, "schema_version", schema) ||
                !extractString(line, "rescue_version", version) || !extractString(line, "host", host) ||
                !extractInteger(line, "session_started_unix_ms", startedUnixMs) ||
                !extractInteger(line, "segment_index", segmentIndex) ||
                !extractInteger(line, "first_sequence", headerFirstSequence) ||
                format != "rescue-observation-archive" || schema != kObservationArchiveSchemaVersion ||
                version != manifest.rescueVersion || host != manifest.host ||
                startedUnixMs != manifest.startedUnixMs || segmentIndex != segment.index ||
                headerFirstSequence != segment.firstSequence) {
                addError(result, "segment " + segment.fileName + " has an invalid archive header");
            }
            continue;
        }
        if (!line.empty() && line.back() == '\n') line.pop_back();
        if (line.empty()) continue;
        const auto parsed = observationFromJson(line);
        if (!parsed.observation) {
            addError(result, "segment " + segment.fileName + " contains invalid observation JSON: " + parsed.error);
            break;
        }
        const std::uint64_t sequence = parsed.observation->sequence;
        const std::uint64_t expected = segment.firstSequence + records;
        if (sequence != expected) {
            addError(result, "segment " + segment.fileName + " contains a missing, duplicate, or reordered observation sequence");
            break;
        }
        if (records == 0U) firstSequence = sequence;
        lastSequence = sequence;
        ++records;
    }
    const int closeResult = ::gzclose(stream);
    if (!readError.empty()) addError(result, "segment " + segment.fileName + ": " + readError);
    if (closeResult != Z_OK) addError(result, "segment " + segment.fileName + " failed gzip finalization");
    if (firstLine) addError(result, "segment " + segment.fileName + " is empty");
    if (records != segment.records || firstSequence != segment.firstSequence || lastSequence != segment.lastSequence) {
        addError(result, "segment " + segment.fileName + " record count or sequence range does not match manifest");
    }
    if (uncompressedBytes != segment.uncompressedBytes) {
        addError(result, "segment " + segment.fileName + " uncompressed byte count does not match manifest");
    }
    result.records += records;
    result.compressedBytes += static_cast<std::uint64_t>(actualSize);
    result.uncompressedBytes += uncompressedBytes;
    if (result.firstSequence == 0U && records > 0U) result.firstSequence = firstSequence;
    if (records > 0U) result.lastSequence = lastSequence;
    nextSequence = segment.lastSequence == std::numeric_limits<std::uint64_t>::max()
        ? segment.lastSequence : segment.lastSequence + 1U;
}

} // namespace

bool parseObservationArchiveSegmentHeader(const std::string& line,
                                          ArchiveSegmentHeader& header,
                                          std::string& error) {
    std::string format;
    if (!extractString(line, "format", format) ||
        !extractInteger(line, "schema_version", header.schemaVersion) ||
        !extractString(line, "rescue_version", header.rescueVersion) ||
        !extractString(line, "host", header.host) ||
        !extractInteger(line, "session_started_unix_ms", header.sessionStartedUnixMs) ||
        !extractInteger(line, "segment_index", header.segmentIndex) ||
        !extractInteger(line, "first_sequence", header.firstSequence)) {
        error = "malformed observation archive segment header";
        return false;
    }
    if (format != "rescue-observation-archive") {
        error = "unexpected observation archive segment format";
        return false;
    }
    if (header.schemaVersion != kObservationArchiveSchemaVersion) {
        error = "unsupported observation archive segment schema";
        return false;
    }
    if (header.rescueVersion.empty() || header.host.empty() || header.firstSequence == 0U) {
        error = "observation archive segment header is incomplete";
        return false;
    }
    return true;
}

ArchiveVerificationResult verifyObservationArchive(const std::string& sessionDirectory) {
    ArchiveVerificationResult result;
    const fs::path directory(sessionDirectory);
    std::string privacyError;
    if (!isPrivateMode(directory, true, privacyError)) { addError(result, privacyError); return result; }
    const fs::path manifestPath = directory / "session.json";
    if (!isPrivateMode(manifestPath, false, privacyError)) { addError(result, privacyError); return result; }

    Manifest manifest;
    std::string parseError;
    if (!parseManifest(manifestPath, manifest, parseError)) { addError(result, parseError); return result; }
    result.rescueVersion = manifest.rescueVersion;
    result.host = manifest.host;
    result.segments = manifest.segments;

    if (manifest.format != "rescue-observation-session") addError(result, "manifest format is not rescue-observation-session");
    if (manifest.schemaVersion != kObservationArchiveSchemaVersion) addError(result, "unsupported observation archive manifest schema");
    if (manifest.rescueVersion.empty() || manifest.host.empty()) addError(result, "archive version and host must be non-empty");
    if (manifest.state != "finalized") addError(result, "archive manifest is not finalized");
    if (manifest.startedUnixMs <= 0 || manifest.finalizedUnixMs < manifest.startedUnixMs) addError(result, "archive start/finalization timestamps are inconsistent");
    if (manifest.compression != "gzip") addError(result, "archive compression is not gzip");
    if (manifest.writeFailures != 0U) addError(result, "archive manifest records write failures");
    if (manifest.stoppedByLimit) addError(result, "archive manifest records a storage-limit stop");
    if (!manifest.lastError.empty()) addError(result, "archive manifest records a non-empty last_error");
    if (manifest.segmentFiles.empty() || manifest.segments != static_cast<std::uint64_t>(manifest.segmentFiles.size())) {
        addError(result, "archive segment count does not match manifest segment_files");
    }
    if (manifest.segments > 0U && manifest.rotations + 1U != manifest.segments) addError(result, "archive rotation count is inconsistent with segment count");

    std::string enumerationError;
    const std::set<std::string> diskSegments = archiveSegmentNames(directory, enumerationError);
    if (!enumerationError.empty()) addError(result, enumerationError);
    std::set<std::string> manifestSegments;
    for (const auto& segment : manifest.segmentFiles) manifestSegments.insert(segment.fileName);
    if (manifestSegments.size() != manifest.segmentFiles.size()) addError(result, "archive manifest contains duplicate segment file entries");
    if (diskSegments != manifestSegments) addError(result, "archive event-segment files do not exactly match the manifest");

    std::uint64_t expectedSequence = manifest.segmentFiles.empty() ? 0U : manifest.segmentFiles.front().firstSequence;
    for (std::size_t index = 0U; index < manifest.segmentFiles.size(); ++index) {
        const ManifestSegment& segment = manifest.segmentFiles[index];
        if (segment.index != static_cast<std::uint64_t>(index)) addError(result, "archive segment indexes are not contiguous from zero");
        std::uint64_t nextSequence = expectedSequence;
        verifySegment(directory, manifest, segment, expectedSequence, result, nextSequence);
        expectedSequence = nextSequence;
    }
    if (result.records != manifest.records) addError(result, "total parsed observation count does not match manifest");
    if (result.records > 0U && result.lastSequence - result.firstSequence + 1U != result.records) {
        addError(result, "full-session observation sequence coverage is not contiguous");
    }
    result.valid = result.errors.empty();
    return result;
}

} // namespace rescue
