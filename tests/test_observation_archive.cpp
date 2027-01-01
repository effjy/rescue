#include "rescue/observation_archive.hpp"
#include "rescue/archive_verify.hpp"
#include "rescue/observation.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

namespace {

namespace fs = std::filesystem;
int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

bool hasErrorContaining(const rescue::ArchiveVerificationResult& result,
                        const std::string& fragment) {
    for (const auto& error : result.errors) {
        if (error.find(fragment) != std::string::npos) return true;
    }
    return false;
}

std::string readGzip(const fs::path& path) {
    gzFile stream = ::gzopen(path.c_str(), "rb");
    if (!stream) return {};
    std::string result;
    char buffer[4096];
    int count = 0;
    while ((count = ::gzread(stream, buffer, static_cast<unsigned int>(sizeof(buffer)))) > 0) {
        result.append(buffer, static_cast<std::size_t>(count));
    }
    (void)::gzclose(stream);
    return result;
}

} // namespace

int main() {
    const fs::path root = fs::temp_directory_path() /
        ("rescue-archive-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code errorCode;
    fs::remove_all(root, errorCode);
    fs::create_directories(root, errorCode);
    expect(!errorCode, "temporary archive root is created");

    rescue::ObservationArchiveOptions options;
    options.rootDirectory = root.string();
    options.segmentUncompressedBytes = 1024U;
    options.segmentSeconds = 3600;
    options.maximumCompressedBytes = 16U * 1024U * 1024U;
    options.compressionLevel = 6;
    options.flushRecords = 3U;

    rescue::ObservationArchive archive(options);
    std::string error;
    const auto started = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string escapedHost = std::string("fixture-") + static_cast<char>(1) + "-host";
    expect(archive.start(escapedHost, "Rescue 0.2", started, error),
           "archive starts with a host value requiring a JSON Unicode escape");

    constexpr std::uint64_t kRecords = 80U;
    for (std::uint64_t sequence = 1U; sequence <= kRecords; ++sequence) {
        rescue::Observation observation;
        observation.sequence = sequence;
        observation.wallTime = std::chrono::system_clock::now() +
            std::chrono::milliseconds(static_cast<long long>(sequence));
        observation.monotonicNanoseconds = sequence * 1000U;
        observation.type = sequence % 7U == 0U ? rescue::ObservationType::Heuristic
                                                : rescue::ObservationType::Process;
        observation.severity = sequence % 7U == 0U ? rescue::Severity::Medium
                                                    : rescue::Severity::Info;
        observation.source = sequence % 7U == 0U ? "fixture-finding" : "fixture-process";
        observation.message = "archive fixture record " + std::to_string(sequence) +
                              std::string(80U, 'x');
        observation.pid = static_cast<int>(1000U + sequence);
        observation.attributes["fixture"] = "true";
        expect(archive.append(observation, error), "archive accepts every observation");
    }
    expect(archive.flush(error), "archive flush succeeds");
    expect(archive.finalize(error), "archive finalizes");

    const auto health = archive.health();
    expect(health.records == kRecords, "archive retains the complete stream");
    expect(health.segments > 1U && health.rotations > 0U,
           "small threshold creates rotated segments");
    expect(health.writeFailures == 0U && !health.stoppedByLimit,
           "archive completes without failures or limit truncation");
    expect(fs::is_regular_file(archive.manifestPath()), "session manifest exists");

    struct stat directoryStatus{};
    expect(::stat(health.sessionDirectory.c_str(), &directoryStatus) == 0 &&
               (directoryStatus.st_mode & 0777U) == 0700U,
           "session directory is private mode 0700");

    std::uint64_t recordsRead = 0U;
    std::uint64_t expectedSequence = 1U;
    for (const auto& segment : archive.segments()) {
        const fs::path path = fs::path(health.sessionDirectory) / segment.fileName;
        struct stat status{};
        expect(::stat(path.c_str(), &status) == 0 && (status.st_mode & 0777U) == 0600U,
               "archive segment is private mode 0600");
        expect(!segment.sha256.empty() && segment.records > 0U,
               "closed segment records a checksum and record range");
        const std::string text = readGzip(path);
        expect(text.find("rescue-observation-archive") != std::string::npos,
               "segment header identifies the archive format");
        std::size_t offset = text.find('\n');
        while (offset != std::string::npos && offset + 1U < text.size()) {
            const std::size_t end = text.find('\n', offset + 1U);
            if (end == std::string::npos) break;
            const std::string line = text.substr(offset + 1U, end - offset - 1U);
            if (!line.empty()) {
                const auto parsed = rescue::observationFromJson(line);
                expect(parsed.observation.has_value(), "archived observation parses");
                if (parsed.observation) {
                    expect(parsed.observation->sequence == expectedSequence,
                           "rotated archive preserves sequence order");
                    ++expectedSequence;
                    ++recordsRead;
                }
            }
            offset = end;
        }
    }
    expect(recordsRead == kRecords && expectedSequence == kRecords + 1U,
           "all archived records are readable across segments");

    std::ifstream manifest(archive.manifestPath());
    const std::string manifestText((std::istreambuf_iterator<char>(manifest)),
                                   std::istreambuf_iterator<char>());
    expect(manifestText.find("\"state\": \"finalized\"") != std::string::npos &&
               manifestText.find("\"records\": 80") != std::string::npos &&
               manifestText.find("\"compression\": \"gzip\"") != std::string::npos,
           "manifest describes finalized complete gzip session");

    const auto verified = rescue::verifyObservationArchive(health.sessionDirectory);
    expect(verified.valid && verified.records == kRecords &&
               verified.segments == health.segments && verified.firstSequence == 1U &&
               verified.lastSequence == kRecords,
           "finalized archive verifies end-to-end");

    const fs::path firstSegment = fs::path(health.sessionDirectory) /
        archive.segments().front().fileName;
    const auto originalSize = fs::file_size(firstSegment, errorCode);
    {
        std::ofstream tamper(firstSegment, std::ios::binary | std::ios::app);
        tamper << 'x';
    }
    const auto tampered = rescue::verifyObservationArchive(health.sessionDirectory);
    expect(!tampered.valid, "segment hash tampering is rejected");
    fs::resize_file(firstSegment, originalSize, errorCode);
    expect(!errorCode, "tampered segment is restored for remaining checks");

    expect(::chmod(firstSegment.c_str(), 0644U) == 0, "segment mode can be loosened for fixture");
    const auto exposed = rescue::verifyObservationArchive(health.sessionDirectory);
    expect(!exposed.valid, "non-private segment mode is rejected");
    expect(::chmod(firstSegment.c_str(), 0600U) == 0, "segment mode fixture is restored");

    std::string activeManifest = manifestText;
    const std::string finalizedMarker = "\"state\": \"finalized\"";
    const std::size_t statePosition = activeManifest.find(finalizedMarker);
    expect(statePosition != std::string::npos, "finalized state marker is available for fixture");
    if (statePosition != std::string::npos) {
        activeManifest.replace(statePosition, finalizedMarker.size(), "\"state\": \"active\"");
        std::ofstream manifestOutput(archive.manifestPath(), std::ios::trunc);
        manifestOutput << activeManifest;
        manifestOutput.close();
        (void)::chmod(archive.manifestPath().c_str(), 0600U);
        const auto active = rescue::verifyObservationArchive(health.sessionDirectory);
        expect(!active.valid, "active manifest is rejected by finalized-archive verification");
        std::ofstream restoreManifest(archive.manifestPath(), std::ios::trunc);
        restoreManifest << manifestText;
        restoreManifest.close();
        (void)::chmod(archive.manifestPath().c_str(), 0600U);
    }

    std::string duplicateManifest = manifestText;
    const std::size_t firstEntry = duplicateManifest.find("    {\"index\":0");
    const std::size_t firstEntryEnd = firstEntry == std::string::npos
        ? std::string::npos : duplicateManifest.find('\n', firstEntry);
    expect(firstEntry != std::string::npos && firstEntryEnd != std::string::npos,
           "first segment manifest entry is available for duplicate fixture");
    if (firstEntry != std::string::npos && firstEntryEnd != std::string::npos) {
        const std::string entry = duplicateManifest.substr(firstEntry, firstEntryEnd - firstEntry + 1U);
        duplicateManifest.insert(firstEntryEnd + 1U, entry);
        std::ofstream duplicateOutput(archive.manifestPath(), std::ios::trunc);
        duplicateOutput << duplicateManifest;
        duplicateOutput.close();
        (void)::chmod(archive.manifestPath().c_str(), 0600U);
        const auto duplicate = rescue::verifyObservationArchive(health.sessionDirectory);
        expect(!duplicate.valid && hasErrorContaining(duplicate, "duplicate segment file entries"),
               "duplicate segment entries are explicitly rejected");
        std::ofstream restoreManifest(archive.manifestPath(), std::ios::trunc);
        restoreManifest << manifestText;
        restoreManifest.close();
        (void)::chmod(archive.manifestPath().c_str(), 0600U);
    }

    fs::remove_all(root, errorCode);
    if (failures != 0) return EXIT_FAILURE;
    std::cout << "Observation archive rotation and retention tests passed.\n";
    return EXIT_SUCCESS;
}
