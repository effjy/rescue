#include "rescue/evidence.hpp"
#include "rescue/observation_archive.hpp"
#include "rescue/types.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

rescue::Observation makeObservation(std::uint64_t sequence) {
    rescue::Observation value;
    value.sequence = sequence;
    value.wallTime = std::chrono::system_clock::time_point(
        std::chrono::milliseconds(1700000000000LL + static_cast<long long>(sequence)));
    value.severity = sequence % 10000U == 0U ? rescue::Severity::Low : rescue::Severity::Info;
    value.type = rescue::ObservationType::System;
    value.source = "alpha4-large-evidence-test";
    value.message = "bounded evidence stress observation " + std::to_string(sequence);
    return value;
}

std::vector<std::string> segmentNames(const rescue::ObservationArchive& archive) {
    std::vector<std::string> names;
    for (const auto& segment : archive.segments()) names.push_back(segment.fileName);
    return names;
}

rescue::EvidenceBundleMetadata metadataFor(const fs::path& reportPath,
                                            const std::string& reportContent,
                                            std::int64_t createdUnixMs) {
    rescue::EvidenceBundleMetadata metadata;
    metadata.host = "alpha6-large-host";
    metadata.rescueVersion = "0.3";
    metadata.baselineUuid = "alpha4-large-baseline";
    metadata.reportPath = reportPath.string();
    metadata.reportSha256 = rescue::evidenceSha256(reportContent);
    metadata.collectorSessionId = "123e4567-e89b-42d3-a456-426614174004";
    metadata.collectorStartedUnixMs = 1700000000000LL;
    metadata.collectorRestartCount = 0U;
    metadata.createdUnixMs = createdUnixMs;
    return metadata;
}

void writeReport(const fs::path& path, const std::string& content) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << content;
    output.close();
    require(output.good(), "stress report write must succeed");
    require(::chmod(path.c_str(), 0600U) == 0, "stress report permissions must be private");
}

} // namespace

int main() {
    constexpr std::uint64_t totalRecords = 100005U;
    const fs::path root = fs::temp_directory_path() /
        ("rescue-evidence-index-large-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code cleanupError;
    fs::remove_all(root, cleanupError);
    fs::create_directories(root);
    require(::chmod(root.c_str(), 0700U) == 0, "stress directory permissions must be private");

    rescue::ObservationArchiveOptions options;
    options.rootDirectory = root.string();
    options.segmentUncompressedBytes = 8U * 1024U * 1024U;
    options.segmentSeconds = 0;
    options.maximumCompressedBytes = 512U * 1024U * 1024U;
    options.flushRecords = 256U;
    rescue::ObservationArchive archive(options);
    std::string error;
    require(archive.start("alpha6-large-host", "0.3", 1700000000000LL, error),
            "large archive must start: " + error);

    for (std::uint64_t sequence = 1U; sequence <= 5U; ++sequence) {
        require(archive.append(makeObservation(sequence), error),
                "early observation append must succeed: " + error);
    }
    require(archive.sealForCheckpoint(error), "first report boundary must seal: " + error);

    const fs::path firstReport = root / "first-report.html";
    const std::string firstContent = "<html><body>first checkpoint</body></html>\n";
    writeReport(firstReport, firstContent);
    const auto firstResult = rescue::writeEvidenceIndexFromArchive(
        archive.health().sessionDirectory, segmentNames(archive),
        (firstReport.string() + ".evidence.index.json"),
        metadataFor(firstReport, firstContent, 1700000000100LL), {});
    require(firstResult.ok && firstResult.segmentCount == 1U && firstResult.recordCount == 5U &&
                firstResult.firstSequence == 1U && firstResult.lastSequence == 5U &&
                firstResult.omittedRecords == 0U,
            "first active-session report must preserve its exact five-record boundary: " +
                firstResult.error);
    std::string summary;
    require(rescue::verifyEvidenceIndex(firstResult.indexPath, {}, summary, error),
            "first report evidence index must verify: " + error);

    for (std::uint64_t sequence = 6U; sequence <= totalRecords; ++sequence) {
        require(archive.append(makeObservation(sequence), error),
                "large observation append must succeed at sequence " + std::to_string(sequence) +
                    ": " + error);
    }
    require(archive.sealForCheckpoint(error), "second report boundary must seal: " + error);

    const fs::path secondReport = root / "second-report.html";
    const std::string secondContent = "<html><body>100005-record checkpoint</body></html>\n";
    writeReport(secondReport, secondContent);
    const auto secondResult = rescue::writeEvidenceIndexFromArchive(
        archive.health().sessionDirectory, segmentNames(archive),
        (secondReport.string() + ".evidence.index.json"),
        metadataFor(secondReport, secondContent, 1700000100005LL), {});
    require(secondResult.ok, "100005-record evidence index must be written: " + secondResult.error);
    require(secondResult.segmentCount == 3U && secondResult.segmentPaths.size() == 3U &&
                secondResult.recordCount == totalRecords && secondResult.omittedRecords == 0U &&
                secondResult.firstSequence == 1U && secondResult.lastSequence == totalRecords,
            "large evidence bundle must retain all records in exactly three segments");
    require(rescue::verifyEvidenceIndex(secondResult.indexPath, {}, summary, error),
            "100005-record evidence index must verify: " + error);
    require(summary.find("UNSIGNED/INTERNALLY VALID INDEX") != std::string::npos &&
                summary.find("segments=3") != std::string::npos &&
                summary.find("records=100005") != std::string::npos &&
                summary.find("sequences=1-100005") != std::string::npos &&
                summary.find("omitted=0") != std::string::npos,
            "large verification summary must report exact complete coverage");

    const std::uint64_t expectedCounts[3] = {50000U, 50000U, 5U};
    const std::uint64_t expectedFirst[3] = {1U, 50001U, 100001U};
    const std::uint64_t expectedLast[3] = {50000U, 100000U, 100005U};
    for (std::size_t index = 0U; index < secondResult.segmentPaths.size(); ++index) {
        rescue::EvidenceVerificationInfo information;
        std::string segmentSummary;
        require(rescue::verifyEvidenceBundle(secondResult.segmentPaths[index], {}, segmentSummary,
                                             error, {}, true, &information),
                "large evidence segment must verify: " + error);
        require(information.segmentIndex == static_cast<std::uint64_t>(index) &&
                    information.recordCount == expectedCounts[index] &&
                    information.firstSequence == expectedFirst[index] &&
                    information.lastSequence == expectedLast[index] &&
                    information.droppedRecords == 0U,
                "large evidence segment bounds must be exact");
    }

    require(rescue::verifyEvidenceIndex(firstResult.indexPath, {}, summary, error),
            "earlier report bundle must remain valid after the active archive grows: " + error);

    require(archive.finalize(error), "large archive must finalize: " + error);
    fs::remove_all(root, cleanupError);
    if (cleanupError) std::cerr << "cleanup warning: " << cleanupError.message() << '\n';
    std::cout << "100005-record rotating evidence checkpoint test passed.\n";
    return 0;
}
