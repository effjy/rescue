#include "rescue/baseline.hpp"
#include "rescue/evidence.hpp"
#include "rescue/observation_archive.hpp"
#include "rescue/types.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <vector>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

rescue::Observation observation(std::uint64_t sequence) {
    rescue::Observation value;
    value.sequence = sequence;
    value.wallTime = std::chrono::system_clock::time_point(std::chrono::milliseconds(1000LL +
        static_cast<long long>(sequence)));
    value.severity = sequence % 5U == 0U ? rescue::Severity::Medium : rescue::Severity::Info;
    value.type = rescue::ObservationType::System;
    value.source = "evidence-index-test";
    value.message = "fixture observation " + std::to_string(sequence);
    value.attributes["sequence_copy"] = std::to_string(sequence);
    return value;
}

struct Fixture {
    fs::path root;
    std::string sessionDirectory;
    std::vector<std::string> archiveSegments;
    rescue::EvidenceBundleMetadata metadata;
    std::string indexPath;
};

Fixture makeFixture(const fs::path& base, const std::string& name, std::uint64_t records) {
    Fixture fixture;
    fixture.root = base / name;
    fs::create_directories(fixture.root);
    (void)::chmod(fixture.root.c_str(), 0700U);

    rescue::ObservationArchiveOptions options;
    options.rootDirectory = fixture.root.string();
    options.segmentUncompressedBytes = 1024U;
    options.segmentSeconds = 0;
    options.maximumCompressedBytes = 64U * 1024U * 1024U;
    options.flushRecords = 1U;
    rescue::ObservationArchive archive(options);
    std::string error;
    require(archive.start("fixture-host", "0.3", 1000LL, error),
            "archive fixture must start: " + error);
    for (std::uint64_t sequence = 1U; sequence <= records; ++sequence) {
        require(archive.append(observation(sequence), error),
                "archive fixture append must succeed: " + error);
    }
    require(archive.sealForCheckpoint(error),
            "archive fixture checkpoint seal must succeed: " + error);
    fixture.sessionDirectory = archive.health().sessionDirectory;
    for (const auto& segment : archive.segments()) fixture.archiveSegments.push_back(segment.fileName);
    require(!fixture.archiveSegments.empty(), "archive fixture must contain sealed segments");

    fixture.metadata.host = "fixture-host";
    fixture.metadata.rescueVersion = "0.3";
    fixture.metadata.baselineUuid = "fixture-baseline";
    fixture.metadata.collectorSessionId = "123e4567-e89b-42d3-a456-426614174000";
    fixture.metadata.collectorStartedUnixMs = 1000LL;
    fixture.metadata.collectorRestartCount = 0U;
    fixture.metadata.createdUnixMs = 2000LL;
    fixture.metadata.reportPath = (fixture.root / "report.html").string();
    const std::string report = "<html><body>segmented evidence fixture</body></html>\n";
    std::ofstream(fixture.metadata.reportPath, std::ios::binary) << report;
    (void)::chmod(fixture.metadata.reportPath.c_str(), 0600U);
    fixture.metadata.reportSha256 = rescue::evidenceSha256(report);
    fixture.indexPath = (fixture.root / "report.html.evidence.index.json").string();
    return fixture;
}

std::string readFile(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}

void writePrivate(const std::string& path, const std::string& content) {
    std::ofstream(path, std::ios::binary | std::ios::trunc) << content;
    (void)::chmod(path.c_str(), 0600U);
}

} // namespace

int main() {
    const fs::path root = fs::temp_directory_path() /
        ("rescue-evidence-index-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code cleanupError;
    fs::remove_all(root, cleanupError);
    fs::create_directories(root);
    (void)::chmod(root.c_str(), 0700U);

    Fixture unsignedFixture = makeFixture(root, "unsigned", 8U);
    const auto unsignedResult = rescue::writeEvidenceIndexFromArchive(
        unsignedFixture.sessionDirectory, unsignedFixture.archiveSegments,
        unsignedFixture.indexPath, unsignedFixture.metadata, {}, 3U);
    require(unsignedResult.ok && !unsignedResult.signedIndex,
            "unsigned segmented evidence write must succeed");
    require(unsignedResult.segmentCount == 3U && unsignedResult.recordCount == 8U &&
                unsignedResult.omittedRecords == 0U && unsignedResult.firstSequence == 1U &&
                unsignedResult.lastSequence == 8U,
            "segmented evidence totals must preserve all archive records");
    std::string summary;
    std::string error;
    require(rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "unsigned evidence index must verify internally: " + error);
    require(summary.find("UNSIGNED/INTERNALLY VALID INDEX") != std::string::npos &&
                summary.find("segments=3") != std::string::npos &&
                summary.find("records=8") != std::string::npos &&
                summary.find("omitted=0") != std::string::npos,
            "unsigned verification summary must disclose integrity without authentication");
    require(!rescue::verifyEvidenceIndex(unsignedFixture.indexPath, "unexpected.pem", summary, error),
            "unsigned index must not accept a public key as authentication");

    const std::string originalIndexBeforeCollision = readFile(unsignedFixture.indexPath);
    const std::string originalFirstSegmentBeforeCollision =
        readFile(unsignedResult.segmentPaths.front());
    const auto collisionResult = rescue::writeEvidenceIndexFromArchive(
        unsignedFixture.sessionDirectory, unsignedFixture.archiveSegments,
        unsignedFixture.indexPath, unsignedFixture.metadata, {}, 3U);
    require(!collisionResult.ok,
            "existing report evidence paths must fail closed instead of being overwritten");
    require(readFile(unsignedFixture.indexPath) == originalIndexBeforeCollision &&
                readFile(unsignedResult.segmentPaths.front()) == originalFirstSegmentBeforeCollision,
            "failed same-path evidence publication must preserve the first index and segment bytes");

    const std::string firstSegment = unsignedResult.segmentPaths.front();
    const std::string originalSegment = readFile(firstSegment);
    std::string tamperedSegment = originalSegment;
    const auto observationPosition = tamperedSegment.find("fixture observation");
    require(observationPosition != std::string::npos, "fixture evidence record must be present");
    tamperedSegment[observationPosition] = 'X';
    writePrivate(firstSegment, tamperedSegment);
    require(!rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "altered evidence segment must fail index verification");
    writePrivate(firstSegment, originalSegment);
    require(rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "restored evidence segment must verify");

    const std::string removedPath = unsignedResult.segmentPaths[1U];
    const std::string removedContent = readFile(removedPath);
    fs::remove(removedPath);
    require(!rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "missing evidence segment must fail index verification");
    writePrivate(removedPath, removedContent);

    const std::string unexpectedSegment =
        (unsignedFixture.root / "report.html.evidence.999999.jsonl").string();
    writePrivate(unexpectedSegment, removedContent);
    require(!rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "unlisted evidence segment must fail exact bundle-membership verification");
    fs::remove(unexpectedSegment);
    require(rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "bundle must verify after unlisted segment removal");

    const std::string originalIndex = readFile(unsignedFixture.indexPath);
    std::string reorderedIndex = originalIndex;
    const auto firstLineStart = reorderedIndex.find("    {\"kind\":\"segment\"");
    const auto firstLineEnd = reorderedIndex.find('\n', firstLineStart);
    const auto secondLineStart = firstLineEnd + 1U;
    const auto secondLineEnd = reorderedIndex.find('\n', secondLineStart);
    require(firstLineStart != std::string::npos && firstLineEnd != std::string::npos &&
                secondLineEnd != std::string::npos,
            "index must contain multiple canonical segment lines");
    const std::string firstLine = reorderedIndex.substr(firstLineStart, firstLineEnd - firstLineStart);
    const std::string secondLine = reorderedIndex.substr(secondLineStart, secondLineEnd - secondLineStart);
    reorderedIndex.replace(secondLineStart, secondLineEnd - secondLineStart, firstLine);
    reorderedIndex.replace(firstLineStart, firstLineEnd - firstLineStart, secondLine);
    writePrivate(unsignedFixture.indexPath, reorderedIndex);
    require(!rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "reordered evidence segments must fail index verification");
    writePrivate(unsignedFixture.indexPath, originalIndex);

    writePrivate(unsignedFixture.metadata.reportPath, "<html>tampered report</html>\n");
    require(!rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error),
            "report mismatch must fail evidence-index verification");
    require(rescue::verifyEvidenceIndex(unsignedFixture.indexPath, {}, summary, error, {}, false),
            "explicit evidence-only index verification must remain available");

    Fixture signedFixture = makeFixture(root, "signed", 7U);
    const std::string privateKey = (signedFixture.root / "private.pem").string();
    const std::string publicKey = (signedFixture.root / "public.pem").string();
    std::string keyId;
    require(rescue::generateEd25519KeyPair(privateKey, publicKey, false, keyId, error),
            "test key generation must succeed");
    const auto signedResult = rescue::writeEvidenceIndexFromArchive(
        signedFixture.sessionDirectory, signedFixture.archiveSegments,
        signedFixture.indexPath, signedFixture.metadata, privateKey, 3U);
    require(signedResult.ok && signedResult.signedIndex && signedResult.segmentCount == 3U,
            "signed segmented evidence write must succeed");
    require(rescue::verifyEvidenceIndex(signedFixture.indexPath, publicKey, summary, error),
            "signed evidence index must verify with public key: " + error);
    require(summary.find("SIGNED/VALID INDEX") != std::string::npos,
            "signed verification summary must identify authentication");
    require(!rescue::verifyEvidenceIndex(signedFixture.indexPath, {}, summary, error),
            "signed evidence index must require its public key");

    fs::remove_all(root, cleanupError);
    if (cleanupError) std::cerr << "cleanup warning: " << cleanupError.message() << '\n';
    std::cout << "Segmented evidence-index tests passed.\n";
    return 0;
}
