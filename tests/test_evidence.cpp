#include "rescue/baseline.hpp"
#include "rescue/evidence.hpp"
#include "rescue/types.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}


std::string readFile(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}

void writeFile(const fs::path& path, const std::string& content) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(content.data(), static_cast<std::streamsize>(content.size()));
}

rescue::Observation observation(std::uint64_t sequence) {
    rescue::Observation value;
    value.sequence = sequence;
    value.wallTime = rescue::WallClock::now();
    value.monotonicNanoseconds = sequence * 100U;
    value.type = rescue::ObservationType::Network;
    value.severity = rescue::Severity::Medium;
    value.source = "test";
    value.message = "fixture observation";
    value.pid = 42;
    value.attributes.emplace("endpoint", "127.0.0.1:4444");
    return value;
}
}

int main() {
    const fs::path root = fs::temp_directory_path() /
        ("rescue-evidence-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code cleanupError;
    fs::remove_all(root, cleanupError);
    fs::create_directories(root);
    const std::string privateKey = (root / "private.pem").string();
    const std::string publicKey = (root / "public.pem").string();
    std::string error;
    std::string keyId;
    require(rescue::generateEd25519KeyPair(privateKey, publicKey, false, keyId, error),
            "test key generation must succeed");

    rescue::EvidenceChain chain(4U);
    chain.append(observation(1U));
    chain.append(observation(2U));
    rescue::EvidenceBundleMetadata metadata;
    metadata.host = "fixture-host";
    metadata.rescueVersion = "0.2-beta1";
    metadata.baselineUuid = "fixture-baseline";
    metadata.collectorSessionId = "123e4567-e89b-42d3-a456-426614174000";
    metadata.collectorStartedUnixMs = 123450000;
    metadata.collectorRestartCount = 0U;
    metadata.reportPath = (root / "report with space.html").string();
    const std::string reportContent = "<html><body>fixture report</body></html>\n";
    std::ofstream(metadata.reportPath, std::ios::binary) << reportContent;
    metadata.reportSha256 = rescue::evidenceSha256(reportContent);
    metadata.createdUnixMs = 123456;
    const std::string bundle = (root / "evidence.jsonl").string();
    const auto result = chain.writeBundle(bundle, metadata, privateKey);
    require(result.ok && result.signedCheckpoint, "signed evidence write must succeed");
    std::string summary;
    const bool verified = rescue::verifyEvidenceBundle(bundle, publicKey, summary, error);
    if (!verified) std::cerr << "evidence verify error: " << error << '\n';
    require(verified, "signed evidence verification must succeed");
    require(summary.find("SIGNED/VALID") != std::string::npos &&
                summary.find("collector_session=123e4567-e89b-42d3-a456-426614174000") != std::string::npos,
            "verification summary must identify signed validity and collector session");


    const std::string validBundleContent = readFile(bundle);
    auto requireTrailingRejected = [&](const std::string& suffix, const std::string& name) {
        const fs::path path = root / name;
        writeFile(path, validBundleContent + suffix);
        error.clear();
        require(!rescue::verifyEvidenceBundle(path.string(), publicKey, summary, error),
                "signed evidence must reject data after its checkpoint");
        require(error.find("final line") != std::string::npos,
                "trailing evidence rejection must identify the unauthenticated suffix");
        error.clear();
        require(!rescue::verifyEvidenceBundleChain({path.string()}, publicKey, summary, error),
                "evidence-chain verification must inherit trailing-data rejection");
    };
    requireTrailingRejected("{\"kind\":\"record\"}\n", "trailing-record.jsonl");
    requireTrailingRejected("{\"kind\":\"checkpoint\"}\n", "trailing-checkpoint.jsonl");
    requireTrailingRejected("\n", "trailing-blank.jsonl");
    requireTrailingRejected("not-json\n", "trailing-garbage.jsonl");

    rescue::EvidenceChain sequenceChain(8U);
    sequenceChain.append(observation(1U));
    sequenceChain.append(observation(3U));
    sequenceChain.append(observation(5U));
    const fs::path sequenceBundle = root / "sequence-evidence.jsonl";
    const auto sequenceResult = sequenceChain.writeBundle(sequenceBundle.string(), metadata, privateKey);
    require(sequenceResult.ok, "gapped sequence evidence fixture must be written");
    std::string sequenceContent = readFile(sequenceBundle);
    const std::string middleMarker = "{\"kind\":\"record\",\"sequence\":3,";
    const auto middlePosition = sequenceContent.find(middleMarker);
    require(middlePosition != std::string::npos, "middle outer evidence sequence must be present");
    sequenceContent.replace(middlePosition, middleMarker.size(),
                            "{\"kind\":\"record\",\"sequence\":4,");
    const fs::path sequenceTampered = root / "sequence-tampered.jsonl";
    writeFile(sequenceTampered, sequenceContent);
    error.clear();
    require(!rescue::verifyEvidenceBundle(sequenceTampered.string(), publicKey, summary, error),
            "tampered intermediate outer sequence must fail signed evidence verification");
    require(error.find("outer sequence") != std::string::npos,
            "sequence tampering must fail on outer/inner identity mismatch");

    rescue::EvidenceVerificationLimits limits;
    limits.maximumFileBytes = static_cast<std::uint64_t>(fs::file_size(bundle) - 1U);
    error.clear();
    require(!rescue::verifyEvidenceBundle(bundle, publicKey, summary, error, {}, false, nullptr, limits),
            "evidence verifier must enforce its total file-size bound");
    limits = {};
    limits.maximumLineBytes = 32U;
    error.clear();
    require(!rescue::verifyEvidenceBundle(bundle, publicKey, summary, error, {}, false, nullptr, limits),
            "evidence verifier must enforce its per-line bound");
    limits = {};
    limits.maximumRecords = 1U;
    error.clear();
    require(!rescue::verifyEvidenceBundle(bundle, publicKey, summary, error, {}, false, nullptr, limits),
            "evidence verifier must enforce its record-count bound");

    const fs::path fifo = root / "evidence.fifo";
    require(::mkfifo(fifo.c_str(), 0600U) == 0, "FIFO evidence fixture must be created");
    error.clear();
    require(!rescue::verifyEvidenceBundle(fifo.string(), publicKey, summary, error),
            "evidence verification must reject non-regular FIFO input without blocking");
    require(error.find("regular file") != std::string::npos,
            "FIFO evidence rejection must identify the regular-file requirement");
    require(result.segmentIndex == 0U && result.checkpointHash.size() == 64U,
            "first evidence checkpoint identifies segment zero");

    require(chain.rotateAfterCheckpoint(result),
            "successful checkpoint rotates the evidence segment");
    require(chain.segmentIndex() == 1U && chain.previousCheckpointHash() == result.checkpointHash,
            "rotated segment links to the previous signed checkpoint");
    chain.append(observation(3U));
    chain.append(observation(4U));
    rescue::EvidenceBundleMetadata secondMetadata = metadata;
    secondMetadata.reportPath.clear();
    secondMetadata.reportSha256.clear();
    secondMetadata.createdUnixMs = 123457;
    const std::string secondBundle = (root / "evidence-000001.jsonl").string();
    const auto secondResult = chain.writeBundle(secondBundle, secondMetadata, privateKey);
    require(secondResult.ok && secondResult.segmentIndex == 1U,
            "second signed evidence segment is written");
    require(rescue::verifyEvidenceBundleChain({bundle, secondBundle}, publicKey, summary, error),
            "ordered signed evidence segments verify as one chain");
    require(summary.find("segments=2") != std::string::npos,
            "chain summary reports both segments");
    require(!rescue::verifyEvidenceBundleChain({secondBundle, bundle}, publicKey, summary, error),
            "reordered evidence segments fail chain verification");

    {
        std::ifstream sessionInput(bundle);
        std::string sessionContent((std::istreambuf_iterator<char>(sessionInput)),
                                   std::istreambuf_iterator<char>());
        const auto sessionPosition = sessionContent.find("123e4567-e89b-42d3-a456-426614174000");
        require(sessionPosition != std::string::npos, "signed collector session is present");
        sessionContent[sessionPosition] = '9';
        const std::string tamperedSession = (root / "tampered-session.jsonl").string();
        std::ofstream(tamperedSession) << sessionContent;
        require(!rescue::verifyEvidenceBundle(tamperedSession, publicKey, summary, error),
                "tampered collector session binding fails evidence verification");
    }

    rescue::EvidenceChain bounded(2U);
    bounded.append(observation(10U));
    bounded.append(observation(11U));
    bounded.append(observation(12U));
    const std::string boundedBundle = (root / "bounded-evidence.jsonl").string();
    const auto boundedResult = bounded.writeBundle(boundedBundle, metadata, privateKey);
    require(boundedResult.ok && boundedResult.signedCheckpoint,
            "bounded signed evidence write must succeed");
    require(bounded.size() == 2U && bounded.droppedRecords() == 1U,
            "bounded evidence chain must account for evicted records");
    require(rescue::verifyEvidenceBundle(boundedBundle, publicKey, summary, error),
            "bounded evidence chain must verify from its signed anchor");

    std::ifstream input(bundle);
    std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    const auto position = content.find("fixture observation");
    require(position != std::string::npos, "fixture evidence must be present");
    content[position] = 'X';
    const std::string tampered = (root / "tampered.jsonl").string();
    std::ofstream(tampered) << content;
    require(!rescue::verifyEvidenceBundle(tampered, publicKey, summary, error),
            "tampered evidence must fail verification");

    std::ofstream(metadata.reportPath, std::ios::binary | std::ios::trunc)
        << "<html>tampered report</html>\n";
    require(!rescue::verifyEvidenceBundle(bundle, publicKey, summary, error),
            "tampered report must fail signed evidence verification");
    require(rescue::verifyEvidenceBundle(bundle, publicKey, summary, error, {}, false),
            "evidence-only verification must remain available explicitly");

    fs::remove_all(root, cleanupError);
    if (cleanupError) {
        std::cerr << "cleanup warning: " << cleanupError.message() << '\n';
    }
    std::cout << "Evidence chain tests passed.\n";
    return 0;
}
