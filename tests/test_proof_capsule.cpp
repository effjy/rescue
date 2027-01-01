#include "rescue/coverage.hpp"
#include "rescue/evidence.hpp"
#include "rescue/version.hpp"
#include "rescue/observation_archive.hpp"
#include "rescue/proof_capsule.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <iterator>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

rescue::Observation observation(std::uint64_t sequence,
                                const std::string& source,
                                const std::string& message) {
    rescue::Observation result;
    result.sequence = sequence;
    result.wallTime = std::chrono::system_clock::now() +
        std::chrono::milliseconds(static_cast<long long>(sequence));
    result.monotonicNanoseconds = sequence * 1000U;
    result.source = source;
    result.type = rescue::observationTypeFromSource(source);
    result.severity = rescue::Severity::Info;
    result.message = message;
    return result;
}

struct Fixture {
    fs::path root;
    rescue::ObservationArchive archive;
    std::string error;

    explicit Fixture(const std::string& name)
        : root(fs::temp_directory_path() /
               ("rescue-proof-capsule-" + name + "-" +
                std::to_string(static_cast<long long>(::getpid())))),
          archive([&] {
              rescue::ObservationArchiveOptions options;
              options.rootDirectory = root.string();
              options.segmentUncompressedBytes = 4096U;
              options.segmentSeconds = 3600;
              options.maximumCompressedBytes = 16U * 1024U * 1024U;
              options.flushRecords = 2U;
              return options;
          }()) {
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root, ec);
        expect(!ec, "proof fixture root is created");
        const auto started = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        expect(archive.start("proof-host", "Rescue 0.4.2", started, error),
               "proof fixture archive starts");
    }

    ~Fixture() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    void append(const rescue::Observation& value) {
        expect(archive.append(value, error), "proof fixture observation appends");
    }

    std::string finalize() {
        expect(archive.finalize(error), "proof fixture archive finalizes");
        return archive.health().sessionDirectory;
    }
};

void addHealthy(Fixture& fixture, int pid, std::uint64_t startTicks, int uid,
                bool contradict, bool epochCheckpoint = true,
                std::uint64_t epochObserverStart = 3U) {
    auto process = observation(1U, "collector", "Process coverage healthy");
    process.attributes["process_event_mode"] = "CN_PROC";
    process.attributes["snapshot_reconciliation"] = "enabled";
    fixture.append(process);

    auto network = observation(2U, "collector", "Network coverage healthy");
    network.attributes["network_event_mode"] = "CONNTRACK";
    network.attributes["kernel_subscribed"] = "true";
    network.attributes["snapshot_reconciliation"] = "enabled";
    fixture.append(network);

    auto identity = observation(3U, "process", "Exact identity observed");
    identity.pid = pid;
    identity.uid = uid;
    identity.attributes["start_time_ticks"] = std::to_string(startTicks);
    fixture.append(identity);

    auto fourth = observation(4U, contradict ? "network" : "process",
                              contradict ? "Target remote endpoint" : "Exact identity remains");
    fourth.pid = pid;
    fourth.uid = uid;
    fourth.attributes["start_time_ticks"] = std::to_string(startTicks);
    if (contradict) {
        fourth.attributes["remote_endpoint"] = "203.0.113.10:443";
        fourth.attributes["socket_uid"] = std::to_string(uid);
        fourth.attributes["owner_count"] = "1";
    }
    fixture.append(fourth);

    if (epochCheckpoint) {
        auto epoch = observation(5U, "provenance-epoch",
                                 "Execution Provenance Epoch relation checkpoint");
        epoch.pid = pid;
        epoch.uid = uid;
        epoch.attributes["start_time_ticks"] = std::to_string(startTicks);
        epoch.attributes["provenance_epoch_relation_checkpoint"] = "true";
        epoch.attributes["provenance_epoch_relation_checkpoint_schema"] = "1";
        epoch.attributes["provenance_epoch_relation_checkpoint_witness"] =
            "execution-provenance-epoch-relation-checkpoint-v1";
        epoch.attributes["provenance_epoch_schema"] = "2";
        epoch.attributes["provenance_epoch_model"] = "execution-provenance-epoch-v1";
        epoch.attributes["boot_id"] = "proof-boot";
        epoch.attributes["provenance_epoch_id"] = "9001";
        epoch.attributes["provenance_epoch_revision"] = "1";
        epoch.attributes["provenance_epoch_observer_start_sequence"] =
            std::to_string(epochObserverStart);
        epoch.attributes["provenance_epoch_state"] = "bound";
        epoch.attributes["provenance_condition"] = "coherent";
        epoch.attributes["epoch_binding"] = "boot-id+pid+start-time+epoch-id";
        epoch.attributes["epoch_interpretation"] =
            "observer_version_not_complete_process_history";
        epoch.attributes["authorization_interpretation"] =
            "binding_primitive_not_authorization";
        epoch.attributes["authorization_state"] = "not_implemented";
        epoch.attributes["memory_absence_claimed"] = "false";
        fixture.append(epoch);
    }
}

std::string readAll(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

} // namespace

int main() {
    constexpr int kPid = 4242;
    constexpr int kUid = 1000;
    constexpr std::uint64_t kStart = 777777U;

    Fixture fixture("proven");
    addHealthy(fixture, kPid, kStart, kUid, false);
    const std::string archive = fixture.finalize();

    rescue::NoNetworkClaim claim;
    claim.pid = kPid;
    claim.startTimeTicks = kStart;
    claim.firstSequence = 3U;
    claim.lastSequence = 4U;

    const auto answer = rescue::proveNoNetworkActivity(archive, claim);
    expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::ProvenWithinCoverage,
           "fixture produces a proven answer");
    expect(answer.dependencies.size() == 6U,
           "proven answer exposes the complete dependency graph");
    bool sawArchive = false;
    bool sawContradiction = false;
    for (const auto& dependency : answer.dependencies) {
        if (dependency.id == "archive-coverage" &&
            dependency.state == rescue::ClaimDependencyState::Satisfied) sawArchive = true;
        if (dependency.id == "contradicting-network-evidence" &&
            dependency.state == rescue::ClaimDependencyState::Satisfied) sawContradiction = true;
    }
    expect(sawArchive && sawContradiction,
           "dependency graph distinguishes archive support from contradiction absence");

    const fs::path capsuleA = fixture.root / "proof-a.jsonl";
    const fs::path capsuleB = fixture.root / "proof-b.jsonl";
    const auto writtenA = rescue::writeNoNetworkProofCapsule(archive, claim, capsuleA.string());
    expect(writtenA.ok && writtenA.payloadSha256.size() == 64U,
           "Proof Capsule writes with a payload digest");
    struct stat mode{};
    expect(::stat(capsuleA.c_str(), &mode) == 0 && (mode.st_mode & 0777) == 0600,
           "Proof Capsule is mode 0600");

    rescue::ProofCapsuleVerificationResult internal;
    expect(rescue::verifyProofCapsule(capsuleA.string(), {}, internal) && internal.valid &&
               !internal.sourceReplayVerified &&
               internal.result == "PROVEN-WITHIN-COVERAGE",
           "standalone capsule verification proves internal integrity only");

    rescue::ProofCapsuleVerificationResult replay;
    expect(rescue::verifyProofCapsule(capsuleA.string(), archive, replay) && replay.valid &&
               replay.sourceReplayVerified && replay.payloadSha256 == writtenA.payloadSha256,
           "source replay reproduces the canonical dependency graph exactly");
    expect(replay.schemaVersion == 3U && replay.trustContextPresent &&
               replay.provenanceEpochContextPresent && replay.provenanceEpochBound &&
               replay.provenanceEpochId == 9001U && replay.provenanceEpochRevision == 1U &&
               replay.provenanceEpochObserverStartSequence == 3U &&
               replay.provenanceEpochCheckpointSequence == 5U,
           "new Proof Capsule exports bind the complete claim interval to one exact provenance epoch");

    // Build a byte-canonical v1 form from the same claim by removing v2-only context.
    // The current verifier must continue to replay historical v1 capsules exactly.
    const fs::path historicalV1Capsule = fixture.root / "proof-v1.jsonl";
    {
        std::istringstream input(readAll(capsuleA));
        std::string line;
        std::string payload;
        bool headerDone = false;
        while (std::getline(input, line)) {
            if (line.find("\"record\":\"trailer\"") != std::string::npos) break;
            if (line.find("\"record\":\"sensor-epoch\"") != std::string::npos ||
                line.find("\"record\":\"trust-fact\"") != std::string::npos ||
                line.find("\"record\":\"collector-epoch\"") != std::string::npos ||
                line.find("\"record\":\"principal-provenance-epoch\"") != std::string::npos) continue;
            if (!headerDone) {
                const std::string current = "\"schema_version\":3";
                const auto position = line.find(current);
                expect(position != std::string::npos, "v3 header schema marker is present");
                if (position != std::string::npos) line.replace(position, current.size(), "\"schema_version\":1");
                headerDone = true;
            }
            payload += line;
            payload += '\n';
        }
        const std::string digest = rescue::evidenceSha256(payload);
        std::ofstream output(historicalV1Capsule, std::ios::binary | std::ios::trunc);
        output << payload << "{\"record\":\"trailer\",\"payload_sha256\":\""
               << digest << "\"}\n";
    }
    rescue::ProofCapsuleVerificationResult historicalV1Replay;
    expect(rescue::verifyProofCapsule(historicalV1Capsule.string(), archive, historicalV1Replay) &&
               historicalV1Replay.valid && historicalV1Replay.sourceReplayVerified &&
               historicalV1Replay.schemaVersion == 1U && !historicalV1Replay.trustContextPresent,
           "historical Proof Capsule v1 remains source-replay compatible under the current release");

    // Build a byte-canonical v2 form by removing only the v3 principal-epoch binding.
    // Historical v2 Trust Posture / Sensor Epoch capsules must remain replay-compatible.
    const fs::path historicalV2Capsule = fixture.root / "proof-v2.jsonl";
    {
        std::istringstream input(readAll(capsuleA));
        std::string line;
        std::string payload;
        bool headerDone = false;
        while (std::getline(input, line)) {
            if (line.find("\"record\":\"trailer\"") != std::string::npos) break;
            if (line.find("\"record\":\"principal-provenance-epoch\"") !=
                std::string::npos) continue;
            if (!headerDone) {
                const std::string current = "\"schema_version\":3";
                const auto position = line.find(current);
                expect(position != std::string::npos, "v3 header marker is present for v2 regression");
                if (position != std::string::npos) {
                    line.replace(position, current.size(), "\"schema_version\":2");
                }
                headerDone = true;
            }
            payload += line;
            payload += '\n';
        }
        const std::string digest = rescue::evidenceSha256(payload);
        std::ofstream output(historicalV2Capsule, std::ios::binary | std::ios::trunc);
        output << payload << "{\"record\":\"trailer\",\"payload_sha256\":\""
               << digest << "\"}\n";
    }
    rescue::ProofCapsuleVerificationResult historicalV2Replay;
    expect(rescue::verifyProofCapsule(historicalV2Capsule.string(), archive, historicalV2Replay) &&
               historicalV2Replay.valid && historicalV2Replay.sourceReplayVerified &&
               historicalV2Replay.schemaVersion == 2U && historicalV2Replay.trustContextPresent &&
               !historicalV2Replay.provenanceEpochContextPresent,
           "historical Proof Capsule v2 remains source-replay compatible under the current release");

    Fixture noEpochFixture("no-epoch");
    addHealthy(noEpochFixture, kPid, kStart, kUid, false, false);
    const std::string noEpochArchive = noEpochFixture.finalize();
    const fs::path noEpochCapsule = noEpochFixture.root / "proof-no-epoch.jsonl";
    const auto noEpochWrite = rescue::writeNoNetworkProofCapsule(
        noEpochArchive, claim, noEpochCapsule.string());
    rescue::ProofCapsuleVerificationResult noEpochReplay;
    expect(noEpochWrite.ok &&
               rescue::verifyProofCapsule(noEpochCapsule.string(), noEpochArchive, noEpochReplay) &&
               noEpochReplay.valid && noEpochReplay.sourceReplayVerified &&
               noEpochReplay.provenanceEpochContextPresent && !noEpochReplay.provenanceEpochBound &&
               noEpochReplay.provenanceEpochBindingReason.find("no exact provenance-epoch relation checkpoint") !=
                   std::string::npos,
           "v3 capsule explicitly records unavailable epoch binding for a historical archive without the witness");

    Fixture crossedFixture("crossed-epoch");
    addHealthy(crossedFixture, kPid, kStart, kUid, false, true, 4U);
    const std::string crossedArchive = crossedFixture.finalize();
    const fs::path crossedCapsule = crossedFixture.root / "proof-crossed-epoch.jsonl";
    const auto crossedWrite = rescue::writeNoNetworkProofCapsule(
        crossedArchive, claim, crossedCapsule.string());
    rescue::ProofCapsuleVerificationResult crossedReplay;
    expect(crossedWrite.ok &&
               rescue::verifyProofCapsule(crossedCapsule.string(), crossedArchive, crossedReplay) &&
               crossedReplay.valid && crossedReplay.sourceReplayVerified &&
               !crossedReplay.provenanceEpochBound &&
               crossedReplay.provenanceEpochObserverStartSequence == 4U &&
               crossedReplay.provenanceEpochBindingReason.find("begins before") != std::string::npos,
           "claim crossing the observer-start boundary fails closed instead of inheriting a later epoch");

    // Proof Capsule schema v1 stores the producing Rescue release in the canonical header.
    // A later compatible verifier must reproduce the historical serializer metadata rather
    // than invalidating an otherwise unchanged derivation solely because kVersion advanced.
    const fs::path historicalProducerCapsule = fixture.root / "proof-historical-producer.jsonl";
    std::string historical = readAll(capsuleA);
    const std::string trailerPrefix = "{\"record\":\"trailer\",\"payload_sha256\":\"";
    const auto trailerPosition = historical.rfind(trailerPrefix);
    expect(trailerPosition != std::string::npos, "capsule trailer is located for historical-producer regression");
    if (trailerPosition != std::string::npos) {
        std::string historicalPayload = historical.substr(0U, trailerPosition);
        const std::string currentProducer = "\"producer\":\"" + std::string(rescue::kVersion) + "\"";
        const std::string oldProducer = "\"producer\":\"0.4.2\"";
        const auto producerPosition = historicalPayload.find(currentProducer);
        expect(producerPosition != std::string::npos, "current producer appears in capsule header");
        if (producerPosition != std::string::npos) {
            historicalPayload.replace(producerPosition, currentProducer.size(), oldProducer);
            const std::string historicalHash = rescue::evidenceSha256(historicalPayload);
            const std::string historicalBytes = historicalPayload + trailerPrefix + historicalHash + "\"}\n";
            std::ofstream output(historicalProducerCapsule, std::ios::binary | std::ios::trunc);
            output << historicalBytes;
            output.close();
            rescue::ProofCapsuleVerificationResult historicalReplay;
            expect(rescue::verifyProofCapsule(historicalProducerCapsule.string(), archive,
                                              historicalReplay) &&
                       historicalReplay.valid && historicalReplay.sourceReplayVerified,
                   "compatible verifier preserves historical capsule producer metadata during source replay");
        }
    }

    const auto writtenB = rescue::writeNoNetworkProofCapsule(archive, claim, capsuleB.string());
    expect(writtenB.ok && writtenB.payloadSha256 == writtenA.payloadSha256 &&
               readAll(capsuleA) == readAll(capsuleB),
           "Proof Capsule serialization is deterministic for the same verified archive and claim");

    const auto overwriteDenied = rescue::writeNoNetworkProofCapsule(
        archive, claim, capsuleA.string(), false);
    expect(!overwriteDenied.ok, "Proof Capsule refuses to overwrite without --force semantics");
    const auto overwriteAllowed = rescue::writeNoNetworkProofCapsule(
        archive, claim, capsuleA.string(), true);
    expect(overwriteAllowed.ok && overwriteAllowed.payloadSha256 == writtenA.payloadSha256,
           "explicit force can replace a capsule deterministically");

    const fs::path structurallyInvalid = fixture.root / "proof-invalid-epoch-binding.jsonl";
    {
        std::string bytes = readAll(capsuleA);
        const std::string trailerMarker = "{\"record\":\"trailer\",\"payload_sha256\":\"";
        const auto trailer = bytes.rfind(trailerMarker);
        expect(trailer != std::string::npos, "v3 structural-tamper fixture locates trailer");
        if (trailer != std::string::npos) {
            std::string payload = bytes.substr(0U, trailer);
            const std::string before = "\"observer_start_sequence\":3";
            const auto position = payload.find(before);
            expect(position != std::string::npos, "v3 epoch observer-start field is present");
            if (position != std::string::npos) {
                payload.replace(position, before.size(), "\"observer_start_sequence\":4");
                const std::string digest = rescue::evidenceSha256(payload);
                std::ofstream output(structurallyInvalid, std::ios::binary | std::ios::trunc);
                output << payload << trailerMarker << digest << "\"}\n";
            }
        }
    }
    rescue::ProofCapsuleVerificationResult structuralReject;
    expect(!rescue::verifyProofCapsule(structurallyInvalid.string(), {}, structuralReject) &&
               !structuralReject.valid,
           "v3 verifier rejects a bound epoch whose observer-start boundary no longer covers the claim even with a recomputed trailer");

    std::string tampered = readAll(capsuleA);
    const std::string needle = "\"state\":\"satisfied\"";
    const auto position = tampered.find(needle);
    expect(position != std::string::npos, "capsule contains a dependency state to tamper");
    if (position != std::string::npos) {
        tampered.replace(position, needle.size(), "\"state\":\"blocked\"");
        std::ofstream output(capsuleA, std::ios::binary | std::ios::trunc);
        output << tampered;
        output.close();
        rescue::ProofCapsuleVerificationResult rejected;
        expect(!rescue::verifyProofCapsule(capsuleA.string(), {}, rejected) && !rejected.valid,
               "capsule payload tampering is rejected by the SHA-256 trailer");
    }

    Fixture different("different");
    addHealthy(different, kPid, kStart, kUid, true);
    const std::string differentArchive = different.finalize();
    rescue::ProofCapsuleVerificationResult wrongSource;
    expect(!rescue::verifyProofCapsule(capsuleB.string(), differentArchive, wrongSource),
           "capsule cannot be replay-verified against a different finalized archive");

    const fs::path disprovenCapsule = different.root / "disproven.jsonl";
    const auto disproven = rescue::writeNoNetworkProofCapsule(
        differentArchive, claim, disprovenCapsule.string());
    rescue::ProofCapsuleVerificationResult disprovenVerify;
    expect(disproven.ok &&
               rescue::verifyProofCapsule(disprovenCapsule.string(), differentArchive,
                                          disprovenVerify) &&
               disprovenVerify.result == "DISPROVEN",
           "Proof Capsule preserves and replay-verifies a disproven result");

    if (failures == 0) {
        std::cout << "Proof Capsule tests passed\n";
        return EXIT_SUCCESS;
    }
    std::cerr << failures << " Proof Capsule test(s) failed\n";
    return EXIT_FAILURE;
}
