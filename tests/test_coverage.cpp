#include "rescue/coverage.hpp"
#include "rescue/observation_archive.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <system_error>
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
    bool retain{false};

    Fixture(const std::string& name, bool keep = false)
        : root(fs::temp_directory_path() /
               ("rescue-coverage-" + name + "-" +
                std::to_string(static_cast<long long>(::getpid())))),
          archive([&] {
              rescue::ObservationArchiveOptions options;
              options.rootDirectory = root.string();
              options.segmentUncompressedBytes = 4096U;
              options.segmentSeconds = 3600;
              options.maximumCompressedBytes = 16U * 1024U * 1024U;
              options.flushRecords = 2U;
              return options;
          }()),
          retain(keep) {
        std::error_code ec;
        fs::remove_all(root, ec);
        fs::create_directories(root, ec);
        expect(!ec, "coverage fixture root is created");
        const auto started = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        expect(archive.start("coverage-host", "Rescue 0.4.2", started, error),
               "coverage fixture archive starts");
    }

    ~Fixture() {
        if (retain) return;
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    void append(const rescue::Observation& value) {
        expect(archive.append(value, error), "coverage fixture observation appends");
    }

    std::string finalize() {
        expect(archive.finalize(error), "coverage fixture archive finalizes");
        return archive.health().sessionDirectory;
    }
};

void addHealthyStart(Fixture& fixture, int pid, std::uint64_t startTicks, int uid) {
    auto process = observation(1U, "collector", "Process coverage healthy");
    process.attributes["process_event_mode"] = "CN_PROC";
    process.attributes["snapshot_reconciliation"] = "enabled";
    fixture.append(process);

    auto network = observation(2U, "collector", "Network coverage healthy");
    network.attributes["network_event_mode"] = "CONNTRACK";
    network.attributes["kernel_subscribed"] = "true";
    network.attributes["snapshot_reconciliation"] = "enabled";
    fixture.append(network);

    auto identity = observation(3U, "process", "Exact process identity observed");
    identity.pid = pid;
    identity.uid = uid;
    identity.attributes["start_time_ticks"] = std::to_string(startTicks);
    identity.attributes["process_name"] = "coverage-target";
    fixture.append(identity);
}


rescue::Observation challengeIssued(std::uint64_t sequence, const std::string& id,
                                    bool manual = true) {
    auto value = observation(sequence, "coverage-challenge", "challenge issued");
    value.attributes["challenge_id"] = id;
    value.attributes["challenge_phase"] = "issued";
    value.attributes["challenge_template"] = "process-loopback-udp-v1";
    value.attributes["challenge_version"] = "1";
    value.attributes["manual"] = manual ? "true" : "false";
    return value;
}

rescue::Observation challengeResult(std::uint64_t sequence, const std::string& id,
                                    std::uint64_t issuedSequence,
                                    const std::string& status,
                                    bool deadlineReached,
                                    bool aborted,
                                    bool processGenerated,
                                    bool networkGenerated,
                                    bool processObserved,
                                    bool networkObserved,
                                    std::uint64_t processLatency = 0U,
                                    std::uint64_t networkLatency = 0U,
                                    bool manual = true) {
    auto value = observation(sequence, "coverage-challenge", "challenge result");
    value.attributes["challenge_id"] = id;
    value.attributes["challenge_phase"] = "result";
    value.attributes["challenge_template"] = "process-loopback-udp-v1";
    value.attributes["challenge_version"] = "1";
    value.attributes["challenge_status"] = status;
    value.attributes["challenge_issued_sequence"] = std::to_string(issuedSequence);
    value.attributes["manual"] = manual ? "true" : "false";
    value.attributes["deadline_reached"] = deadlineReached ? "true" : "false";
    value.attributes["aborted"] = aborted ? "true" : "false";
    value.attributes["process_generated"] = processGenerated ? "true" : "false";
    value.attributes["network_generated"] = networkGenerated ? "true" : "false";
    value.attributes["process_observed"] = processObserved ? "true" : "false";
    value.attributes["network_observed"] = networkObserved ? "true" : "false";
    value.attributes["process_latency_ms"] = std::to_string(processLatency);
    value.attributes["network_latency_ms"] = std::to_string(networkLatency);
    value.attributes["cleanup_result"] = "clean";
    value.attributes["entity_suspicion"] = "none";
    return value;
}


rescue::Observation filesystemChallengeIssued(std::uint64_t sequence, const std::string& id,
                                              bool manual = true) {
    auto value = observation(sequence, "coverage-challenge", "filesystem challenge issued");
    value.attributes["challenge_id"] = id;
    value.attributes["challenge_phase"] = "issued";
    value.attributes["challenge_template"] = "tmpfs-file-lifecycle-v1";
    value.attributes["challenge_version"] = "1";
    value.attributes["manual"] = manual ? "true" : "false";
    return value;
}

rescue::Observation filesystemChallengeResult(std::uint64_t sequence, const std::string& id,
                                              std::uint64_t issuedSequence,
                                              const std::string& status,
                                              bool deadlineReached,
                                              bool aborted,
                                              bool generated,
                                              bool observed,
                                              std::uint64_t latency,
                                              bool manual = true) {
    auto value = observation(sequence, "coverage-challenge", "filesystem challenge result");
    value.attributes["challenge_id"] = id;
    value.attributes["challenge_phase"] = "result";
    value.attributes["challenge_template"] = "tmpfs-file-lifecycle-v1";
    value.attributes["challenge_version"] = "1";
    value.attributes["challenge_status"] = status;
    value.attributes["challenge_issued_sequence"] = std::to_string(issuedSequence);
    value.attributes["manual"] = manual ? "true" : "false";
    value.attributes["deadline_reached"] = deadlineReached ? "true" : "false";
    value.attributes["aborted"] = aborted ? "true" : "false";
    value.attributes["process_generated"] = "false";
    value.attributes["network_generated"] = "false";
    value.attributes["process_observed"] = "false";
    value.attributes["network_observed"] = "false";
    value.attributes["process_latency_ms"] = "0";
    value.attributes["network_latency_ms"] = "0";
    value.attributes["filesystem_generated"] = generated ? "true" : "false";
    value.attributes["filesystem_observed"] = observed ? "true" : "false";
    value.attributes["filesystem_create_observed"] = observed ? "true" : "false";
    value.attributes["filesystem_write_observed"] = observed ? "true" : "false";
    value.attributes["filesystem_rename_observed"] = observed ? "true" : "false";
    value.attributes["filesystem_remove_observed"] = observed ? "true" : "false";
    value.attributes["filesystem_latency_ms"] = std::to_string(latency);
    value.attributes["cleanup_result"] = "clean";
    value.attributes["entity_suspicion"] = "none";
    return value;
}

} // namespace

int main(int argc, char** argv) {
    constexpr int kPid = 4242;
    constexpr std::uint64_t kStart = 987654U;
    constexpr int kUid = 1000;

    if (argc == 2 && std::string(argv[1]) == "--emit-cli-fixtures") {
        Fixture proven("cli-proven", true);
        addHealthyStart(proven, kPid, kStart, kUid);
        auto unrelated = observation(4U, "network", "unrelated remote-endpoint connection");
        unrelated.pid = 5000;
        unrelated.uid = 2000;
        unrelated.attributes["start_time_ticks"] = "111";
        unrelated.attributes["remote_endpoint"] = "198.51.100.1:443";
        unrelated.attributes["socket_uid"] = "2000";
        unrelated.attributes["owner_count"] = "1";
        proven.append(unrelated);
        auto identityAgain = observation(5U, "process", "Exact process identity still observed");
        identityAgain.pid = kPid;
        identityAgain.uid = kUid;
        identityAgain.attributes["start_time_ticks"] = std::to_string(kStart);
        proven.append(identityAgain);
        const std::string provenDirectory = proven.finalize();

        Fixture disproven("cli-disproven", true);
        addHealthyStart(disproven, kPid, kStart, kUid);
        auto targetNetwork = observation(4U, "network", "target remote-endpoint connection");
        targetNetwork.pid = kPid;
        targetNetwork.uid = kUid;
        targetNetwork.attributes["start_time_ticks"] = std::to_string(kStart);
        targetNetwork.attributes["remote_endpoint"] = "203.0.113.9:443";
        targetNetwork.attributes["socket_uid"] = std::to_string(kUid);
        targetNetwork.attributes["owner_count"] = "1";
        disproven.append(targetNetwork);
        const std::string disprovenDirectory = disproven.finalize();

        Fixture indeterminate("cli-indeterminate", true);
        addHealthyStart(indeterminate, kPid, kStart, kUid);
        auto loss = observation(4U, "collector", "Network-event telemetry reported loss");
        loss.severity = rescue::Severity::Medium;
        loss.attributes["finding_key"] = "network-event-loss";
        loss.attributes["finding_state"] = "active";
        indeterminate.append(loss);
        auto finalIdentity = observation(5U, "process", "Exact process identity still observed");
        finalIdentity.pid = kPid;
        finalIdentity.uid = kUid;
        finalIdentity.attributes["start_time_ticks"] = std::to_string(kStart);
        indeterminate.append(finalIdentity);
        const std::string indeterminateDirectory = indeterminate.finalize();

        std::cout << "PROVEN=" << provenDirectory << '\n'
                  << "DISPROVEN=" << disprovenDirectory << '\n'
                  << "INDETERMINATE=" << indeterminateDirectory << '\n';
        return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc != 1) {
        std::cerr << "usage: test-coverage [--emit-cli-fixtures]\n";
        return EXIT_FAILURE;
    }

    {
        Fixture fixture("proven");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto unrelated = observation(4U, "network", "unrelated remote-endpoint connection");
        unrelated.pid = 5000;
        unrelated.uid = 2000;
        unrelated.attributes["start_time_ticks"] = "111";
        unrelated.attributes["remote_endpoint"] = "198.51.100.1:443";
        unrelated.attributes["socket_uid"] = "2000";
        unrelated.attributes["owner_count"] = "1";
        fixture.append(unrelated);
        auto identityAgain = observation(5U, "process", "Exact process identity still observed");
        identityAgain.pid = kPid;
        identityAgain.uid = kUid;
        identityAgain.attributes["start_time_ticks"] = std::to_string(kStart);
        fixture.append(identityAgain);
        const std::string directory = fixture.finalize();

        const auto ledger = rescue::buildCoverageLedger(directory);
        expect(ledger.valid && ledger.archive.records == 5U,
               "healthy finalized archive produces a valid coverage ledger");
        bool sawProcessReconciled = false;
        bool sawNetworkReconciled = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "process-identity" && interval.firstSequence <= 3U &&
                interval.lastSequence >= 5U && interval.state == rescue::CoverageState::Reconciled) {
                sawProcessReconciled = true;
            }
            if (interval.domain == "network" && interval.firstSequence <= 3U &&
                interval.lastSequence >= 5U && interval.state == rescue::CoverageState::Reconciled) {
                sawNetworkReconciled = true;
            }
        }
        expect(sawProcessReconciled, "process coverage is reconciled after CN_PROC announcement");
        expect(sawNetworkReconciled, "network coverage is reconciled after conntrack announcement");

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 5U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::ProvenWithinCoverage,
               "healthy exact-identity interval proves no archived remote-endpoint network activity");
        expect(answer.blockers.empty(), "proven answer has no blocking dependencies");
    }

    {
        Fixture fixture("disproven");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto targetNetwork = observation(4U, "network", "target remote-endpoint connection");
        targetNetwork.pid = kPid;
        targetNetwork.uid = kUid;
        targetNetwork.attributes["start_time_ticks"] = std::to_string(kStart);
        targetNetwork.attributes["remote_endpoint"] = "203.0.113.9:443";
        targetNetwork.attributes["socket_uid"] = std::to_string(kUid);
        targetNetwork.attributes["owner_count"] = "1";
        fixture.append(targetNetwork);
        const std::string directory = fixture.finalize();

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 4U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Disproven,
               "exact-identity remote-endpoint observation disproves the negative claim");
        expect(answer.evidenceSequences.size() == 1U && answer.evidenceSequences.front() == 4U,
               "disproven answer points to the contradicting observation sequence");
    }

    {
        Fixture fixture("loss");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto loss = observation(4U, "collector", "Network-event telemetry reported loss");
        loss.severity = rescue::Severity::Medium;
        loss.attributes["finding_key"] = "network-event-loss";
        loss.attributes["finding_state"] = "active";
        fixture.append(loss);
        auto identityAgain = observation(5U, "process", "Exact process identity still observed");
        identityAgain.pid = kPid;
        identityAgain.uid = kUid;
        identityAgain.attributes["start_time_ticks"] = std::to_string(kStart);
        fixture.append(identityAgain);
        const std::string directory = fixture.finalize();

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 5U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Indeterminate,
               "network loss makes a negative claim indeterminate");
        bool mentionsLoss = false;
        for (const auto& blocker : answer.blockers) {
            if (blocker.find("network") != std::string::npos &&
                blocker.find("lost") != std::string::npos) mentionsLoss = true;
        }
        expect(mentionsLoss, "indeterminate answer explains the network-loss blocker");
    }

    {
        Fixture fixture("ambiguous");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto ambiguous = observation(4U, "network", "unattributed remote-endpoint connection");
        ambiguous.attributes["remote_endpoint"] = "192.0.2.7:443";
        ambiguous.attributes["socket_uid"] = std::to_string(kUid);
        ambiguous.attributes["owner_count"] = "0";
        ambiguous.attributes["attribution"] = "unavailable";
        fixture.append(ambiguous);
        const std::string directory = fixture.finalize();

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 4U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Indeterminate,
               "same-UID unattributed network activity blocks a negative proof");
    }

    {
        Fixture fixture("overlap");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto loss = observation(4U, "collector", "Network-event telemetry reported loss");
        loss.severity = rescue::Severity::Medium;
        loss.attributes["finding_key"] = "network-event-loss";
        loss.attributes["finding_state"] = "active";
        fixture.append(loss);

        auto collectorDown = observation(5U, "collector", "Collector unavailable");
        collectorDown.severity = rescue::Severity::Medium;
        collectorDown.attributes["finding_key"] = "collector-health";
        collectorDown.attributes["finding_state"] = "active";
        fixture.append(collectorDown);

        auto collectorRecovered = observation(6U, "collector", "Collector recovered");
        collectorRecovered.attributes["finding_key"] = "collector-health";
        collectorRecovered.attributes["finding_state"] = "resolved";
        fixture.append(collectorRecovered);

        auto identityAgain = observation(7U, "process", "Exact process identity still observed");
        identityAgain.pid = kPid;
        identityAgain.uid = kUid;
        identityAgain.attributes["start_time_ticks"] = std::to_string(kStart);
        fixture.append(identityAgain);
        const std::string directory = fixture.finalize();

        const auto ledger = rescue::buildCoverageLedger(directory);
        bool networkLossSurvivedRecovery = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "network" && interval.state == rescue::CoverageState::Lost &&
                interval.firstSequence <= 6U && interval.lastSequence >= 7U) {
                networkLossSurvivedRecovery = true;
            }
        }
        expect(networkLossSurvivedRecovery,
               "resolving collector-health does not clear an independent active network-loss condition");

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 7U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Indeterminate,
               "overlapping coverage degradations remain fail-closed until each one resolves");
    }

    {
        Fixture fixture("pid-only");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto pidOnly = observation(4U, "network", "PID-only remote-endpoint connection");
        pidOnly.pid = kPid;
        pidOnly.uid = kUid;
        pidOnly.attributes["remote_endpoint"] = "192.0.2.8:443";
        pidOnly.attributes["owner_count"] = "1";
        fixture.append(pidOnly);
        const std::string directory = fixture.finalize();

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 4U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Indeterminate,
               "PID-only network attribution cannot be assigned to an exact identity");
    }


    {
        Fixture fixture("challenge-success");
        addHealthyStart(fixture, kPid, kStart, kUid);
        fixture.append(challengeIssued(4U, "success-1"));
        auto synthetic = observation(5U, "network", "synthetic challenge remote endpoint");
        synthetic.pid = kPid;
        synthetic.uid = kUid;
        synthetic.attributes["start_time_ticks"] = std::to_string(kStart);
        synthetic.attributes["remote_endpoint"] = "127.0.0.1:45678";
        synthetic.attributes["socket_uid"] = std::to_string(kUid);
        synthetic.attributes["owner_count"] = "1";
        synthetic.attributes["coverage_challenge_id"] = "success-1";
        synthetic.attributes["coverage_challenge_telemetry"] = "true";
        fixture.append(synthetic);
        fixture.append(challengeResult(6U, "success-1", 4U, "success", false, false,
                                       true, true, true, true, 20U, 25U));
        const std::string directory = fixture.finalize();

        const auto ledger = rescue::buildCoverageLedger(directory);
        expect(ledger.valid && ledger.challenges.size() == 1U,
               "successful challenge is retained as coverage calibration evidence");
        expect(ledger.challengeCalibration.issued == 1U &&
                   ledger.challengeCalibration.completed == 1U &&
                   ledger.challengeCalibration.successful == 1U,
               "successful challenge updates calibration counters");
        expect(ledger.challengeCalibration.processLatencyAvailable &&
                   ledger.challengeCalibration.processMedianMilliseconds == 20U &&
                   ledger.challengeCalibration.processMadMilliseconds == 0U,
               "process challenge latency median/MAD is recorded as calibration context");
        expect(ledger.challengeCalibration.networkLatencyAvailable &&
                   ledger.challengeCalibration.networkMedianMilliseconds == 25U,
               "network challenge latency calibration is recorded");

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 6U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::ProvenWithinCoverage,
               "synthetic challenge network traffic is excluded from ordinary entity proofs");
    }

    {
        Fixture fixture("challenge-missed-network");
        addHealthyStart(fixture, kPid, kStart, kUid);
        fixture.append(challengeIssued(4U, "miss-network"));
        fixture.append(challengeResult(5U, "miss-network", 4U, "partial", true, false,
                                       true, true, true, false, 10U, 0U));
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        bool sawChallengeDegradation = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "network" && interval.firstSequence <= 4U &&
                interval.lastSequence >= 5U && interval.state == rescue::CoverageState::Degraded &&
                interval.reason.find("known-good Active Coverage Challenge") != std::string::npos) {
                sawChallengeDegradation = true;
            }
        }
        expect(sawChallengeDegradation,
               "missed generated network challenge degrades network coverage for its bounded interval");

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 5U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Indeterminate,
               "negative proof overlapping a failed known-good network challenge is indeterminate");
    }

    {
        Fixture fixture("challenge-generator-error");
        addHealthyStart(fixture, kPid, kStart, kUid);
        fixture.append(challengeIssued(4U, "generator-error"));
        fixture.append(challengeResult(5U, "generator-error", 4U, "generator-error", true,
                                       false, true, false, true, false, 15U, 0U));
        const std::string directory = fixture.finalize();

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 5U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::ProvenWithinCoverage,
               "failed challenge network generation does not falsely degrade network sensor trust");
    }

    {
        Fixture fixture("challenge-aborted");
        addHealthyStart(fixture, kPid, kStart, kUid);
        fixture.append(challengeIssued(4U, "aborted"));
        fixture.append(challengeResult(5U, "aborted", 4U, "aborted", false, true,
                                       true, true, false, false));
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        expect(ledger.valid && ledger.challengeCalibration.aborted == 1U,
               "operator/watch shutdown abort remains calibration metadata rather than sensor failure");

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 5U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::ProvenWithinCoverage,
               "aborted challenge does not degrade a sensor path that was not given its deadline");
    }

    {
        Fixture fixture("challenge-unresolved");
        addHealthyStart(fixture, kPid, kStart, kUid);
        fixture.append(challengeIssued(4U, "unresolved"));
        auto identityAgain = observation(5U, "process", "Exact process identity still observed");
        identityAgain.pid = kPid;
        identityAgain.uid = kUid;
        identityAgain.attributes["start_time_ticks"] = std::to_string(kStart);
        fixture.append(identityAgain);
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        expect(ledger.valid && ledger.challengeCalibration.unresolved == 1U,
               "issued challenge without terminal result is retained as unresolved calibration state");

        rescue::NoNetworkClaim claim;
        claim.pid = kPid;
        claim.startTimeTicks = kStart;
        claim.firstSequence = 3U;
        claim.lastSequence = 5U;
        const auto answer = rescue::proveNoNetworkActivity(directory, claim);
        expect(answer.valid && answer.status == rescue::ProvableAnswerStatus::Indeterminate,
               "unresolved challenge makes overlapping negative proof fail closed");
    }

    {
        Fixture fixture("filesystem-calibration");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto filesystem = observation(4U, "filesystem", "Recursive persistence watchers active");
        filesystem.attributes["available"] = "true";
        filesystem.attributes["truncated"] = "false";
        fixture.append(filesystem);
        fixture.append(filesystemChallengeIssued(5U, "fs-1"));
        fixture.append(filesystemChallengeResult(6U, "fs-1", 5U, "success", false, false,
                                                 true, true, 100U));
        fixture.append(filesystemChallengeIssued(7U, "fs-2"));
        fixture.append(filesystemChallengeResult(8U, "fs-2", 7U, "success", false, false,
                                                 true, true, 120U));
        fixture.append(filesystemChallengeIssued(9U, "fs-3"));
        fixture.append(filesystemChallengeResult(10U, "fs-3", 9U, "success", false, false,
                                                 true, true, 140U));
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        expect(ledger.valid, "filesystem challenge ledger is valid");
        bool filesystemReconciled = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "filesystem-watch" &&
                interval.state == rescue::CoverageState::Reconciled &&
                interval.firstSequence <= 4U && interval.lastSequence >= 10U) {
                filesystemReconciled = true;
            }
        }
        expect(filesystemReconciled,
               "available non-truncated inotify watcher creates reconciled filesystem-watch coverage");
        expect(ledger.challengeCalibration.filesystemLatencyAvailable &&
                   ledger.challengeCalibration.filesystemMedianMilliseconds == 120U &&
                   ledger.challengeCalibration.filesystemMadMilliseconds == 20U,
               "filesystem challenge aggregate latency median/MAD is recorded");
        const auto found = std::find_if(
            ledger.challengeCalibration.byTemplate.begin(),
            ledger.challengeCalibration.byTemplate.end(),
            [](const rescue::CoverageChallengeTemplateCalibration& value) {
                return value.templateName == "tmpfs-file-lifecycle-v1";
            });
        expect(found != ledger.challengeCalibration.byTemplate.end(),
               "tmpfs challenge has a per-template calibration record");
        if (found != ledger.challengeCalibration.byTemplate.end()) {
            expect(found->filesystem.samples == 3U && found->filesystem.latencyAvailable &&
                       found->filesystem.medianMilliseconds == 120U &&
                       found->filesystem.madMilliseconds == 20U,
                   "tmpfs per-template filesystem calibration uses three clean samples");
            expect(found->filesystem.graceAvailable &&
                       found->filesystem.graceMilliseconds == 370U,
                   "robust grace is median plus bounded max(250ms,4*MAD)");
        }
    }

    {
        Fixture fixture("filesystem-miss");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto filesystem = observation(4U, "filesystem", "Recursive persistence watchers active");
        filesystem.attributes["available"] = "true";
        filesystem.attributes["truncated"] = "false";
        fixture.append(filesystem);
        fixture.append(filesystemChallengeIssued(5U, "fs-miss"));
        fixture.append(filesystemChallengeResult(6U, "fs-miss", 5U, "missed", true, false,
                                                 true, false, 0U));
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        bool degraded = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "filesystem-watch" &&
                interval.state == rescue::CoverageState::Degraded &&
                interval.firstSequence <= 5U && interval.lastSequence >= 6U &&
                interval.reason.find("known-good tmpfs file lifecycle") != std::string::npos) {
                degraded = true;
            }
        }
        expect(degraded,
               "generated-but-missed tmpfs challenge degrades only filesystem-watch coverage");
    }

    {
        Fixture fixture("filesystem-generator-error");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto filesystem = observation(4U, "filesystem", "Recursive persistence watchers active");
        filesystem.attributes["available"] = "true";
        filesystem.attributes["truncated"] = "false";
        fixture.append(filesystem);
        fixture.append(filesystemChallengeIssued(5U, "fs-generator"));
        fixture.append(filesystemChallengeResult(6U, "fs-generator", 5U, "generator-error",
                                                 false, false, false, false, 0U));
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        bool degraded = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "filesystem-watch" &&
                interval.state == rescue::CoverageState::Degraded &&
                interval.reason.find("known-good tmpfs file lifecycle") != std::string::npos) {
                degraded = true;
            }
        }
        expect(!degraded,
               "tmpfs generator failure does not falsely degrade filesystem sensor trust");
    }

    {
        Fixture fixture("sensor-coverage");
        addHealthyStart(fixture, kPid, kStart, kUid);
        auto sensorComplete = observation(4U, "sensor-principal", "Sensor observer coverage complete");
        sensorComplete.attributes["pipewire_backend_available"] = "true";
        sensorComplete.attributes["pipewire_graph_complete"] = "true";
        sensorComplete.attributes["direct_device_handle_coverage_complete"] = "false";
        fixture.append(sensorComplete);
        auto sensorUnavailable = observation(5U, "sensor-principal", "Sensor observer coverage unavailable");
        sensorUnavailable.attributes["pipewire_backend_available"] = "false";
        sensorUnavailable.attributes["pipewire_graph_complete"] = "false";
        sensorUnavailable.attributes["direct_device_handle_coverage_complete"] = "true";
        fixture.append(sensorUnavailable);
        const std::string directory = fixture.finalize();
        const auto ledger = rescue::buildCoverageLedger(directory);
        bool graphReconciled = false;
        bool graphUnavailable = false;
        bool directDegraded = false;
        bool directReconciled = false;
        for (const auto& interval : ledger.intervals) {
            if (interval.domain == "sensor-media-graph" &&
                interval.state == rescue::CoverageState::Reconciled &&
                interval.firstSequence <= 4U && interval.lastSequence >= 4U) {
                graphReconciled = true;
            }
            if (interval.domain == "sensor-media-graph" &&
                interval.state == rescue::CoverageState::Unavailable &&
                interval.firstSequence <= 5U && interval.lastSequence >= 5U) {
                graphUnavailable = true;
            }
            if (interval.domain == "sensor-direct-device" &&
                interval.state == rescue::CoverageState::Degraded &&
                interval.firstSequence <= 4U && interval.lastSequence >= 4U) {
                directDegraded = true;
            }
            if (interval.domain == "sensor-direct-device" &&
                interval.state == rescue::CoverageState::Reconciled &&
                interval.firstSequence <= 5U && interval.lastSequence >= 5U) {
                directReconciled = true;
            }
        }
        expect(graphReconciled,
               "complete native PipeWire graph creates reconciled sensor-media-graph coverage");
        expect(graphUnavailable,
               "unavailable PipeWire backend creates unavailable sensor-media-graph coverage");
        expect(directDegraded,
               "partial direct-device enumeration creates degraded sensor-direct-device coverage");
        expect(directReconciled,
               "complete direct-device enumeration creates reconciled sensor-direct-device coverage");
    }

    if (failures != 0) return EXIT_FAILURE;
    std::cout << "Coverage Ledger and Provable Answer tests passed.\n";
    return EXIT_SUCCESS;
}
