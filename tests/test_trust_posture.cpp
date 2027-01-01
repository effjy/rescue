#include "rescue/observation_archive.hpp"
#include "rescue/trust_posture.hpp"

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

rescue::Observation observation(std::uint64_t sequence, const std::string& source,
                                const std::string& message) {
    rescue::Observation value;
    value.sequence = sequence;
    value.wallTime = std::chrono::system_clock::now() +
        std::chrono::milliseconds(static_cast<long long>(sequence));
    value.monotonicNanoseconds = sequence * 1000U;
    value.source = source;
    value.type = rescue::observationTypeFromSource(source);
    value.severity = rescue::Severity::Info;
    value.message = message;
    return value;
}

struct Fixture {
    fs::path root;
    rescue::ObservationArchive archive;
    std::string error;
    bool retain{false};

    explicit Fixture(bool keep = false)
        : root(fs::temp_directory_path() /
               ("rescue-trust-posture-" + std::to_string(static_cast<long long>(::getpid())))),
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
        expect(!ec, "trust posture fixture root is created");
        const auto started = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        expect(archive.start("trust-host", "Rescue 0.4.5", started, error),
               "trust posture fixture archive starts");
    }

    ~Fixture() {
        if (retain) return;
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    void append(const rescue::Observation& value) {
        expect(archive.append(value, error), "trust posture fixture observation appends");
    }
};

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--emit-cli-fixture") {
        Fixture fixture(true);
        auto process = observation(1U, "collector", "process telemetry active");
        process.attributes["process_event_mode"] = "CN_PROC";
        process.attributes["snapshot_reconciliation"] = "enabled";
        process.attributes["collector_session_id"] = "collector-cli";
        process.attributes["collector_started_unix_ms"] = "1700000000000";
        process.attributes["state"] = "connected";
        fixture.append(process);

        auto network = observation(2U, "collector", "network telemetry active");
        network.attributes["network_event_mode"] = "CONNTRACK";
        network.attributes["kernel_subscribed"] = "true";
        network.attributes["snapshot_reconciliation"] = "enabled";
        fixture.append(network);

        auto filesystem = observation(3U, "filesystem", "filesystem watcher active");
        filesystem.attributes["available"] = "true";
        filesystem.attributes["truncated"] = "false";
        fixture.append(filesystem);

        auto posture = observation(4U, "trust-posture", "Trust Posture snapshot recorded");
        posture.attributes["trust_schema"] = "1";
        posture.attributes["boot_id"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        posture.attributes["trust_kernel_taint_status"] = "observed";
        posture.attributes["trust_kernel_taint_value"] = "0";
        posture.attributes["trust_kernel_taint_source"] = "/proc/sys/kernel/tainted";
        posture.attributes["trust_kernel_taint_detail"] = "";
        posture.attributes["trust_secure_boot_status"] = "unknown";
        posture.attributes["trust_secure_boot_value"] = "";
        posture.attributes["trust_secure_boot_source"] = "/sys/firmware/efi/efivars/SecureBoot-*";
        posture.attributes["trust_secure_boot_detail"] = "fixture intentionally unknown";
        posture.attributes["trust_rescue_binary_status"] = "observed";
        posture.attributes["trust_rescue_binary_value"] = std::string(64U, 'b');
        posture.attributes["trust_rescue_binary_source"] = "/proc/self/exe";
        posture.attributes["trust_rescue_binary_detail"] = "fixture digest";
        fixture.append(posture);

        auto challengeIssued = observation(5U, "coverage-challenge", "process/network challenge issued");
        challengeIssued.attributes["challenge_id"] = "cli-process-challenge";
        challengeIssued.attributes["challenge_phase"] = "issued";
        challengeIssued.attributes["challenge_template"] = "process-loopback-udp-v1";
        challengeIssued.attributes["challenge_version"] = "1";
        challengeIssued.attributes["manual"] = "true";
        fixture.append(challengeIssued);

        auto challenge = observation(6U, "coverage-challenge", "process/network challenge result");
        challenge.attributes["challenge_id"] = "cli-process-challenge";
        challenge.attributes["challenge_phase"] = "result";
        challenge.attributes["challenge_template"] = "process-loopback-udp-v1";
        challenge.attributes["challenge_version"] = "1";
        challenge.attributes["challenge_status"] = "success";
        challenge.attributes["challenge_issued_sequence"] = "5";
        challenge.attributes["manual"] = "true";
        challenge.attributes["process_generated"] = "true";
        challenge.attributes["process_observed"] = "true";
        challenge.attributes["network_generated"] = "true";
        challenge.attributes["network_observed"] = "true";
        challenge.attributes["filesystem_generated"] = "false";
        challenge.attributes["filesystem_observed"] = "false";
        challenge.attributes["process_latency_ms"] = "25";
        challenge.attributes["network_latency_ms"] = "10";
        challenge.attributes["filesystem_latency_ms"] = "0";
        challenge.attributes["deadline_reached"] = "false";
        challenge.attributes["aborted"] = "false";
        challenge.attributes["cleanup_result"] = "clean";
        challenge.attributes["entity_suspicion"] = "none";
        fixture.append(challenge);

        expect(fixture.archive.finalize(fixture.error), "trust posture CLI fixture finalizes");
        std::cout << "TRUST=" << fixture.archive.health().sessionDirectory << '\n';
        return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc != 1) {
        std::cerr << "usage: test-trust-posture [--emit-cli-fixture]\n";
        return EXIT_FAILURE;
    }

    rescue::TrustPostureLiveContext liveContext;
    liveContext.collectorSocketPath = "/run/rescue/collector.sock";
    liveContext.collectorRuntimeMode = "SOCKET";
    liveContext.collectorPeerVerified = true;
    liveContext.collectorPeerUid = 0;
    liveContext.collectorSessionId = "test-session";
    liveContext.collectorStartedUnixMs = 12345;
    const auto live = rescue::collectLiveTrustPostureAttributes(liveContext);
    expect(live.find("trust_schema") != live.end() && live.at("trust_schema") == "1",
           "live posture snapshot declares schema 1");
    expect(live.find("trust_secure_boot_status") != live.end(),
           "Secure Boot status is explicit even when unavailable");
    expect(live.find("trust_lockdown_status") != live.end(),
           "lockdown status is explicit even when unavailable");
    expect(live.find("trust_ima_status") != live.end(),
           "IMA status is explicit even when unavailable");
    expect(live.find("trust_rescue_binary_status") != live.end(),
           "running Rescue binary integrity fact is explicit");
    expect(live.find("trust_collector_identity_status") != live.end() &&
               live.at("trust_collector_identity_value") == "test-session",
           "collector session identity is preserved as posture context");

    Fixture fixture;
    auto process = observation(1U, "collector", "process telemetry active");
    process.attributes["process_event_mode"] = "CN_PROC";
    process.attributes["snapshot_reconciliation"] = "enabled";
    process.attributes["collector_session_id"] = "collector-A";
    process.attributes["collector_started_unix_ms"] = "1000";
    process.attributes["state"] = "connected";
    fixture.append(process);

    auto network = observation(2U, "collector", "network telemetry active");
    network.attributes["network_event_mode"] = "CONNTRACK";
    network.attributes["kernel_subscribed"] = "true";
    network.attributes["snapshot_reconciliation"] = "enabled";
    fixture.append(network);

    auto filesystem = observation(3U, "filesystem", "filesystem watcher active");
    filesystem.attributes["available"] = "true";
    filesystem.attributes["truncated"] = "false";
    fixture.append(filesystem);

    auto posture = observation(4U, "trust-posture", "Trust Posture snapshot recorded");
    posture.attributes["trust_schema"] = "1";
    posture.attributes["boot_id"] = "11111111-2222-4333-8444-555555555555";
    posture.attributes["trust_kernel_taint_status"] = "observed";
    posture.attributes["trust_kernel_taint_value"] = "0";
    posture.attributes["trust_kernel_taint_source"] = "/proc/sys/kernel/tainted";
    posture.attributes["trust_kernel_taint_detail"] = "";
    posture.attributes["trust_secure_boot_status"] = "unknown";
    posture.attributes["trust_secure_boot_value"] = "";
    posture.attributes["trust_secure_boot_source"] = "/sys/firmware/efi/efivars/SecureBoot-*";
    posture.attributes["trust_secure_boot_detail"] = "fixture unknown";
    posture.attributes["trust_rescue_binary_status"] = "observed";
    posture.attributes["trust_rescue_binary_value"] = std::string(64U, 'a');
    posture.attributes["trust_rescue_binary_source"] = "/usr/local/bin/rescue";
    posture.attributes["trust_rescue_binary_detail"] = "fixture digest";
    fixture.append(posture);

    expect(fixture.archive.finalize(fixture.error), "trust posture fixture finalizes");
    const auto report = rescue::buildTrustPostureReport(fixture.archive.health().sessionDirectory);
    expect(report.valid && report.recordedSnapshot,
           "finalized archive reconstructs a recorded Trust Posture snapshot");
    expect(report.bootId == "11111111-2222-4333-8444-555555555555",
           "boot ID is recovered from the archived posture snapshot");
    bool sawTaint = false;
    bool sawSecureBootUnknown = false;
    bool sawRescueHash = false;
    for (const auto& fact : report.facts) {
        if (fact.id == "kernel_taint" && fact.state == rescue::TrustFactState::Observed &&
            fact.value == "0") sawTaint = true;
        if (fact.id == "secure_boot" && fact.state == rescue::TrustFactState::Unknown)
            sawSecureBootUnknown = true;
        if (fact.id == "rescue_binary" && fact.state == rescue::TrustFactState::Observed &&
            fact.value == std::string(64U, 'a')) sawRescueHash = true;
    }
    expect(sawTaint && sawSecureBootUnknown && sawRescueHash,
           "recorded posture facts preserve observed and unknown states without guessing");
    expect(report.collectorEpochs.size() == 1U &&
               report.collectorEpochs.front().sessionId == "collector-A" &&
               report.collectorEpochs.front().firstSequence == 1U,
           "collector session transition becomes a bounded Sensor Epoch fact");
    bool sawArchiveStart = false;
    bool sawProcess = false;
    bool sawNetwork = false;
    bool sawFilesystem = false;
    for (const auto& epoch : report.sensorEpochs) {
        if (epoch.id == "watch-archive-start") sawArchiveStart = true;
        if (epoch.id == "coverage-process-identity") sawProcess = true;
        if (epoch.id == "coverage-network") sawNetwork = true;
        if (epoch.id == "coverage-filesystem-watch") sawFilesystem = true;
    }
    expect(sawArchiveStart && sawProcess && sawNetwork && sawFilesystem,
           "Sensor Epoch includes first defensible coverage for all implemented domains");

    if (failures == 0) std::cout << "Trust Posture / Sensor Epoch tests passed.\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
