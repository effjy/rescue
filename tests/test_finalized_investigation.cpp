#include "rescue/finalized_investigation.hpp"
#include "rescue/observation_archive.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

rescue::Observation makeObservation(std::uint64_t sequence,
                                    int pid,
                                    std::uint64_t ticks,
                                    rescue::Severity severity,
                                    const std::string& source,
                                    const std::string& message) {
    rescue::Observation observation;
    observation.sequence = sequence;
    observation.wallTime = rescue::WallClock::time_point(
        std::chrono::milliseconds(1700000000000LL + static_cast<long long>(sequence) * 1000LL));
    observation.monotonicNanoseconds = sequence * 1000000000ULL;
    observation.type = rescue::observationTypeFromSource(source);
    observation.severity = severity;
    observation.source = source;
    observation.message = message;
    observation.pid = pid;
    observation.attributes.emplace("start_time_ticks", std::to_string(ticks));
    return observation;
}

std::string createFixture() {
    char pattern[] = "/tmp/rescue-finalized-investigation-XXXXXX";
    char* root = ::mkdtemp(pattern);
    if (!root) return {};
    (void)::chmod(root, 0700);

    rescue::ObservationArchiveOptions options;
    options.rootDirectory = root;
    options.segmentUncompressedBytes = 900U;
    options.flushRecords = 1U;
    rescue::ObservationArchive archive(options);
    std::string error;
    if (!archive.start("fixture-host", "0.3", 1700000000000LL, error)) {
        std::cerr << "fixture archive start failed: " << error << '\n';
        return {};
    }

    auto process = makeObservation(1U, 321, 777U, rescue::Severity::Info,
                                   "process", "Observed exact process identity");
    process.parentPid = 1;
    process.uid = 1000;
    process.attributes.emplace("process_name", "demo");
    process.attributes.emplace("executable", "/usr/bin/demo");
    process.attributes.emplace("command_line", "demo --serve");
    process.attributes.emplace("network_namespace", "net:[123]");
    process.attributes.emplace("cgroup", "/user.slice/demo.service");

    auto mapping = makeObservation(2U, 321, 777U, rescue::Severity::Medium,
                                   "memory", "Writable+executable memory in PID 321");
    mapping.parentPid = 1;
    mapping.uid = 1000;
    mapping.attributes.emplace("process_name", "demo");
    mapping.attributes.emplace("executable", "/usr/bin/demo");
    mapping.attributes.emplace("finding_key", "memory-wx:321:777");
    mapping.attributes.emplace("finding_state", "active");
    mapping.attributes.emplace("memory_signal", "writable_executable");
    mapping.attributes.emplace("mapping_start", "0x1000");
    mapping.attributes.emplace("mapping_end", "0x2000");
    mapping.attributes.emplace("mapping_size", "4096");
    mapping.attributes.emplace("mapping_permissions", "rwxp");
    mapping.attributes.emplace("mapping_kind", "anonymous");
    mapping.attributes.emplace("mapping_path", "[anonymous]");
    mapping.attributes.emplace("mapping_device", "00:00");
    mapping.attributes.emplace("mapping_inode", "0");
    mapping.attributes.emplace("mapping_deleted", "false");

    auto network = makeObservation(3U, 321, 777U, rescue::Severity::Info,
                                   "network", "connection_opened");
    network.parentPid = 1;
    network.uid = 1000;
    network.attributes.emplace("process_name", "demo");
    network.attributes.emplace("executable", "/usr/bin/demo");
    network.attributes.emplace("protocol", "tcp4");
    network.attributes.emplace("local_endpoint", "127.0.0.1:4000");
    network.attributes.emplace("remote_endpoint", "203.0.113.10:443");
    network.attributes.emplace("socket_state", "ESTABLISHED");
    network.attributes.emplace("socket_inode", "55");
    network.attributes.emplace("socket_uid", "1000");
    network.attributes.emplace("network_event", "connection_opened");

    auto reused = makeObservation(4U, 321, 778U, rescue::Severity::High,
                                  "process", "Old or reused PID identity");

    for (const auto& observation : {process, mapping, network, reused}) {
        if (!archive.append(observation, error)) {
            std::cerr << "fixture archive append failed: " << error << '\n';
            return {};
        }
    }
    if (!archive.finalize(error)) {
        std::cerr << "fixture archive finalize failed: " << error << '\n';
        return {};
    }
    return archive.health().sessionDirectory;
}

void testFinalizedReplay() {
    const std::string directory = createFixture();
    expect(!directory.empty(), "finalized investigation fixture is created");
    if (directory.empty()) return;

    const auto result = rescue::investigateFinalizedArchive(directory, 321, 777U, 2U);
    expect(result.valid, "verified finalized archive can be investigated");
    if (result.valid) {
        expect(result.archive.valid && result.archive.records == 4U,
               "archive is verified before replay");
        expect(result.recordsScanned == 4U && result.identityObservations == 3U,
               "all contiguous records are replayed and exact identity is counted");
        expect(result.pidOnlyObservationsOmitted == 1U,
               "reused PID observation is omitted from exact identity");
        expect(result.investigation.historicalArchive &&
                   !result.investigation.processPresent &&
                   result.investigation.historicalMetadataAvailable,
               "offline dossier is labeled historical rather than live");
        expect(result.investigation.process.exe == "/usr/bin/demo" &&
                   result.investigation.process.startTimeTicks == 777U,
               "historical process metadata remains exact-identity bound");
        expect(result.investigation.mappings.size() == 1U &&
                   result.investigation.unexplainedWritableExecutableMappings == 1U,
               "recorded executable-memory context is reconstructed");
        expect(result.investigation.sockets.size() == 1U,
               "recorded socket context is reconstructed");
        expect(result.investigation.findings.size() == 1U,
               "finding state at finalization is replayed");
        expect(result.investigation.observations.size() == 2U &&
                   result.investigation.observationsTruncated,
               "identity observation output obeys its retention bound");
        const std::string text = rescue::formatProcessInvestigation(result.investigation, 120U);
        expect(text.find("Current state: not queried (finalized archive)") != std::string::npos &&
                   text.find("Archive verification: valid finalized schema-v1 archive") != std::string::npos &&
                   text.find("verification repeated after replay") != std::string::npos &&
                   text.find("not claimed as signed evidence membership") != std::string::npos,
               "formatted output carries offline trust and verification boundaries");
    }

    const auto missing = rescue::investigateFinalizedArchive(directory, 321, 999U, 16U);
    expect(!missing.valid,
           "an absent exact PID/start-time identity is rejected instead of guessed");

    rescue::FinalizedInvestigationLimits bounded;
    bounded.maximumArchiveRecords = 2U;
    const auto tooLarge = rescue::investigateFinalizedArchive(
        directory, 321, 777U, 16U, bounded);
    expect(!tooLarge.valid,
           "finalized investigation fails closed when the replay record bound is exceeded");

    (void)::chmod((std::filesystem::path(directory) / "session.json").c_str(), 0644);
    const auto exposed = rescue::investigateFinalizedArchive(directory, 321, 777U, 16U);
    expect(!exposed.valid,
           "non-private finalized archive metadata is rejected before replay");

    std::error_code ignored;
    std::filesystem::remove_all(std::filesystem::path(directory).parent_path(), ignored);
}

} // namespace

int main() {
    testFinalizedReplay();
    if (failures != 0) {
        std::cerr << failures << " finalized-investigation test(s) failed\n";
        return 1;
    }
    std::cout << "Finalized archive investigation tests passed.\n";
    return 0;
}
