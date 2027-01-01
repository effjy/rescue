#include "rescue/config.hpp"

#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

void testDefaultConfig() {
    rescue::Options options;
    rescue::ConfigError error;
    std::istringstream input(rescue::defaultConfigText());
    expect(rescue::parseConfig(input, options, error), "built-in default configuration parses");
    expect(options.calibrationSeconds == 30, "default calibration remains 30 seconds");
    expect(options.processScanMs == 1000, "default process interval remains one second");
    expect(options.maxObservations == 50000, "default observation retention is preserved");
    expect(options.processEventPollMs == 100 && options.processEventMaxBatch == 2048 &&
               options.processEventLossResolveSeconds == 300,
           "default process-event loss-resilient settings are present");
    expect(options.processReconciliationEscalationScans == 3 &&
               options.processReconciliationStaleScans == 2 &&
               options.processReconciliationMaxDetails == 16U,
           "default task-aware process reconciliation settings are present");
    expect(options.networkEventPollMs == 250 && options.networkEventMaxBatch == 512,
           "default network-event settings are present");
    expect(options.maxIncidentCases == 256 && options.incidentWindowSeconds == 120 &&
               options.incidentResolveSeconds == 300,
           "default bounded correlation and lifecycle settings are present");
    expect(options.reportDirectory == ".", "default report directory is current directory");
    expect(options.reportRecentObservationRows == 1000U &&
               options.reportPriorityObservationRows == 10000U &&
               options.reportPersistenceRows == 250U &&
               options.reportMemoryMapRows == 500U,
           "default compact-report limits are present");
    expect(options.archiveEnabled && options.archiveDirectory.empty() &&
               options.archiveSegmentBytes == 8U * 1024U * 1024U &&
               options.archiveSegmentSeconds == 900 &&
               options.archiveMaxBytes == 1024U * 1024U * 1024U &&
               options.archiveCompressionLevel == 6 &&
               options.archiveFlushRecords == 256U,
           "default full-session archive settings are present");
    expect(options.evidenceDirectory.empty() && options.evidenceRotateSeconds == 0,
           "periodic evidence export is disabled by default");
    expect(options.persistenceWatchMax == 8192U &&
               options.persistenceWatchRebuildSeconds == 300,
           "recursive persistence-watch defaults are present");
    expect(!options.coverageChallengesEnabled &&
               options.coverageChallengeIntervalSeconds == 300 &&
               options.coverageChallengeJitterSeconds == 60 &&
               options.coverageChallengeLifetimeMs == 3500 &&
               options.coverageChallengeDeadlineMs == 8000 &&
               options.coverageChallengeMaxPerWatch == 24U,
           "Active Coverage Challenges are opt-in with bounded defaults");
}

void testCustomConfig() {
    const char* text = R"CFG(
# custom test configuration
[monitor]
calibration_seconds = 12
refresh_ms = 100
process_scan_ms = 250
socket_scan_ms = 500
integrity_scan_ms = 1000
mismatch_scan_ms = 2000
metrics_scan_ms = 250

[observations]
max_entries = 2000
trim_entries = 200
max_json_bytes = 4096
max_json_depth = 12
max_string_bytes = 2048
max_attributes = 10

[reports]
directory = "reports folder"
include_structured_metadata = false
evidence_private_key = "/tmp/evidence private.pem"
evidence_directory = "/tmp"
evidence_rotate_seconds = 90
recent_observation_rows = 777
priority_observation_rows = 888
persistence_rows = 99
memory_map_rows = 123

[archive]
enabled = true
directory = "/tmp/archive folder"
segment_bytes = 1048576
segment_seconds = 60
max_bytes = 67108864
compression_level = 4
flush_records = 32

[persistence]
watch_max = 4096
watch_rebuild_seconds = 120

[baseline]
path = "/var/lib/rescue/approved.json"
public_key = "/etc/rescue/baseline-public.pem"
strict = true
max_file_bytes = 33554432
max_entries = 300000

[collector]
mode = socket
socket = "/tmp/rescue collector.sock"
require = true
allow_unprivileged_peer = true
max_frame_bytes = 4194304
process_event_poll_ms = 75
process_event_max_batch = 128
process_event_loss_resolve_seconds = 45
process_reconciliation_escalation_scans = 4
process_reconciliation_stale_scans = 3
process_reconciliation_max_details = 24
network_event_poll_ms = 90
network_event_max_batch = 64

[coverage]
active_challenges = true
challenge_interval_seconds = 120
challenge_jitter_seconds = 30
challenge_lifetime_ms = 2500
challenge_deadline_ms = 6000
challenge_max_per_watch = 12

[correlation]
max_cases = 32
window_seconds = 45
resolve_seconds = 600

[ui]
color = no
)CFG";
    rescue::Options options;
    rescue::ConfigError error;
    std::istringstream input(text);
    expect(rescue::parseConfig(input, options, error), "custom configuration parses");
    expect(options.calibrationSeconds == 12, "custom calibration applies");
    expect(options.processScanMs == 250, "custom process interval applies");
    expect(options.maxObservations == 2000 && options.trimObservations == 200,
           "custom retention applies");
    expect(options.reportDirectory == "reports folder", "quoted report path parses");
    expect(!options.includeStructuredMetadata, "structured report metadata can be disabled");
    expect(options.reportRecentObservationRows == 777U &&
               options.reportPriorityObservationRows == 888U &&
               options.reportPersistenceRows == 99U &&
               options.reportMemoryMapRows == 123U,
           "compact-report limits parse");
    expect(options.archiveEnabled && options.archiveDirectory == "/tmp/archive folder" &&
               options.archiveSegmentBytes == 1048576U &&
               options.archiveSegmentSeconds == 60 &&
               options.archiveMaxBytes == 67108864U &&
               options.archiveCompressionLevel == 4 &&
               options.archiveFlushRecords == 32U,
           "full-session archive settings parse");
    expect(options.evidencePrivateKeyPath == "/tmp/evidence private.pem" &&
               options.evidenceDirectory == "/tmp" &&
               options.evidenceRotateSeconds == 90,
           "periodic evidence settings parse");
    expect(options.persistenceWatchMax == 4096U &&
               options.persistenceWatchRebuildSeconds == 120,
           "recursive persistence-watch settings parse");
    expect(options.baselinePath == "/var/lib/rescue/approved.json",
           "persistent baseline path parses");
    expect(options.baselinePublicKeyPath == "/etc/rescue/baseline-public.pem",
           "baseline public key path parses");
    expect(options.strictBaseline, "strict baseline mode parses");
    expect(options.baselineMaxFileBytes == 33554432 && options.baselineMaxEntries == 300000,
           "baseline parser limits apply");
    expect(options.collectorMode == rescue::CollectorMode::Socket,
           "collector socket mode parses");
    expect(options.collectorSocketPath == "/tmp/rescue collector.sock" &&
               options.requireCollector && options.allowUnprivilegedCollector,
           "collector connection policy parses");
    expect(options.collectorMaxFrameBytes == 4194304,
           "collector frame limit parses");
    expect(options.processEventPollMs == 75 && options.processEventMaxBatch == 128 &&
               options.processEventLossResolveSeconds == 45,
           "process-event collector settings parse");
    expect(options.processReconciliationEscalationScans == 4 &&
               options.processReconciliationStaleScans == 3 &&
               options.processReconciliationMaxDetails == 24U,
           "task-aware process reconciliation settings parse");
    expect(options.networkEventPollMs == 90 && options.networkEventMaxBatch == 64,
           "network-event collector settings parse");
    expect(options.maxIncidentCases == 32 && options.incidentWindowSeconds == 45 &&
               options.incidentResolveSeconds == 600,
           "bounded correlation lifecycle settings parse");
    expect(options.coverageChallengesEnabled &&
               options.coverageChallengeIntervalSeconds == 120 &&
               options.coverageChallengeJitterSeconds == 30 &&
               options.coverageChallengeLifetimeMs == 2500 &&
               options.coverageChallengeDeadlineMs == 6000 &&
               options.coverageChallengeMaxPerWatch == 12U,
           "Active Coverage Challenge settings parse");
    expect(!options.color, "boolean aliases parse");
}

void testStrictValidation() {
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[monitor]\nunknown_key = 1\n");
        expect(!rescue::parseConfig(input, options, error), "unknown keys are rejected");
        expect(error.line == 2, "unknown key reports source line");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[ui]\ncolor = true\ncolor = false\n");
        expect(!rescue::parseConfig(input, options, error), "duplicate keys are rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input(
            "[observations]\nmax_entries = 100\ntrim_entries = 101\n");
        expect(!rescue::parseConfig(input, options, error),
               "trim count cannot exceed retention count");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[monitor]\nrefresh_ms = 1\n");
        expect(!rescue::parseConfig(input, options, error), "out-of-range values are rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[baseline]\npath = /tmp/baseline.json\n");
        expect(!rescue::parseConfig(input, options, error),
               "baseline path without public key is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[collector]\nmode = direct\nrequire = true\n");
        expect(!rescue::parseConfig(input, options, error),
               "required collector cannot be combined with direct mode");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[collector]\nmode = unknown\n");
        expect(!rescue::parseConfig(input, options, error),
               "unknown collector modes are rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[collector]\nprocess_event_max_batch = 0\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid process-event batch size is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[archive]\ncompression_level = 99\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid archive compression level is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[collector]\nnetwork_event_max_batch = 0\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid network-event batch size is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input(
            "[collector]\nprocess_reconciliation_escalation_scans = 1\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid process-reconciliation escalation count is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[correlation]\nmax_cases = 0\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid incident-case bound is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[correlation]\nresolve_seconds = 10\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid incident resolution interval is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[reports]\nevidence_rotate_seconds = 60\n");
        expect(!rescue::parseConfig(input, options, error),
               "evidence rotation without key and directory is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[persistence]\nwatch_max = 0\n");
        expect(!rescue::parseConfig(input, options, error),
               "invalid persistence watch bound is rejected");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input(
            "[coverage]\nchallenge_interval_seconds = 20\nchallenge_jitter_seconds = 11\n");
        expect(!rescue::parseConfig(input, options, error),
               "coverage challenge jitter cannot exceed half the interval");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input(
            "[coverage]\nchallenge_lifetime_ms = 3500\nchallenge_deadline_ms = 3900\n");
        expect(!rescue::parseConfig(input, options, error),
               "coverage challenge deadline must leave cleanup/observation margin");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("[coverage]\nchallenge_max_per_watch = 0\n");
        expect(!rescue::parseConfig(input, options, error),
               "coverage challenge per-watch bound rejects zero");
    }
    {
        rescue::Options options;
        rescue::ConfigError error;
        std::istringstream input("orphan = value\n");
        expect(!rescue::parseConfig(input, options, error),
               "keys before a section are rejected");
    }
}

} // namespace

int main() {
    testDefaultConfig();
    testCustomConfig();
    testStrictValidation();

    if (failures != 0) {
        std::cerr << failures << " configuration test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue configuration tests passed.\n";
    return EXIT_SUCCESS;
}
