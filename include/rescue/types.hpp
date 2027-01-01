#pragma once

#include <chrono>
#include <cstdint>
#include <ctime>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rescue {

using Clock = std::chrono::steady_clock;
using WallClock = std::chrono::system_clock;

constexpr std::uint32_t kObservationSchemaVersion = 1;

enum class Severity { Info = 0, Low = 1, Medium = 2, High = 3 };
enum class CollectorMode { Auto, Direct, Socket };
enum class PackageIntegrityState {
    Verified,
    Mismatch,
    Missing,
    OwnedUnverified,
    Unowned,
    Unknown
};

const char* collectorModeName(CollectorMode mode);
std::optional<CollectorMode> collectorModeFromName(const std::string& value);
enum class ObservationType {
    Lifecycle,
    Calibration,
    Configuration,
    Visibility,
    Filesystem,
    Process,
    Network,
    Kernel,
    Mount,
    Integrity,
    Heuristic,
    UserInterface,
    Report,
    CollectorHealth,
    System
};

const char* severityName(Severity severity);
std::optional<Severity> severityFromName(const std::string& name);
int severityColor(Severity severity);

const char* observationTypeName(ObservationType type);
std::optional<ObservationType> observationTypeFromName(const std::string& name);
ObservationType observationTypeFromSource(const std::string& source);

struct ObservationContext {
    std::optional<int> pid;
    std::optional<int> parentPid;
    std::optional<int> uid;
    std::map<std::string, std::string> attributes;
};

struct Observation {
    std::uint32_t schemaVersion{kObservationSchemaVersion};
    std::uint64_t sequence{0};
    WallClock::time_point wallTime{};
    std::uint64_t monotonicNanoseconds{0};
    ObservationType type{ObservationType::System};
    Severity severity{Severity::Info};
    std::string source;
    std::string message;
    std::optional<int> pid;
    std::optional<int> parentPid;
    std::optional<int> uid;
    std::map<std::string, std::string> attributes;
};


struct IncidentCase {
    std::string id;
    Severity severity{Severity::Medium};
    std::string confidence{"medium"};
    std::string summary;
    std::time_t firstSeen{};
    std::time_t lastSeen{};
    bool active{true};
    std::uint64_t occurrenceCount{1};
    std::time_t resolvedAt{};
    std::string resolutionReason;
    std::optional<int> pid;
    std::set<std::string> signals;
    std::vector<std::uint64_t> evidenceSequences;
};

struct Finding {
    Severity severity{Severity::Low};
    std::string category;
    std::string message;
    std::time_t firstSeen{};
    std::time_t lastSeen{};
    bool active{true};
};

struct PackageIntegrityCounts {
    std::uint64_t verified{0};
    std::uint64_t mismatches{0};
    std::uint64_t missing{0};
    std::uint64_t ownedUnverified{0};
    std::uint64_t unowned{0};
    std::uint64_t unknown{0};
};

PackageIntegrityState packageIntegrityStateFromValue(const std::string& value);
const char* packageIntegrityStateName(PackageIntegrityState state);
bool packageIntegrityStateIsFailure(PackageIntegrityState state);
PackageIntegrityCounts countPackageIntegrityStates(
    const std::map<std::string, std::string>& packageIntegrity);
int integrityScoreFromFindings(const std::map<std::string, Finding>& findings);

struct ProcessInfo {
    int pid{-1};
    int parentPid{-1};
    int uid{-1};
    int tracerPid{0};
    std::uint64_t startTimeTicks{0};
    std::string name;
    std::string exe;
    std::string commandLine;
    std::string netNamespace;
    std::string cgroup;
};

struct SocketOwner {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    int parentPid{-1};
    int uid{-1};
    std::string processName;
    std::string executable;
    std::string parentName;
    std::string parentExecutable;
    std::string netNamespace;
    std::string cgroup;
};

struct NetworkSocket {
    std::string protocol;
    std::string localEndpoint;
    std::string remoteEndpoint;
    std::string state;
    std::uint64_t inode{0};
    int socketUid{-1};
    bool listening{false};
    bool connected{false};
    std::vector<SocketOwner> owners;
};

struct SocketSnapshot {
    std::set<std::string> listeners;
    std::set<std::string> remotes;
    std::vector<NetworkSocket> records;
    int established{0};
    int attributed{0};
    int unattributed{0};
    int multiOwner{0};
};

enum class PersistenceSurfaceCoverageState : std::uint32_t {
    Observed = 0U,
    Supported = 1U,
    Inaccessible = 2U,
    Unsupported = 3U,
    Bounded = 4U,
    Indeterminate = 5U
};

struct PersistenceSurfaceCoverageRecord {
    std::string path;
    std::string category;
    bool recursive{false};
    PersistenceSurfaceCoverageState state{PersistenceSurfaceCoverageState::Indeterminate};
    std::string reason;
    std::uint64_t entriesObserved{0U};
    std::uint64_t errorsObserved{0U};
};


struct PersistenceSnapshot {
    std::map<std::string, std::string> entries;
    std::map<std::string, std::string> packageIntegrity;
    std::vector<PersistenceSurfaceCoverageRecord> surfaceCoverage;
    std::uint64_t surfaceCoverageOmitted{0U};
    std::uint64_t scannedEntries{0};
    std::uint64_t truncatedEntries{0};
    std::uint64_t packageMetadataLines{0};
    std::uint64_t packageFilesChecked{0};
    std::uint64_t packageMismatches{0};
    std::uint64_t packageMissing{0};
    std::string packageBackend{"dpkg-md5sums"};
};

struct Metrics {
    double cpuPercent{0.0};
    double memoryPercent{0.0};
    double diskPercent{0.0};
    double load1{0.0};
    double load5{0.0};
    double load15{0.0};
    double netInBytesPerSec{0.0};
    double netOutBytesPerSec{0.0};
    long long memoryUsedKb{0};
    long long memoryTotalKb{0};
    long long uptimeSeconds{0};
    int processCount{0};
    int rootProcessCount{0};
    int listenerCount{0};
    int establishedCount{0};
    int moduleCount{0};
    int mountCount{0};
    int kernelTaint{0};
};

struct Baseline {
    std::set<std::string> listeners;
    std::set<std::string> remotes;
    std::set<std::string> modules;
    std::set<std::string> mounts;
    std::set<std::string> processExecutables;
    std::map<std::string, std::string> criticalHashes;
    std::map<std::string, std::string> sysctls;
    // Schema v2: operator-approved persistence and package-integrity policy.
    std::map<std::string, std::string> persistenceEntries;
    std::map<std::string, std::string> packageIntegrity;
    int kernelTaint{0};
};

struct Options {
    int calibrationSeconds{30};
    int refreshMs{250};
    int processScanMs{1000};
    int socketScanMs{2000};
    int integrityScanMs{5000};
    int mismatchScanMs{10000};
    int metricsScanMs{500};

    std::size_t maxObservations{50000};
    std::size_t trimObservations{1000};
    std::size_t maxObservationJsonBytes{1024 * 1024};
    std::size_t maxObservationJsonDepth{32};
    std::size_t maxObservationStringBytes{64 * 1024};
    std::size_t maxObservationAttributes{128};

    std::string reportDirectory{"."};
    bool includeStructuredMetadata{true};
    std::size_t reportRecentObservationRows{1000U};
    std::size_t reportPriorityObservationRows{10000U};
    std::size_t reportPersistenceRows{250U};
    std::size_t reportMemoryMapRows{500U};

    bool archiveEnabled{true};
    std::string archiveDirectory;
    std::size_t archiveSegmentBytes{8U * 1024U * 1024U};
    int archiveSegmentSeconds{900};
    std::size_t archiveMaxBytes{1024U * 1024U * 1024U};
    int archiveCompressionLevel{6};
    std::size_t archiveFlushRecords{256U};

    bool color{true};

    std::string baselinePath;
    std::string baselinePublicKeyPath;
    bool strictBaseline{false};
    std::size_t baselineMaxFileBytes{16U * 1024U * 1024U};
    std::size_t baselineMaxEntries{200000};

    CollectorMode collectorMode{CollectorMode::Auto};
    std::string collectorSocketPath{"/run/rescue/collector.sock"};
    bool requireCollector{false};
    bool allowUnprivilegedCollector{false};
    std::size_t collectorMaxFrameBytes{8U * 1024U * 1024U};
    int processEventPollMs{100};
    std::size_t processEventMaxBatch{2048};
    int processEventLossResolveSeconds{300};
    int processReconciliationEscalationScans{3};
    int processReconciliationStaleScans{2};
    std::size_t processReconciliationMaxDetails{16U};
    int networkEventPollMs{250};
    std::size_t networkEventMaxBatch{512};

    bool coverageChallengesEnabled{false};
    int coverageChallengeIntervalSeconds{300};
    int coverageChallengeJitterSeconds{60};
    int coverageChallengeLifetimeMs{3500};
    int coverageChallengeDeadlineMs{8000};
    std::size_t coverageChallengeMaxPerWatch{24U};

    std::string evidencePrivateKeyPath;
    std::string evidenceDirectory;
    int evidenceRotateSeconds{0};
    std::size_t persistenceWatchMax{8192U};
    int persistenceWatchRebuildSeconds{300};
    std::size_t maxIncidentCases{256};
    int incidentWindowSeconds{120};
    int incidentResolveSeconds{300};

    std::string configPath{"/etc/rescue/rescue.conf"};
    bool configLoaded{false};

    // Internal persistent-watch engine fields. These are never loaded from config.
    std::string watchSessionId;
    std::int64_t watchSessionStartedUnixMs{0};
    int watchControlFd{-1};
    bool persistentWatchChild{false};
};

} // namespace rescue
