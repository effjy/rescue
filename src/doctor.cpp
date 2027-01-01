#include <algorithm>
#include "rescue/doctor.hpp"

#include "rescue/baseline.hpp"
#include "rescue/collector_protocol.hpp"
#include "rescue/collectors.hpp"
#include "rescue/memory_maps.hpp"
#include "rescue/systemd_integrity.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"
#include "rescue/watch_session.hpp"

#include <cerrno>
#include <cstdlib>
#include <grp.h>
#include <limits.h>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace rescue {
namespace {

enum class CheckLevel { Pass, Info, Warning, Failure };

const char* label(CheckLevel level) {
    switch (level) {
        case CheckLevel::Pass: return "PASS";
        case CheckLevel::Info: return "INFO";
        case CheckLevel::Warning: return "WARN";
        case CheckLevel::Failure: return "FAIL";
    }
    return "FAIL";
}

struct DoctorState {
    int warnings{0};
    int failures{0};

    void emit(CheckLevel level, const std::string& name, const std::string& detail) {
        if (level == CheckLevel::Warning) ++warnings;
        if (level == CheckLevel::Failure) ++failures;
        std::cout << '[' << label(level) << "] " << name << ": " << detail << '\n';
    }
};

bool regularFile(const std::string& path) {
    struct stat status{};
    return ::stat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode);
}


std::string installedBinaryDirectory() {
    char path[PATH_MAX + 1]{};
    const ssize_t count = ::readlink("/proc/self/exe", path, PATH_MAX);
    if (count <= 0) return "/usr/local/bin";
    path[count] = '\0';
    std::string value(path);
    const auto slash = value.find_last_of('/');
    return slash == std::string::npos ? "/usr/local/bin" : value.substr(0, slash);
}

void inspectCollectorSystemd(DoctorState& state, const Options& options) {
    const char* rootOverride = std::getenv("RESCUE_SYSTEMD_ROOT");
    const bool defaultSocket = options.collectorSocketPath == "/run/rescue/collector.sock";
    if (!defaultSocket && rootOverride == nullptr) {
        state.emit(CheckLevel::Info, "collector systemd lifecycle",
                   "skipped for non-default collector socket");
        return;
    }
    const std::string root = rootOverride == nullptr ? "/" : rootOverride;
    const char* bindirOverride = std::getenv("RESCUE_SYSTEMD_BINDIR");
    const std::string bindir = bindirOverride == nullptr
        ? installedBinaryDirectory() : bindirOverride;
    const SystemdIntegrityReport report = inspectSystemdIntegrity(root, bindir);
    if (!report.serviceUnitFound && !report.socketUnitFound && rootOverride == nullptr) {
        state.emit(CheckLevel::Info, "collector systemd lifecycle",
                   "systemd units not found; source-tree or non-systemd environment");
        return;
    }
    for (const auto& item : report.dropIns) {
        if (!item.containsExecStart) continue;
        if (item.knownLegacyOverride) {
            state.emit(CheckLevel::Failure, "collector systemd lifecycle",
                       "legacy ExecStart override " + item.path +
                       " defeats packaged idle exit; run sudo make repair-systemd");
            return;
        }
        state.emit(CheckLevel::Failure, "collector systemd lifecycle",
                   "unknown ExecStart override " + item.path +
                   " conflicts with packaged lifecycle and requires administrator review");
        return;
    }
    if (!report.serviceUnitFound || !report.socketUnitFound) {
        state.emit(CheckLevel::Failure, "collector systemd lifecycle",
                   "service/socket unit missing under " + root);
    } else if (!report.expectedCollectorBinaryPresent) {
        state.emit(CheckLevel::Failure, "collector systemd lifecycle",
                   "effective ExecStart uses an unexpected collector binary: " +
                   report.effectiveExecStart);
    } else if (!report.requiredIdleExitPresent) {
        state.emit(CheckLevel::Failure, "collector systemd lifecycle",
                   "effective ExecStart is missing required --idle-exit-ms 1000: " +
                   report.effectiveExecStart);
    } else if (!report.errors.empty()) {
        state.emit(CheckLevel::Failure, "collector systemd lifecycle", report.errors.front());
    } else {
        std::size_t hardeningDropIns = 0U;
        for (const auto& item : report.dropIns) if (!item.containsExecStart) ++hardeningDropIns;
        state.emit(CheckLevel::Pass, "collector systemd lifecycle",
                   "packaged socket activation and idle exit are effective; non-conflicting drop-ins=" +
                   std::to_string(hardeningDropIns));
    }
}


std::string rootedRuntimePath(const std::string& root, const std::string& absolutePath) {
    if (root.empty() || root == "/") return absolutePath;
    if (root.back() == '/') return root.substr(0, root.size() - 1U) + absolutePath;
    return root + absolutePath;
}

std::string octalMode(mode_t mode) {
    std::ostringstream stream;
    stream << std::oct << static_cast<unsigned int>(mode & 0777U);
    return stream.str();
}

bool currentProcessInGroup(gid_t group) {
    if (::geteuid() == 0 || ::getegid() == group) return true;
    const int count = ::getgroups(0, nullptr);
    if (count <= 0) return false;
    std::vector<gid_t> groups(static_cast<std::size_t>(count));
    const int actual = ::getgroups(count, groups.data());
    if (actual < 0) return false;
    return std::find(groups.begin(), groups.begin() + actual, group) !=
           groups.begin() + actual;
}

void inspectCollectorRuntimePermissions(DoctorState& state, const Options& options) {
    if (options.collectorSocketPath != "/run/rescue/collector.sock") return;
    const char* rootOverride = std::getenv("RESCUE_SYSTEMD_ROOT");
    if (options.collectorMode == CollectorMode::Direct && rootOverride == nullptr) return;

    const std::string root = rootOverride == nullptr ? "/" : rootOverride;
    const bool fixtureRoot = rootOverride != nullptr;
    const uid_t expectedUid = fixtureRoot ? ::geteuid() : static_cast<uid_t>(0);
    gid_t expectedGid = fixtureRoot ? ::getegid() : static_cast<gid_t>(0);

    if (!fixtureRoot) {
        const group* rescueGroup = ::getgrnam("rescue");
        if (rescueGroup == nullptr) {
            state.emit(CheckLevel::Failure, "collector runtime permissions",
                       "required system group rescue does not exist");
            return;
        }
        expectedGid = rescueGroup->gr_gid;
        if (!currentProcessInGroup(expectedGid)) {
            state.emit(CheckLevel::Failure, "collector runtime permissions",
                       "current user is not a member of the rescue group; membership is an administrator trust decision");
            return;
        }
    }

    const std::string directory = rootedRuntimePath(root, "/run/rescue");
    struct stat directoryStatus{};
    if (::lstat(directory.c_str(), &directoryStatus) != 0) {
        state.emit(CheckLevel::Failure, "collector runtime directory",
                   directory + " is unavailable: " + std::strerror(errno));
        return;
    }
    if (!S_ISDIR(directoryStatus.st_mode) || S_ISLNK(directoryStatus.st_mode)) {
        state.emit(CheckLevel::Failure, "collector runtime directory",
                   directory + " is not a direct directory");
        return;
    }
    const mode_t directoryMode = directoryStatus.st_mode & 0777U;
    if (directoryStatus.st_uid != expectedUid || directoryStatus.st_gid != expectedGid ||
        directoryMode != 0750U) {
        const std::string expected = fixtureRoot ? "fixture-owner:fixture-group 0750" :
                                                  "root:rescue 0750";
        state.emit(CheckLevel::Failure, "collector runtime directory",
                   directory + " has uid=" + std::to_string(directoryStatus.st_uid) +
                       " gid=" + std::to_string(directoryStatus.st_gid) + " mode=" +
                       octalMode(directoryMode) +
                       "; expected " + expected);
        return;
    }
    if (::access(directory.c_str(), X_OK) != 0) {
        state.emit(CheckLevel::Failure, "collector runtime directory",
                   directory + " is not searchable by the current process: " +
                       std::strerror(errno));
        return;
    }
    state.emit(CheckLevel::Pass, "collector runtime directory",
               fixtureRoot ? "fixture runtime directory is 0750 and searchable" :
                             "/run/rescue is root:rescue 0750 and searchable");

    const std::string socket = rootedRuntimePath(root, "/run/rescue/collector.sock");
    struct stat socketStatus{};
    if (::lstat(socket.c_str(), &socketStatus) != 0) {
        state.emit(CheckLevel::Failure, "collector runtime socket",
                   socket + " is unavailable: " + std::strerror(errno));
        return;
    }
    if (!S_ISSOCK(socketStatus.st_mode) || S_ISLNK(socketStatus.st_mode)) {
        state.emit(CheckLevel::Failure, "collector runtime socket",
                   socket + " is not a direct UNIX socket");
        return;
    }
    const mode_t socketMode = socketStatus.st_mode & 0777U;
    if (socketStatus.st_uid != expectedUid || socketStatus.st_gid != expectedGid ||
        socketMode != 0660U) {
        const std::string expected = fixtureRoot ? "fixture-owner:fixture-group 0660" :
                                                  "root:rescue 0660";
        state.emit(CheckLevel::Failure, "collector runtime socket",
                   socket + " has uid=" + std::to_string(socketStatus.st_uid) +
                       " gid=" + std::to_string(socketStatus.st_gid) + " mode=" +
                       octalMode(socketMode) +
                       "; expected " + expected);
        return;
    }
    state.emit(CheckLevel::Pass, "collector runtime socket",
               fixtureRoot ? "fixture collector socket is 0660" :
                             "/run/rescue/collector.sock is root:rescue 0660");
}

bool directoryWritable(const std::string& path, std::string& detail) {
    struct stat status{};
    if (::stat(path.c_str(), &status) != 0 || !S_ISDIR(status.st_mode)) {
        detail = "not a directory";
        return false;
    }
    if (::access(path.c_str(), W_OK | X_OK) != 0) {
        detail = std::string("not writable/searchable: ") + std::strerror(errno);
        return false;
    }
    detail = "writable";
    return true;
}

} // namespace

int executeDoctorCommand(const ParseResult& parsed) {
    const Options& options = parsed.options;
    DoctorState state;
    std::cout << kDisplayVersion << " operational preflight\n";
    std::cout << "This command is read-only and does not modify baselines, services, or policy.\n\n";

    state.emit(CheckLevel::Pass, "configuration",
               options.configLoaded ? options.configPath : "built-in defaults");

    inspectCollectorSystemd(state, options);
    inspectCollectorRuntimePermissions(state, options);

    std::string watchDiscoveryError;
    const auto activeWatches = discoverPersistentWatches(watchDiscoveryError);
    if (!watchDiscoveryError.empty()) {
        state.emit(CheckLevel::Warning, "persistent watch sessions", watchDiscoveryError);
    } else if (activeWatches.empty()) {
        state.emit(CheckLevel::Info, "persistent watch sessions", "none active for this user");
    } else {
        const auto& watch = activeWatches.front();
        state.emit(CheckLevel::Pass, "persistent watch sessions",
                   std::to_string(activeWatches.size()) + " active; session=" +
                       watch.sessionId + "; state=" +
                       (watch.attached ? "attached" : "detached"));
    }

    std::string directoryDetail;
    const bool reportDirectoryOk = directoryWritable(options.reportDirectory, directoryDetail);
    state.emit(reportDirectoryOk ? CheckLevel::Pass : CheckLevel::Failure,
               "report directory", options.reportDirectory + " (" + directoryDetail + ")");

    if (options.archiveEnabled) {
        const std::string archiveDirectory = options.archiveDirectory.empty()
                                                 ? options.reportDirectory
                                                 : options.archiveDirectory;
        std::string archiveDirectoryDetail;
        const bool archiveDirectoryOk = directoryWritable(archiveDirectory,
                                                           archiveDirectoryDetail);
        state.emit(archiveDirectoryOk ? CheckLevel::Pass : CheckLevel::Failure,
                   "full-session archive directory",
                   archiveDirectory + " (" + archiveDirectoryDetail + ")");
        state.emit(CheckLevel::Info, "full-session archive policy",
                   "segment_bytes=" + std::to_string(options.archiveSegmentBytes) +
                       ", segment_seconds=" + std::to_string(options.archiveSegmentSeconds) +
                       ", max_bytes=" + std::to_string(options.archiveMaxBytes) +
                       ", gzip_level=" +
                           std::to_string(options.archiveCompressionLevel));
    } else {
        state.emit(CheckLevel::Warning, "full-session archive",
                   "disabled; the live ring and compact report remain bounded");
    }

    if (options.evidenceRotateSeconds > 0) {
        std::string evidenceDirectoryDetail;
        const bool directoryOk = directoryWritable(options.evidenceDirectory,
                                                     evidenceDirectoryDetail);
        const bool keyOk = regularFile(options.evidencePrivateKeyPath) &&
                           ::access(options.evidencePrivateKeyPath.c_str(), R_OK) == 0;
        state.emit(directoryOk ? CheckLevel::Pass : CheckLevel::Failure,
                   "evidence directory",
                   options.evidenceDirectory + " (" + evidenceDirectoryDetail + ")");
        state.emit(keyOk ? CheckLevel::Pass : CheckLevel::Failure,
                   "evidence signing key",
                   keyOk ? options.evidencePrivateKeyPath : "missing or unreadable");
    } else {
        state.emit(CheckLevel::Info, "evidence rotation", "disabled");
    }

    if (!options.baselinePath.empty()) {
        const BaselineParseLimits limits{options.baselineMaxFileBytes, 32U,
                                         256U * 1024U, options.baselineMaxEntries};
        const auto loaded = loadBaselineFile(options.baselinePath, limits);
        if (!loaded.document) {
            state.emit(CheckLevel::Failure, "signed baseline", loaded.error);
        } else {
            const BaselineStatus status = verifyBaselineForHost(
                *loaded.document, options.baselinePublicKeyPath);
            const bool valid = status.state == BaselineState::SignedValid;
            state.emit(valid ? CheckLevel::Pass : CheckLevel::Failure,
                       "signed baseline", status.message);
        }
    } else {
        state.emit(CheckLevel::Info, "signed baseline", "not configured; monitor will calibrate ephemerally");
    }

    if (options.collectorMode == CollectorMode::Direct) {
        state.emit(CheckLevel::Info, "collector", "direct in-process mode selected");
        const auto processes = scanProcesses();
        const MemoryMapSnapshot memoryMaps = scanExecutableMemoryMaps(processes);
        const MemoryMapPolicyCounts memoryPolicy =
            countRetainedMemoryMapPolicy(memoryMaps, processes);
        state.emit(!memoryMaps.available || memoryMaps.truncated
                       ? CheckLevel::Warning : CheckLevel::Pass,
                   "executable memory visibility",
                   "backend=" + memoryMaps.backend +
                       ", processes=" + std::to_string(memoryMaps.processesScanned) + "/" +
                       std::to_string(memoryMaps.processesConsidered) +
                       ", unreadable=" + std::to_string(memoryMaps.unreadableProcesses) +
                       ", retained=" + std::to_string(memoryMaps.records.size()) + "/" +
                       std::to_string(memoryMaps.executableMappings) +
                       ", wx=" + std::to_string(memoryMaps.writableExecutableMappings) +
                       ", expected_jit_wx=" +
                           std::to_string(memoryPolicy.expectedJitWritableExecutable) +
                       ", unexplained_wx=" +
                           std::to_string(memoryPolicy.unexplainedWritableExecutable) +
                       ", deleted=" + std::to_string(memoryMaps.deletedExecutableMappings) +
                       ", truncated=" + (memoryMaps.truncated ? "true" : "false"));
    } else {
        CollectorClient client(options.collectorSocketPath, options.collectorMaxFrameBytes,
                               options.allowUnprivilegedCollector);
        std::string error;
        CollectorPong pong;
        if (!client.ping(pong, error)) {
            const CheckLevel level = (options.requireCollector ||
                                      options.collectorMode == CollectorMode::Socket)
                                         ? CheckLevel::Failure : CheckLevel::Warning;
            state.emit(level, "collector connection", error);
        } else {
            const CollectorHealth health = client.health();
            state.emit(CheckLevel::Pass, "collector peer",
                       "PID " + std::to_string(health.peerPid) + ", UID " +
                           std::to_string(health.peerUid) + ", GID " +
                           std::to_string(health.peerGid));
            CollectorSnapshot snapshot;
            if (!client.requestSnapshot(snapshot, error)) {
                state.emit(CheckLevel::Failure, "collector snapshot", error);
            } else {
                if (snapshot.schemaVersion != pong.snapshotSchemaVersion ||
                    snapshot.collectorSessionId != pong.sessionId ||
                    snapshot.collectorStartedUnixMs != pong.startedUnixMs) {
                    state.emit(CheckLevel::Failure, "collector compatibility",
                               "Pong and SnapshotResponse describe different collector state");
                } else {
                    state.emit(CheckLevel::Pass, "collector compatibility",
                               "protocol v" + std::to_string(pong.protocolVersion) +
                               ", snapshot v" + std::to_string(pong.snapshotSchemaVersion));
                }
                state.emit(CheckLevel::Pass, "collector session",
                           snapshot.collectorSessionId + ", uptime " +
                           humanDuration(static_cast<long long>(snapshot.collectorUptimeMs / 1000U)));
                state.emit(snapshot.collectorResponseFailures == 0U
                               ? CheckLevel::Pass : CheckLevel::Warning,
                           "collector server health",
                           "requests=" + std::to_string(snapshot.collectorRequestsServed) +
                           ", response_failures=" +
                           std::to_string(snapshot.collectorResponseFailures));
                state.emit(snapshot.processEventDropped == 0U
                               ? CheckLevel::Pass : CheckLevel::Warning,
                           "process event continuity",
                           "total_loss=" + std::to_string(snapshot.processEventDropped) +
                           ", kernel_sequence_gaps=" +
                               std::to_string(snapshot.processEventKernelSequenceGaps) +
                           ", socket_drops=" +
                               std::to_string(snapshot.processEventSocketDrops) +
                           ", ring_evictions=" +
                               std::to_string(snapshot.processEventRingEvictions) +
                           ", netlink_overruns=" +
                               std::to_string(snapshot.processEventOverruns) +
                           ", receive_buffer_bytes=" +
                               std::to_string(snapshot.processEventReceiveBufferBytes));
                const MemoryMapPolicyCounts memoryPolicy =
                    countRetainedMemoryMapPolicy(snapshot.memoryMaps, snapshot.processes);
                state.emit(!snapshot.memoryMaps.available || snapshot.memoryMaps.truncated
                               ? CheckLevel::Warning : CheckLevel::Pass,
                           "executable memory visibility",
                           "backend=" + snapshot.memoryMaps.backend +
                               ", processes=" +
                               std::to_string(snapshot.memoryMaps.processesScanned) + "/" +
                               std::to_string(snapshot.memoryMaps.processesConsidered) +
                               ", unreadable=" +
                               std::to_string(snapshot.memoryMaps.unreadableProcesses) +
                               ", retained=" +
                               std::to_string(snapshot.memoryMaps.records.size()) + "/" +
                               std::to_string(snapshot.memoryMaps.executableMappings) +
                               ", wx=" +
                               std::to_string(snapshot.memoryMaps.writableExecutableMappings) +
                               ", expected_jit_wx=" +
                               std::to_string(memoryPolicy.expectedJitWritableExecutable) +
                               ", unexplained_wx=" +
                               std::to_string(memoryPolicy.unexplainedWritableExecutable) +
                               ", deleted=" +
                               std::to_string(snapshot.memoryMaps.deletedExecutableMappings) +
                               ", truncated=" +
                               (snapshot.memoryMaps.truncated ? "true" : "false"));
            }
        }
    }

    std::cout << "\nSummary: failures=" << state.failures
              << " warnings=" << state.warnings << '\n';
    if (state.failures > 0) return 3;
    if (state.warnings > 0) return 2;
    return 0;
}

} // namespace rescue
