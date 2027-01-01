#include "rescue/app.hpp"

#include "rescue/baseline.hpp"
#include "rescue/collectors.hpp"
#include "rescue/observation_health.hpp"
#include "rescue/runtime.hpp"
#include "rescue/trust_posture.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"
#include "rescue/watch_session.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <ncurses.h>
#ifdef erase
#undef erase
#endif
#include <sys/utsname.h>
#include <unistd.h>
#include <utility>

namespace rescue {

RescueApp::RescueApp(Options options)
    : options_(std::move(options)),
      startedAt_(Clock::now()),
      calibrationEnds_(startedAt_ + std::chrono::seconds(options_.calibrationSeconds)),
      lastMetricsAt_(startedAt_ - std::chrono::milliseconds(options_.metricsScanMs)),
      lastProcessScan_(startedAt_ - std::chrono::milliseconds(options_.processScanMs)),
      lastSocketScan_(startedAt_ - std::chrono::milliseconds(options_.socketScanMs)),
      lastIntegrityScan_(startedAt_ - std::chrono::milliseconds(options_.integrityScanMs)),
      lastMismatchScan_(startedAt_ - std::chrono::milliseconds(options_.mismatchScanMs)),
      lastExecutableIdentityScan_(startedAt_ - std::chrono::milliseconds(options_.mismatchScanMs)),
      lastProcessEventPoll_(startedAt_ - std::chrono::milliseconds(options_.processEventPollMs)),
      lastNetworkEventPoll_(startedAt_ - std::chrono::milliseconds(options_.networkEventPollMs)),
      lastPersistenceWatchRebuild_(startedAt_),
      lastEvidenceRotation_(startedAt_),
      evidenceChain_(options_.maxObservations),
      observationArchive_(ObservationArchiveOptions{
          options_.archiveEnabled,
          options_.archiveDirectory.empty() ? options_.reportDirectory : options_.archiveDirectory,
          options_.archiveSegmentBytes,
          options_.archiveSegmentSeconds,
          options_.archiveMaxBytes,
          options_.archiveCompressionLevel,
          options_.archiveFlushRecords}),
      coverageChallengeRunner_(CoverageChallengeSettings{
          options_.coverageChallengesEnabled,
          options_.coverageChallengeIntervalSeconds,
          options_.coverageChallengeJitterSeconds,
          options_.coverageChallengeLifetimeMs,
          options_.coverageChallengeDeadlineMs,
          options_.coverageChallengeMaxPerWatch}),
      processReconciler_(static_cast<unsigned int>(options_.processReconciliationEscalationScans),
                         static_cast<unsigned int>(options_.processReconciliationStaleScans),
                         options_.processReconciliationMaxDetails),
      watcher_(defaultPersistenceWatchRoots(), options_.persistenceWatchMax) {
    struct utsname systemName{};
    if (::uname(&systemName) == 0) {
        hostname_ = systemName.nodename;
        kernel_ = std::string(systemName.sysname) + " " + systemName.release + " " + systemName.machine;
    }
    osName_ = detectOsName();
    userName_ = detectUserName();
    bootId_ = readFirstLine("/proc/sys/kernel/random/boot_id");
    privileged_ = (::geteuid() == 0);
    priorityObservations_.reserve(options_.reportPriorityObservationRows);
    lastProcessEventLossIncrease_ = startedAt_;
    initializeBaseline();
    initializeCollector();
    if (!calibrating_) {
        resetBoundedNegativeClaimWindow();
        resetEffectObligationLedger();
    }
}

bool RescueApp::startupReady(std::string& error, int& exitCode) const {
    error = startupError_;
    exitCode = startupExitCode_;
    return startupError_.empty();
}

void RescueApp::initializeObservationArchive() {
    if (!options_.archiveEnabled) return;
    std::string error;
    const auto startedUnixMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
    if (!observationArchive_.start(hostname_, kVersion, startedUnixMs, error)) {
        archiveFailurePending_ = true;
        addObservation(Severity::Low, "archive",
                       "Full-session observation archive could not be started: " + error,
                       {{}, {}, {}, {{"archive_enabled", "true"}, {"error", error}}});
    } else if (options_.watchControlFd >= 0) {
        (void)sendWatchControlMessage(options_.watchControlFd, "ARCHIVE",
                                      observationArchive_.health().sessionDirectory);
    }
}

void RescueApp::initializeBaseline() {
    if (options_.baselinePath.empty()) {
        baselineStatus_.state = BaselineState::Ephemeral;
        baselineStatus_.message = "No persistent baseline configured";
        return;
    }

    const BaselineParseLimits limits{options_.baselineMaxFileBytes, 32U,
                                     256U * 1024U, options_.baselineMaxEntries};
    const auto loaded = loadBaselineFile(options_.baselinePath, limits);
    if (!loaded.document) {
        baselineStatus_.state = BaselineState::LoadError;
        baselineStatus_.message = loaded.error;
    } else {
        baselineStatus_ = verifyBaselineForHost(*loaded.document,
                                                options_.baselinePublicKeyPath);
        if (baselineStatus_.state == BaselineState::SignedValid) {
            baseline_ = loaded.document->inventory;
            persistentBaselineActive_ = true;
            if (loaded.document->metadata.schemaVersion >= 2U) {
                persistenceBaseline_ = baseline_.persistenceEntries;
                packageBaseline_ = baseline_.packageIntegrity;
                persistenceBaselineInitialized_ = true;
                signedPersistencePolicy_ = true;
            }
            calibrating_ = false;
            calibrationEnds_ = startedAt_;
        }
    }

    if (!persistentBaselineActive_ && options_.strictBaseline) {
        startupError_ = "Strict baseline validation failed: " + baselineStatus_.message;
    }
}


void RescueApp::seedProcessReconciliation(const CollectorSnapshot& snapshot, bool announce) {
    processReconciler_.seed(snapshot.processes,
                            snapshot.processEventSubscriptionBootTicks,
                            snapshot.processEventSequence);
    collectorSessionId_ = snapshot.collectorSessionId;
    collectorStartedUnixMs_ = snapshot.collectorStartedUnixMs;
    collectorUptimeMs_ = snapshot.collectorUptimeMs;
    collectorServerRequests_ = snapshot.collectorRequestsServed;
    collectorServerResponseFailures_ = snapshot.collectorResponseFailures;
    processEventCursor_ = snapshot.processEventSequence;
    processEventHealth_.schemaVersion = 4U;
    processEventHealth_.backend = "cn_proc";
    processEventHealth_.available = snapshot.processEventAvailable;
    processEventHealth_.subscribed = snapshot.processEventSubscribed;
    processEventHealth_.lastSequence = snapshot.processEventSequence;
    processEventHealth_.droppedEvents = snapshot.processEventDropped;
    processEventHealth_.kernelSequenceGaps = snapshot.processEventKernelSequenceGaps;
    processEventHealth_.socketDropEvents = snapshot.processEventSocketDrops;
    processEventHealth_.ringEvictions = snapshot.processEventRingEvictions;
    processEventHealth_.overrunEvents = snapshot.processEventOverruns;
    processEventHealth_.receiveBufferBytes = snapshot.processEventReceiveBufferBytes;
    processEventHealth_.subscriptionBootTicks = snapshot.processEventSubscriptionBootTicks;
    lastProcessEventDropped_ = snapshot.processEventDropped;
    if (announce) {
        addObservation(Severity::Info, "collector",
                       "Seeded process reconciliation from a synchronized /proc snapshot",
                       {{}, {}, {}, {{"secondary_view", "cn_proc"},
                                     {"seed_count", std::to_string(snapshot.processes.size())},
                                     {"event_watermark", std::to_string(snapshot.processEventSequence)},
                                     {"subscription_boot_ticks",
                                      std::to_string(snapshot.processEventSubscriptionBootTicks)},
                                     {"collector_pid", std::to_string(snapshot.collectorPid)},
                                     {"collector_session_id", snapshot.collectorSessionId},
                                     {"collector_started_unix_ms",
                                      std::to_string(snapshot.collectorStartedUnixMs)}}});
    }
}

void RescueApp::initializeCollector() {
    if (options_.collectorMode == CollectorMode::Direct) {
        collectorStatusMessage_ = "direct in-process collectors selected";
        return;
    }
    collectorClient_ = std::make_unique<CollectorClient>(
        options_.collectorSocketPath, options_.collectorMaxFrameBytes,
        options_.allowUnprivilegedCollector);
    std::string error;
    if (collectorClient_->openWatchLease(error) && collectorClient_->ping(error)) {
        collectorHealth_ = collectorClient_->health();
        collectorSocketActive_ = true;
        collectorStatusMessage_ = "collector connected with active watch lease; peer UID " +
            std::to_string(collectorHealth_.peerUid);

        CollectorSnapshot initialSnapshot;
        std::string snapshotError;
        if (collectorClient_->requestSnapshot(initialSnapshot, snapshotError)) {
            seedProcessReconciliation(initialSnapshot, false);
            collectorSnapshot_ = initialSnapshot;
        } else {
            processEventStatusMessage_ =
                "collector snapshot synchronization failed; periodic reconciliation will retry: " +
                snapshotError;
        }

        ProcessEventBatch initialEvents;
        std::string processEventError;
        if (collectorClient_->requestProcessEvents(processEventCursor_, 1U,
                                                   initialEvents, processEventError)) {
            processEventHealth_ = initialEvents;
            if (!processReconciler_.seeded()) {
                // Compatibility fallback when a snapshot could not be obtained. A later
                // successful snapshot will replace this unsynchronized cursor.
                processEventCursor_ = initialEvents.lastSequence;
            }
            processEventStatusMessage_ = initialEvents.available && initialEvents.subscribed
                ? "CN_PROC task/process telemetry active"
                : "CN_PROC unavailable; snapshot polling active";
        } else {
            processEventStatusMessage_ =
                "collector does not provide process-event telemetry; snapshot polling active: " +
                processEventError;
        }
        NetworkEventBatch initialNetworkEvents;
        std::string networkEventError;
        if (collectorClient_->requestNetworkEvents(0U, 1U, initialNetworkEvents, networkEventError)) {
            networkEventHealth_ = initialNetworkEvents;
            networkEventCursor_ = initialNetworkEvents.lastSequence;
            networkEventStatusMessage_ = initialNetworkEvents.kernelSubscribed
                ? "kernel conntrack events active with proc-net listener reconciliation"
                : (initialNetworkEvents.available && initialNetworkEvents.subscribed
                    ? "proc-net delta telemetry active; kernel conntrack unavailable"
                    : "network-event telemetry unavailable; socket snapshots active");
        } else {
            networkEventStatusMessage_ =
                "collector does not provide network-event telemetry; socket snapshots active: " +
                networkEventError;
        }
        return;
    }
    collectorClient_->closeWatchLease();
    collectorHealth_ = collectorClient_->health();
    collectorSocketActive_ = false;
    collectorStatusMessage_ = "collector unavailable; direct fallback: " + error;
    if (options_.requireCollector && startupError_.empty()) {
        startupError_ = "Required collector unavailable: " + error;
        startupExitCode_ = 4;
    }
}

bool RescueApp::refreshCollectorSnapshot(bool emitTransition) {
    if (!collectorClient_) {
        collectorSnapshot_.reset();
        return false;
    }
    const bool wasActive = collectorSocketActive_;
    CollectorSnapshot snapshot;
    std::string error;
    if (collectorClient_->requestSnapshot(snapshot, error)) {
        collectorHealth_ = collectorClient_->health();
        collectorSocketActive_ = true;
        const bool needsInitialSeed = !processReconciler_.seeded();
        const bool collectorChanged = !collectorSessionId_.empty() &&
            collectorSessionId_ != snapshot.collectorSessionId;
        const std::string previousSession = collectorSessionId_;
        if (needsInitialSeed || collectorChanged) {
            if (collectorChanged) {
                ++collectorRestartCount_;
                networkEventCursor_ = 0U;
                networkEventHealth_ = NetworkEventBatch{};
                lastNetworkEventDropped_ = 0U;
            }
            seedProcessReconciliation(snapshot, emitTransition && needsInitialSeed && !collectorChanged);
            processEventStateAnnounced_ = false;
            networkEventStateAnnounced_ = false;
            if (emitTransition && collectorChanged) {
                addObservation(Severity::Low, "collector",
                               "Collector session changed; event cursors were safely resynchronized",
                               {snapshot.collectorPid, {}, snapshot.collectorUid,
                                {{"previous_session_id", previousSession},
                                 {"collector_session_id", snapshot.collectorSessionId},
                                 {"collector_started_unix_ms",
                                  std::to_string(snapshot.collectorStartedUnixMs)},
                                 {"restart_count", std::to_string(collectorRestartCount_)},
                                 {"state", "resynchronized"}}});
            }
        } else {
            collectorUptimeMs_ = snapshot.collectorUptimeMs;
            collectorServerRequests_ = snapshot.collectorRequestsServed;
            collectorServerResponseFailures_ = snapshot.collectorResponseFailures;
        }
        collectorSnapshot_ = std::move(snapshot);
        if (!wasActive) {
            ++collectorReconnectCount_;
            processEventStateAnnounced_ = false;
            networkEventStateAnnounced_ = false;
        }
        collectorStatusMessage_ = "collector connected; peer UID " +
            std::to_string(collectorHealth_.peerUid);
        if (emitTransition && (!wasActive || !collectorStateAnnounced_)) {
            addObservation(Severity::Info, "collector",
                           "Privileged collector telemetry is active",
                           {collectorHealth_.peerPid, {}, collectorHealth_.peerUid,
                            {{"socket", options_.collectorSocketPath},
                             {"peer_uid", std::to_string(collectorHealth_.peerUid)},
                             {"protocol_version", std::to_string(kCollectorProtocolVersion)},
                             {"collector_session_id", collectorSessionId_},
                             {"collector_started_unix_ms",
                              std::to_string(collectorStartedUnixMs_)},
                             {"state", "connected"}}});
            setFinding("collector-health", Severity::High, "collector",
                       "Privileged collector unavailable", false);
        }
        collectorStateAnnounced_ = true;
        return true;
    }
    collectorHealth_ = collectorClient_->health();
    collectorSocketActive_ = false;
    collectorSnapshot_.reset();
    if (wasActive) processEventStateAnnounced_ = false;
    collectorStatusMessage_ = "collector unavailable; direct fallback: " + error;
    if (emitTransition && (wasActive || !collectorStateAnnounced_)) {
        addObservation(options_.requireCollector ? Severity::High : Severity::Low,
                       "collector",
                       "Collector unavailable; using direct in-process fallback: " + error,
                       {{}, {}, {}, {{"socket", options_.collectorSocketPath},
                                      {"state", "degraded"},
                                      {"error", error}}});
    }
    if (emitTransition) {
        setFinding("collector-health", options_.requireCollector ? Severity::High : Severity::Low,
                   "collector", "Privileged collector unavailable: " + error, true,
                   {{}, {}, {}, {{"socket", options_.collectorSocketPath}}});
    }
    collectorStateAnnounced_ = true;
    return false;
}

bool RescueApp::enhancedVisibility() const {
    return privileged_ || (collectorSocketActive_ && collectorHealth_.peerUid == 0);
}

std::string RescueApp::collectorRuntimeLabel() const {
    if (options_.collectorMode == CollectorMode::Direct) return "DIRECT";
    if (collectorSocketActive_ && processEventHealth_.available && processEventHealth_.subscribed)
        return "SOCKET/CN_PROC";
    if (collectorSocketActive_) return "SOCKET/POLLING";
    return "DEGRADED/DIRECT";
}

std::string RescueApp::processEventRuntimeLabel() const {
    if (options_.collectorMode == CollectorMode::Direct) return "POLLING";
    if (processEventHealth_.available && processEventHealth_.subscribed) return "CN_PROC";
    return "POLLING FALLBACK";
}

std::string RescueApp::networkEventRuntimeLabel() const {
    if (options_.collectorMode == CollectorMode::Direct) return "SNAPSHOT";
    if (networkEventHealth_.kernelSubscribed) return "CONNTRACK";
    if (networkEventHealth_.available && networkEventHealth_.subscribed) return "PROC-NET-DELTA";
    return "SNAPSHOT FALLBACK";
}

AssessmentValidity RescueApp::assessmentValidity() const {
    AssessmentValidityInput input;
    input.assessmentWindowEstablished = !calibrating_;

    const bool trustedBaseline = persistentBaselineActive_ &&
        baselineStatus_.state == BaselineState::SignedValid;
    input.facets.push_back({
        "trusted-baseline", true, trustedBaseline,
        trustedBaseline
            ? "operator-approved signed persistent baseline is active"
            : "runtime baseline is not an operator-approved signed persistent baseline; state=" +
                  baselineRuntimeLabel()});

    bool privilegedObservationPath = false;
    std::string privilegedReason;
    if (options_.collectorMode == CollectorMode::Direct) {
        privilegedObservationPath = privileged_;
        privilegedReason = privileged_
            ? "explicit direct mode is running with effective UID 0"
            : "direct mode is unprivileged";
    } else {
        privilegedObservationPath = collectorSocketActive_ && collectorHealth_.peerVerified &&
                                    collectorHealth_.peerUid == 0;
        privilegedReason = privilegedObservationPath
            ? "verified root collector is connected"
            : "expected verified root collector is unavailable; runtime=" + collectorRuntimeLabel();
    }
    input.facets.push_back({"privileged-observation-path", true,
                            privilegedObservationPath, privilegedReason});

    const bool processEventsHealthy =
        processEventStreamHealthy(processEventHealth_, processEventCursorLost_);
    const bool networkEventsHealthy = networkEventHealth_.available &&
        networkEventHealth_.subscribed &&
        networkEventLossTotal(networkEventHealth_, networkEventCursorLost_) == 0U;
    const bool eventContinuity = processEventsHealthy && networkEventsHealthy &&
        collectorRestartCount_ == 0U && collectorReconnectCount_ == 0U;
    input.facets.push_back({
        "event-continuity", true, eventContinuity,
        "process_live=" + std::string(processEventsHealthy ? "true" : "false") +
            ";network_live=" + std::string(networkEventsHealthy ? "true" : "false") +
            ";process_loss=" +
            std::to_string(processEventLossTotal(processEventHealth_, processEventCursorLost_)) +
            ";network_loss=" +
            std::to_string(networkEventLossTotal(networkEventHealth_, networkEventCursorLost_)) +
            ";collector_restarts=" + std::to_string(collectorRestartCount_) +
            ";collector_reconnects=" + std::to_string(collectorReconnectCount_)});

    const auto& archiveHealth = observationArchive_.health();
    const bool evidenceContinuity = options_.archiveEnabled && archiveHealth.active &&
        !archiveHealth.stoppedByLimit && archiveHealth.writeFailures == 0U &&
        archiveHealth.lastError.empty();
    input.facets.push_back({
        "evidence-continuity", true, evidenceContinuity,
        "archive_enabled=" + std::string(options_.archiveEnabled ? "true" : "false") +
            ";archive_active=" + std::string(archiveHealth.active ? "true" : "false") +
            ";write_failures=" + std::to_string(archiveHealth.writeFailures) +
            ";stopped_by_limit=" + std::string(archiveHealth.stoppedByLimit ? "true" : "false") +
            (archiveHealth.lastError.empty() ? std::string{} : ";last_error=" + archiveHealth.lastError)});

    const bool memoryCoverage = memoryMaps_.available && !memoryMaps_.truncated &&
        memoryMaps_.unreadableProcesses == 0U && memoryMaps_.skippedProcesses == 0U &&
        memoryMaps_.malformedLines == 0U && memoryMaps_.oversizedLines == 0U &&
        memoryMaps_.recordsTruncated == 0U && memoryMaps_.processesTruncated == 0U &&
        executableMemoryObservationComplete(executableMemoryProvenance_);
    const bool socketCoverage = stableSocketObjects_.coverageComplete &&
        stableSocketObjects_.boundedOmitted == 0U && stableSocketObjects_.diagBoundedOmitted == 0U &&
        socketOwnership_.boundedOmitted == 0U;
    const bool selectedCoreCoverage = persistenceSurfaceCoverage_.negativeClaimComplete &&
                                      memoryCoverage && socketCoverage;
    input.facets.push_back({
        "selected-core-coverage", true, selectedCoreCoverage,
        "persistence_inventory_complete=" +
            std::string(persistenceSurfaceCoverage_.inventoryCoverageComplete ? "true" : "false") +
            ";persistence_watcher_complete=" +
            std::string(persistenceSurfaceCoverage_.watcherCoverageComplete ? "true" : "false") +
            ";executable_memory_complete=" + std::string(memoryCoverage ? "true" : "false") +
            ";socket_ownership_complete=" + std::string(socketCoverage ? "true" : "false")});

    return evaluateAssessmentValidity(input);
}

std::string RescueApp::baselineRuntimeLabel() const {
    if (persistentBaselineActive_) return baselineStateDisplay(BaselineState::SignedValid);
    if (options_.baselinePath.empty()) return baselineStateDisplay(BaselineState::Ephemeral);
    return baselineStateDisplay(baselineStatus_.state) + " -> EPHEMERAL";
}

int RescueApp::run() {
    if (!startupError_.empty()) {
        std::cerr << startupError_ << '\n';
        return startupExitCode_;
    }
    initializeObservationArchive();
    setupCurses();
    addObservation(Severity::Info, "startup",
                   std::string(kDisplayVersion) + " started in read-only monitoring mode",
                   {{}, {}, {}, {{"version", kVersion}, {"host", hostname_},
                                  {"watch_session_id", options_.watchSessionId},
                                  {"persistent_watch", options_.persistentWatchChild ? "true" : "false"}}});
    addObservation(Severity::Info, "configuration",
                   options_.configLoaded
                       ? "Loaded configuration file: " + options_.configPath
                       : "Using built-in defaults and command-line overrides",
                   {{}, {}, {}, {{"config_path", options_.configPath},
                                  {"config_loaded", options_.configLoaded ? "true" : "false"}}});
    if (options_.archiveEnabled && observationArchive_.health().active) {
        addObservation(Severity::Info, "archive",
                       "Full-session compressed observation archive is active: " +
                           observationArchive_.health().sessionDirectory,
                       {{}, {}, {}, {{"session_directory", observationArchive_.health().sessionDirectory},
                                     {"manifest", observationArchive_.manifestPath()},
                                     {"compression", "gzip"},
                                     {"segment_bytes", std::to_string(options_.archiveSegmentBytes)},
                                     {"segment_seconds", std::to_string(options_.archiveSegmentSeconds)},
                                     {"maximum_bytes", std::to_string(options_.archiveMaxBytes)}}});
    }
    addObservation(persistentBaselineActive_ ? Severity::Info :
                       (options_.baselinePath.empty() ? Severity::Info : Severity::High),
                   "baseline",
                   persistentBaselineActive_
                       ? "Loaded persistent baseline: " + baselineStatus_.message
                       : (options_.baselinePath.empty()
                              ? "Using ephemeral baseline calibration"
                              : "Persistent baseline rejected; using ephemeral fallback: " +
                                    baselineStatus_.message),
                   {{}, {}, {}, {{"state", baselineStateName(baselineStatus_.state)},
                                  {"runtime_mode", persistentBaselineActive_ ? "persistent" : "ephemeral"},
                                  {"baseline_path", options_.baselinePath},
                                  {"baseline_schema", baselineStatus_.metadata
                                      ? std::to_string(baselineStatus_.metadata->schemaVersion) : "ephemeral"},
                                  {"signed_persistence_policy", signedPersistencePolicy_ ? "true" : "false"},
                                  {"key_id", baselineStatus_.keyId}}});
    if (!persistentBaselineActive_) {
        addObservation(Severity::Info, "calibration", "Learning normal system state for " +
                       std::to_string(options_.calibrationSeconds) + " seconds",
                       {{}, {}, {}, {{"duration_seconds", std::to_string(options_.calibrationSeconds)}}});
    }
    addObservation(enhancedVisibility() ? Severity::Info : Severity::Low, "visibility",
                   enhancedVisibility()
                       ? (privileged_ ? "Monitor runs as root: enhanced process and file visibility"
                                      : "Unprivileged monitor is using a verified root collector")
                       : "Running without a verified root collector: some protected data may be unavailable",
                   {{}, {}, static_cast<int>(::geteuid()),
                    {{"monitor_mode", privileged_ ? "root" : "user"},
                     {"collector_mode", collectorRuntimeLabel()},
                     {"collector_peer_uid", std::to_string(collectorHealth_.peerUid)}}});
    addObservation(collectorSocketActive_ ? Severity::Info :
                       (options_.collectorMode == CollectorMode::Direct ? Severity::Info : Severity::Low),
                   "collector", collectorStatusMessage_,
                   {collectorHealth_.peerPid >= 0 ? std::optional<int>(collectorHealth_.peerPid) : std::nullopt,
                    {}, collectorHealth_.peerUid >= 0 ? std::optional<int>(collectorHealth_.peerUid) : std::nullopt,
                    {{"configured_mode", collectorModeName(options_.collectorMode)},
                     {"runtime_mode", collectorRuntimeLabel()},
                     {"socket", options_.collectorSocketPath},
                     {"peer_verified", collectorHealth_.peerVerified ? "true" : "false"}}});
    collectorStateAnnounced_ = true;
    addObservation(processEventHealth_.available && processEventHealth_.subscribed
                       ? Severity::Info
                       : (options_.collectorMode == CollectorMode::Direct
                              ? Severity::Info : Severity::Low),
                   "collector", processEventStatusMessage_,
                   {{}, {}, {}, {{"process_event_backend", processEventHealth_.backend},
                                  {"process_event_mode", processEventRuntimeLabel()},
                                  {"process_event_cursor", std::to_string(processEventCursor_)},
                                  {"snapshot_reconciliation", "enabled"}}});
    processEventStateAnnounced_ = true;
    addObservation(networkEventHealth_.available && networkEventHealth_.subscribed
                       ? Severity::Info
                       : (options_.collectorMode == CollectorMode::Direct ? Severity::Info : Severity::Low),
                   "collector", networkEventStatusMessage_,
                   {{}, {}, {}, {{"network_event_backend", networkEventHealth_.backend},
                                  {"network_event_mode", networkEventRuntimeLabel()},
                                  {"network_event_cursor", std::to_string(networkEventCursor_)},
                                  {"kernel_subscribed", networkEventHealth_.kernelSubscribed ? "true" : "false"},
                                  {"fallback_active", networkEventHealth_.fallbackActive ? "true" : "false"},
                                  {"snapshot_reconciliation", "enabled"}}});
    networkEventStateAnnounced_ = true;
    lastWatcherHealth_ = watcher_.health();
    addObservation(watcher_.available() ? Severity::Info : Severity::Low, "filesystem",
                   watcher_.available() ? "Recursive persistence watchers active on " +
                                              std::to_string(lastWatcherHealth_.activeWatches) +
                                              " directories"
                                        : "inotify unavailable; live filesystem events are disabled",
                   {{}, {}, {}, {{"watch_count", std::to_string(lastWatcherHealth_.activeWatches)},
                                  {"watch_limit", std::to_string(lastWatcherHealth_.maximumWatches)},
                                  {"recursive", "true"},
                                  {"truncated", lastWatcherHealth_.truncated ? "true" : "false"},
                                  {"available", watcher_.available() ? "true" : "false"}}});
    TrustPostureLiveContext trustContext;
    trustContext.collectorSocketPath = options_.collectorSocketPath;
    trustContext.collectorRuntimeMode = collectorRuntimeLabel();
    trustContext.collectorPeerVerified = collectorHealth_.peerVerified;
    trustContext.collectorPeerUid = collectorHealth_.peerUid;
    trustContext.collectorSessionId = collectorSessionId_;
    trustContext.collectorStartedUnixMs = collectorStartedUnixMs_;
    const auto trustAttributes = collectLiveTrustPostureAttributes(trustContext);
    std::string trustSummary = "Trust Posture snapshot recorded";
    const auto boot = trustAttributes.find("boot_id");
    if (boot != trustAttributes.end() && !boot->second.empty()) {
        trustSummary += " for boot " + boot->second;
    }
    addObservation(Severity::Info, "trust-posture", trustSummary,
                   {{}, {}, static_cast<int>(::geteuid()), trustAttributes});
    addObservation(Severity::Info, "coverage-challenge",
                   options_.coverageChallengesEnabled
                       ? "Active Coverage Challenges armed after calibration; automatic templates alternate"
                       : "Automatic Coverage Challenges disabled; press K for process/network or F for tmpfs/filesystem",
                   {{}, {}, {}, {{"challenge_phase", "configuration"},
                                  {"challenge_templates", "process-loopback-udp-v1,tmpfs-file-lifecycle-v1"},
                                  {"automatic_enabled", options_.coverageChallengesEnabled ? "true" : "false"},
                                  {"automatic_selection", "alternating"},
                                  {"interval_seconds", std::to_string(options_.coverageChallengeIntervalSeconds)},
                                  {"jitter_seconds", std::to_string(options_.coverageChallengeJitterSeconds)},
                                  {"lifetime_ms", std::to_string(options_.coverageChallengeLifetimeMs)},
                                  {"deadline_ms", std::to_string(options_.coverageChallengeDeadlineMs)},
                                  {"maximum_per_watch", std::to_string(options_.coverageChallengeMaxPerWatch)},
                                  {"manual_keys", "K=process-loopback-udp-v1,F=tmpfs-file-lifecycle-v1"}}});
    coverageChallengeRunner_.arm(Clock::now());

    bool quit = false;
    while (!quit && !stopRequested()) {
        const auto now = Clock::now();
        const bool wasCalibrating = calibrating_;
        calibrating_ = now < calibrationEnds_;

        if (wasCalibrating && !calibrating_) finishCalibration();

        pollFilesystemEvents(now);
        pollProcessEvents(now);
        pollNetworkEvents(now);
        performScans(now);
        updateCoverageChallenges(now);
        refreshPersistenceSurfaceCoverageState();
        updateBoundedNegativeClaims(true);
        updateEffectObligationLedger(true);
        rotateEvidenceCheckpoint(now);
        if (archiveFailurePending_) {
            const auto archiveHealth = observationArchive_.health();
            setFinding("observation-archive", Severity::High, "archive",
                       "Full-session observation archive stopped: " +
                           (archiveHealth.lastError.empty() ? std::string("unknown error")
                                                            : archiveHealth.lastError),
                       true,
                       {{}, {}, {}, {{"session_directory", archiveHealth.sessionDirectory},
                                     {"records", std::to_string(archiveHealth.records)},
                                     {"segments", std::to_string(archiveHealth.segments)},
                                     {"write_failures", std::to_string(archiveHealth.writeFailures)},
                                     {"stopped_by_limit", archiveHealth.stoppedByLimit ? "true" : "false"}}});
            archiveFailurePending_ = false;
        }
        draw();

        const int key = getch();
        // Detachment is a hard input boundary. The broker's fresh-attachment
        // redraw byte (Ctrl-L) is the only input accepted while detached.
        // This prevents bytes queued behind the detach key in the same PTY
        // input burst from becoming headless commands.
        if (uiDetached_) {
            if (key == 12) {
                (void)flushinp();
                uiDetached_ = false;
                refreshAttachedTerminal();
            }
            continue;
        }
        if (quitPrompt_) {
            switch (key) {
                case 'd':
                case 'D':
                    quitPrompt_ = false;
                    detachUi();
                    break;
                case 's':
                case 'S':
                    quit = true;
                    break;
                case 27:
                case 'q':
                case 'Q':
                    quitPrompt_ = false;
                    break;
                default:
                    break;
            }
            continue;
        }
        switch (key) {
            case 'k':
            case 'K':
                startCoverageChallenge(Clock::now(), true,
                                       CoverageChallengeTemplate::ProcessLoopbackUdp);
                break;
            case 'f':
            case 'F':
                startCoverageChallenge(Clock::now(), true,
                                       CoverageChallengeTemplate::TmpfsFileLifecycle);
                break;
            case 'q':
            case 'Q':
                quitPrompt_ = true;
                break;
            case 'd':
            case 'D':
                detachUi();
                break;
            case 'r':
            case 'R': {
                const std::string path = saveReport();
                if (!path.empty() && options_.watchControlFd >= 0) {
                    (void)sendWatchControlMessage(options_.watchControlFd, "REPORT", path);
                }
                break;
            }
            case 'p':
            case 'P':
                paused_ = !paused_;
                pausedObservationCount_ = paused_ ? observations_.size() : 0;
                break;
            case 'c':
            case 'C':
                observations_.clear();
                pausedObservationCount_ = 0;
                addObservation(Severity::Info, "ui", "Observation history cleared by operator");
                break;
            case 'h':
            case 'H':
                showHelp_ = !showHelp_;
                if (showHelp_) showInvestigation_ = false;
                break;
            case 'i':
            case 'I':
                if (!showInvestigation_) {
                    showHelp_ = false;
                    selectInvestigation(0);
                } else {
                    selectInvestigation(1);
                }
                break;
            case KEY_RIGHT:
            case KEY_DOWN:
                if (showInvestigation_) selectInvestigation(1);
                break;
            case KEY_LEFT:
            case KEY_UP:
                if (showInvestigation_) selectInvestigation(-1);
                break;
            case 27:
                if (showInvestigation_) showInvestigation_ = false;
                else if (showHelp_) showHelp_ = false;
                break;
            case KEY_RESIZE:
            case 12: // Ctrl-L: broker-requested full redraw after attachment.
                refreshAttachedTerminal();
                break;
            default:
                break;
        }
    }

    if (const auto aborted = coverageChallengeRunner_.abort(Clock::now(), "watch stopping")) {
        emitCoverageChallengeCompletion(*aborted);
    }
    std::string archiveFinalizeError;
    const bool archiveFinalized = observationArchive_.finalize(archiveFinalizeError);
    endwin();
    if (!archiveFinalized) {
        std::cerr << "Observation archive finalization failed: " << archiveFinalizeError << '\n';
    }
    std::cout << "Rescue stopped.\n";
    if (!observationArchive_.health().sessionDirectory.empty()) {
        std::cout << "Observation archive: "
                  << observationArchive_.health().sessionDirectory << '\n';
    }
    if (!lastReportPath_.empty()) std::cout << "Last report: " << lastReportPath_ << '\n';
    return 0;
}


void RescueApp::startCoverageChallenge(Clock::time_point now, bool manual,
                                      CoverageChallengeTemplate challengeTemplate) {
    if (calibrating_) {
        if (manual) {
            addObservation(Severity::Info, "coverage-challenge",
                           "Coverage challenge deferred during ephemeral baseline calibration",
                           {{}, {}, {}, {{"challenge_phase", "deferred"},
                                        {"reason", "calibration_active"},
                                        {"manual", "true"}}});
        }
        return;
    }
    const CoverageChallengeStart started = coverageChallengeRunner_.start(now, manual, challengeTemplate);
    if (!started.started) {
        if (manual) {
            addObservation(Severity::Low, "coverage-challenge",
                           "Coverage challenge could not start: " + started.error,
                           {{}, {}, {}, {{"challenge_phase", "error"},
                                        {"reason", started.error},
                                        {"manual", "true"}}});
        }
        return;
    }

    const bool filesystemTemplate = started.filesystemExpected;
    const std::string issuedMessage = filesystemTemplate
        ? "Issued benign tmpfs file-lifecycle coverage challenge " + started.challengeId
        : "Issued benign process + loopback UDP coverage challenge " + started.challengeId;
    addObservation(Severity::Info, "coverage-challenge", issuedMessage,
                   {started.childPid >= 0 ? std::optional<int>(started.childPid) : std::nullopt,
                    static_cast<int>(::getpid()), static_cast<int>(::geteuid()),
                    {{"challenge_id", started.challengeId},
                     {"challenge_phase", "issued"},
                     {"challenge_template", started.templateName},
                     {"challenge_version", "1"},
                     {"child_pid", std::to_string(started.childPid)},
                     {"child_start_time_ticks", std::to_string(started.childStartTimeTicks)},
                     {"remote_endpoint", started.remoteEndpoint},
                     {"filesystem_original_path", started.filesystemOriginalPath},
                     {"filesystem_final_path", started.filesystemFinalPath},
                     {"process_expected", started.processExpected ? "true" : "false"},
                     {"network_expected", started.networkExpected ? "true" : "false"},
                     {"filesystem_expected", started.filesystemExpected ? "true" : "false"},
                     {"lifetime_ms", std::to_string(started.lifetimeMilliseconds)},
                     {"deadline_ms", std::to_string(started.deadlineMilliseconds)},
                     {"manual", started.manual ? "true" : "false"},
                     {"purpose", "sensor_calibration_not_entity_suspicion"}}});
    if (!observations_.empty()) {
        const Observation& issued = observations_.back();
        coverageChallengeRunner_.markIssued(issued.sequence, issued.monotonicNanoseconds);
    }
}

void RescueApp::emitCoverageChallengeCompletion(
    const CoverageChallengeCompletion& completion) {
    lastCoverageChallengeResults_[completion.templateName] = completion;
    const bool missed = completion.status == "partial" || completion.status == "missed";
    const Severity severity = missed || completion.status == "generator-error"
        ? Severity::Low : Severity::Info;
    const bool filesystemTemplate = completion.templateName == "tmpfs-file-lifecycle-v1";
    std::string message = "Coverage challenge " + completion.challengeId +
        " completed: " + completion.status;
    if (filesystemTemplate) {
        message += " (filesystem=" +
            (completion.filesystemObserved ? std::string("observed") : "missed") + ")";
    } else {
        message += " (process=" +
            (completion.processObserved ? std::string("observed") : "missed") +
            ", network=" + (completion.networkObserved ? std::string("observed") : "missed") + ")";
    }
    addObservation(severity, "coverage-challenge", message,
                   {completion.childPid >= 0 ? std::optional<int>(completion.childPid) : std::nullopt,
                    static_cast<int>(::getpid()), static_cast<int>(::geteuid()),
                    {{"challenge_id", completion.challengeId},
                     {"challenge_phase", "result"},
                     {"challenge_template", completion.templateName},
                     {"challenge_version", "1"},
                     {"challenge_status", completion.status},
                     {"challenge_issued_sequence", std::to_string(completion.issuedSequence)},
                     {"child_pid", std::to_string(completion.childPid)},
                     {"child_start_time_ticks", std::to_string(completion.childStartTimeTicks)},
                     {"remote_endpoint", completion.remoteEndpoint},
                     {"filesystem_original_path", completion.filesystemOriginalPath},
                     {"filesystem_final_path", completion.filesystemFinalPath},
                     {"manual", completion.manual ? "true" : "false"},
                     {"deadline_reached", completion.deadlineReached ? "true" : "false"},
                     {"aborted", completion.aborted ? "true" : "false"},
                     {"process_generated", completion.processGenerated ? "true" : "false"},
                     {"network_generated", completion.networkGenerated ? "true" : "false"},
                     {"filesystem_generated", completion.filesystemGenerated ? "true" : "false"},
                     {"process_observed", completion.processObserved ? "true" : "false"},
                     {"network_observed", completion.networkObserved ? "true" : "false"},
                     {"filesystem_observed", completion.filesystemObserved ? "true" : "false"},
                     {"filesystem_create_observed", completion.filesystemCreateObserved ? "true" : "false"},
                     {"filesystem_write_observed", completion.filesystemWriteObserved ? "true" : "false"},
                     {"filesystem_rename_observed", completion.filesystemRenameObserved ? "true" : "false"},
                     {"filesystem_remove_observed", completion.filesystemRemoveObserved ? "true" : "false"},
                     {"process_latency_ms", std::to_string(completion.processLatencyMilliseconds)},
                     {"network_latency_ms", std::to_string(completion.networkLatencyMilliseconds)},
                     {"filesystem_latency_ms", std::to_string(completion.filesystemLatencyMilliseconds)},
                     {"cleanup_result", completion.cleanupResult},
                     {"child_exit_code", std::to_string(completion.childExitCode)},
                     {"child_exit_signal", std::to_string(completion.childExitSignal)},
                     {"reason", completion.reason},
                     {"coverage_effect", missed && completion.deadlineReached
                         ? "degrade_missing_expected_path" : "no_negative_sensor_inference"},
                     {"entity_suspicion", "none"}}});
}

void RescueApp::updateCoverageChallenges(Clock::time_point now) {
    if (const auto completed = coverageChallengeRunner_.poll(now)) {
        emitCoverageChallengeCompletion(*completed);
    }
    if (!calibrating_ && coverageChallengeRunner_.automaticDue(now)) {
        startCoverageChallenge(now, false, coverageChallengeRunner_.nextAutomaticTemplate());
    }
}

void RescueApp::detachUi() {
    if (uiDetached_) return;
    uiDetached_ = true;
    // Discard unread bytes already queued on the watch PTY before telling the
    // broker to close the departing client. The detached-state gate above is
    // the authoritative protection if the terminal flush is unsupported.
    (void)flushinp();
    addObservation(Severity::Info, "ui",
                   "Terminal UI detached; persistent watch continues",
                   {{}, {}, {}, {{"watch_session_id", options_.watchSessionId},
                                  {"watch_state", "detached"}}});
    std::string flushError;
    if (!observationArchive_.flush(flushError)) archiveFailurePending_ = true;
    if (options_.watchControlFd >= 0) {
        (void)sendWatchControlMessage(options_.watchControlFd, "DETACH");
    }
}

void RescueApp::addObservation(Severity severity, const std::string& source,
                               const std::string& message, ObservationContext context) {
    const auto steadyNow = Clock::now();
    Observation observation;
    observation.sequence = nextObservationSequence_++;
    observation.wallTime = WallClock::now();
    observation.monotonicNanoseconds = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(steadyNow - startedAt_).count());
    observation.type = observationTypeFromSource(source);
    observation.severity = severity;
    observation.source = source;
    observation.message = message;
    observation.pid = context.pid;
    observation.parentPid = context.parentPid;
    observation.uid = context.uid;
    observation.attributes = std::move(context.attributes);
    coverageChallengeRunner_.decorateAndObserve(observation);
    observations_.push_back(std::move(observation));
    const Observation& stored = observations_.back();
    evidenceChain_.append(stored);
    correlateObservation(stored);

    const bool priority = stored.severity >= Severity::Medium ||
        stored.attributes.find("finding_state") != stored.attributes.end() ||
        stored.source == "collector" || stored.source == "evidence" ||
        stored.source == "archive" || stored.source == "incident" ||
        stored.source == "coverage-challenge" || stored.source == "temporal-graph" ||
        stored.source == "persistence-coherence" || stored.source == "socket-ownership" ||
        stored.source == "socket-object-continuity" || stored.source == "effect-obligation";
    if (priority && options_.reportPriorityObservationRows > 0U) {
        if (priorityObservations_.size() >= options_.reportPriorityObservationRows) {
            priorityObservations_.erase(priorityObservations_.begin());
            ++priorityObservationsTrimmed_;
        }
        priorityObservations_.push_back(stored);
    }

    if (observationArchive_.health().active) {
        std::string archiveError;
        if (!observationArchive_.append(stored, archiveError)) {
            archiveFailurePending_ = true;
        }
    }

    if (observations_.size() > options_.maxObservations) {
        const std::size_t removeCount = std::min(options_.trimObservations, observations_.size());
        observations_.erase(observations_.begin(),
                            observations_.begin() + static_cast<std::ptrdiff_t>(removeCount));
        observationsTrimmed_ += static_cast<std::uint64_t>(removeCount);
        if (paused_) pausedObservationCount_ = std::min(pausedObservationCount_, observations_.size());
    }
}

void RescueApp::setFinding(const std::string& key, Severity severity,
                           const std::string& category, const std::string& message,
                           bool active, ObservationContext context) {
    const std::time_t now = std::time(nullptr);
    auto finding = findings_.find(key);
    if (active) {
        findingContexts_[key] = context;
        if (finding == findings_.end() || !finding->second.active) {
            findings_[key] = {severity, category, message, now, now, true};
            if (!calibrating_ && key.rfind("persistence:", 0U) == 0U) {
                ++boundedNegativePersistenceEvidenceActivations_;
            }
            context.attributes.emplace("finding_key", key);
            context.attributes.emplace("finding_state", "active");
            addObservation(severity, category, message, std::move(context));
        } else {
            finding->second.lastSeen = now;
            finding->second.message = message;
            finding->second.severity = severity;
        }
    } else if (finding != findings_.end() && finding->second.active) {
        finding->second.active = false;
        finding->second.lastSeen = now;
        context.attributes.emplace("finding_key", key);
        context.attributes.emplace("finding_state", "resolved");
        addObservation(Severity::Info, category, "Resolved: " + finding->second.message,
                       std::move(context));
    }
}

void RescueApp::finishCalibration() {
    resetBoundedNegativeClaimWindow();
    resetEffectObligationLedger();
    baseline_.listeners.insert(sockets_.listeners.begin(), sockets_.listeners.end());
    baseline_.remotes.insert(sockets_.remotes.begin(), sockets_.remotes.end());
    baseline_.modules.insert(modules_.begin(), modules_.end());
    baseline_.mounts.insert(mounts_.begin(), mounts_.end());
    baseline_.criticalHashes = criticalHashes_;
    baseline_.sysctls = sysctls_;
    baseline_.kernelTaint = readKernelTaint();
    addObservation(Severity::Info, "calibration",
                   "Calibration complete. Baseline locked; anomaly detection is active",
                   {{}, {}, {}, {{"listeners", std::to_string(baseline_.listeners.size())},
                                  {"modules", std::to_string(baseline_.modules.size())},
                                  {"mounts", std::to_string(baseline_.mounts.size())},
                                  {"critical_files", std::to_string(baseline_.criticalHashes.size())},
                                  {"sysctls", std::to_string(baseline_.sysctls.size())}}});
}

int RescueApp::integrityScore() const {
    return integrityScoreFromFindings(findings_);
}

int RescueApp::activeFindingCount() const {
    return static_cast<int>(std::count_if(findings_.begin(), findings_.end(),
        [](const auto& item) { return item.second.active; }));
}

int RescueApp::activeIncidentCount() const {
    return static_cast<int>(std::count_if(incidents_.begin(), incidents_.end(),
        [](const auto& item) { return item.second.active; }));
}

} // namespace rescue
