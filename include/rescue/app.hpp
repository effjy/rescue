#pragma once

#include "rescue/assessment_validity.hpp"
#include "rescue/baseline.hpp"
#include "rescue/bounded_negative_claim.hpp"
#include "rescue/collector_protocol.hpp"
#include "rescue/coverage_challenge.hpp"
#include "rescue/evidence.hpp"
#include "rescue/effect_obligation_ledger.hpp"
#include "rescue/executable_identity.hpp"
#include "rescue/executable_memory_provenance.hpp"
#include "rescue/execution_provenance_epoch.hpp"
#include "rescue/inotify_watcher.hpp"
#include "rescue/investigation.hpp"
#include "rescue/memory_maps.hpp"
#include "rescue/observation_archive.hpp"
#include "rescue/persistence_semantics.hpp"
#include "rescue/persistence_coherence.hpp"
#include "rescue/persistence_surface_coverage.hpp"
#include "rescue/process_reconciliation.hpp"
#include "rescue/sensor_principal.hpp"
#include "rescue/socket_object_continuity.hpp"
#include "rescue/socket_ownership.hpp"
#include "rescue/temporal_graph.hpp"
#include "rescue/types.hpp"

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rescue {

class RescueApp {
public:
    explicit RescueApp(Options options);
    int run();
    bool startupReady(std::string& error, int& exitCode) const;

private:
    void initializeBaseline();
    void initializeCollector();
    void initializeObservationArchive();
    bool refreshCollectorSnapshot(bool emitTransition);
    void pollProcessEvents(Clock::time_point now);
    void applyProcessEvent(const ProcessEventRecord& event);
    void seedProcessReconciliation(const CollectorSnapshot& snapshot, bool announce);
    void pollNetworkEvents(Clock::time_point now);
    void applyNetworkEvent(const NetworkEventRecord& event);
    bool enhancedVisibility() const;
    std::string baselineRuntimeLabel() const;
    std::string collectorRuntimeLabel() const;
    std::string processEventRuntimeLabel() const;
    std::string networkEventRuntimeLabel() const;
    AssessmentValidity assessmentValidity() const;
    void correlateObservation(const Observation& observation);
    void setupCurses();
    void addObservation(Severity severity, const std::string& source,
                        const std::string& message,
                        ObservationContext context = {});
    void setFinding(const std::string& key, Severity severity, const std::string& category,
                    const std::string& message, bool active,
                    ObservationContext context = {});

    void performScans(Clock::time_point now);
    void scanProcessState();
    void scanMemoryMapState();
    void scanExecutableIdentityState();
    void scanTemporalConsistencyGraphState();
    void emitTemporalGraphCheckpoint();
    void scanExecutableMemoryProvenanceState();
    void emitExecutableMemoryProvenanceCheckpoint();
    void scanExecutionProvenanceEpochState();
    void emitExecutionProvenanceEpochCheckpoint();
    void scanSensorPrincipalState();
    void emitSensorPrincipalCheckpoint();
    void scanPersistenceTransitionCoherenceState();
    void emitPersistenceCoherenceCheckpoint();
    void refreshPersistenceSurfaceCoverageState();
    void emitPersistenceSurfaceCoverageCheckpoint();
    void scanResourceMeterInventoryState();
    void emitResourceMeterInventoryCheckpoint();
    void scanSocketState();
    void scanStableSocketObjectContinuityState();
    void emitStableSocketObjectCheckpoint();
    void scanProcessSocketOwnershipState();
    void emitProcessSocketOwnershipCheckpoint();
    void scanIntegrityState();
    void closeMissingFindings(const std::string& prefix, const std::set<std::string>& active);
    void scanProcessViewMismatch();
    void pollFilesystemEvents(Clock::time_point now);
    void rotateEvidenceCheckpoint(Clock::time_point now);
    void finishCalibration();
    void startCoverageChallenge(Clock::time_point now, bool manual,
                                CoverageChallengeTemplate challengeTemplate =
                                    CoverageChallengeTemplate::ProcessLoopbackUdp);
    void updateCoverageChallenges(Clock::time_point now);
    void emitCoverageChallengeCompletion(const CoverageChallengeCompletion& completion);
    void resetBoundedNegativeClaimWindow();
    std::vector<BoundedNegativeClaimEnvelope> buildBoundedNegativeClaimEnvelopes(
        std::int64_t nowUnixMs) const;
    void updateBoundedNegativeClaims(bool emitTransitions);
    void resetEffectObligationLedger();
    void updateEffectObligationLedger(bool emitTransitions);

    int integrityScore() const;
    int activeFindingCount() const;
    int activeIncidentCount() const;

    void drawBox(int y, int x, int height, int width, const std::string& title, int color = 5);
    void drawBar(int y, int x, int width, double percent, int color);
    std::string truncate(const std::string& value, int width) const;
    void draw();
    void drawObservations(int y, int height, int width);
    void drawHelp(int y, int height, int width);
    void drawInvestigation(int y, int height, int width);
    void selectInvestigation(int direction);
    ProcessInvestigation currentInvestigation() const;
    void refreshAttachedTerminal();
    void detachUi();

    std::string saveReport();
    static std::string severityCss(Severity severity);
    static std::string row(const std::string& key, const std::string& value);
    static std::string percent(double value);
    std::string loads() const;
    static std::string inventoryCard(const std::string& name, std::size_t baseline,
                                     std::size_t current);
    std::size_t processExecutableCount() const;

    Options options_;
    Clock::time_point startedAt_;
    Clock::time_point calibrationEnds_;
    Clock::time_point lastMetricsAt_;
    Clock::time_point lastProcessScan_;
    Clock::time_point lastSocketScan_;
    Clock::time_point lastIntegrityScan_;
    Clock::time_point lastMismatchScan_;
    Clock::time_point lastExecutableIdentityScan_;
    Clock::time_point lastProcessEventPoll_;
    Clock::time_point lastNetworkEventPoll_;
    Clock::time_point lastPersistenceWatchRebuild_;
    Clock::time_point lastEvidenceRotation_;

    bool calibrating_{true};
    bool paused_{false};
    bool showHelp_{false};
    bool showInvestigation_{false};
    bool uiDetached_{false};
    int investigationPid_{-1};
    std::uint64_t investigationStartTimeTicks_{0U};
    bool quitPrompt_{false};
    std::size_t pausedObservationCount_{0};
    bool privileged_{false};

    std::string hostname_{"unknown"};
    std::string kernel_{"unknown"};
    std::string osName_{"Linux"};
    std::string userName_{"unknown"};
    std::string bootId_;
    std::string lastReportPath_;
    std::string startupError_;
    int startupExitCode_{2};
    BaselineStatus baselineStatus_;
    bool persistentBaselineActive_{false};

    std::unique_ptr<CollectorClient> collectorClient_;
    std::optional<CollectorSnapshot> collectorSnapshot_;
    CollectorHealth collectorHealth_;
    bool collectorSocketActive_{false};
    bool collectorStateAnnounced_{false};
    std::string collectorStatusMessage_{"direct collectors selected"};
    ProcessEventBatch processEventHealth_;
    std::uint64_t processEventCursor_{0};
    std::uint64_t processEventsApplied_{0};
    std::uint64_t lastProcessEventDropped_{0};
    std::uint64_t processEventCursorLost_{0};
        bool processEventStateAnnounced_{false};
    std::string processEventStatusMessage_{"snapshot polling active"};
    NetworkEventBatch networkEventHealth_;
    std::uint64_t networkEventCursor_{0};
    std::uint64_t networkEventsApplied_{0};
    std::uint64_t lastNetworkEventDropped_{0};
    std::uint64_t networkEventCursorLost_{0};
    bool networkEventStateAnnounced_{false};
    std::string networkEventStatusMessage_{"socket snapshot polling active"};

    std::vector<Observation> observations_;
    std::vector<Observation> priorityObservations_;
    std::uint64_t nextObservationSequence_{1};
    EvidenceChain evidenceChain_;
    ObservationArchive observationArchive_;
    CoverageChallengeRunner coverageChallengeRunner_;
    std::map<std::string, CoverageChallengeCompletion> lastCoverageChallengeResults_;
    std::vector<BoundedNegativeClaimEnvelope> boundedNegativeClaims_;
    std::map<std::string, std::string> boundedNegativeClaimSignatures_;
    std::uint64_t boundedNegativeClaimTransitions_{0U};
    std::uint64_t boundedNegativePersistenceEvidenceActivations_{0U};
    std::uint64_t boundedNegativePersistenceCoherencePositiveBase_{0U};
    std::uint64_t boundedNegativeMemoryPositiveBase_{0U};
    std::uint64_t boundedNegativeSocketPositiveBase_{0U};
    std::uint64_t boundedNegativeProcessLossBase_{0U};
    std::uint64_t boundedNegativeNetworkLossBase_{0U};
    std::uint64_t boundedNegativePersistenceOverflowBase_{0U};
    std::int64_t boundedNegativeWindowStartedUnixMs_{0};
    std::map<std::string, EffectObligationRecord> effectObligations_;
    std::map<std::string, std::string> effectObligationSignatures_;
    std::uint64_t effectObligationTransitions_{0U};
    std::uint64_t effectObligationDebtTransitions_{0U};
    std::uint64_t effectObligationResolutionTransitions_{0U};
    std::uint64_t effectObligationOmitted_{0U};
    bool archiveFailurePending_{false};
    std::map<std::string, Finding> findings_;
    std::map<std::string, ObservationContext> findingContexts_;
    std::map<std::string, IncidentCase> incidents_;
    Baseline baseline_;
    Metrics metrics_;
    std::map<int, ProcessInfo> processes_;
    MemoryMapSnapshot memoryMaps_;
    MemoryMapPolicyCounts memoryMapPolicyCounts_;
    ExecutableIdentitySnapshot executableIdentity_;
    std::map<std::string, std::string> executableIdentitySignatures_;
    TemporalConsistencyGraphSnapshot temporalGraph_;
    std::map<std::string, std::string> temporalGraphSignatures_;
    std::map<std::string, ExecutableObjectSeamState> temporalGraphStates_;
    std::uint64_t temporalGraphTransitions_{0U};
    std::uint64_t temporalGraphPositiveTransitions_{0U};
    ExecutableMemoryProvenanceSnapshot executableMemoryProvenance_;
    std::map<std::string, std::string> executableMemoryProvenanceSignatures_;
    std::map<std::string, ExecutableMemoryProvenanceState> executableMemoryProvenanceStates_;
    std::uint64_t executableMemoryProvenanceTransitions_{0U};
    std::uint64_t executableMemoryProvenancePositiveTransitions_{0U};
    ExecutionProvenanceEpochSnapshot executionProvenanceEpoch_;
    std::map<std::string, ExecutionProvenanceEpochRecord> executionProvenanceEpochHistory_;
    std::uint64_t nextExecutionProvenanceEpochId_{1U};
    std::uint64_t executionProvenanceEpochTransitions_{0U};
    std::uint64_t executionProvenanceEpochCoverageTransitions_{0U};
    std::uint64_t executionProvenanceEpochIndeterminateTransitions_{0U};
    SensorPrincipalSnapshot sensorPrincipal_;
    std::uint64_t sensorPrincipalTransitions_{0U};
    std::uint64_t sensorPrincipalChangeTransitions_{0U};
    std::string sensorBackendSignature_;
    std::set<std::string> directSensorHandleKeys_;
    PersistenceTransitionCoherenceSnapshot persistenceCoherence_;
    PersistenceSurfaceCoverageLedger persistenceSurfaceCoverage_;
    ResourceMeterInventory resourceMeters_;
    std::map<std::string, std::string> resourceMeterCoverageSignatures_;
    std::map<std::string, std::string> resourceMeterAttributionSignatures_;
    bool resourceMeterStateInitialized_{false};
    bool resourceMeterAttributionStateInitialized_{false};
    std::uint64_t resourceMeterCoverageTransitions_{0U};
    std::uint64_t resourceMeterAttributionTransitions_{0U};
    std::uint64_t resourceMeterDeltaWindows_{0U};
    std::uint64_t resourceMeterResetOrWrapTransitions_{0U};
    std::int64_t lastResourceMeterSampledUnixMs_{0};
    std::string resourceMeterFreshnessState_;
    std::map<std::string, std::string> persistenceCoherenceSignatures_;
    std::map<std::string, PersistenceCoherenceState> persistenceCoherenceStates_;
    std::uint64_t persistenceCoherenceTransitions_{0U};
    std::uint64_t persistenceCoherencePositiveTransitions_{0U};
    bool memoryMapStateAnnounced_{false};
    std::set<std::string> expectedJitMemoryProcesses_;
    SocketSnapshot sockets_;
    StableSocketObjectSnapshot stableSocketObjects_;
    std::map<std::string, std::set<std::uint64_t>> stableSocketTupleCookies_;
    std::map<std::uint64_t, std::string> stableSocketCookieTuples_;
    bool stableSocketObjectStateInitialized_{false};
    std::uint64_t stableSocketObjectTransitions_{0U};
    std::uint64_t stableSocketTupleRebindings_{0U};
    std::uint64_t stableSocketObjectTupleChanges_{0U};
    std::map<int, ProcessInfo> socketOwnershipProcessView_;
    ProcessSocketOwnershipSnapshot socketOwnership_;
    std::map<std::string, std::string> socketOwnershipSignatures_;
    std::map<std::string, std::string> socketOwnershipOwnerSets_;
    std::map<std::string, SocketOwnershipState> socketOwnershipStates_;
    std::uint64_t socketOwnershipTransitions_{0U};
    std::uint64_t socketOwnershipPositiveTransitions_{0U};
    std::set<std::string> modules_;
    std::set<std::string> mounts_;
    std::map<std::string, std::string> criticalHashes_;
    std::map<std::string, std::string> sysctls_;
    PersistenceSnapshot persistence_;
    std::map<std::string, std::string> persistenceBaseline_;
    std::map<std::string, PersistenceChangeAssessment> contentEquivalentPersistence_;
    std::map<std::string, std::string> packageBaseline_;
    bool persistenceBaselineInitialized_{false};
    bool signedPersistencePolicy_{false};
    ProcessReconciler processReconciler_;
    ProcessReconciliationResult lastProcessReconciliation_;
    std::string collectorSessionId_;
    std::int64_t collectorStartedUnixMs_{0};
    std::uint64_t collectorUptimeMs_{0};
    std::uint64_t collectorServerRequests_{0};
    std::uint64_t collectorServerResponseFailures_{0};
    std::uint64_t collectorRestartCount_{0};
    std::uint64_t collectorReconnectCount_{0};
    std::uint64_t observationsTrimmed_{0};
    std::uint64_t priorityObservationsTrimmed_{0};
    Clock::time_point lastProcessEventLossIncrease_{};
    InotifyWatcher watcher_;
    InotifyWatchHealth lastWatcherHealth_;
    std::uint64_t evidenceSegmentsWritten_{0};

    unsigned long long prevCpuTotal_{0};
    unsigned long long prevCpuIdle_{0};
    unsigned long long prevRx_{0};
    unsigned long long prevTx_{0};
};

} // namespace rescue
