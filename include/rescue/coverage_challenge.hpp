#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace rescue {

enum class CoverageChallengeTemplate {
    ProcessLoopbackUdp,
    TmpfsFileLifecycle
};

const char* coverageChallengeTemplateName(CoverageChallengeTemplate value);

struct CoverageChallengeSettings {
    bool automaticEnabled{false};
    int intervalSeconds{300};
    int jitterSeconds{60};
    int lifetimeMilliseconds{3500};
    int deadlineMilliseconds{8000};
    std::size_t maximumPerWatch{24U};
};

struct CoverageChallengeStart {
    bool started{false};
    std::string error;
    std::string challengeId;
    std::string templateName;
    int childPid{-1};
    std::uint64_t childStartTimeTicks{0U};
    std::string remoteEndpoint;
    std::string filesystemOriginalPath;
    std::string filesystemFinalPath;
    bool processExpected{false};
    bool networkExpected{false};
    bool filesystemExpected{false};
    int lifetimeMilliseconds{0};
    int deadlineMilliseconds{0};
    bool manual{false};
};

struct CoverageChallengeCompletion {
    std::string challengeId;
    std::string templateName;
    std::string status;
    std::string reason;
    int childPid{-1};
    std::uint64_t childStartTimeTicks{0U};
    std::string remoteEndpoint;
    std::string filesystemOriginalPath;
    std::string filesystemFinalPath;
    std::uint64_t issuedSequence{0U};
    bool manual{false};
    bool aborted{false};
    bool deadlineReached{false};
    bool processGenerated{false};
    bool networkGenerated{false};
    bool filesystemGenerated{false};
    bool processObserved{false};
    bool networkObserved{false};
    bool filesystemObserved{false};
    bool filesystemCreateObserved{false};
    bool filesystemWriteObserved{false};
    bool filesystemRenameObserved{false};
    bool filesystemRemoveObserved{false};
    std::uint64_t processLatencyMilliseconds{0U};
    std::uint64_t networkLatencyMilliseconds{0U};
    std::uint64_t filesystemLatencyMilliseconds{0U};
    std::string cleanupResult;
    int childExitCode{-1};
    int childExitSignal{0};
};

class CoverageChallengeRunner {
public:
    explicit CoverageChallengeRunner(CoverageChallengeSettings settings = {});
    ~CoverageChallengeRunner();

    CoverageChallengeRunner(const CoverageChallengeRunner&) = delete;
    CoverageChallengeRunner& operator=(const CoverageChallengeRunner&) = delete;

    void arm(Clock::time_point now);
    bool automaticDue(Clock::time_point now) const;
    bool active() const;
    std::size_t startedCount() const;
    std::size_t maximumPerWatch() const;
    CoverageChallengeTemplate nextAutomaticTemplate() const;

    CoverageChallengeStart start(Clock::time_point now, bool manual,
                                 CoverageChallengeTemplate challengeTemplate =
                                     CoverageChallengeTemplate::ProcessLoopbackUdp);
    void markIssued(std::uint64_t sequence, std::uint64_t monotonicNanoseconds);
    void decorateAndObserve(Observation& observation);
    std::optional<CoverageChallengeCompletion> poll(Clock::time_point now);
    std::optional<CoverageChallengeCompletion> abort(Clock::time_point now,
                                                     const std::string& reason);

private:
    struct ActiveChallenge {
        CoverageChallengeTemplate challengeTemplate{CoverageChallengeTemplate::ProcessLoopbackUdp};
        std::string id;
        int childPid{-1};
        std::uint64_t childStartTimeTicks{0U};
        std::string remoteEndpoint;
        std::uint16_t remotePort{0U};
        std::string filesystemOriginalPath;
        std::string filesystemFinalPath;
        Clock::time_point startedAt{};
        Clock::time_point deadline{};
        std::uint64_t issuedSequence{0U};
        std::uint64_t issuedMonotonicNanoseconds{0U};
        bool manual{false};
        bool processObserved{false};
        bool networkObserved{false};
        bool filesystemObserved{false};
        bool filesystemCreateObserved{false};
        bool filesystemWriteObserved{false};
        bool filesystemRenameObserved{false};
        bool filesystemRemoveObserved{false};
        std::uint64_t processLatencyMilliseconds{0U};
        std::uint64_t networkLatencyMilliseconds{0U};
        std::uint64_t filesystemLatencyMilliseconds{0U};
        bool childReaped{false};
        int childStatus{0};
        int statusPipe{-1};
        bool generatorStatusKnown{false};
        bool networkGenerated{false};
        bool filesystemGenerated{false};
        std::string generatorError;
        std::string cleanupResult{"clean"};
    };

    CoverageChallengeStart startProcessLoopbackUdp(Clock::time_point now, bool manual,
                                                    const std::string& id);
    CoverageChallengeStart startTmpfsFileLifecycle(Clock::time_point now, bool manual,
                                                   const std::string& id);
    void scheduleNext(Clock::time_point now);
    std::optional<CoverageChallengeCompletion> finish(Clock::time_point now,
                                                      bool deadlineReached,
                                                      bool aborted,
                                                      const std::string& reason);
    void readGeneratorStatus();
    void reapChildNonBlocking();
    void terminateChild();
    void cleanupFilesystemPaths();

    CoverageChallengeSettings settings_;
    std::optional<ActiveChallenge> active_;
    Clock::time_point nextDue_{};
    bool armed_{false};
    std::size_t startedCount_{0U};
    bool nextAutomaticFilesystem_{false};
};

} // namespace rescue
