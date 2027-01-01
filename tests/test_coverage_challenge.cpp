#include "rescue/coverage_challenge.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <sys/inotify.h>
#include <unistd.h>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

rescue::Observation processObservation(const rescue::CoverageChallengeStart& start,
                                       std::uint64_t monotonicNanoseconds) {
    rescue::Observation observation;
    observation.source = "process";
    observation.pid = start.childPid;
    observation.monotonicNanoseconds = monotonicNanoseconds;
    observation.attributes["start_time_ticks"] =
        std::to_string(start.childStartTimeTicks);
    return observation;
}

rescue::Observation networkObservation(const rescue::CoverageChallengeStart& start,
                                       std::uint64_t monotonicNanoseconds) {
    rescue::Observation observation;
    observation.source = "network";
    observation.pid = start.childPid;
    observation.monotonicNanoseconds = monotonicNanoseconds;
    observation.attributes["start_time_ticks"] =
        std::to_string(start.childStartTimeTicks);
    observation.attributes["remote_endpoint"] = start.remoteEndpoint;
    return observation;
}


bool processHoldsLinkTarget(int pid, const std::filesystem::path& target) {
    std::error_code error;
    const std::filesystem::path directory =
        std::filesystem::path("/proc") / std::to_string(pid) / "fd";
    for (std::filesystem::directory_iterator iterator(
             directory, std::filesystem::directory_options::skip_permission_denied, error), end;
         iterator != end && !error; iterator.increment(error)) {
        std::error_code linkError;
        const auto link = std::filesystem::read_symlink(iterator->path(), linkError);
        if (!linkError && link == target) return true;
    }
    return false;
}

} // namespace

int main() {
    rescue::CoverageChallengeSettings settings;
    settings.automaticEnabled = false;
    settings.lifetimeMilliseconds = 250;
    settings.deadlineMilliseconds = 1500;
    settings.maximumPerWatch = 3U;

    int inheritedPipe[2]{-1, -1};
    expect(::pipe(inheritedPipe) == 0, "parent creates descriptor-isolation fixture pipe");
    std::error_code pipeLinkError;
    const auto inheritedTarget = std::filesystem::read_symlink(
        std::filesystem::path("/proc/self/fd") / std::to_string(inheritedPipe[0]),
        pipeLinkError);
    expect(!pipeLinkError, "descriptor-isolation fixture obtains inherited pipe identity");

    rescue::CoverageChallengeRunner runner(settings);
    const auto now = rescue::Clock::now();
    runner.arm(now);
    expect(!runner.automaticDue(now + std::chrono::hours(1)),
           "disabled automatic challenge never becomes due");

    const auto started = runner.start(now, true);
    expect(started.started, "manual Active Coverage Challenge starts");
    expect(!started.challengeId.empty(), "challenge has a non-empty random identifier");
    expect(started.childPid > 0 && started.childStartTimeTicks > 0U,
           "challenge establishes exact child PID/start-time identity");
    expect(started.remoteEndpoint.rfind("127.0.0.1:", 0U) == 0U,
           "challenge uses a loopback-only remote endpoint");
    expect(runner.active(), "runner reports active challenge");
    bool inheritedStillOpen = true;
    for (int attempt = 0; attempt < 20 && inheritedStillOpen; ++attempt) {
        inheritedStillOpen = processHoldsLinkTarget(started.childPid, inheritedTarget);
        if (inheritedStillOpen) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    expect(!inheritedStillOpen,
           "challenge child closes unrelated inherited Rescue descriptors");
    if (inheritedPipe[0] >= 0) (void)::close(inheritedPipe[0]);
    if (inheritedPipe[1] >= 0) (void)::close(inheritedPipe[1]);

    constexpr std::uint64_t issuedMonotonic = 1000000000U;
    runner.markIssued(10U, issuedMonotonic);

    auto wrongProcess = processObservation(started, issuedMonotonic + 10000000U);
    wrongProcess.attributes["start_time_ticks"] =
        std::to_string(started.childStartTimeTicks + 1U);
    runner.decorateAndObserve(wrongProcess);
    expect(wrongProcess.attributes.find("coverage_challenge_telemetry") ==
               wrongProcess.attributes.end(),
           "PID-only process match with wrong start time is not tagged as challenge telemetry");

    auto process = processObservation(started, issuedMonotonic + 100000000U);
    runner.decorateAndObserve(process);
    expect(process.attributes["coverage_challenge_telemetry"] == "true",
           "exact process identity is tagged as challenge telemetry");
    expect(process.attributes["coverage_challenge_id"] == started.challengeId,
           "process telemetry carries the challenge identifier");

    auto wrongNetwork = networkObservation(started, issuedMonotonic + 150000000U);
    wrongNetwork.attributes["remote_endpoint"] = "127.0.0.1:1";
    runner.decorateAndObserve(wrongNetwork);
    expect(wrongNetwork.attributes.find("coverage_challenge_telemetry") ==
               wrongNetwork.attributes.end(),
           "wrong network endpoint is not tagged as challenge telemetry");

    auto network = networkObservation(started, issuedMonotonic + 200000000U);
    runner.decorateAndObserve(network);
    expect(network.attributes["coverage_challenge_telemetry"] == "true",
           "exact identity plus endpoint is tagged as challenge telemetry");

    std::optional<rescue::CoverageChallengeCompletion> completion;
    for (int attempt = 0; attempt < 100 && !completion; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        completion = runner.poll(rescue::Clock::now());
    }
    expect(completion.has_value(), "challenge completes after generated child exits");
    if (completion) {
        expect(completion->issuedSequence == 10U,
               "challenge completion retains issuance sequence");
        expect(completion->processGenerated && completion->processObserved,
               "challenge records generated/observed process path");
        expect(completion->networkGenerated && completion->networkObserved,
               "challenge records generated/observed loopback network path");
        expect(completion->status == "success",
               "fully observed generated challenge succeeds");
        expect(completion->cleanupResult == "clean",
               "naturally exited challenge has clean cleanup status");
    }
    expect(!runner.active(), "completed challenge leaves no active child state");

    const auto second = runner.start(rescue::Clock::now(), true);
    expect(second.started, "second challenge starts within the per-watch bound");
    runner.markIssued(20U, 2000000000U);
    const auto aborted = runner.abort(rescue::Clock::now(), "unit-test shutdown");
    expect(aborted.has_value() && aborted->status == "aborted",
           "explicit abort produces an aborted terminal result");
    expect(aborted && aborted->processGenerated,
           "aborted challenge still records that its process path was generated");
    expect(!runner.active(), "aborted challenge is fully cleaned up");

    const auto filesystemStart = runner.start(
        rescue::Clock::now(), true, rescue::CoverageChallengeTemplate::TmpfsFileLifecycle);
    expect(filesystemStart.started, "tmpfs file-lifecycle challenge starts within shared bound");
    expect(filesystemStart.templateName == "tmpfs-file-lifecycle-v1" &&
               filesystemStart.filesystemExpected && !filesystemStart.processExpected &&
               !filesystemStart.networkExpected,
           "tmpfs challenge declares only filesystem observation expectations");
    expect(filesystemStart.filesystemOriginalPath.rfind("/dev/shm/.rescue-coverage-", 0U) == 0U &&
               filesystemStart.filesystemFinalPath.rfind("/dev/shm/.rescue-coverage-", 0U) == 0U,
           "tmpfs challenge paths are detector-owned names under /dev/shm");
    expect(!std::filesystem::exists(filesystemStart.filesystemOriginalPath) &&
               !std::filesystem::exists(filesystemStart.filesystemFinalPath),
           "tmpfs challenge generator cleans both lifecycle paths immediately");

    constexpr std::uint64_t filesystemIssuedNs = 3000000000U;
    runner.markIssued(30U, filesystemIssuedNs);
    const auto filesystemEvent = [&](const std::string& path, std::uint32_t mask,
                                     std::uint64_t observedNs) {
        rescue::Observation value;
        value.source = "filesystem";
        value.monotonicNanoseconds = observedNs;
        value.attributes["path"] = path;
        value.attributes["inotify_mask"] = std::to_string(mask);
        return value;
    };
    auto created = filesystemEvent(filesystemStart.filesystemOriginalPath, IN_CREATE,
                                   filesystemIssuedNs + 10000000U);
    runner.decorateAndObserve(created);
    auto written = filesystemEvent(filesystemStart.filesystemOriginalPath, IN_CLOSE_WRITE,
                                   filesystemIssuedNs + 20000000U);
    runner.decorateAndObserve(written);
    auto renamed = filesystemEvent(filesystemStart.filesystemFinalPath, IN_MOVED_TO,
                                   filesystemIssuedNs + 30000000U);
    runner.decorateAndObserve(renamed);
    auto removed = filesystemEvent(filesystemStart.filesystemFinalPath, IN_DELETE,
                                   filesystemIssuedNs + 40000000U);
    runner.decorateAndObserve(removed);
    expect(created.attributes["coverage_challenge_telemetry"] == "true" &&
               removed.attributes["coverage_challenge_telemetry"] == "true",
           "exact tmpfs lifecycle observations are tagged as synthetic challenge telemetry");
    const auto filesystemCompletion = runner.poll(rescue::Clock::now());
    expect(filesystemCompletion.has_value() && filesystemCompletion->status == "success",
           "complete generated tmpfs lifecycle challenge succeeds");
    if (filesystemCompletion) {
        expect(filesystemCompletion->filesystemGenerated &&
                   filesystemCompletion->filesystemObserved,
               "tmpfs completion records generated and completely observed filesystem path");
        expect(filesystemCompletion->filesystemCreateObserved &&
                   filesystemCompletion->filesystemWriteObserved &&
                   filesystemCompletion->filesystemRenameObserved &&
                   filesystemCompletion->filesystemRemoveObserved,
               "tmpfs completion requires create/write/rename/remove observation stages");
        expect(filesystemCompletion->filesystemLatencyMilliseconds == 40U,
               "tmpfs latency measures issuance through the final expected lifecycle observation");
        expect(!filesystemCompletion->processGenerated && !filesystemCompletion->networkGenerated,
               "tmpfs calibration does not invent process/network generation claims");
    }

    const auto bounded = runner.start(rescue::Clock::now(), true);
    expect(!bounded.started && bounded.error.find("bound") != std::string::npos,
           "per-watch challenge bound is enforced");

    rescue::CoverageChallengeSettings automaticSettings;
    automaticSettings.automaticEnabled = true;
    automaticSettings.intervalSeconds = 1;
    automaticSettings.jitterSeconds = 0;
    automaticSettings.lifetimeMilliseconds = 100;
    automaticSettings.deadlineMilliseconds = 700;
    automaticSettings.maximumPerWatch = 2U;
    rescue::CoverageChallengeRunner automaticRunner(automaticSettings);
    const auto automaticNow = rescue::Clock::now();
    automaticRunner.arm(automaticNow);
    expect(automaticRunner.automaticDue(automaticNow + std::chrono::seconds(2)),
           "enabled automatic challenge becomes due after its interval");
    expect(automaticRunner.nextAutomaticTemplate() ==
               rescue::CoverageChallengeTemplate::ProcessLoopbackUdp,
           "automatic challenge sequence begins with process/network calibration");
    const auto automaticProcess = automaticRunner.start(
        automaticNow + std::chrono::seconds(2), false,
        automaticRunner.nextAutomaticTemplate());
    expect(automaticProcess.started, "first automatic process/network template starts");
    (void)automaticRunner.abort(rescue::Clock::now(), "unit automatic sequence");
    expect(automaticRunner.nextAutomaticTemplate() ==
               rescue::CoverageChallengeTemplate::TmpfsFileLifecycle,
           "automatic challenge sequence alternates to filesystem calibration");
    const auto automaticFilesystem = automaticRunner.start(
        rescue::Clock::now(), false, automaticRunner.nextAutomaticTemplate());
    expect(automaticFilesystem.started && automaticFilesystem.filesystemExpected,
           "second automatic template starts the tmpfs filesystem challenge");
    (void)automaticRunner.abort(rescue::Clock::now(), "unit automatic sequence");
    expect(automaticRunner.nextAutomaticTemplate() ==
               rescue::CoverageChallengeTemplate::ProcessLoopbackUdp,
           "automatic template rotation returns to process/network after filesystem");

    if (failures != 0) return EXIT_FAILURE;
    std::cout << "Active Coverage Challenge runner tests passed.\n";
    return EXIT_SUCCESS;
}
