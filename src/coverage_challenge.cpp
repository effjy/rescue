#include "rescue/coverage_challenge.hpp"

#include "rescue/collectors.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iomanip>
#include <limits>
#include <linux/magic.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <sstream>
#include <sys/inotify.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

namespace rescue {
namespace {

constexpr const char* kProcessNetworkTemplate = "process-loopback-udp-v1";
constexpr const char* kFilesystemTemplate = "tmpfs-file-lifecycle-v1";
constexpr const char* kTmpfsRoot = "/dev/shm";

std::string randomIdentifier() {
    unsigned char bytes[16]{};
    if (RAND_bytes(bytes, static_cast<int>(sizeof(bytes))) != 1) {
        std::ostringstream fallback;
        fallback << std::hex << static_cast<unsigned long long>(::getpid()) << '-'
                 << static_cast<unsigned long long>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(
                            Clock::now().time_since_epoch()).count());
        return fallback.str();
    }
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (const unsigned char byte : bytes) {
        output << std::setw(2) << static_cast<unsigned int>(byte);
    }
    return output.str();
}

unsigned int randomWord() {
    unsigned int value = 0U;
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&value),
                   static_cast<int>(sizeof(value))) != 1) {
        value = static_cast<unsigned int>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now().time_since_epoch()).count());
    }
    return value;
}

std::uint16_t challengePort() {
    constexpr unsigned int first = 40000U;
    constexpr unsigned int span = 20000U;
    return static_cast<std::uint16_t>(first + (randomWord() % span));
}

bool parseStartTicks(const Observation& observation, std::uint64_t& ticks) {
    const auto found = observation.attributes.find("start_time_ticks");
    if (found == observation.attributes.end() || found->second.empty()) return false;
    try {
        std::size_t consumed = 0U;
        const unsigned long long parsed = std::stoull(found->second, &consumed, 10);
        if (consumed != found->second.size()) return false;
        ticks = static_cast<std::uint64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

bool parseMask(const Observation& observation, std::uint32_t& mask) {
    const auto found = observation.attributes.find("inotify_mask");
    if (found == observation.attributes.end() || found->second.empty()) return false;
    try {
        std::size_t consumed = 0U;
        const unsigned long parsed = std::stoul(found->second, &consumed, 10);
        if (consumed != found->second.size() ||
            parsed > static_cast<unsigned long>(std::numeric_limits<std::uint32_t>::max())) {
            return false;
        }
        mask = static_cast<std::uint32_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

std::uint64_t latencyMilliseconds(std::uint64_t issuedNanoseconds,
                                  std::uint64_t observedNanoseconds) {
    if (issuedNanoseconds == 0U || observedNanoseconds <= issuedNanoseconds) return 0U;
    return (observedNanoseconds - issuedNanoseconds) / 1000000U;
}

bool writeAll(int fd, const void* source, std::size_t bytes) {
    const auto* data = static_cast<const unsigned char*>(source);
    std::size_t offset = 0U;
    while (offset < bytes) {
        const ssize_t written = ::write(fd, data + offset, bytes - offset);
        if (written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool writeStatusByte(int fd, unsigned char value) {
    return writeAll(fd, &value, sizeof(value));
}

void closeInheritedChallengeDescriptors(int keepFd) {
    DIR* directory = ::opendir("/proc/self/fd");
    if (directory) {
        const int directoryFd = ::dirfd(directory);
        while (dirent* entry = ::readdir(directory)) {
            if (entry->d_name[0] == '.') continue;
            char* end = nullptr;
            errno = 0;
            const long parsed = std::strtol(entry->d_name, &end, 10);
            if (errno != 0 || end == entry->d_name || *end != '\0' || parsed < 0) continue;
            const int fd = static_cast<int>(parsed);
            if (fd <= STDERR_FILENO || fd == keepFd || fd == directoryFd) continue;
            (void)::close(fd);
        }
        (void)::closedir(directory);
        return;
    }

    rlimit limit{};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) return;
    const rlim_t ceiling = limit.rlim_cur == RLIM_INFINITY
        ? static_cast<rlim_t>(65536U) : limit.rlim_cur;
    for (rlim_t candidate = static_cast<rlim_t>(STDERR_FILENO + 1);
         candidate < ceiling; ++candidate) {
        if (candidate == static_cast<rlim_t>(keepFd)) continue;
        if (candidate > static_cast<rlim_t>(std::numeric_limits<int>::max())) break;
        (void)::close(static_cast<int>(candidate));
    }
}

bool removeIfPresent(const std::string& path) {
    if (path.empty()) return true;
    if (::unlink(path.c_str()) == 0) return true;
    return errno == ENOENT;
}

bool tmpfsRootAvailable(std::string& error) {
    struct statfs filesystem{};
    if (::statfs(kTmpfsRoot, &filesystem) != 0) {
        error = std::string("could not inspect ") + kTmpfsRoot + ": " + std::strerror(errno);
        return false;
    }
    if (filesystem.f_type != static_cast<decltype(filesystem.f_type)>(TMPFS_MAGIC)) {
        error = std::string(kTmpfsRoot) + " is not a tmpfs filesystem";
        return false;
    }
    if (::access(kTmpfsRoot, W_OK | X_OK) != 0) {
        error = std::string(kTmpfsRoot) + " is not writable by the unprivileged monitor: " +
                std::strerror(errno);
        return false;
    }
    return true;
}

} // namespace

const char* coverageChallengeTemplateName(CoverageChallengeTemplate value) {
    switch (value) {
        case CoverageChallengeTemplate::ProcessLoopbackUdp: return kProcessNetworkTemplate;
        case CoverageChallengeTemplate::TmpfsFileLifecycle: return kFilesystemTemplate;
    }
    return "unknown";
}

CoverageChallengeRunner::CoverageChallengeRunner(CoverageChallengeSettings settings)
    : settings_(settings) {}

CoverageChallengeRunner::~CoverageChallengeRunner() {
    terminateChild();
    cleanupFilesystemPaths();
}

void CoverageChallengeRunner::arm(Clock::time_point now) {
    armed_ = true;
    scheduleNext(now);
}

bool CoverageChallengeRunner::automaticDue(Clock::time_point now) const {
    return settings_.automaticEnabled && armed_ && !active_ &&
           startedCount_ < settings_.maximumPerWatch && now >= nextDue_;
}

bool CoverageChallengeRunner::active() const {
    return active_.has_value();
}

std::size_t CoverageChallengeRunner::startedCount() const {
    return startedCount_;
}

std::size_t CoverageChallengeRunner::maximumPerWatch() const {
    return settings_.maximumPerWatch;
}

CoverageChallengeTemplate CoverageChallengeRunner::nextAutomaticTemplate() const {
    return nextAutomaticFilesystem_ ? CoverageChallengeTemplate::TmpfsFileLifecycle
                                    : CoverageChallengeTemplate::ProcessLoopbackUdp;
}

void CoverageChallengeRunner::scheduleNext(Clock::time_point now) {
    int jitter = 0;
    if (settings_.jitterSeconds > 0) {
        const unsigned int width = static_cast<unsigned int>(settings_.jitterSeconds * 2 + 1);
        jitter = static_cast<int>(randomWord() % width) - settings_.jitterSeconds;
    }
    const int delay = std::max(1, settings_.intervalSeconds + jitter);
    nextDue_ = now + std::chrono::seconds(delay);
}

CoverageChallengeStart CoverageChallengeRunner::start(
    Clock::time_point now, bool manual, CoverageChallengeTemplate challengeTemplate) {
    CoverageChallengeStart result;
    result.manual = manual;
    result.templateName = coverageChallengeTemplateName(challengeTemplate);
    result.lifetimeMilliseconds = settings_.lifetimeMilliseconds;
    result.deadlineMilliseconds = settings_.deadlineMilliseconds;
    if (active_) {
        result.error = "a coverage challenge is already active";
        return result;
    }
    if (startedCount_ >= settings_.maximumPerWatch) {
        result.error = "coverage challenge per-watch bound has been reached";
        return result;
    }

    const std::string id = randomIdentifier();
    if (challengeTemplate == CoverageChallengeTemplate::TmpfsFileLifecycle) {
        result = startTmpfsFileLifecycle(now, manual, id);
    } else {
        result = startProcessLoopbackUdp(now, manual, id);
    }
    if (!result.started) return result;

    ++startedCount_;
    if (!manual) nextAutomaticFilesystem_ = !nextAutomaticFilesystem_;
    return result;
}

CoverageChallengeStart CoverageChallengeRunner::startProcessLoopbackUdp(
    Clock::time_point now, bool manual, const std::string& id) {
    CoverageChallengeStart result;
    result.manual = manual;
    result.templateName = kProcessNetworkTemplate;
    result.processExpected = true;
    result.networkExpected = true;
    result.lifetimeMilliseconds = settings_.lifetimeMilliseconds;
    result.deadlineMilliseconds = settings_.deadlineMilliseconds;

    const std::uint16_t port = challengePort();
    int statusPipe[2]{-1, -1};
    if (::pipe(statusPipe) != 0) {
        result.error = std::string("could not create coverage challenge status pipe: ") +
                       std::strerror(errno);
        return result;
    }
    const int flags = ::fcntl(statusPipe[0], F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(statusPipe[0], F_SETFL, flags | O_NONBLOCK);

    const pid_t child = ::fork();
    if (child < 0) {
        const int saved = errno;
        (void)::close(statusPipe[0]);
        (void)::close(statusPipe[1]);
        result.error = std::string("could not fork coverage challenge child: ") +
                       std::strerror(saved);
        return result;
    }

    if (child == 0) {
        (void)::close(statusPipe[0]);
        constexpr int kStatusFd = STDERR_FILENO + 1;
        if (statusPipe[1] != kStatusFd) {
            if (::dup2(statusPipe[1], kStatusFd) < 0) _exit(112);
            (void)::close(statusPipe[1]);
        }
        closeInheritedChallengeDescriptors(kStatusFd);
        unsigned char generated = 0U;
        const int socketFd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (socketFd >= 0) {
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_port = htons(port);
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::connect(socketFd, reinterpret_cast<const sockaddr*>(&address),
                          sizeof(address)) == 0) {
                const char payload[] = "RESCUE-COVERAGE-CHALLENGE";
                if (::send(socketFd, payload, sizeof(payload) - 1U, 0) >= 0) generated = 1U;
            }
        }
        const bool statusDelivered = writeStatusByte(kStatusFd, generated);
        (void)::close(kStatusFd);
        if (!statusDelivered) {
            if (socketFd >= 0) (void)::close(socketFd);
            _exit(113);
        }

        const long seconds = settings_.lifetimeMilliseconds / 1000;
        const long nanoseconds =
            static_cast<long>(settings_.lifetimeMilliseconds % 1000) * 1000000L;
        timespec requested{seconds, nanoseconds};
        while (::nanosleep(&requested, &requested) != 0 && errno == EINTR) {}
        if (socketFd >= 0) (void)::close(socketFd);
        _exit(generated == 1U ? 0 : 111);
    }

    (void)::close(statusPipe[1]);

    ProcessInfo childProcess;
    for (int attempt = 0; attempt < 40; ++attempt) {
        childProcess = scanProcess(static_cast<int>(child));
        if (childProcess.pid == static_cast<int>(child) && childProcess.startTimeTicks > 0U) break;
        ::usleep(5000U);
    }
    if (childProcess.pid != static_cast<int>(child) || childProcess.startTimeTicks == 0U) {
        (void)::kill(child, SIGTERM);
        (void)::waitpid(child, nullptr, 0);
        (void)::close(statusPipe[0]);
        result.error = "coverage challenge child exact process identity could not be established";
        return result;
    }

    ActiveChallenge challenge;
    challenge.challengeTemplate = CoverageChallengeTemplate::ProcessLoopbackUdp;
    challenge.id = id;
    challenge.childPid = static_cast<int>(child);
    challenge.childStartTimeTicks = childProcess.startTimeTicks;
    challenge.remotePort = port;
    challenge.remoteEndpoint = "127.0.0.1:" + std::to_string(port);
    challenge.startedAt = now;
    challenge.deadline = now + std::chrono::milliseconds(settings_.deadlineMilliseconds);
    challenge.manual = manual;
    challenge.statusPipe = statusPipe[0];
    active_ = std::move(challenge);

    result.started = true;
    result.challengeId = id;
    result.childPid = static_cast<int>(child);
    result.childStartTimeTicks = childProcess.startTimeTicks;
    result.remoteEndpoint = active_->remoteEndpoint;
    return result;
}

CoverageChallengeStart CoverageChallengeRunner::startTmpfsFileLifecycle(
    Clock::time_point now, bool manual, const std::string& id) {
    CoverageChallengeStart result;
    result.manual = manual;
    result.templateName = kFilesystemTemplate;
    result.filesystemExpected = true;
    result.deadlineMilliseconds = settings_.deadlineMilliseconds;

    ActiveChallenge challenge;
    challenge.challengeTemplate = CoverageChallengeTemplate::TmpfsFileLifecycle;
    challenge.id = id;
    challenge.startedAt = now;
    challenge.deadline = now + std::chrono::milliseconds(settings_.deadlineMilliseconds);
    challenge.manual = manual;
    challenge.generatorStatusKnown = true;
    challenge.filesystemOriginalPath = std::string(kTmpfsRoot) + "/.rescue-coverage-" + id + ".tmp";
    challenge.filesystemFinalPath = std::string(kTmpfsRoot) + "/.rescue-coverage-" + id + ".renamed";

    result.filesystemOriginalPath = challenge.filesystemOriginalPath;
    result.filesystemFinalPath = challenge.filesystemFinalPath;

    std::string rootError;
    bool generated = tmpfsRootAvailable(rootError);
    std::string generationError = rootError;
    int fd = -1;
    if (generated) {
        fd = ::open(challenge.filesystemOriginalPath.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            generated = false;
            generationError = std::string("tmpfs challenge create failed: ") + std::strerror(errno);
        }
    }
    if (generated) {
        static constexpr char payload[] = "RESCUE-TMPFS-COVERAGE-CHALLENGE-V1\n";
        if (!writeAll(fd, payload, sizeof(payload) - 1U)) {
            generated = false;
            generationError = std::string("tmpfs challenge write failed: ") + std::strerror(errno);
        }
    }
    if (fd >= 0) {
        if (::close(fd) != 0 && generated) {
            generated = false;
            generationError = std::string("tmpfs challenge close failed: ") + std::strerror(errno);
        }
        fd = -1;
    }
    if (generated && ::rename(challenge.filesystemOriginalPath.c_str(),
                              challenge.filesystemFinalPath.c_str()) != 0) {
        generated = false;
        generationError = std::string("tmpfs challenge rename failed: ") + std::strerror(errno);
    }
    if (generated && ::unlink(challenge.filesystemFinalPath.c_str()) != 0) {
        generated = false;
        generationError = std::string("tmpfs challenge unlink failed: ") + std::strerror(errno);
    }

    const bool originalClean = removeIfPresent(challenge.filesystemOriginalPath);
    const bool finalClean = removeIfPresent(challenge.filesystemFinalPath);
    challenge.cleanupResult = originalClean && finalClean ? "clean" : "cleanup-failed";
    challenge.filesystemGenerated = generated;
    challenge.generatorError = generationError;
    active_ = std::move(challenge);

    result.started = true;
    result.challengeId = id;
    return result;
}

void CoverageChallengeRunner::markIssued(std::uint64_t sequence,
                                         std::uint64_t monotonicNanoseconds) {
    if (!active_) return;
    active_->issuedSequence = sequence;
    active_->issuedMonotonicNanoseconds = monotonicNanoseconds;
}

void CoverageChallengeRunner::decorateAndObserve(Observation& observation) {
    if (!active_) return;

    bool belongs = false;
    if (active_->challengeTemplate == CoverageChallengeTemplate::ProcessLoopbackUdp) {
        if (!observation.pid || *observation.pid != active_->childPid) return;
        bool exactIdentity = false;
        std::uint64_t ticks = 0U;
        if (parseStartTicks(observation, ticks) && ticks == active_->childStartTimeTicks) {
            exactIdentity = true;
        }

        if (observation.source == "process") {
            belongs = exactIdentity;
            if (belongs && !active_->processObserved) {
                active_->processObserved = true;
                active_->processLatencyMilliseconds = latencyMilliseconds(
                    active_->issuedMonotonicNanoseconds, observation.monotonicNanoseconds);
            }
        } else if (observation.source == "network") {
            const auto remote = observation.attributes.find("remote_endpoint");
            if (remote != observation.attributes.end() && remote->second == active_->remoteEndpoint &&
                exactIdentity) {
                belongs = true;
                if (!active_->networkObserved) {
                    active_->networkObserved = true;
                    active_->networkLatencyMilliseconds = latencyMilliseconds(
                        active_->issuedMonotonicNanoseconds, observation.monotonicNanoseconds);
                }
            }
        }
        if (belongs) {
            observation.attributes.emplace("coverage_challenge_expected_identity",
                                           std::to_string(active_->childPid) + ":" +
                                               std::to_string(active_->childStartTimeTicks));
        }
    } else if (active_->challengeTemplate == CoverageChallengeTemplate::TmpfsFileLifecycle &&
               observation.source == "filesystem") {
        const auto path = observation.attributes.find("path");
        if (path == observation.attributes.end()) return;
        const bool original = path->second == active_->filesystemOriginalPath;
        const bool final = path->second == active_->filesystemFinalPath;
        if (!original && !final) return;

        std::uint32_t mask = 0U;
        if (!parseMask(observation, mask)) return;
        belongs = true;
        if (original && (mask & IN_CREATE) != 0U) active_->filesystemCreateObserved = true;
        if (original && (mask & IN_CLOSE_WRITE) != 0U) active_->filesystemWriteObserved = true;
        if (final && (mask & IN_MOVED_TO) != 0U) active_->filesystemRenameObserved = true;
        if (final && (mask & IN_DELETE) != 0U) active_->filesystemRemoveObserved = true;

        if (!active_->filesystemObserved && active_->filesystemCreateObserved &&
            active_->filesystemWriteObserved && active_->filesystemRenameObserved &&
            active_->filesystemRemoveObserved) {
            active_->filesystemObserved = true;
            active_->filesystemLatencyMilliseconds = latencyMilliseconds(
                active_->issuedMonotonicNanoseconds, observation.monotonicNanoseconds);
        }
        observation.attributes.emplace("coverage_challenge_expected_path",
                                       original ? active_->filesystemOriginalPath
                                                : active_->filesystemFinalPath);
    }

    if (!belongs) return;
    observation.attributes.emplace("coverage_challenge_id", active_->id);
    observation.attributes.emplace("coverage_challenge_template",
                                   coverageChallengeTemplateName(active_->challengeTemplate));
    observation.attributes.emplace("coverage_challenge_telemetry", "true");
}

void CoverageChallengeRunner::readGeneratorStatus() {
    if (!active_ || active_->challengeTemplate != CoverageChallengeTemplate::ProcessLoopbackUdp ||
        active_->generatorStatusKnown || active_->statusPipe < 0) return;
    unsigned char value = 0U;
    const ssize_t bytes = ::read(active_->statusPipe, &value, sizeof(value));
    if (bytes == static_cast<ssize_t>(sizeof(value))) {
        active_->generatorStatusKnown = true;
        active_->networkGenerated = value == 1U;
        (void)::close(active_->statusPipe);
        active_->statusPipe = -1;
    } else if (bytes == 0) {
        active_->generatorStatusKnown = true;
        active_->networkGenerated = false;
        (void)::close(active_->statusPipe);
        active_->statusPipe = -1;
    }
}

void CoverageChallengeRunner::reapChildNonBlocking() {
    if (!active_ || active_->challengeTemplate != CoverageChallengeTemplate::ProcessLoopbackUdp ||
        active_->childReaped) return;
    int status = 0;
    const pid_t result = ::waitpid(active_->childPid, &status, WNOHANG);
    if (result == active_->childPid) {
        active_->childReaped = true;
        active_->childStatus = status;
    }
}

void CoverageChallengeRunner::terminateChild() {
    if (!active_ || active_->challengeTemplate != CoverageChallengeTemplate::ProcessLoopbackUdp) return;
    readGeneratorStatus();
    reapChildNonBlocking();
    if (!active_->childReaped && active_->childPid > 0) {
        (void)::kill(active_->childPid, SIGTERM);
        for (int attempt = 0; attempt < 20; ++attempt) {
            reapChildNonBlocking();
            if (active_->childReaped) break;
            ::usleep(5000U);
        }
        if (!active_->childReaped) {
            (void)::kill(active_->childPid, SIGKILL);
            int status = 0;
            if (::waitpid(active_->childPid, &status, 0) == active_->childPid) {
                active_->childReaped = true;
                active_->childStatus = status;
            }
        }
    }
    if (active_->statusPipe >= 0) {
        (void)::close(active_->statusPipe);
        active_->statusPipe = -1;
    }
}

void CoverageChallengeRunner::cleanupFilesystemPaths() {
    if (!active_ || active_->challengeTemplate != CoverageChallengeTemplate::TmpfsFileLifecycle) return;
    const bool originalClean = removeIfPresent(active_->filesystemOriginalPath);
    const bool finalClean = removeIfPresent(active_->filesystemFinalPath);
    if (!originalClean || !finalClean) active_->cleanupResult = "cleanup-failed";
}

std::optional<CoverageChallengeCompletion> CoverageChallengeRunner::finish(
    Clock::time_point now, bool deadlineReached, bool aborted, const std::string& reason) {
    if (!active_) return std::nullopt;
    readGeneratorStatus();
    reapChildNonBlocking();

    if (active_->challengeTemplate == CoverageChallengeTemplate::ProcessLoopbackUdp) {
        if (!active_->childReaped) {
            active_->cleanupResult = deadlineReached ? "terminated_at_deadline" : "terminated_on_abort";
            terminateChild();
        }
        if (!active_->generatorStatusKnown) readGeneratorStatus();
    } else {
        cleanupFilesystemPaths();
    }

    CoverageChallengeCompletion result;
    result.challengeId = active_->id;
    result.templateName = coverageChallengeTemplateName(active_->challengeTemplate);
    result.childPid = active_->childPid;
    result.childStartTimeTicks = active_->childStartTimeTicks;
    result.remoteEndpoint = active_->remoteEndpoint;
    result.filesystemOriginalPath = active_->filesystemOriginalPath;
    result.filesystemFinalPath = active_->filesystemFinalPath;
    result.issuedSequence = active_->issuedSequence;
    result.manual = active_->manual;
    result.aborted = aborted;
    result.deadlineReached = deadlineReached;
    result.processGenerated = active_->challengeTemplate == CoverageChallengeTemplate::ProcessLoopbackUdp;
    result.networkGenerated = active_->challengeTemplate == CoverageChallengeTemplate::ProcessLoopbackUdp &&
                              active_->generatorStatusKnown && active_->networkGenerated;
    result.filesystemGenerated = active_->challengeTemplate == CoverageChallengeTemplate::TmpfsFileLifecycle &&
                                 active_->filesystemGenerated;
    result.processObserved = active_->processObserved;
    result.networkObserved = active_->networkObserved;
    result.filesystemObserved = active_->filesystemObserved;
    result.filesystemCreateObserved = active_->filesystemCreateObserved;
    result.filesystemWriteObserved = active_->filesystemWriteObserved;
    result.filesystemRenameObserved = active_->filesystemRenameObserved;
    result.filesystemRemoveObserved = active_->filesystemRemoveObserved;
    result.processLatencyMilliseconds = active_->processLatencyMilliseconds;
    result.networkLatencyMilliseconds = active_->networkLatencyMilliseconds;
    result.filesystemLatencyMilliseconds = active_->filesystemLatencyMilliseconds;
    result.cleanupResult = active_->cleanupResult;
    result.reason = reason;

    if (active_->childReaped) {
        if (WIFEXITED(active_->childStatus)) result.childExitCode = WEXITSTATUS(active_->childStatus);
        if (WIFSIGNALED(active_->childStatus)) result.childExitSignal = WTERMSIG(active_->childStatus);
    }

    const bool processTemplate = active_->challengeTemplate == CoverageChallengeTemplate::ProcessLoopbackUdp;
    const bool generatorOk = processTemplate ? result.networkGenerated : result.filesystemGenerated;
    const bool allObserved = processTemplate
        ? (result.processObserved && result.networkObserved)
        : result.filesystemObserved;
    const bool anyObserved = processTemplate
        ? (result.processObserved || result.networkObserved)
        : (result.filesystemCreateObserved || result.filesystemWriteObserved ||
           result.filesystemRenameObserved || result.filesystemRemoveObserved);

    if (aborted) {
        result.status = "aborted";
    } else if (!generatorOk) {
        result.status = "generator-error";
        if (!active_->generatorError.empty()) result.reason = active_->generatorError;
        else if (result.reason.empty()) {
            result.reason = processTemplate ? "loopback UDP generation failed"
                                            : "tmpfs file lifecycle generation failed";
        }
    } else if (allObserved) {
        result.status = result.cleanupResult == "clean" ? "success" : "success-with-cleanup-issue";
    } else if (anyObserved) {
        result.status = "partial";
    } else {
        result.status = "missed";
    }

    active_.reset();
    scheduleNext(now);
    return result;
}

std::optional<CoverageChallengeCompletion> CoverageChallengeRunner::poll(Clock::time_point now) {
    if (!active_) return std::nullopt;
    readGeneratorStatus();
    reapChildNonBlocking();

    if (active_->challengeTemplate == CoverageChallengeTemplate::TmpfsFileLifecycle) {
        if (active_->issuedSequence > 0U && !active_->filesystemGenerated) {
            return finish(now, false, false, active_->generatorError);
        }
        if (active_->filesystemObserved) {
            return finish(now, false, false, "all expected tmpfs lifecycle telemetry observed");
        }
    } else if (active_->processObserved && active_->networkObserved && active_->childReaped) {
        return finish(now, false, false, "all expected telemetry observed");
    }

    if (now >= active_->deadline) {
        return finish(now, true, false, "challenge deadline reached");
    }
    return std::nullopt;
}

std::optional<CoverageChallengeCompletion> CoverageChallengeRunner::abort(
    Clock::time_point now, const std::string& reason) {
    if (!active_) return std::nullopt;
    return finish(now, false, true, reason);
}

} // namespace rescue
