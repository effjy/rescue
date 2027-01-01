#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <map>
#include <string>
#include <vector>

namespace rescue {

struct InotifyRoot {
    std::string path;
    bool recursive{true};
};

struct InotifyWatchFailure {
    std::string path;
    int errorNumber{0};
    std::string errorMessage;
    std::uint64_t occurrences{0};
    std::time_t lastSeen{};
};

struct InotifyWatchHealth {
    bool available{false};
    std::size_t activeWatches{0};
    std::size_t maximumWatches{0};
    std::uint64_t queueOverflows{0};
    std::uint64_t rebuilds{0};
    std::uint64_t addFailures{0};
    std::uint64_t ignoredWatches{0};
    bool truncated{false};
};

std::vector<InotifyRoot> defaultPersistenceWatchRoots();

class InotifyWatcher {
public:
    struct Change {
        std::string path;
        std::uint32_t mask{0};
    };

    explicit InotifyWatcher(std::vector<InotifyRoot> roots = defaultPersistenceWatchRoots(),
                            std::size_t maximumWatches = 8192U);
    ~InotifyWatcher();

    InotifyWatcher(const InotifyWatcher&) = delete;
    InotifyWatcher& operator=(const InotifyWatcher&) = delete;

    bool available() const;
    std::size_t watchCount() const;
    InotifyWatchHealth health() const;
    std::vector<InotifyWatchFailure> failureDetails() const;
    bool rebuild();
    bool rebuildRequested() const { return rebuildRequested_; }
    std::vector<Change> poll();

private:
    struct WatchInfo {
        std::string path;
        bool recursive{false};
    };

    bool addDirectory(const std::string& path, bool recursive);
    void addRecursive(const std::string& path, bool recursive);
    void removeWatch(int descriptor);
    void clearWatches();

    int fd_{-1};
    std::vector<InotifyRoot> roots_;
    std::size_t maximumWatches_{8192U};
    std::map<int, WatchInfo> watches_;
    std::uint64_t queueOverflows_{0};
    std::uint64_t rebuilds_{0};
    std::uint64_t addFailures_{0};
    std::uint64_t ignoredWatches_{0};
    std::map<std::string, InotifyWatchFailure> failures_;
    bool truncated_{false};
    bool rebuildRequested_{false};
};

} // namespace rescue
