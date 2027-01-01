#include "rescue/inotify_watcher.hpp"

#include <cerrno>
#include <filesystem>
#include <set>
#include <ctime>
#include <cstring>
#include <sys/inotify.h>
#include <unistd.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

constexpr std::uint32_t kWatchMask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO |
                                      IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF |
                                      IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW;

void addIfDirectory(std::vector<InotifyRoot>& roots, std::set<std::string>& seen,
                    const fs::path& path, bool recursive) {
    std::error_code error;
    if (!fs::is_directory(path, error) || error) return;
    const std::string normalized = path.lexically_normal().string();
    if (seen.insert(normalized).second) roots.push_back({normalized, recursive});
}

} // namespace

std::vector<InotifyRoot> defaultPersistenceWatchRoots() {
    std::vector<InotifyRoot> roots;
    std::set<std::string> seen;

    const std::vector<InotifyRoot> systemRoots = {
        {"/etc", false},
        {"/etc/systemd/system", true},
        {"/usr/lib/systemd/system", true},
        {"/lib/systemd/system", true},
        {"/etc/cron.d", true},
        {"/etc/cron.daily", true},
        {"/etc/cron.hourly", true},
        {"/etc/cron.weekly", true},
        {"/etc/cron.monthly", true},
        {"/var/spool/cron", true},
        {"/etc/ssh", true},
        {"/etc/pam.d", true},
        {"/etc/security", true},
        {"/etc/profile.d", true},
        {"/etc/apt/sources.list.d", true},
        {"/etc/apt/keyrings", true},
        {"/usr/share/keyrings", true},
        {"/var/lib/apt/lists", true},
        {"/var/lib/dpkg", false},
        {"/var/lib/dpkg/updates", true},
        {"/usr/local/bin", true},
        {"/usr/local/sbin", true},
        {"/tmp", false},
        {"/var/tmp", false},
        {"/dev/shm", false}
    };
    for (const auto& root : systemRoots) addIfDirectory(roots, seen, root.path, root.recursive);

    auto addHome = [&](const fs::path& home) {
        addIfDirectory(roots, seen, home, false);
        addIfDirectory(roots, seen, home / ".ssh", true);
        addIfDirectory(roots, seen, home / ".config/systemd/user", true);
        addIfDirectory(roots, seen, home / ".config/autostart", true);
        addIfDirectory(roots, seen, home / ".config/fish", true);
    };
    addHome("/root");

    std::error_code error;
    const fs::path homes("/home");
    if (fs::is_directory(homes, error) && !error) {
        for (fs::directory_iterator iterator(homes, fs::directory_options::skip_permission_denied,
                                             error), end;
             iterator != end && !error; iterator.increment(error)) {
            std::error_code typeError;
            if (iterator->is_directory(typeError) && !typeError) addHome(iterator->path());
        }
    }
    return roots;
}

InotifyWatcher::InotifyWatcher(std::vector<InotifyRoot> roots, std::size_t maximumWatches)
    : roots_(std::move(roots)), maximumWatches_(maximumWatches == 0U ? 1U : maximumWatches) {
    fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd_ >= 0) (void)rebuild();
}

InotifyWatcher::~InotifyWatcher() {
    if (fd_ >= 0) ::close(fd_);
}

bool InotifyWatcher::available() const { return fd_ >= 0; }
std::size_t InotifyWatcher::watchCount() const { return watches_.size(); }

InotifyWatchHealth InotifyWatcher::health() const {
    return {available(), watches_.size(), maximumWatches_, queueOverflows_, rebuilds_,
            addFailures_, ignoredWatches_, truncated_};
}

std::vector<InotifyWatchFailure> InotifyWatcher::failureDetails() const {
    std::vector<InotifyWatchFailure> result;
    result.reserve(failures_.size());
    for (const auto& [path, failure] : failures_) {
        (void)path;
        result.push_back(failure);
    }
    return result;
}

void InotifyWatcher::removeWatch(int descriptor) {
    const auto found = watches_.find(descriptor);
    if (found == watches_.end()) return;
    if (fd_ >= 0) (void)::inotify_rm_watch(fd_, descriptor);
    watches_.erase(found);
}

void InotifyWatcher::clearWatches() {
    if (fd_ >= 0) {
        for (const auto& [descriptor, info] : watches_) {
            (void)info;
            (void)::inotify_rm_watch(fd_, descriptor);
        }
    }
    watches_.clear();
}

bool InotifyWatcher::addDirectory(const std::string& path, bool recursive) {
    if (fd_ < 0) return false;
    if (watches_.size() >= maximumWatches_) {
        truncated_ = true;
        return false;
    }
    for (const auto& [descriptor, info] : watches_) {
        (void)descriptor;
        if (info.path == path) return true;
    }
    const int descriptor = ::inotify_add_watch(fd_, path.c_str(), kWatchMask);
    if (descriptor < 0) {
        const int failureError = errno;
        ++addFailures_;
        auto& failure = failures_[path];
        failure.path = path;
        failure.errorNumber = failureError;
        failure.errorMessage = std::strerror(failureError);
        ++failure.occurrences;
        failure.lastSeen = std::time(nullptr);
        if (failures_.size() > 32U) failures_.erase(failures_.begin());
        return false;
    }
    watches_[descriptor] = {path, recursive};
    return true;
}

void InotifyWatcher::addRecursive(const std::string& path, bool recursive) {
    std::error_code error;
    if (!fs::is_directory(path, error) || error) return;
    if (!addDirectory(path, recursive) || !recursive) return;

    fs::recursive_directory_iterator iterator(
        path, fs::directory_options::skip_permission_denied, error);
    const fs::recursive_directory_iterator end;
    while (iterator != end && !error) {
        std::error_code typeError;
        if (iterator->is_directory(typeError) && !typeError) {
            if (!addDirectory(iterator->path().string(), true) && truncated_) break;
        }
        iterator.increment(error);
    }
}

bool InotifyWatcher::rebuild() {
    if (fd_ < 0) return false;
    clearWatches();
    truncated_ = false;
    rebuildRequested_ = false;
    for (const auto& root : roots_) {
        addRecursive(root.path, root.recursive);
        if (truncated_) break;
    }
    ++rebuilds_;
    return !watches_.empty();
}

std::vector<InotifyWatcher::Change> InotifyWatcher::poll() {
    std::vector<Change> changes;
    if (fd_ < 0) return changes;

    alignas(inotify_event) char buffer[64U * 1024U];
    while (true) {
        const ssize_t count = ::read(fd_, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            rebuildRequested_ = true;
            break;
        }
        if (count == 0) break;

        ssize_t offset = 0;
        while (offset < count) {
            const auto* event = reinterpret_cast<const inotify_event*>(buffer + offset);
            if ((event->mask & IN_Q_OVERFLOW) != 0U) {
                ++queueOverflows_;
                rebuildRequested_ = true;
                changes.push_back({"<inotify-queue-overflow>", event->mask});
                offset += static_cast<ssize_t>(sizeof(inotify_event) + event->len);
                continue;
            }

            const auto watch = watches_.find(event->wd);
            if (watch != watches_.end()) {
                std::string path = watch->second.path;
                if (event->len > 0U && event->name[0] != '\0') {
                    path += "/" + std::string(event->name);
                }
                changes.push_back({path, event->mask});

                if ((event->mask & (IN_CREATE | IN_MOVED_TO)) != 0U &&
                    (event->mask & IN_ISDIR) != 0U && watch->second.recursive) {
                    addRecursive(path, true);
                }
                if ((event->mask & IN_IGNORED) != 0U) {
                    ++ignoredWatches_;
                    watches_.erase(watch);
                    rebuildRequested_ = true;
                } else if ((event->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) != 0U) {
                    removeWatch(event->wd);
                    rebuildRequested_ = true;
                }
            }
            offset += static_cast<ssize_t>(sizeof(inotify_event) + event->len);
        }
    }
    return changes;
}

} // namespace rescue
