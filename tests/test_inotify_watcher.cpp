#include "rescue/inotify_watcher.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;
namespace {
int failures = 0;
void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

bool waitForPath(rescue::InotifyWatcher& watcher, const std::string& fragment) {
    for (int attempt = 0; attempt < 40; ++attempt) {
        for (const auto& change : watcher.poll()) {
            if (change.path.find(fragment) != std::string::npos) return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return false;
}
}

int main() {
    const fs::path root = fs::temp_directory_path() /
        ("rescue-inotify-test-" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code error;
    fs::remove_all(root, error);
    fs::create_directories(root / "existing");

    rescue::InotifyWatcher watcher({{root.string(), true}}, 64U);
    expect(watcher.available(), "inotify backend is available");
    expect(watcher.watchCount() >= 2U, "recursive startup watches existing descendants");

    fs::create_directories(root / "new" / "nested");
    expect(waitForPath(watcher, "new"), "new directory creation is observed");
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    expect(watcher.watchCount() >= 3U, "new recursive directory gains a watch");

    std::ofstream(root / "new" / "nested" / "policy.conf") << "fixture\n";
    expect(waitForPath(watcher, "policy.conf"), "file change inside new subtree is observed");

    const auto before = watcher.health();
    expect(watcher.rebuild(), "explicit recursive rebuild succeeds");
    const auto after = watcher.health();
    expect(after.rebuilds == before.rebuilds + 1U, "rebuild health counter increments");
    expect(!watcher.rebuildRequested(), "successful rebuild clears rebuild request");

    rescue::InotifyWatcher bounded({{root.string(), true}}, 1U);
    const auto boundedHealth = bounded.health();
    expect(boundedHealth.activeWatches == 1U, "watch limit is enforced");
    expect(boundedHealth.truncated, "watch-limit exhaustion is explicit");

    const fs::path symlinkTarget = root / "symlink-target";
    const fs::path symlinkRoot = root / "symlink-root";
    fs::create_directories(symlinkTarget);
    fs::create_directory_symlink(symlinkTarget, symlinkRoot, error);
    expect(!error, "directory symlink fixture is created");
    if (!error) {
        rescue::InotifyWatcher failureWatcher({{symlinkRoot.string(), true}}, 64U);
        const auto failureHealth = failureWatcher.health();
        const auto failureDetails = failureWatcher.failureDetails();
        expect(failureHealth.addFailures >= 1U,
               "failed watch additions increment the health counter");
        expect(!failureDetails.empty(),
               "failed watch additions retain bounded diagnostics");
        if (!failureDetails.empty()) {
            expect(failureDetails.front().path == symlinkRoot.string(),
                   "watch failure diagnostic records the failed path");
            expect(failureDetails.front().errorNumber != 0 &&
                       !failureDetails.front().errorMessage.empty(),
                   "watch failure diagnostic records errno and message");
            expect(failureDetails.front().occurrences == 1U,
                   "watch failure diagnostic records occurrence count");
            expect(failureDetails.front().lastSeen != 0,
                   "watch failure diagnostic records last-seen time");
        }
    }

    fs::remove_all(root, error);
    if (error) std::cerr << "cleanup warning: " << error.message() << '\n';
    if (failures != 0) {
        std::cerr << failures << " inotify test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "Recursive inotify watcher tests passed.\n";
    return EXIT_SUCCESS;
}
