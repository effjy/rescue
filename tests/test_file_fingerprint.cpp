#include "rescue/util.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;

int failures = 0;

void require(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

struct TempDirectory {
    std::string path;

    TempDirectory() {
        char pattern[] = "/tmp/rescue-fingerprint-XXXXXX";
        char* created = ::mkdtemp(pattern);
        if (created) path = created;
    }

    ~TempDirectory() {
        if (!path.empty()) {
            std::error_code error;
            fs::remove_all(path, error);
        }
    }
};

std::string join(const std::string& directory, const std::string& leaf) {
    return directory + "/" + leaf;
}

void writeFile(const std::string& path, const std::string& contents) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    output.close();
    require(static_cast<bool>(output), "test fixture file is written");
}

void testStableRegularFile() {
    TempDirectory directory;
    require(!directory.path.empty(), "temporary directory created");
    if (directory.path.empty()) return;

    const std::string path = join(directory.path, "regular");
    writeFile(path, "descriptor-bound fingerprint\n");
    require(::chmod(path.c_str(), 0640) == 0, "fixture mode set");

    const std::string expectedDigest = rescue::sha256File(path);
    const std::string fingerprint = rescue::fileFingerprint(path);
    require(expectedDigest.size() == 64U, "fixture SHA-256 is available");
    require(fingerprint.find("mode=640") != std::string::npos,
            "regular fingerprint preserves stable mode metadata");
    require(fingerprint.find(";sha256=" + expectedDigest) != std::string::npos,
            "regular fingerprint hashes the stable file content");
    require(!rescue::fileFingerprintUnstable(fingerprint),
            "stable regular file is not marked unstable");
}

void testSymlinkIsNotFollowed() {
    TempDirectory directory;
    require(!directory.path.empty(), "temporary directory created for symlink test");
    if (directory.path.empty()) return;

    const std::string target = join(directory.path, "target");
    const std::string link = join(directory.path, "link");
    writeFile(target, "secret target content\n");
    require(::symlink("target", link.c_str()) == 0, "fixture symlink created");

    const std::string fingerprint = rescue::fileFingerprint(link);
    require(fingerprint.find(";target=target") != std::string::npos,
            "symlink fingerprint records the link target");
    require(fingerprint.find(";sha256=") == std::string::npos,
            "symlink fingerprint never follows and hashes the target");
}


void testSymlinkReplacementNeverMixesMetadataAndTarget() {
    TempDirectory directory;
    require(!directory.path.empty(), "temporary directory created for symlink race test");
    if (directory.path.empty()) return;

    const std::string link = join(directory.path, "link-race");
    const std::string shortTarget = "a";
    const std::string longTarget(173U, 'b');
    require(::symlink(shortTarget.c_str(), link.c_str()) == 0,
            "initial symlink race fixture created");

    std::atomic<bool> stop{false};
    int replacementError = 0;  // Read by the test only after join().
    std::thread mutator([&]() {
        bool longNext = true;
        while (!stop.load(std::memory_order_relaxed)) {
            if (::unlink(link.c_str()) != 0) {
                replacementError = errno;
                break;
            }
            const std::string& target = longNext ? longTarget : shortTarget;
            if (::symlink(target.c_str(), link.c_str()) != 0) {
                replacementError = errno;
                break;
            }
            longNext = !longNext;
            std::this_thread::yield();
        }
    });

    std::size_t stable = 0U;
    std::size_t unstable = 0U;
    for (std::size_t index = 0U; index < 10000U; ++index) {
        const std::string fingerprint = rescue::fileFingerprint(link);
        if (fingerprint == "missing") continue;
        if (rescue::fileFingerprintUnstable(fingerprint)) {
            ++unstable;
            continue;
        }
        const auto targetPosition = fingerprint.find(";target=");
        const auto sizePosition = fingerprint.find(";size=");
        require(targetPosition != std::string::npos && sizePosition != std::string::npos,
                "stable symlink fingerprint contains size and target");
        if (targetPosition == std::string::npos || sizePosition == std::string::npos) continue;
        const auto sizeEnd = fingerprint.find(';', sizePosition + 6U);
        require(sizeEnd != std::string::npos, "symlink fingerprint size field is bounded");
        if (sizeEnd == std::string::npos) continue;
        const std::string sizeText = fingerprint.substr(sizePosition + 6U,
                                                        sizeEnd - (sizePosition + 6U));
        const std::string target = fingerprint.substr(targetPosition + 8U);
        const std::string expectedSize = std::to_string(target.size());
        require(sizeText == expectedSize,
                "stable symlink fingerprint never mixes metadata from one link with another target");
        require(target == shortTarget || target == longTarget,
                "stable symlink fingerprint target comes from a complete fixture object");
        ++stable;
    }
    stop.store(true, std::memory_order_relaxed);
    mutator.join();

    require(replacementError == 0, std::string("symlink replacement failed: ") +
            std::strerror(replacementError));
    require(stable > 0U, "symlink race test observed at least one stable descriptor-bound fingerprint");
    require(unstable > 0U, "symlink replacement races are surfaced as unstable when detected");
    require(rescue::fileFingerprintUnstable("mode=777;uid=1;gid=1;size=1;mtime=1;target=unstable"),
            "symlink unstable marker participates in generic fingerprint instability handling");
}

void testMutationDuringReadBecomesIndeterminate() {
    TempDirectory directory;
    require(!directory.path.empty(), "temporary directory created for race test");
    if (directory.path.empty()) return;

    const std::string path = join(directory.path, "changing");
    const int descriptor = ::open(path.c_str(), O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
    require(descriptor >= 0, "race fixture opened");
    if (descriptor < 0) return;

    constexpr std::size_t chunkSize = 1024U * 1024U;
    constexpr int chunkCount = 32;
    std::string chunk(chunkSize, 'R');
    for (int index = 0; index < chunkCount; ++index) {
        const ssize_t written = ::write(descriptor, chunk.data(), chunk.size());
        require(written == static_cast<ssize_t>(chunk.size()), "race fixture chunk written");
        if (written != static_cast<ssize_t>(chunk.size())) {
            (void)::close(descriptor);
            return;
        }
    }
    require(::fsync(descriptor) == 0, "race fixture synchronized");

    std::atomic<bool> stop{false};
    std::thread mutator([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        mode_t mode = 0600;
        while (!stop.load(std::memory_order_relaxed)) {
            mode = mode == 0600 ? 0640 : 0600;
            (void)::fchmod(descriptor, mode);
            std::this_thread::yield();
        }
    });

    const std::string fingerprint = rescue::fileFingerprint(path);
    stop.store(true, std::memory_order_relaxed);
    mutator.join();
    (void)::close(descriptor);

    require(rescue::fileFingerprintUnstable(fingerprint),
            "metadata mutation during descriptor hashing is reported as unstable");
    require(fingerprint.find("sha256=unstable") != std::string::npos,
            "unstable descriptor read does not emit a content digest");
}

} // namespace

int main() {
    testStableRegularFile();
    testSymlinkIsNotFollowed();
    testSymlinkReplacementNeverMixesMetadataAndTarget();
    testMutationDuringReadBecomesIndeterminate();

    if (failures != 0) {
        std::cerr << failures << " file-fingerprint test(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "Descriptor-bound file/symlink fingerprint tests passed.\n";
    return EXIT_SUCCESS;
}
