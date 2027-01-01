#include "rescue/executable_identity.hpp"
#include "rescue/memory_maps.hpp"
#include "rescue/persistence_coherence.hpp"
#include "rescue/types.hpp"

#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

struct TempTree {
    fs::path root;
    TempTree() {
        std::string pattern = "/tmp/rescue-persistence-live-XXXXXX";
        char* directory = ::mkdtemp(pattern.data());
        if (directory == nullptr) throw std::runtime_error("mkdtemp failed");
        root = directory;
    }
    ~TempTree() {
        std::error_code error;
        fs::remove_all(root, error);
    }
};

std::uint64_t startTimeTicks(pid_t pid) {
    std::ifstream input("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    std::getline(input, line);
    if (line.empty()) throw std::runtime_error("could not read fixture /proc stat");
    const std::size_t close = line.rfind(')');
    if (close == std::string::npos || close + 2U >= line.size()) {
        throw std::runtime_error("fixture /proc stat malformed");
    }
    // Field 3 starts after ") "; starttime is field 22, so token index 19
    // within the post-comm tail.
    std::string tail = line.substr(close + 2U);
    std::size_t tokenIndex = 0U;
    std::size_t position = 0U;
    while (position < tail.size()) {
        while (position < tail.size() && tail[position] == ' ') ++position;
        const std::size_t begin = position;
        while (position < tail.size() && tail[position] != ' ') ++position;
        if (begin == position) break;
        if (tokenIndex == 19U) {
            return static_cast<std::uint64_t>(std::stoull(tail.substr(begin, position - begin)));
        }
        ++tokenIndex;
    }
    throw std::runtime_error("fixture start-time field unavailable");
}

std::string procExe(pid_t pid) {
    std::array<char, 8192> buffer{};
    const std::string path = "/proc/" + std::to_string(pid) + "/exe";
    const ssize_t count = ::readlink(path.c_str(), buffer.data(), buffer.size() - 1U);
    if (count <= 0) throw std::runtime_error("could not read fixture /proc exe");
    return std::string(buffer.data(), static_cast<std::size_t>(count));
}

void copyExecutable(const fs::path& source, const fs::path& destination) {
    std::error_code error;
    fs::copy_file(source, destination, fs::copy_options::overwrite_existing, error);
    if (error) throw std::runtime_error("copy_file failed: " + error.message());
    fs::permissions(destination,
                    fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec |
                    fs::perms::group_read | fs::perms::group_exec |
                    fs::perms::others_read | fs::perms::others_exec,
                    fs::perm_options::replace, error);
    if (error) throw std::runtime_error("chmod fixture failed: " + error.message());
}

ino_t inodeOf(const fs::path& path) {
    struct stat metadata {};
    if (::stat(path.c_str(), &metadata) != 0) throw std::runtime_error("stat fixture failed");
    return metadata.st_ino;
}

rescue::PersistenceTransitionCoherenceSnapshot evaluate(
    const fs::path& unitRoot, const rescue::ProcessInfo& process) {
    const std::map<int, rescue::ProcessInfo> processes{{process.pid, process}};
    const rescue::MemoryMapSnapshot maps = rescue::scanExecutableMemoryMaps(processes);
    const rescue::ExecutableIdentitySnapshot identity =
        rescue::scanExecutableIdentityContinuity(processes, maps);
    const auto declarations = rescue::scanSystemdServiceDeclarations({unitRoot.string()});
    return rescue::buildPersistenceTransitionCoherence(declarations, processes, identity);
}

const rescue::PersistenceCoherenceRelation& onlyRuntimeRelation(
    const rescue::PersistenceTransitionCoherenceSnapshot& snapshot) {
    for (const auto& entry : snapshot.relations) {
        if (entry.second.pid > 0) return entry.second;
    }
    throw std::runtime_error("live fixture did not retain a runtime relation");
}

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

int fixtureMode() {
    std::cout << ::getpid() << std::endl;
    std::this_thread::sleep_for(std::chrono::seconds(30));
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--fixture") return fixtureMode();

    pid_t child = -1;
    try {
        TempTree tree;
        const fs::path binDir = tree.root / "bin";
        const fs::path unitRoot = tree.root / "systemd";
        fs::create_directories(binDir);
        fs::create_directories(unitRoot);

        const fs::path self = fs::canonical("/proc/self/exe");
        const fs::path target = binDir / "fixture-service";
        const fs::path originalLink = binDir / "fixture-service-original";
        const fs::path replacement = binDir / "fixture-service-replacement";
        copyExecutable(self, target);
        if (::link(target.c_str(), originalLink.c_str()) != 0) {
            throw std::runtime_error("hard-linking original fixture object failed");
        }
        copyExecutable(self, replacement);
        const ino_t originalInode = inodeOf(target);
        const ino_t replacementInode = inodeOf(replacement);
        expect(originalInode != replacementInode,
               "replacement fixture did not receive a distinct inode");

        const fs::path unit = unitRoot / "rescue-persistence-fixture.service";
        {
            std::ofstream output(unit);
            output << "[Unit]\nDescription=RESCUE persistence coherence live fixture\n"
                   << "[Service]\nExecStart=" << target.string() << " --fixture\n";
        }

        child = ::fork();
        if (child < 0) throw std::runtime_error("fork failed");
        if (child == 0) {
            ::execl(target.c_str(), target.c_str(), "--fixture", nullptr);
            _exit(127);
        }

        for (int attempt = 0; attempt < 100; ++attempt) {
            std::error_code error;
            if (fs::exists("/proc/" + std::to_string(child) + "/maps", error)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));

        rescue::ProcessInfo process;
        process.pid = static_cast<int>(child);
        process.startTimeTicks = startTimeTicks(child);
        process.name = "fixture-service";
        process.exe = procExe(child);
        // Synthetic service-cgroup context: this fixture exercises the coherence
        // invariant without altering the host's real systemd hierarchy. It is not
        // evidence that systemd launched the child or wrote the unit file.
        process.cgroup = "/system.slice/rescue-persistence-fixture.service";

        const auto coherent = evaluate(unitRoot, process);
        const auto& coherentRelation = onlyRuntimeRelation(coherent);
        expect(coherent.coherent == 1U && coherent.positiveSeams == 0U,
               "initial live persistence relation was not coherent");
        expect(!coherentRelation.writerIdentityTrusted,
               "live relation must never invent writer identity");
        expect(coherentRelation.interpretation == "coherence_evidence_not_causal_attribution",
               "live relation changed causal interpretation");

        fs::rename(replacement, target);
        expect(inodeOf(target) == replacementInode,
               "replacement object was not installed atomically");
        const auto diverged = evaluate(unitRoot, process);
        const auto& divergedRelation = onlyRuntimeRelation(diverged);
        expect(diverged.targetObjectDivergence == 1U && diverged.positiveSeams == 1U,
               "live atomic target replacement did not create target-object-divergence");
        expect(rescue::classifyPersistenceCoherenceTransition(
                   coherentRelation.state, divergedRelation.state, true) ==
                   rescue::PersistenceCoherenceTransition::EnteredSeam,
               "live coherent-to-divergent cycle did not classify entered-seam");

        fs::rename(originalLink, target);
        expect(inodeOf(target) == originalInode,
               "original object was not restored atomically");
        const auto resolved = evaluate(unitRoot, process);
        const auto& resolvedRelation = onlyRuntimeRelation(resolved);
        expect(resolved.coherent == 1U && resolved.positiveSeams == 0U,
               "restored live persistence relation did not return to coherent");
        expect(rescue::classifyPersistenceCoherenceTransition(
                   divergedRelation.state, resolvedRelation.state, true) ==
                   rescue::PersistenceCoherenceTransition::ResolvedSeam,
               "live divergent-to-coherent cycle did not classify resolved-seam");

        (void)::kill(child, SIGTERM);
        int status = 0;
        (void)::waitpid(child, &status, 0);
        child = -1;
        std::cout << "Persistence Transition Coherence live enter/resolve test passed.\n";
        return 0;
    } catch (const std::exception& error) {
        if (child > 0) {
            (void)::kill(child, SIGTERM);
            int status = 0;
            (void)::waitpid(child, &status, 0);
        }
        std::cerr << "Persistence Transition Coherence live test failed: "
                  << error.what() << '\n';
        return 1;
    }
}
