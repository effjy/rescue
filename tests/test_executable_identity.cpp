#include "rescue/executable_identity.hpp"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::string mapDevice(const struct stat& status) {
    char buffer[64];
    const int written = std::snprintf(buffer, sizeof(buffer), "%llx:%llx",
        static_cast<unsigned long long>(::major(status.st_dev)),
        static_cast<unsigned long long>(::minor(status.st_dev)));
    if (written <= 0 || static_cast<std::size_t>(written) >= sizeof(buffer)) {
        throw std::runtime_error("could not format device");
    }
    return buffer;
}

struct TempDir {
    fs::path path;
    TempDir() {
        std::string pattern = "/tmp/rescue-exec-id-XXXXXX";
        char* buffer = pattern.data();
        char* created = ::mkdtemp(buffer);
        if (!created) throw std::runtime_error("mkdtemp failed");
        path = created;
    }
    ~TempDir() {
        std::error_code error;
        fs::remove_all(path, error);
    }
};

void writeFile(const fs::path& path, const std::string& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) throw std::runtime_error("could not create fixture file");
    output << bytes;
    output.close();
    if (!output) throw std::runtime_error("could not finish fixture file");
}

struct stat statFile(const fs::path& path) {
    struct stat status {};
    if (::stat(path.c_str(), &status) != 0) {
        throw std::runtime_error("could not stat fixture file");
    }
    return status;
}

rescue::ProcessInfo processFor(const fs::path& path, int pid = 4242,
                               std::uint64_t ticks = 777U) {
    rescue::ProcessInfo process;
    process.pid = pid;
    process.startTimeTicks = ticks;
    process.name = "fixture";
    process.exe = path.string();
    return process;
}

rescue::ExecutableMapping mappingFor(const fs::path& path,
                                     const rescue::ProcessInfo& process,
                                     const struct stat& status,
                                     std::uint64_t offset = 0x1000U) {
    rescue::ExecutableMapping mapping;
    mapping.pid = process.pid;
    mapping.processStartTimeTicks = process.startTimeTicks;
    mapping.startAddress = 0x400000U + offset;
    mapping.endAddress = mapping.startAddress + 4096U;
    mapping.fileOffset = offset;
    mapping.inode = static_cast<std::uint64_t>(status.st_ino);
    mapping.readable = true;
    mapping.executable = true;
    mapping.privateMapping = true;
    mapping.device = mapDevice(status);
    mapping.path = path.string();
    mapping.kind = rescue::ExecutableMappingKind::File;
    return mapping;
}

rescue::ExecutableIdentityWitness onlyWitness(
    const rescue::ExecutableIdentitySnapshot& snapshot) {
    expect(snapshot.witnesses.size() == 1U, "expected one exact-identity witness");
    return snapshot.witnesses.begin()->second;
}

void testCoherent() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "first");
    const auto status = statFile(image);
    const auto process = processFor(image);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.records.push_back(mappingFor(image, process, status));
    std::map<int, rescue::ProcessInfo> processes{{process.pid, process}};

    const auto snapshot = rescue::scanExecutableIdentityContinuity(processes, maps);
    const auto witness = onlyWitness(snapshot);
    expect(witness.state == rescue::ExecutableIdentityState::Coherent,
           "matching mapped/current object must be coherent");
    expect(snapshot.coherent == 1U && snapshot.indeterminate == 0U,
           "coherent counters must be exact");
}

void testPathReplaced() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "old");
    const auto oldStatus = statFile(image);
    const auto process = processFor(image);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.records.push_back(mappingFor(image, process, oldStatus));

    const fs::path replacement = temp.path / "replacement";
    writeFile(replacement, "replacement-object-with-new-inode");
    const auto replacementStatus = statFile(replacement);
    expect(static_cast<std::uint64_t>(oldStatus.st_ino) !=
               static_cast<std::uint64_t>(replacementStatus.st_ino),
           "replacement fixture should begin as a distinct inode");
    fs::rename(replacement, image);
    const auto newStatus = statFile(image);
    expect(static_cast<std::uint64_t>(oldStatus.st_ino) !=
               static_cast<std::uint64_t>(newStatus.st_ino),
           "replacement fixture should have a new inode");

    const auto snapshot = rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps);
    const auto witness = onlyWitness(snapshot);
    expect(witness.state == rescue::ExecutableIdentityState::PathReplaced,
           "mapped old object versus current replacement must be path-replaced");
    expect(witness.mappingObjectObserved && witness.currentPathObserved,
           "both object witnesses should be retained");
}

void testPathMissing() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "old");
    const auto oldStatus = statFile(image);
    const auto process = processFor(image);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.records.push_back(mappingFor(image, process, oldStatus));
    fs::remove(image);

    const auto witness = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(witness.state == rescue::ExecutableIdentityState::PathMissing,
           "mapped executable with absent current path must be path-missing");
    expect(witness.currentPathMissing, "missing current path must be explicit");
}

void testMappingConflict() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    const fs::path other = temp.path / "other";
    writeFile(image, "one");
    writeFile(other, "two");
    const auto imageStatus = statFile(image);
    const auto otherStatus = statFile(other);
    const auto process = processFor(image);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.records.push_back(mappingFor(image, process, imageStatus, 0x1000U));
    auto conflicting = mappingFor(image, process, otherStatus, 0x2000U);
    maps.records.push_back(conflicting);

    const auto witness = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(witness.state == rescue::ExecutableIdentityState::MappingConflict,
           "multiple object identities for one executable path must conflict");
}

void testIndeterminateAndBounds() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "one");
    auto first = processFor(image, 100, 1000U);
    auto second = processFor(image, 101, 1001U);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.truncated = true;

    const auto one = rescue::scanExecutableIdentityContinuity({{first.pid, first}}, maps);
    const auto witness = onlyWitness(one);
    expect(witness.state == rescue::ExecutableIdentityState::Indeterminate,
           "missing mapping under truncated coverage must be indeterminate");

    const auto bounded = rescue::scanExecutableIdentityContinuity(
        {{first.pid, first}, {second.pid, second}}, maps, 1U);
    expect(bounded.processesEvaluated == 1U && bounded.truncated == 1U,
           "process evaluation bound must be explicit");
}


void testTruncatedAgreementFailsClosedButReplacementRemainsPositive() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "old");
    const auto oldStatus = statFile(image);
    const auto process = processFor(image);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.truncated = true;
    maps.records.push_back(mappingFor(image, process, oldStatus));

    const auto agreeing = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(agreeing.state == rescue::ExecutableIdentityState::Indeterminate,
           "apparent agreement under truncated map coverage must fail closed");
    expect(agreeing.mappingObjectObserved && agreeing.currentPathObserved,
           "fail-closed agreement should retain both observed object identities");

    const fs::path replacement = temp.path / "replacement";
    writeFile(replacement, "new-object");
    fs::rename(replacement, image);
    const auto drift = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(drift.state == rescue::ExecutableIdentityState::PathReplaced,
           "positive path replacement evidence must survive globally truncated map coverage");
}

void testDuplicateSegmentsSameObjectRemainCoherent() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "one");
    const auto status = statFile(image);
    const auto process = processFor(image);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    maps.records.push_back(mappingFor(image, process, status, 0x1000U));
    maps.records.push_back(mappingFor(image, process, status, 0x3000U));

    const auto witness = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(witness.state == rescue::ExecutableIdentityState::Coherent,
           "multiple executable segments of the same file object must not conflict");
}

void testDeletedSuffixUsesCurrentPathWitness() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    const fs::path replacement = temp.path / "replacement";
    writeFile(image, "old");
    writeFile(replacement, "new");
    const auto oldStatus = statFile(image);
    const auto processBase = processFor(image);
    auto process = processBase;
    process.exe += " (deleted)";
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    auto mapping = mappingFor(image, process, oldStatus);
    mapping.path += " (deleted)";
    mapping.deleted = true;
    mapping.kind = rescue::ExecutableMappingKind::Deleted;
    maps.records.push_back(mapping);
    fs::remove(image);
    fs::rename(replacement, image);

    const auto witness = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(witness.state == rescue::ExecutableIdentityState::PathReplaced,
           "deleted suffix must be stripped only for the current-path witness lookup");
}

void testExactIdentityRequired() {
    TempDir temp;
    const fs::path image = temp.path / "image";
    writeFile(image, "one");
    const auto status = statFile(image);
    const auto process = processFor(image, 222, 333U);
    rescue::MemoryMapSnapshot maps;
    maps.available = true;
    auto wrong = mappingFor(image, process, status);
    wrong.processStartTimeTicks = 334U;
    maps.records.push_back(wrong);

    const auto witness = onlyWitness(rescue::scanExecutableIdentityContinuity(
        {{process.pid, process}}, maps));
    expect(witness.state == rescue::ExecutableIdentityState::Indeterminate,
           "PID-only mapping must never satisfy exact executable identity continuity");
}

void testDelimiterSafeSignature() {
    rescue::ExecutableIdentityWitness first;
    first.state = rescue::ExecutableIdentityState::Coherent;
    first.executablePath = "/tmp/a|b";
    first.mappingPath = "/tmp/c";
    first.currentPathMissing = true;
    rescue::ExecutableIdentityWitness second = first;
    second.executablePath = "/tmp/a";
    second.mappingPath = "b|/tmp/c";
    expect(rescue::executableIdentitySignature(first) !=
               rescue::executableIdentitySignature(second),
           "legal delimiter characters in paths must not collide in executable-identity signatures");
}

} // namespace

int main() {
    try {
        testCoherent();
        testPathReplaced();
        testPathMissing();
        testMappingConflict();
        testIndeterminateAndBounds();
        testTruncatedAgreementFailsClosedButReplacementRemainsPositive();
        testDuplicateSegmentsSameObjectRemainCoherent();
        testDeletedSuffixUsesCurrentPathWitness();
        testExactIdentityRequired();
        testDelimiterSafeSignature();
        std::cout << "Executable identity continuity tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Executable identity continuity test failed: " << error.what() << '\n';
        return 1;
    }
}
