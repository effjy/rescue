#include "rescue/memory_maps.hpp"
#include "rescue/collectors.hpp"
#include "rescue/util.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace {
int failures = 0;

void expect(bool condition, const std::string& message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

void testDefaultLimits() {
    const rescue::MemoryMapScanLimits limits;
    expect(limits.maximumProcesses == 4096U,
           "default process scan limit remains 4096");
    expect(limits.maximumRecords == 16384U,
           "default global executable-mapping limit is 16384");
    expect(limits.maximumRecordsPerProcess == 512U,
           "default per-process executable-mapping limit is 512");
    expect(limits.maximumLines == 250000U && limits.scanIntervalMs == 5000,
           "unrelated executable-memory limits remain unchanged");
}

void testParser() {
    rescue::ExecutableMapping mapping;
    std::string error;
    expect(rescue::parseProcMapsLine(
               "7f000000-7f001000 rwxp 00001000 08:01 42 /tmp/payload (deleted)",
               123, 456U, 4096U, mapping, error),
           "deleted writable executable mapping parses");
    expect(mapping.pid == 123 && mapping.processStartTimeTicks == 456U &&
               mapping.startAddress == 0x7f000000U && mapping.endAddress == 0x7f001000U &&
               mapping.fileOffset == 0x1000U && mapping.inode == 42U &&
               mapping.readable && mapping.writable && mapping.executable &&
               mapping.privateMapping && mapping.deleted &&
               mapping.kind == rescue::ExecutableMappingKind::Deleted &&
               mapping.path == "/tmp/payload (deleted)",
           "deleted mapping fields are exact");

    expect(rescue::parseProcMapsLine(
               "1000-2000 r-xp 00000000 00:00 0", 4, 9U, 4096U, mapping, error) &&
               mapping.kind == rescue::ExecutableMappingKind::Anonymous &&
               mapping.path.empty(),
           "anonymous executable mapping parses");

    expect(rescue::parseProcMapsLine(
               "2000-3000 r-xs 00000000 00:01 99 /memfd:jit-cache (deleted)",
               5, 10U, 4096U, mapping, error) &&
               mapping.kind == rescue::ExecutableMappingKind::Memfd &&
               mapping.deleted && !mapping.privateMapping,
           "memfd mapping keeps memfd classification and deletion state");

    expect(rescue::parseProcMapsLine(
               "3000-4000 r-xp 00000000 00:00 0 [vdso]", 6, 11U, 4096U,
               mapping, error) &&
               mapping.kind == rescue::ExecutableMappingKind::Special,
           "special executable mapping parses");

    expect(!rescue::parseProcMapsLine("bad", 1, 1U, 4096U, mapping, error),
           "malformed mapping is rejected");
    expect(!rescue::parseProcMapsLine(
               "3000-2000 r-xp 00000000 00:00 0 /tmp/x", 1, 1U, 4096U,
               mapping, error),
           "reversed address range is rejected");
    expect(!rescue::parseProcMapsLine(
               "3000-4000 r-xp 00000000 00:00 0 /too-long", 1, 1U, 4U,
               mapping, error),
           "path byte bound is enforced");
}


void testLiveScannerFixtures() {
    constexpr std::size_t pageBytes = 4096U;
    void* anonymous = ::mmap(nullptr, pageBytes, PROT_READ | PROT_WRITE | PROT_EXEC,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    expect(anonymous != MAP_FAILED,
           std::string("anonymous writable+executable fixture maps: ") +
               std::strerror(errno));

    const int memfd = static_cast<int>(::syscall(SYS_memfd_create, "rescue-map-test", 0U));
    expect(memfd >= 0, std::string("memfd fixture opens: ") + std::strerror(errno));
    void* memfdMapping = MAP_FAILED;
    if (memfd >= 0) {
        expect(::ftruncate(memfd, static_cast<off_t>(pageBytes)) == 0,
               std::string("memfd fixture sizes: ") + std::strerror(errno));
        memfdMapping = ::mmap(nullptr, pageBytes, PROT_READ | PROT_EXEC,
                              MAP_PRIVATE, memfd, 0);
        expect(memfdMapping != MAP_FAILED,
               std::string("memfd executable fixture maps: ") + std::strerror(errno));
    }

    char fileTemplate[] = "/tmp/rescue-map-test-XXXXXX";
    const int fileDescriptor = ::mkstemp(fileTemplate);
    expect(fileDescriptor >= 0,
           std::string("deleted-file fixture opens: ") + std::strerror(errno));
    void* deletedMapping = MAP_FAILED;
    if (fileDescriptor >= 0) {
        expect(::ftruncate(fileDescriptor, static_cast<off_t>(pageBytes)) == 0,
               std::string("deleted-file fixture sizes: ") + std::strerror(errno));
        deletedMapping = ::mmap(nullptr, pageBytes, PROT_READ | PROT_EXEC,
                                MAP_PRIVATE, fileDescriptor, 0);
        expect(deletedMapping != MAP_FAILED,
               std::string("deleted executable fixture maps: ") + std::strerror(errno));
        expect(::unlink(fileTemplate) == 0,
               std::string("deleted executable fixture unlinks: ") + std::strerror(errno));
    }

    const auto processes = rescue::scanProcesses();
    const int ownPid = static_cast<int>(::getpid());
    expect(processes.find(ownPid) != processes.end(),
           "live process inventory includes the test process");
    rescue::MemoryMapScanLimits limits;
    limits.scanIntervalMs = 0;
    limits.maximumProcesses = processes.size() + 1U;
    limits.maximumRecords = 65536U;
    limits.maximumRecordsPerProcess = 4096U;
    const auto snapshot = rescue::scanExecutableMemoryMaps(processes, limits);
    expect(snapshot.available, "live executable-memory inventory is available");

    bool foundAnonymousWritable = false;
    bool foundMemfd = false;
    bool foundDeleted = false;
    for (const auto& mapping : snapshot.records) {
        if (mapping.pid != ownPid) continue;
        if (mapping.kind == rescue::ExecutableMappingKind::Anonymous && mapping.writable) {
            foundAnonymousWritable = true;
        }
        if (mapping.kind == rescue::ExecutableMappingKind::Memfd &&
            mapping.path.find("rescue-map-test") != std::string::npos) {
            foundMemfd = true;
        }
        if (mapping.deleted &&
            mapping.path.find("rescue-map-test-") != std::string::npos) {
            foundDeleted = true;
        }
    }
    if (anonymous != MAP_FAILED) {
        expect(foundAnonymousWritable,
               "live scanner identifies anonymous writable+executable memory");
    }
    if (memfdMapping != MAP_FAILED) {
        expect(foundMemfd, "live scanner identifies executable memfd memory");
    }
    if (deletedMapping != MAP_FAILED) {
        expect(foundDeleted, "live scanner identifies deleted executable file mappings");
    }

    if (anonymous != MAP_FAILED) (void)::munmap(anonymous, pageBytes);
    if (memfdMapping != MAP_FAILED) (void)::munmap(memfdMapping, pageBytes);
    if (deletedMapping != MAP_FAILED) (void)::munmap(deletedMapping, pageBytes);
    if (memfd >= 0) (void)::close(memfd);
    if (fileDescriptor >= 0) (void)::close(fileDescriptor);
}


void testExactProcessGenerationGuards() {
    expect(rescue::processGenerationStable(42U, 42U, 42U),
           "matching before/after start times preserve exact generation");
    expect(!rescue::processGenerationStable(42U, 41U, 42U),
           "pre-scan generation mismatch is rejected");
    expect(!rescue::processGenerationStable(42U, 42U, 43U),
           "post-scan generation change is rejected");
    expect(!rescue::processGenerationStable(0U, 0U, 0U),
           "unknown start time is never treated as exact generation");

    const int ownPid = static_cast<int>(::getpid());
    const std::uint64_t currentStart = rescue::readProcessStartTimeTicks(ownPid);
    const rescue::ProcessInfo current = rescue::scanProcess(ownPid);
    expect(currentStart != 0U && current.startTimeTicks == currentStart,
           "live process scan returns a generation bracketed by start-time reads");

    std::map<int, rescue::ProcessInfo> stale;
    rescue::ProcessInfo staleSelf = current;
    staleSelf.startTimeTicks = currentStart + 1U;
    stale.emplace(ownPid, staleSelf);
    rescue::MemoryMapScanLimits limits;
    limits.scanIntervalMs = 0;
    limits.maximumProcesses = 1U;
    limits.maximumRecords = 4096U;
    limits.maximumRecordsPerProcess = 4096U;
    const auto raced = rescue::scanExecutableMemoryMaps(stale, limits);
    expect(raced.processesConsidered == 1U && raced.processesScanned == 0U &&
               raced.unreadableProcesses == 1U && raced.records.empty(),
           "stale process generation cannot contribute executable mappings and degrades coverage");
}

void testProcessChurnDoesNotCreateMismatchedMappings() {
    for (int iteration = 0; iteration < 24; ++iteration) {
        const pid_t child = ::fork();
        if (child == 0) _exit(0);
        expect(child > 0, "process-churn fixture forks");
        if (child <= 0) continue;

        const auto processes = rescue::scanProcesses();
        rescue::MemoryMapScanLimits limits;
        limits.scanIntervalMs = 0;
        limits.maximumProcesses = processes.size() + 1U;
        limits.maximumRecords = 65536U;
        limits.maximumRecordsPerProcess = 4096U;
        const auto snapshot = rescue::scanExecutableMemoryMaps(processes, limits);
        for (const auto& mapping : snapshot.records) {
            const auto process = processes.find(mapping.pid);
            expect(process != processes.end() && process->second.startTimeTicks != 0U &&
                       process->second.startTimeTicks == mapping.processStartTimeTicks,
                   "process churn never leaves a mapping under a different PID generation");
        }
        int status = 0;
        (void)::waitpid(child, &status, 0);
    }
}

void testJitPolicy() {
    rescue::ProcessInfo firefox;
    firefox.pid = 101;
    firefox.startTimeTicks = 202U;
    firefox.exe = "/snap/firefox/current/usr/lib/firefox/firefox";

    rescue::ExecutableMapping mapping;
    mapping.pid = firefox.pid;
    mapping.processStartTimeTicks = firefox.startTimeTicks;
    mapping.startAddress = 0x1000U;
    mapping.endAddress = 0x2000U;
    mapping.readable = true;
    mapping.writable = true;
    mapping.executable = true;
    mapping.privateMapping = true;
    mapping.kind = rescue::ExecutableMappingKind::Special;
    mapping.path = "[anon:js-executable-memory]";
    expect(rescue::expectedJitWritableExecutableMapping(mapping, &firefox),
           "Firefox js-executable-memory is expected JIT telemetry");

    rescue::ProcessInfo discord = firefox;
    discord.pid = 303;
    discord.startTimeTicks = 404U;
    discord.exe = "/home/user/.config/discord/app/Discord";
    mapping.pid = discord.pid;
    mapping.processStartTimeTicks = discord.startTimeTicks;
    mapping.path = "[anon:v8]";
    expect(rescue::expectedJitWritableExecutableMapping(mapping, &discord),
           "Discord v8 mapping is expected JIT telemetry");

    rescue::ProcessInfo python = discord;
    python.exe = "/usr/bin/python3.12";
    expect(!rescue::expectedJitWritableExecutableMapping(mapping, &python),
           "a v8 label alone does not suppress an unknown executable");
    mapping.path = "[anon:js-executable-memory]";
    expect(!rescue::expectedJitWritableExecutableMapping(mapping, &discord),
           "Firefox JIT label is not trusted for a non-Firefox executable");
    mapping.path = "[anon:v8]";
    mapping.writable = false;
    expect(!rescue::expectedJitWritableExecutableMapping(mapping, &discord),
           "non-writable executable mapping is not classified as expected JIT W+X");
    mapping.writable = true;
    mapping.processStartTimeTicks += 1U;
    expect(!rescue::expectedJitWritableExecutableMapping(mapping, &discord),
           "JIT policy requires exact PID/start-time identity");

    mapping.processStartTimeTicks = discord.startTimeTicks;
    rescue::ExecutableMapping unexplained = mapping;
    unexplained.pid = python.pid;
    unexplained.processStartTimeTicks = python.startTimeTicks;
    unexplained.kind = rescue::ExecutableMappingKind::Anonymous;
    unexplained.path.clear();
    rescue::MemoryMapSnapshot snapshot;
    snapshot.records = {mapping, unexplained};
    std::map<int, rescue::ProcessInfo> processes{
        {discord.pid, discord}, {python.pid, python}
    };
    const auto counts = rescue::countRetainedMemoryMapPolicy(snapshot, processes);
    expect(counts.expectedJitWritableExecutable == 1U &&
               counts.unexplainedWritableExecutable == 1U,
           "retained policy counts separate expected JIT from unexplained W+X");
}

void testRuntimeTrampolineContext() {
    rescue::ProcessInfo process;
    process.pid = 1426;
    process.startTimeTicks = 1255U;
    process.uid = 0;
    process.exe = "/usr/bin/python3.12";

    rescue::ExecutableMapping wx;
    wx.pid = process.pid;
    wx.processStartTimeTicks = process.startTimeTicks;
    wx.startAddress = 0x100000U;
    wx.endAddress = wx.startAddress + 4096U;
    wx.readable = true;
    wx.writable = true;
    wx.executable = true;
    wx.privateMapping = true;
    wx.kind = rescue::ExecutableMappingKind::Anonymous;
    wx.device = "00:00";

    auto library = wx;
    library.writable = false;
    library.kind = rescue::ExecutableMappingKind::File;
    library.startAddress = 0x200000U;
    library.endAddress = 0x210000U;
    library.inode = 12U;
    library.device = "08:01";
    library.path = "/usr/lib/x86_64-linux-gnu/libffi.so.8.1.4";

    auto glib = library;
    glib.startAddress = 0x300000U;
    glib.endAddress = 0x310000U;
    glib.inode = 13U;
    glib.path = "/usr/lib/x86_64-linux-gnu/libgobject-2.0.so.0.8000.5";

    rescue::MemoryMapSnapshot snapshot;
    snapshot.records = {wx, library, glib};
    const auto context = rescue::executableMemoryRuntimeContext(wx, &process, snapshot);
    expect(context.libffiLoaded && context.glibFamilyLoaded && context.pythonRuntime,
           "exact process runtime context detects libffi, GLib-family, and Python");
    expect(context.plausibleFfiTrampoline,
           "small anonymous private W+X with libffi/runtime context is a plausible trampoline");

    auto tooLarge = wx;
    tooLarge.endAddress = tooLarge.startAddress + 65537U;
    expect(!rescue::executableMemoryRuntimeContext(tooLarge, &process, snapshot)
                .plausibleFfiTrampoline,
           "runtime context never labels an over-bound W+X mapping as a trampoline candidate");

    rescue::MemoryMapSnapshot noFfi;
    noFfi.records = {wx, glib};
    expect(!rescue::executableMemoryRuntimeContext(wx, &process, noFfi)
                .plausibleFfiTrampoline,
           "GLib/Python context without libffi is insufficient");

    auto reused = process;
    ++reused.startTimeTicks;
    expect(!rescue::executableMemoryRuntimeContext(wx, &reused, snapshot)
                .plausibleFfiTrampoline,
           "runtime context requires exact PID/start-time identity");
}

void testIdentity() {
    rescue::ExecutableMapping first;
    first.pid = 22;
    first.processStartTimeTicks = 33U;
    first.startAddress = 0x1000U;
    first.endAddress = 0x2000U;
    first.executable = true;
    first.readable = true;
    first.privateMapping = true;
    first.kind = rescue::ExecutableMappingKind::Anonymous;
    const std::string identity = rescue::executableMappingIdentity(first);
    expect(identity.find("22:33:1000-2000:anonymous:r-xp") == 0U,
           "mapping identity binds process identity, range, kind, and permissions");
    auto second = first;
    second.startAddress = 0x3000U;
    expect(rescue::executableMappingIdentity(second) != identity,
           "mapping identity distinguishes address ranges");
}

void testClassificationValidation() {
    rescue::ExecutableMapping mapping;
    mapping.path = "/memfd:jit-fixture (deleted)";
    mapping.deleted = true;
    mapping.kind = rescue::ExecutableMappingKind::Memfd;
    expect(rescue::executableMappingClassificationValid(mapping),
           "memfd deleted-path classification is internally consistent");
    mapping.kind = rescue::ExecutableMappingKind::Deleted;
    expect(!rescue::executableMappingClassificationValid(mapping),
           "tampered memfd kind is rejected");
    mapping.path.clear();
    mapping.deleted = false;
    mapping.kind = rescue::ExecutableMappingKind::Anonymous;
    expect(rescue::executableMappingClassificationValid(mapping),
           "empty path is classified as anonymous");
}

} // namespace

int main() {
    testDefaultLimits();
    testParser();
    testExactProcessGenerationGuards();
    testProcessChurnDoesNotCreateMismatchedMappings();
    testJitPolicy();
    testRuntimeTrampolineContext();
    testIdentity();
    testClassificationValidation();
    testLiveScannerFixtures();
    if (failures != 0) {
        std::cerr << failures << " memory-map test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue executable-memory map tests passed.\n";
    return EXIT_SUCCESS;
}
