#include "rescue/collectors.hpp"
#include "rescue/util.hpp"

#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

void testModules() {
    std::istringstream input(
        "nf_conntrack 200704 1 nf_nat, Live 0x0000000000000000\n"
        "snd 126976 2 snd_hda_codec,snd_pcm, Live 0x0000000000000000\n");
    const auto modules = rescue::parseModules(input);
    expect(modules.size() == 2, "module parser returns two modules");
    expect(modules.count("nf_conntrack") == 1, "module parser reads first module name");
    expect(modules.count("snd") == 1, "module parser reads second module name");
}

void testMounts() {
    std::istringstream input(
        "/dev/sda2 / ext4 rw,relatime 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n");
    const auto mounts = rescue::parseMounts(input);
    expect(mounts.size() == 2, "mount parser returns two mounts");
    expect(mounts.count("/ [ext4] <- /dev/sda2") == 1, "mount parser formats root mount");
    expect(mounts.count("/dev/shm [tmpfs] <- tmpfs") == 1, "mount parser formats tmpfs mount");
}

void testProcessStatus() {
    std::istringstream input(
        "Name:\ttest-process\n"
        "State:\tS (sleeping)\n"
        "PPid:\t42\n"
        "TracerPid:\t77\n"
        "Uid:\t1000\t1000\t1000\t1000\n");
    rescue::ProcessInfo process;
    rescue::parseProcessStatus(input, process);
    expect(process.uid == 1000, "process parser extracts real UID");
    expect(process.parentPid == 42, "process parser extracts parent PID");
    expect(process.tracerPid == 77, "process parser extracts tracer PID");
}

void testProcessStat() {
    rescue::ProcessInfo process;
    std::istringstream stat(
        "123 (name with ) parenthesis) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21\n");
    expect(rescue::parseProcessStat(stat, process),
           "process stat parser accepts spaces and closing parentheses in comm");
    expect(process.startTimeTicks == 987654U,
           "process stat parser extracts field 22 start time");
}

void testSocketTable() {
    std::istringstream input(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1\n"
        "   1: 0100007F:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 2\n");
    rescue::SocketSnapshot sockets;
    rescue::parseSocketTable(input, "tcp4", false, false, sockets);
    expect(sockets.listeners.count("tcp4 127.0.0.1:8080") == 1,
           "socket parser decodes listening IPv4 endpoint");
    expect(sockets.established == 1, "socket parser counts established connection");
    expect(sockets.remotes.count("tcp4 127.0.0.1:50000 -> 8.8.8.8:443") == 1,
           "socket parser decodes established IPv4 connection");
    expect(sockets.records.size() == 2U, "socket parser preserves structured records");
    if (sockets.records.size() == 2U) {
        expect(sockets.records[0].listening && sockets.records[0].inode == 1U &&
                   sockets.records[0].socketUid == 1000 &&
                   sockets.records[0].state == "LISTEN",
               "listener record preserves inode, UID, and state");
        expect(sockets.records[1].connected && sockets.records[1].inode == 2U &&
                   sockets.records[1].state == "ESTABLISHED",
               "connected record preserves inode and state");
    }
}

void testUdpListener() {
    std::istringstream input(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1\n");
    rescue::SocketSnapshot sockets;
    rescue::parseSocketTable(input, "udp4", false, true, sockets);
    expect(sockets.listeners.count("udp4 0.0.0.0:53") == 1,
           "UDP state 07 is represented as a listener");
}

void testUtilities() {
    expect(rescue::trim("  alpha \n") == "alpha", "trim removes surrounding whitespace");
    expect(rescue::decodeIpv4("0100007F") == "127.0.0.1", "IPv4 proc decoder is little-endian");
    expect(rescue::endpointFromProc("0100007F:0016", false) == "127.0.0.1:22",
           "endpoint parser decodes port");
    expect(rescue::isSuspiciousExecutablePath("/tmp/tool"), "temporary executable is suspicious");
    expect(rescue::isSuspiciousExecutablePath("/usr/bin/tool (deleted)"),
           "deleted executable is suspicious");
    expect(!rescue::isSuspiciousExecutablePath("/usr/bin/bash"),
           "ordinary system executable is not suspicious by path");
    expect(rescue::htmlEscape("<a&\"'>") == "&lt;a&amp;&quot;&#39;&gt;",
           "HTML escaping covers report-sensitive characters");
}

} // namespace

int main() {
    testModules();
    testMounts();
    testProcessStatus();
    testProcessStat();
    testSocketTable();
    testUdpListener();
    testUtilities();

    if (failures != 0) {
        std::cerr << failures << " test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue parser tests passed.\n";
    return EXIT_SUCCESS;
}
