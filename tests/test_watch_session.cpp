#include "rescue/util.hpp"
#include "rescue/watch_session.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

void testSessionIdentity() {
    const std::string id = rescue::generateUuidV4();
    expect(rescue::validWatchSessionId(id), "generated UUID is a valid watch session ID");
    expect(!rescue::validWatchSessionId("short"), "short session ID is rejected");
    expect(!rescue::validWatchSessionId("9a7874c0-746b-1d2c-b075-92d95eb43e15"),
           "non-v4 UUID is rejected");
    expect(!rescue::validWatchSessionId("9A7874C0-746B-4D2C-B075-92D95EB43E15"),
           "noncanonical uppercase UUID is rejected");
}

void testDescriptorRoundTrip() {
    rescue::WatchSessionDescriptor source;
    source.rescueVersion = "0.3";
    source.sessionId = "9a7874c0-746b-4d2c-b075-92d95eb43e15";
    source.brokerPid = 1234;
    source.enginePid = 1235;
    source.startedUnixMs = 1785784817000LL;
    source.socketPath = "/run/user/1000/rescue/watch-9a7874c0.sock";
    source.archiveDirectory = "/home/user/Rescue reports/session \\\"one\\\"";
    source.attached = true;

    const std::string encoded = rescue::watchDescriptorToJson(source);
    rescue::WatchSessionDescriptor decoded;
    std::string error;
    expect(rescue::watchDescriptorFromJson(encoded, decoded, error),
           "watch descriptor round-trips");
    expect(decoded.schemaVersion == rescue::kWatchSessionSchemaVersion &&
               decoded.rescueVersion == source.rescueVersion &&
               decoded.sessionId == source.sessionId &&
               decoded.brokerPid == source.brokerPid &&
               decoded.enginePid == source.enginePid &&
               decoded.startedUnixMs == source.startedUnixMs &&
               decoded.socketPath == source.socketPath &&
               decoded.archiveDirectory == source.archiveDirectory &&
               decoded.attached,
           "watch descriptor fields are preserved");

    std::string tampered = encoded;
    const std::size_t schema = tampered.find("\"schema_version\": 1");
    if (schema != std::string::npos) tampered.replace(schema, 19U, "\"schema_version\": 2");
    expect(!rescue::watchDescriptorFromJson(tampered, decoded, error),
           "unknown watch descriptor schema is rejected");
}

void testControlMessages() {
    int descriptors[2]{-1, -1};
    expect(::pipe(descriptors) == 0, "control-message test pipe is created");
    if (descriptors[0] < 0 || descriptors[1] < 0) return;
    expect(rescue::sendWatchControlMessage(descriptors[1], "ARCHIVE", "/tmp/session one"),
           "bounded watch control message is written");
    char buffer[128]{};
    const ssize_t count = ::read(descriptors[0], buffer, sizeof(buffer));
    expect(count > 0 && std::string(buffer, static_cast<std::size_t>(count)) ==
               "ARCHIVE\t/tmp/session one\n",
           "watch control message has canonical framing");
    expect(!rescue::sendWatchControlMessage(descriptors[1], "BAD\nCOMMAND", "x"),
           "control command newline is rejected");
    expect(!rescue::sendWatchControlMessage(descriptors[1], "ARCHIVE", "bad\npath"),
           "control value newline is rejected");
    (void)::close(descriptors[0]);
    (void)::close(descriptors[1]);
}


void testWatchElapsedFormatting() {
    const std::int64_t start = 1785784817000LL;
    expect(rescue::formatWatchElapsed(start, start) == "00:00:00", "watch uptime starts at zero");
    expect(rescue::formatWatchElapsed(start, start + 3197000LL) == "00:53:17", "watch uptime renders hours/minutes/seconds");
    expect(rescue::formatWatchElapsed(start, start + 101872000LL) == "1d 04:17:52", "watch uptime becomes day-aware after 24 hours");
    expect(rescue::formatWatchElapsed(0, start) == "unknown", "missing persisted start is unknown");
    expect(rescue::formatWatchElapsed(start + 1, start) == "unknown", "future persisted start is unknown");
}

} // namespace

int main() {
    testSessionIdentity();
    testDescriptorRoundTrip();
    testControlMessages();
    testWatchElapsedFormatting();
    if (failures != 0) {
        std::cerr << failures << " watch-session test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue watch-session tests passed.\n";
    return EXIT_SUCCESS;
}
