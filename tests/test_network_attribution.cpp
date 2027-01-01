#include "rescue/collectors.hpp"
#include "rescue/socket_ownership.hpp"

#include <arpa/inet.h>
#include <cstdlib>
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

} // namespace

int main() {
    const int listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    expect(listener >= 0, "test creates TCP socket");
    if (listener < 0) return EXIT_FAILURE;

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    expect(::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0,
           "test binds loopback listener");
    expect(::listen(listener, 4) == 0, "test starts listening");

    socklen_t length = sizeof(address);
    expect(::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) == 0,
           "test obtains dynamic port");
    const int port = ntohs(address.sin_port);

    const auto processes = rescue::scanProcesses();
    const auto sockets = rescue::scanSockets(processes);
    const std::string endpoint = "127.0.0.1:" + std::to_string(port);
    bool found = false;
    bool owned = false;
    bool metadata = false;
    for (const auto& record : sockets.records) {
        if (!record.listening || record.protocol != "tcp4" ||
            record.localEndpoint != endpoint) continue;
        found = true;
        for (const auto& owner : record.owners) {
            if (owner.pid != static_cast<int>(::getpid())) continue;
            owned = true;
            metadata = owner.startTimeTicks > 0U && !owner.processName.empty() &&
                       !owner.netNamespace.empty();
        }
    }

    expect(found, "live listener appears in structured /proc socket table");
    expect(owned, "listener inode resolves to the creating PID");
    expect(metadata, "attributed owner includes exact start identity, process name and network namespace");
    expect(sockets.attributed > 0, "attribution health counter records resolved sockets");

    const auto ownership = rescue::buildProcessSocketOwnershipContinuity(sockets, processes);
    bool continuityFound = false;
    bool continuityCoherent = false;
    bool exactSelfIdentity = false;
    for (const auto& [key, relation] : ownership.relations) {
        (void)key;
        if (!relation.listening || relation.protocol != "tcp4" ||
            relation.localEndpoint != endpoint) continue;
        continuityFound = true;
        continuityCoherent = relation.state == rescue::SocketOwnershipState::Coherent;
        for (const auto& owner : relation.owners) {
            if (owner.pid == static_cast<int>(::getpid()) && owner.startTimeTicks > 0U) {
                exactSelfIdentity = true;
            }
        }
    }
    expect(continuityFound, "live listener enters Process / Socket Ownership Continuity");
    expect(continuityCoherent, "live listener ownership relation is coherent");
    expect(exactSelfIdentity, "live ownership relation retains exact self PID/start identity");

    if (::close(listener) != 0) {
        std::cerr << "Warning: test socket close failed\n";
    }

    if (failures != 0) {
        std::cerr << failures << " network attribution test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue network attribution tests passed.\n";
    return EXIT_SUCCESS;
}
