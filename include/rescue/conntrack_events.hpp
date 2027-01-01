#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

struct ConntrackFlowEvent {
    bool opened{true};
    std::string protocol;
    std::string sourceEndpoint;
    std::string destinationEndpoint;
    std::uint32_t netlinkSequence{0};
};

bool parseConntrackDatagram(const unsigned char* data, std::size_t size,
                            std::vector<ConntrackFlowEvent>& events,
                            std::string& error);

class ConntrackEventSource {
public:
    ConntrackEventSource() = default;
    ~ConntrackEventSource();
    ConntrackEventSource(const ConntrackEventSource&) = delete;
    ConntrackEventSource& operator=(const ConntrackEventSource&) = delete;

    bool start(std::string& error);
    int descriptor() const { return descriptor_; }
    void drain(std::vector<ConntrackFlowEvent>& events,
               std::uint64_t& overrunEvents,
               std::string& lastError);

private:
    int descriptor_{-1};
};

} // namespace rescue
