#pragma once

#include "rescue/types.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kWatchSessionSchemaVersion = 1U;
inline constexpr std::uint16_t kWatchTransportVersion = 1U;

struct WatchSessionDescriptor {
    std::uint32_t schemaVersion{kWatchSessionSchemaVersion};
    std::string rescueVersion;
    std::string sessionId;
    long long brokerPid{-1};
    long long enginePid{-1};
    std::int64_t startedUnixMs{0};
    std::string socketPath;
    std::string archiveDirectory;
    bool attached{false};
};

bool validWatchSessionId(const std::string& value);
std::string formatWatchElapsed(std::int64_t startedUnixMs, std::int64_t nowUnixMs);
std::string watchDescriptorToJson(const WatchSessionDescriptor& descriptor);
bool watchDescriptorFromJson(const std::string& text, WatchSessionDescriptor& descriptor,
                             std::string& error);

// Starts one persistent unprivileged watch engine and attaches the current terminal.
int launchPersistentWatch(const Options& options);

// Returns active sessions owned by the current user. Stale private descriptors are removed.
std::vector<WatchSessionDescriptor> discoverPersistentWatches(std::string& error);

// Lists active watch sessions without attaching.
int listPersistentWatches();

// Attaches the current terminal to an exact session ID or unambiguous prefix.
int resumePersistentWatch(const std::string& sessionId);

// Child-engine to broker control messages. Values must not contain newlines.
bool sendWatchControlMessage(int fileDescriptor, const std::string& command,
                             const std::string& value = {});

} // namespace rescue
