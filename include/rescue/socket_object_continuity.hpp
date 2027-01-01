#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kStableSocketObjectContinuitySchemaVersion = 1U;
inline constexpr const char* kStableSocketObjectContinuityModel =
    "stable-socket-object-continuity-v1";
inline constexpr const char* kStableSocketObjectInvariant =
    "kernel-socket-cookie-object-identity-v1";
inline constexpr std::uint32_t kStableSocketObjectInvariantVersion = 1U;

enum class SocketObjectIdentityState {
    Bound,
    Unavailable,
    Indeterminate
};

const char* socketObjectIdentityStateName(SocketObjectIdentityState state);

enum class SocketObjectTransition {
    None,
    TupleRebound,
    ObjectTupleChanged,
    CoverageDegraded,
    CoverageRestored
};

const char* socketObjectTransitionName(SocketObjectTransition transition);

struct SocketObjectTransitionRecord {
    SocketObjectTransition transition{SocketObjectTransition::None};
    std::string tupleKey;
    std::uint64_t socketCookie{0U};
    std::string previousTupleKey;
    std::string currentTupleKey;
    std::size_t previousObjectCount{0U};
    std::size_t currentObjectCount{0U};
};

struct SocketDiagCookieRecord {
    std::string protocol;
    std::string localEndpoint;
    std::string remoteEndpoint;
    std::uint64_t inode{0U};
    std::uint64_t cookie{0U};
    bool cookieAvailable{false};
};

struct SocketDiagCookieLimits {
    std::size_t maximumRecords{16384U};
    int receiveTimeoutMs{500};
};

struct SocketDiagCookieSnapshot {
    bool backendAvailable{false};
    bool complete{false};
    std::size_t queriesAttempted{0U};
    std::size_t queriesSucceeded{0U};
    std::size_t recordsObserved{0U};
    std::size_t boundedOmitted{0U};
    std::vector<std::string> failureReasons;
    std::vector<SocketDiagCookieRecord> records;
};

struct SocketObjectRelation {
    std::string key;
    std::string tupleKey;
    std::string protocol;
    std::string localEndpoint;
    std::string remoteEndpoint;
    std::string stateLabel;
    std::uint64_t inode{0U};
    int socketUid{-1};
    bool listening{false};
    bool connected{false};
    SocketObjectIdentityState state{SocketObjectIdentityState::Unavailable};
    std::uint64_t socketCookie{0U};
    std::string reason;
    std::string objectWitness{"linux-netlink-sock-diag-cookie"};
    std::string objectIdentityScope{"current-network-namespace-observed-socket-lifetime"};
    std::string interpretation{"socket_object_identity_not_network_causality"};
};

struct StableSocketObjectLimits {
    std::size_t maximumSockets{8192U};
};

struct StableSocketObjectSnapshot {
    std::uint32_t schemaVersion{kStableSocketObjectContinuitySchemaVersion};
    std::string model{kStableSocketObjectContinuityModel};
    std::string invariant{kStableSocketObjectInvariant};
    bool backendAvailable{false};
    bool coverageComplete{false};
    std::size_t socketsConsidered{0U};
    std::size_t relationsEvaluated{0U};
    std::size_t bound{0U};
    std::size_t unavailable{0U};
    std::size_t indeterminate{0U};
    std::size_t cookieCollisions{0U};
    std::size_t diagQueriesAttempted{0U};
    std::size_t diagQueriesSucceeded{0U};
    std::size_t diagRecordsObserved{0U};
    std::size_t diagBoundedOmitted{0U};
    std::size_t boundedOmitted{0U};
    std::vector<std::string> failureReasons;
    std::map<std::string, SocketObjectRelation> relations;
};

SocketDiagCookieSnapshot observeSocketDiagCookies(
    const SocketDiagCookieLimits& limits = {});

StableSocketObjectSnapshot buildStableSocketObjectContinuity(
    const SocketSnapshot& sockets,
    const SocketDiagCookieSnapshot& diag,
    const StableSocketObjectLimits& limits = {});

std::string stableSocketTupleKey(const std::string& protocol,
                                 const std::string& localEndpoint,
                                 const std::string& remoteEndpoint);
std::string socketCookieHex(std::uint64_t cookie);
std::map<std::string, std::set<std::uint64_t>> boundSocketCookiesByTuple(
    const StableSocketObjectSnapshot& snapshot);
std::map<std::uint64_t, std::string> boundSocketTupleByCookie(
    const StableSocketObjectSnapshot& snapshot);
std::vector<SocketObjectTransitionRecord> detectStableSocketObjectTransitions(
    const std::map<std::string, std::set<std::uint64_t>>& previousTupleCookies,
    const std::map<std::uint64_t, std::string>& previousCookieTuples,
    const std::map<std::string, std::set<std::uint64_t>>& currentTupleCookies,
    const std::map<std::uint64_t, std::string>& currentCookieTuples);

} // namespace rescue
