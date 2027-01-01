#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kProcessSocketOwnershipContinuitySchemaVersion = 1U;
inline constexpr const char* kProcessSocketOwnershipContinuityModel =
    "process-socket-ownership-continuity-v1";
inline constexpr const char* kExactSocketOwnerInvariant =
    "exact-socket-owner-v1";
inline constexpr std::uint32_t kExactSocketOwnerInvariantVersion = 1U;

enum class SocketOwnershipState {
    Coherent,
    Unattributed,
    IdentityConflict,
    Indeterminate
};

const char* socketOwnershipStateName(SocketOwnershipState state);
bool socketOwnershipStateIsPositive(SocketOwnershipState state);

enum class SocketOwnershipTransition {
    None,
    OwnershipChanged,
    BecameUnattributed,
    BecameIndeterminate,
    EnteredIdentityConflict,
    IdentityConflictChanged,
    IdentityConflictResolved,
    RelationEnded
};

const char* socketOwnershipTransitionName(SocketOwnershipTransition transition);
SocketOwnershipTransition classifySocketOwnershipTransition(
    SocketOwnershipState previous,
    SocketOwnershipState current,
    bool ownerSetChanged);

struct ExactProcessIdentity {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::string processName;
    std::string executable;
    std::string netNamespace;
    std::string cgroup;
};

struct SocketOwnershipRelation {
    std::string key;
    std::string protocol;
    std::string localEndpoint;
    std::string remoteEndpoint;
    std::string stateLabel;
    std::uint64_t inode{0U};
    int socketUid{-1};
    bool listening{false};
    bool connected{false};
    SocketOwnershipState state{SocketOwnershipState::Indeterminate};
    std::string reason;
    std::vector<ExactProcessIdentity> owners;
    std::string socketWitness{"collector-/proc/net-socket-table"};
    std::string ownershipWitness{"collector-stable-/proc/<pid>/fd+stat"};
    std::string interpretation{"ownership_evidence_not_network_causality"};
};

struct SocketOwnershipLimits {
    std::size_t maximumSockets{8192U};
    std::size_t maximumOwnersPerSocket{64U};
    std::size_t maximumNodes{32768U};
    std::size_t maximumEdges{32768U};
};

struct ProcessSocketOwnershipSnapshot {
    std::uint32_t schemaVersion{kProcessSocketOwnershipContinuitySchemaVersion};
    std::string model{kProcessSocketOwnershipContinuityModel};
    std::string invariant{kExactSocketOwnerInvariant};
    std::size_t socketsConsidered{0U};
    std::size_t relationsEvaluated{0U};
    std::size_t coherent{0U};
    std::size_t unattributed{0U};
    std::size_t identityConflict{0U};
    std::size_t indeterminate{0U};
    std::size_t sharedOwnership{0U};
    std::size_t ownerIdentities{0U};
    std::size_t nodeCount{0U};
    std::size_t edgeCount{0U};
    std::size_t boundedOmitted{0U};
    std::map<std::string, SocketOwnershipRelation> relations;
};

ProcessSocketOwnershipSnapshot buildProcessSocketOwnershipContinuity(
    const SocketSnapshot& sockets,
    const std::map<int, ProcessInfo>& processes,
    const SocketOwnershipLimits& limits = {});

std::string socketOwnershipRelationSignature(const SocketOwnershipRelation& relation);
std::string socketOwnershipOwnerSetSignature(const SocketOwnershipRelation& relation);

} // namespace rescue
