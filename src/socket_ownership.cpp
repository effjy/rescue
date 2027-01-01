#include "rescue/socket_ownership.hpp"

#include <algorithm>
#include <set>
#include <sstream>
#include <tuple>

namespace rescue {
namespace {

std::string relationKey(const NetworkSocket& socket) {
    return socket.protocol + "|" + std::to_string(socket.inode) + "|" +
           socket.localEndpoint + "|" + socket.remoteEndpoint;
}

bool ownerIdentityMatches(const SocketOwner& owner, const ProcessInfo& process) {
    return owner.pid == process.pid && owner.startTimeTicks != 0U &&
           process.startTimeTicks != 0U && owner.startTimeTicks == process.startTimeTicks;
}

ExactProcessIdentity exactIdentity(const SocketOwner& owner) {
    ExactProcessIdentity identity;
    identity.pid = owner.pid;
    identity.startTimeTicks = owner.startTimeTicks;
    identity.processName = owner.processName;
    identity.executable = owner.executable;
    identity.netNamespace = owner.netNamespace;
    identity.cgroup = owner.cgroup;
    return identity;
}

void countState(ProcessSocketOwnershipSnapshot& snapshot, SocketOwnershipState state) {
    switch (state) {
        case SocketOwnershipState::Coherent:
            ++snapshot.coherent;
            break;
        case SocketOwnershipState::Unattributed:
            ++snapshot.unattributed;
            break;
        case SocketOwnershipState::IdentityConflict:
            ++snapshot.identityConflict;
            break;
        case SocketOwnershipState::Indeterminate:
            ++snapshot.indeterminate;
            break;
    }
}

} // namespace

const char* socketOwnershipStateName(SocketOwnershipState state) {
    switch (state) {
        case SocketOwnershipState::Coherent: return "coherent";
        case SocketOwnershipState::Unattributed: return "unattributed";
        case SocketOwnershipState::IdentityConflict: return "identity-conflict";
        case SocketOwnershipState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

bool socketOwnershipStateIsPositive(SocketOwnershipState state) {
    return state == SocketOwnershipState::IdentityConflict;
}

const char* socketOwnershipTransitionName(SocketOwnershipTransition transition) {
    switch (transition) {
        case SocketOwnershipTransition::None: return "none";
        case SocketOwnershipTransition::OwnershipChanged: return "ownership-changed";
        case SocketOwnershipTransition::BecameUnattributed: return "became-unattributed";
        case SocketOwnershipTransition::BecameIndeterminate: return "became-indeterminate";
        case SocketOwnershipTransition::EnteredIdentityConflict: return "entered-identity-conflict";
        case SocketOwnershipTransition::IdentityConflictChanged: return "identity-conflict-changed";
        case SocketOwnershipTransition::IdentityConflictResolved: return "identity-conflict-resolved";
        case SocketOwnershipTransition::RelationEnded: return "relation-ended";
    }
    return "none";
}

SocketOwnershipTransition classifySocketOwnershipTransition(
    SocketOwnershipState previous,
    SocketOwnershipState current,
    bool ownerSetChanged) {
    if (!socketOwnershipStateIsPositive(previous) &&
        current == SocketOwnershipState::IdentityConflict) {
        return SocketOwnershipTransition::EnteredIdentityConflict;
    }
    if (previous == SocketOwnershipState::IdentityConflict &&
        current == SocketOwnershipState::IdentityConflict && ownerSetChanged) {
        return SocketOwnershipTransition::IdentityConflictChanged;
    }
    if (previous == SocketOwnershipState::IdentityConflict &&
        current == SocketOwnershipState::Coherent) {
        return SocketOwnershipTransition::IdentityConflictResolved;
    }
    if (previous == SocketOwnershipState::Coherent &&
        current == SocketOwnershipState::Coherent && ownerSetChanged) {
        return SocketOwnershipTransition::OwnershipChanged;
    }
    if ((previous == SocketOwnershipState::Coherent ||
         previous == SocketOwnershipState::IdentityConflict) &&
        current == SocketOwnershipState::Unattributed) {
        return SocketOwnershipTransition::BecameUnattributed;
    }
    if ((previous == SocketOwnershipState::Coherent ||
         previous == SocketOwnershipState::IdentityConflict) &&
        current == SocketOwnershipState::Indeterminate) {
        return SocketOwnershipTransition::BecameIndeterminate;
    }
    return SocketOwnershipTransition::None;
}

ProcessSocketOwnershipSnapshot buildProcessSocketOwnershipContinuity(
    const SocketSnapshot& sockets,
    const std::map<int, ProcessInfo>& processes,
    const SocketOwnershipLimits& limits) {
    ProcessSocketOwnershipSnapshot result;
    result.socketsConsidered = sockets.records.size();

    std::set<std::string> processNodes;
    std::set<std::string> socketNodes;

    for (const auto& socket : sockets.records) {
        if (!socket.listening && !socket.connected) continue;
        if (result.relationsEvaluated >= limits.maximumSockets) {
            ++result.boundedOmitted;
            continue;
        }
        if (socket.owners.size() > limits.maximumOwnersPerSocket) {
            ++result.boundedOmitted;
            continue;
        }

        SocketOwnershipRelation relation;
        relation.key = relationKey(socket);
        relation.protocol = socket.protocol;
        relation.localEndpoint = socket.localEndpoint;
        relation.remoteEndpoint = socket.remoteEndpoint;
        relation.stateLabel = socket.state;
        relation.inode = socket.inode;
        relation.socketUid = socket.socketUid;
        relation.listening = socket.listening;
        relation.connected = socket.connected;

        bool missingIdentity = false;
        bool conflict = false;
        std::set<std::pair<int, std::uint64_t>> uniqueOwners;
        for (const auto& owner : socket.owners) {
            if (owner.pid <= 0 || owner.startTimeTicks == 0U) {
                missingIdentity = true;
                continue;
            }
            const auto process = processes.find(owner.pid);
            if (process == processes.end() || !ownerIdentityMatches(owner, process->second)) {
                conflict = true;
            }
            if (!uniqueOwners.emplace(owner.pid, owner.startTimeTicks).second) {
                conflict = true;
                continue;
            }
            relation.owners.push_back(exactIdentity(owner));
        }
        std::sort(relation.owners.begin(), relation.owners.end(),
                  [](const ExactProcessIdentity& left, const ExactProcessIdentity& right) {
                      return std::tie(left.pid, left.startTimeTicks) <
                             std::tie(right.pid, right.startTimeTicks);
                  });

        if (socket.owners.empty()) {
            relation.state = SocketOwnershipState::Unattributed;
            relation.reason = "socket was observed but no stable process-FD ownership witness was retained";
        } else if (missingIdentity) {
            relation.state = SocketOwnershipState::Indeterminate;
            relation.reason = "one or more socket owners lacked an exact PID/start-time identity";
        } else if (conflict) {
            relation.state = SocketOwnershipState::IdentityConflict;
            relation.reason = "socket-owner PID/start identity conflicts with the paired process inventory";
        } else {
            relation.state = SocketOwnershipState::Coherent;
            relation.reason = relation.owners.size() > 1U
                ? "every observed shared owner matches an exact PID/start-time identity"
                : "observed socket owner matches the exact PID/start-time identity";
        }

        const std::size_t neededProcessNodes = relation.owners.size();
        std::size_t newProcessNodes = 0U;
        for (const auto& owner : relation.owners) {
            const std::string id = std::to_string(owner.pid) + ":" +
                                   std::to_string(owner.startTimeTicks);
            if (processNodes.find(id) == processNodes.end()) ++newProcessNodes;
        }
        const bool newSocketNode = socketNodes.find(relation.key) == socketNodes.end();
        const std::size_t nodeNeed = newProcessNodes + (newSocketNode ? 1U : 0U);
        const std::size_t edgeNeed = neededProcessNodes;
        if (result.nodeCount + nodeNeed > limits.maximumNodes ||
            result.edgeCount + edgeNeed > limits.maximumEdges) {
            ++result.boundedOmitted;
            continue;
        }

        if (newSocketNode) socketNodes.insert(relation.key);
        for (const auto& owner : relation.owners) {
            processNodes.insert(std::to_string(owner.pid) + ":" +
                                std::to_string(owner.startTimeTicks));
        }
        result.nodeCount = socketNodes.size() + processNodes.size();
        result.edgeCount += edgeNeed;
        result.ownerIdentities += relation.owners.size();
        if (relation.owners.size() > 1U) ++result.sharedOwnership;
        ++result.relationsEvaluated;
        countState(result, relation.state);
        result.relations.emplace(relation.key, std::move(relation));
    }
    return result;
}

std::string socketOwnershipOwnerSetSignature(const SocketOwnershipRelation& relation) {
    std::ostringstream output;
    for (const auto& owner : relation.owners) {
        output << owner.pid << ':' << owner.startTimeTicks << '|';
    }
    return output.str();
}

std::string socketOwnershipRelationSignature(const SocketOwnershipRelation& relation) {
    std::ostringstream output;
    output << socketOwnershipStateName(relation.state) << '|'
           << relation.protocol << '|' << relation.localEndpoint << '|'
           << relation.remoteEndpoint << '|' << relation.stateLabel << '|'
           << relation.inode << '|' << relation.socketUid << '|'
           << socketOwnershipOwnerSetSignature(relation) << '|'
           << relation.reason;
    return output.str();
}

} // namespace rescue
