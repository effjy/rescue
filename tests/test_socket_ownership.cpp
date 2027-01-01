#include "rescue/socket_object_continuity.hpp"
#include "rescue/socket_ownership.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

rescue::ProcessInfo process(int pid, std::uint64_t start, const std::string& exe = "/usr/bin/fixture") {
    rescue::ProcessInfo value;
    value.pid = pid;
    value.startTimeTicks = start;
    value.uid = 1000;
    value.name = "fixture";
    value.exe = exe;
    value.netNamespace = "net:[42]";
    value.cgroup = "/fixture.scope";
    return value;
}

rescue::SocketOwner owner(const rescue::ProcessInfo& process) {
    rescue::SocketOwner value;
    value.pid = process.pid;
    value.startTimeTicks = process.startTimeTicks;
    value.uid = process.uid;
    value.processName = process.name;
    value.executable = process.exe;
    value.netNamespace = process.netNamespace;
    value.cgroup = process.cgroup;
    return value;
}

rescue::NetworkSocket socket(std::uint64_t inode) {
    rescue::NetworkSocket value;
    value.protocol = "tcp4";
    value.localEndpoint = "127.0.0.1:40000";
    value.remoteEndpoint = "203.0.113.10:443";
    value.state = "ESTABLISHED";
    value.inode = inode;
    value.socketUid = 1000;
    value.connected = true;
    return value;
}

const rescue::SocketOwnershipRelation& onlyRelation(
    const rescue::ProcessSocketOwnershipSnapshot& snapshot) {
    require(snapshot.relations.size() == 1U, "expected one ownership relation");
    return snapshot.relations.begin()->second;
}

void testCoherentExactIdentity() {
    const auto p = process(100, 500U);
    rescue::SocketSnapshot sockets;
    auto s = socket(77U);
    s.owners.push_back(owner(p));
    sockets.records.push_back(s);
    const auto result = rescue::buildProcessSocketOwnershipContinuity(sockets, {{p.pid, p}});
    require(result.relationsEvaluated == 1U && result.coherent == 1U &&
            result.identityConflict == 0U && result.ownerIdentities == 1U,
            "coherent exact ownership counters are wrong");
    require(onlyRelation(result).owners.front().startTimeTicks == 500U,
            "exact owner start-time identity was not preserved");
    require(onlyRelation(result).interpretation == "ownership_evidence_not_network_causality",
            "ownership interpretation drifted");
}

void testSharedOwnershipIsCoherentContext() {
    const auto first = process(101, 501U);
    const auto second = process(102, 502U);
    rescue::SocketSnapshot sockets;
    auto s = socket(78U);
    s.owners.push_back(owner(first));
    s.owners.push_back(owner(second));
    sockets.records.push_back(s);
    const auto result = rescue::buildProcessSocketOwnershipContinuity(
        sockets, {{first.pid, first}, {second.pid, second}});
    require(result.coherent == 1U && result.sharedOwnership == 1U &&
            result.ownerIdentities == 2U,
            "shared exact ownership must remain coherent context");
}

void testUnattributedAndIndeterminate() {
    rescue::SocketSnapshot sockets;
    sockets.records.push_back(socket(79U));
    auto result = rescue::buildProcessSocketOwnershipContinuity(sockets, {});
    require(result.unattributed == 1U && !rescue::socketOwnershipStateIsPositive(
                onlyRelation(result).state),
            "unattributed socket must be neutral/coverage-limited");

    const auto p = process(103, 503U);
    rescue::SocketSnapshot uncertain;
    auto s = socket(80U);
    auto missing = owner(p);
    missing.startTimeTicks = 0U;
    s.owners.push_back(missing);
    uncertain.records.push_back(s);
    result = rescue::buildProcessSocketOwnershipContinuity(uncertain, {{p.pid, p}});
    require(result.indeterminate == 1U && result.identityConflict == 0U,
            "missing exact identity must fail closed to indeterminate");
}

void testMetadataDriftDoesNotForgeIdentityConflict() {
    const auto current = process(106, 800U, "/usr/bin/after-exec");
    rescue::SocketSnapshot sockets;
    auto s = socket(83U);
    auto observed = owner(current);
    observed.executable = "/usr/bin/before-exec";
    observed.netNamespace = "net:[old-context]";
    s.owners.push_back(observed);
    sockets.records.push_back(s);
    const auto result = rescue::buildProcessSocketOwnershipContinuity(sockets, {{current.pid, current}});
    require(result.coherent == 1U && result.identityConflict == 0U,
            "same exact PID/start identity must remain coherent across metadata drift");
}

void testIdentityConflict() {
    const auto current = process(104, 600U);
    rescue::SocketSnapshot sockets;
    auto s = socket(81U);
    auto stale = owner(current);
    stale.startTimeTicks = 599U;
    s.owners.push_back(stale);
    sockets.records.push_back(s);
    const auto result = rescue::buildProcessSocketOwnershipContinuity(sockets, {{current.pid, current}});
    require(result.identityConflict == 1U && result.coherent == 0U &&
            rescue::socketOwnershipStateIsPositive(onlyRelation(result).state),
            "PID reuse/start-time mismatch must become an identity conflict");
}

void testTransitionSemantics() {
    using S = rescue::SocketOwnershipState;
    using T = rescue::SocketOwnershipTransition;
    require(rescue::classifySocketOwnershipTransition(S::Coherent, S::Coherent, true) ==
                T::OwnershipChanged,
            "coherent owner-set change must be retained");
    require(rescue::classifySocketOwnershipTransition(S::Coherent, S::IdentityConflict, false) ==
                T::EnteredIdentityConflict,
            "coherent to identity conflict must enter a positive seam");
    require(rescue::classifySocketOwnershipTransition(S::IdentityConflict, S::IdentityConflict, true) ==
                T::IdentityConflictChanged,
            "changed identity conflict must remain evidence-bearing");
    require(rescue::classifySocketOwnershipTransition(S::IdentityConflict, S::Coherent, false) ==
                T::IdentityConflictResolved,
            "identity conflict must explicitly resolve");
    require(rescue::classifySocketOwnershipTransition(S::Coherent, S::Unattributed, false) ==
                T::BecameUnattributed,
            "loss of owner visibility must be explicit");
    require(rescue::classifySocketOwnershipTransition(S::Coherent, S::Indeterminate, false) ==
                T::BecameIndeterminate,
            "loss of exact identity must be explicit");
}


rescue::SocketDiagCookieRecord diagRecord(const rescue::NetworkSocket& socket,
                                          std::uint64_t cookie) {
    rescue::SocketDiagCookieRecord record;
    record.protocol = socket.protocol;
    record.localEndpoint = socket.localEndpoint;
    record.remoteEndpoint = socket.remoteEndpoint;
    record.inode = socket.inode;
    record.cookie = cookie;
    record.cookieAvailable = cookie != 0U;
    return record;
}

rescue::SocketDiagCookieSnapshot completeDiag() {
    rescue::SocketDiagCookieSnapshot diag;
    diag.backendAvailable = true;
    diag.complete = true;
    diag.queriesAttempted = 4U;
    diag.queriesSucceeded = 4U;
    return diag;
}

void testStableSocketObjectBoundCookie() {
    rescue::SocketSnapshot sockets;
    const auto s = socket(900U);
    sockets.records.push_back(s);
    auto diag = completeDiag();
    diag.records.push_back(diagRecord(s, 0x123456789abcdef0ULL));
    diag.recordsObserved = diag.records.size();

    const auto snapshot = rescue::buildStableSocketObjectContinuity(sockets, diag);
    require(snapshot.coverageComplete && snapshot.bound == 1U &&
            snapshot.unavailable == 0U && snapshot.indeterminate == 0U,
            "one exact proc/sock_diag join must bind the kernel socket object");
    const auto& relation = snapshot.relations.begin()->second;
    require(relation.socketCookie == 0x123456789abcdef0ULL &&
            relation.state == rescue::SocketObjectIdentityState::Bound,
            "bound relation did not preserve the kernel socket cookie");
    require(relation.interpretation == "socket_object_identity_not_network_causality",
            "socket object interpretation drifted into causality");
}

void testStableSocketObjectMissingOrAmbiguousFailsClosed() {
    rescue::SocketSnapshot sockets;
    const auto s = socket(901U);
    sockets.records.push_back(s);

    auto diag = completeDiag();
    auto snapshot = rescue::buildStableSocketObjectContinuity(sockets, diag);
    require(!snapshot.coverageComplete && snapshot.unavailable == 1U &&
            snapshot.bound == 0U,
            "missing contemporaneous sock_diag witness must be unavailable");

    diag.records.push_back(diagRecord(s, 1001U));
    diag.records.push_back(diagRecord(s, 1002U));
    diag.recordsObserved = diag.records.size();
    snapshot = rescue::buildStableSocketObjectContinuity(sockets, diag);
    require(!snapshot.coverageComplete && snapshot.indeterminate == 1U &&
            snapshot.bound == 0U,
            "multiple exact sock_diag matches must be indeterminate");
}

void testStableSocketObjectCookieCollisionFailsClosed() {
    rescue::SocketSnapshot sockets;
    auto first = socket(902U);
    auto second = socket(903U);
    second.localEndpoint = "127.0.0.1:40001";
    sockets.records.push_back(first);
    sockets.records.push_back(second);

    auto diag = completeDiag();
    diag.records.push_back(diagRecord(first, 777U));
    diag.records.push_back(diagRecord(second, 777U));
    diag.recordsObserved = diag.records.size();
    const auto snapshot = rescue::buildStableSocketObjectContinuity(sockets, diag);
    require(!snapshot.coverageComplete && snapshot.bound == 0U &&
            snapshot.indeterminate == 2U && snapshot.cookieCollisions == 2U,
            "one cookie attached to distinct current socket witnesses must fail closed");
}

void testStableSocketObjectTupleAndCookieIndexes() {
    rescue::SocketSnapshot sockets;
    auto first = socket(904U);
    auto second = socket(905U);
    second.localEndpoint = first.localEndpoint;
    second.remoteEndpoint = first.remoteEndpoint;
    sockets.records.push_back(first);
    sockets.records.push_back(second);

    auto diag = completeDiag();
    diag.records.push_back(diagRecord(first, 8001U));
    diag.records.push_back(diagRecord(second, 8002U));
    diag.recordsObserved = diag.records.size();
    const auto snapshot = rescue::buildStableSocketObjectContinuity(sockets, diag);
    require(snapshot.bound == 2U && snapshot.cookieCollisions == 0U,
            "distinct cookies sharing one tuple must remain distinct bound objects");
    const auto byTuple = rescue::boundSocketCookiesByTuple(snapshot);
    require(byTuple.size() == 1U && byTuple.begin()->second.size() == 2U,
            "tuple index must retain every distinct object cookie");
    const auto byCookie = rescue::boundSocketTupleByCookie(snapshot);
    require(byCookie.size() == 2U && byCookie.at(8001U) == byCookie.at(8002U),
            "cookie index must represent two objects sharing one endpoint tuple");
}

void testStableSocketObjectTransitionClassification() {
    const std::string tupleA = rescue::stableSocketTupleKey("tcp4", "127.0.0.1:10", "0.0.0.0:0");
    const std::string tupleB = rescue::stableSocketTupleKey("tcp4", "127.0.0.1:11", "0.0.0.0:0");
    const std::map<std::string, std::set<std::uint64_t>> previousByTuple{{tupleA, {10U}}};
    const std::map<std::uint64_t, std::string> previousByCookie{{10U, tupleA}, {20U, tupleA}};
    const std::map<std::string, std::set<std::uint64_t>> currentByTuple{{tupleA, {11U}}, {tupleB, {20U}}};
    const std::map<std::uint64_t, std::string> currentByCookie{{11U, tupleA}, {20U, tupleB}};
    const auto transitions = rescue::detectStableSocketObjectTransitions(
        previousByTuple, previousByCookie, currentByTuple, currentByCookie);
    bool rebound = false;
    bool moved = false;
    for (const auto& transition : transitions) {
        if (transition.transition == rescue::SocketObjectTransition::TupleRebound &&
            transition.tupleKey == tupleA && transition.previousObjectCount == 1U &&
            transition.currentObjectCount == 1U) rebound = true;
        if (transition.transition == rescue::SocketObjectTransition::ObjectTupleChanged &&
            transition.socketCookie == 20U && transition.previousTupleKey == tupleA &&
            transition.currentTupleKey == tupleB) moved = true;
    }
    require(rebound && moved,
            "stable socket-object transition classifier lost tuple rebound/object tuple change");
}

void testStableSocketObjectIncompleteDiagFailsAllClosed() {
    rescue::SocketSnapshot sockets;
    const auto s = socket(906U);
    sockets.records.push_back(s);
    auto diag = completeDiag();
    diag.records.push_back(diagRecord(s, 9001U));
    diag.recordsObserved = 1U;
    diag.complete = false;
    diag.queriesSucceeded = 3U;
    diag.failureReasons.push_back("udp6: injected dump failure");
    const auto snapshot = rescue::buildStableSocketObjectContinuity(sockets, diag);
    require(!snapshot.coverageComplete && snapshot.unavailable == 1U &&
            snapshot.bound == 0U,
            "incomplete global sock_diag dump must not bind a partial object snapshot as complete");
}

void testAtomicBounds() {
    const auto p = process(105, 700U);
    rescue::SocketSnapshot sockets;
    auto s = socket(82U);
    s.owners.push_back(owner(p));
    sockets.records.push_back(s);

    rescue::SocketOwnershipLimits nodeLimits;
    nodeLimits.maximumNodes = 1U;
    auto result = rescue::buildProcessSocketOwnershipContinuity(sockets, {{p.pid, p}}, nodeLimits);
    require(result.relations.empty() && result.boundedOmitted == 1U &&
            result.nodeCount == 0U && result.edgeCount == 0U,
            "node bound must omit the whole relation atomically");

    rescue::SocketOwnershipLimits ownerLimits;
    ownerLimits.maximumOwnersPerSocket = 0U;
    result = rescue::buildProcessSocketOwnershipContinuity(sockets, {{p.pid, p}}, ownerLimits);
    require(result.relations.empty() && result.boundedOmitted == 1U,
            "owner bound must omit the whole relation atomically");
}

} // namespace

int main() {
    try {
        testCoherentExactIdentity();
        testSharedOwnershipIsCoherentContext();
        testUnattributedAndIndeterminate();
        testMetadataDriftDoesNotForgeIdentityConflict();
        testIdentityConflict();
        testStableSocketObjectBoundCookie();
        testStableSocketObjectMissingOrAmbiguousFailsClosed();
        testStableSocketObjectCookieCollisionFailsClosed();
        testStableSocketObjectTupleAndCookieIndexes();
        testStableSocketObjectIncompleteDiagFailsAllClosed();
        testStableSocketObjectTransitionClassification();
        testTransitionSemantics();
        testAtomicBounds();
        std::cout << "Process / Socket Ownership Continuity tests passed.\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& error) {
        std::cerr << "Process / Socket Ownership Continuity test failed: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
