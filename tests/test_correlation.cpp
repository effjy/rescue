#include "rescue/correlation.hpp"

#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

rescue::Observation observation(std::uint64_t sequence, rescue::Severity severity,
                                const std::string& source, int secondsOffset) {
    rescue::Observation value;
    value.sequence = sequence;
    value.wallTime = rescue::WallClock::now() + std::chrono::seconds(secondsOffset);
    value.monotonicNanoseconds = sequence;
    value.severity = severity;
    value.source = source;
    value.message = "fixture";
    return value;
}
}

int main() {
    std::map<std::string, rescue::Finding> findings;
    rescue::Finding suspicious;
    suspicious.active = true;
    findings.emplace("proc-path:42:12345", suspicious);
    std::vector<rescue::Observation> history;
    std::map<std::string, rescue::IncidentCase> incidents;

    auto network = observation(1U, rescue::Severity::Info, "network", 0);
    network.pid = 42;
    network.attributes.emplace("start_time_ticks", "12345");
    history.push_back(network);
    rescue::correlateObservationBounded(network, findings, history, incidents, 8U, 120);
    require(incidents.count("pid:42:12345:suspicious-network") == 1U,
            "suspicious process network activity must create an exact-identity case");
    require(incidents.at("pid:42:12345:suspicious-network").confidence == "high" &&
                incidents.at("pid:42:12345:suspicious-network").evidenceSequences ==
                    std::vector<std::uint64_t>{1U},
            "network case must retain confidence and exact evidence sequence");

    std::map<std::string, rescue::IncidentCase> stalePathCases;
    auto reusedPathNetwork = observation(70U, rescue::Severity::Info, "network", 0);
    reusedPathNetwork.pid = 42;
    reusedPathNetwork.attributes.emplace("start_time_ticks", "99999");
    rescue::correlateObservationBounded(reusedPathNetwork, findings, history, stalePathCases,
                                        8U, 120);
    require(stalePathCases.count("pid:42:99999:suspicious-network") == 0U,
            "suspicious-path correlation must not cross a PID start-time identity boundary");

    auto high = observation(2U, rescue::Severity::High, "process", 1);
    high.pid = 77;
    history.push_back(high);
    auto persistence = observation(3U, rescue::Severity::High, "persistence", 2);
    persistence.attributes.emplace("finding_state", "active");
    history.push_back(persistence);
    rescue::correlateObservationBounded(persistence, findings, history, incidents, 8U, 120);
    require(incidents.count("global:persistence-after-high-signal") == 1U,
            "recent high signal plus persistence must create a case");
    require(incidents.at("global:persistence-after-high-signal").evidenceSequences ==
                std::vector<std::uint64_t>({2U, 3U}),
            "persistence case must link both observations");

    auto package = observation(4U, rescue::Severity::High, "package-integrity", 3);
    package.attributes.emplace("finding_state", "active");
    package.attributes.emplace("integrity_failure", "true");
    history.push_back(package);
    rescue::correlateObservationBounded(package, findings, history, incidents, 8U, 120);
    require(incidents.count("global:package-integrity") == 1U,
            "package-integrity failure must create a case");

    auto coverage = observation(5U, rescue::Severity::Info, "package-integrity", 4);
    coverage.attributes.emplace("finding_state", "active");
    coverage.attributes.emplace("integrity_failure", "false");
    history.push_back(coverage);
    rescue::correlateObservationBounded(coverage, findings, history, incidents, 8U, 120);
    require(incidents.at("global:package-integrity").evidenceSequences ==
                std::vector<std::uint64_t>{4U},
            "coverage-only package states must not extend the failure case");

    auto policy = observation(6U, rescue::Severity::Medium, "package-policy", 5);
    policy.attributes.emplace("finding_state", "active");
    policy.attributes.emplace("policy_drift", "true");
    history.push_back(policy);
    rescue::correlateObservationBounded(policy, findings, history, incidents, 8U, 120);
    require(incidents.count("global:package-policy-drift") == 1U,
            "signed package policy drift must create a separate bounded case");

    rescue::Finding writableMemory;
    writableMemory.active = true;
    writableMemory.category = "memory";
    findings.emplace("memory-wx:42:12345", writableMemory);
    auto memoryNetwork = observation(7U, rescue::Severity::Info, "network", 6);
    memoryNetwork.pid = 42;
    memoryNetwork.attributes.emplace("start_time_ticks", "12345");
    history.push_back(memoryNetwork);
    rescue::correlateObservationBounded(memoryNetwork, findings, history, incidents, 8U, 120);
    require(incidents.count("pid:42:12345:executable-memory-network") == 1U,
            "network activity by a process with writable executable memory must create a case");
    require(incidents.at("pid:42:12345:executable-memory-network").severity == rescue::Severity::High &&
                incidents.at("pid:42:12345:executable-memory-network").signals.count(
                    "writable-executable-memory") == 1U,
            "memory/network case must retain the exact executable-memory signal");

    auto wrongIdentityNetwork = observation(8U, rescue::Severity::Info, "network", 7);
    wrongIdentityNetwork.pid = 42;
    wrongIdentityNetwork.attributes.emplace("start_time_ticks", "99999");
    std::map<std::string, rescue::IncidentCase> identityCases;
    rescue::correlateObservationBounded(wrongIdentityNetwork, findings, history,
                                        identityCases, 8U, 120);
    require(identityCases.count("pid:42:99999:executable-memory-network") == 0U,
            "network correlation must not cross a PID start-time identity boundary");

    auto unidentifiedNetwork = observation(9U, rescue::Severity::Info, "network", 8);
    unidentifiedNetwork.pid = 42;
    rescue::correlateObservationBounded(unidentifiedNetwork, findings, history,
                                        identityCases, 8U, 120);
    require(identityCases.count("pid:42:12345:executable-memory-network") == 0U &&
                identityCases.count("pid:42:99999:executable-memory-network") == 0U,
            "memory/network correlation requires a process start-time identity");

    // Alpha8: the generic fan-out rule is exact-identity bound and workload aware.
    std::map<std::string, rescue::IncidentCase> burstCases;
    std::vector<rescue::Observation> burstHistory;
    auto burst = [&](std::uint64_t sequence, const std::string& remote,
                     const std::string& ticks, const std::string& executable,
                     int secondsOffset) {
        auto value = observation(sequence, rescue::Severity::Info, "network", secondsOffset);
        value.pid = 501;
        value.attributes.emplace("backend", "conntrack");
        value.attributes.emplace("network_event", "connection_opened");
        value.attributes.emplace("remote_endpoint", remote);
        value.attributes.emplace("start_time_ticks", ticks);
        value.attributes.emplace("executable", executable);
        burstHistory.push_back(value);
        rescue::correlateObservationBounded(burstHistory.back(), findings, burstHistory,
                                            burstCases, 8U, 120);
    };
    burst(20U, "198.51.100.20:443", "700", "/usr/bin/curl", 20);
    burst(21U, "198.51.100.21:443", "700", "/usr/bin/curl", 21);
    burst(22U, "198.51.100.22:443", "700", "/usr/bin/curl", 22);
    const std::string burstId = "pid:501:700:kernel-network-burst";
    require(burstCases.count(burstId) == 1U,
            "generic multi-endpoint burst must retain an identity-bound case");
    require(burstCases.at(burstId).occurrenceCount == 1U &&
                burstCases.at(burstId).signals.count("exact-process-identity") == 1U,
            "one sustained fan-out episode must be coalesced and identity labeled");
    burst(23U, "198.51.100.23:443", "700", "/usr/bin/curl", 23);
    require(burstCases.at(burstId).occurrenceCount == 1U,
            "additional connections inside the same correlation window must not inflate occurrences");

    std::map<std::string, rescue::IncidentCase> reusedPidCases;
    std::vector<rescue::Observation> reusedHistory;
    auto reused = [&](std::uint64_t sequence, const std::string& remote,
                      const std::string& ticks, int secondsOffset) {
        auto value = observation(sequence, rescue::Severity::Info, "network", secondsOffset);
        value.pid = 601;
        value.attributes.emplace("backend", "conntrack");
        value.attributes.emplace("network_event", "connection_opened");
        value.attributes.emplace("remote_endpoint", remote);
        value.attributes.emplace("start_time_ticks", ticks);
        value.attributes.emplace("executable", "/usr/bin/curl");
        reusedHistory.push_back(value);
        rescue::correlateObservationBounded(reusedHistory.back(), findings, reusedHistory,
                                            reusedPidCases, 8U, 120);
    };
    reused(30U, "198.51.100.30:443", "800", 30);
    reused(31U, "198.51.100.31:443", "800", 31);
    reused(32U, "198.51.100.32:443", "801", 32);
    require(reusedPidCases.empty(),
            "PID reuse must not combine different start-time identities into one network burst");

    std::map<std::string, rescue::IncidentCase> browserCases;
    std::vector<rescue::Observation> browserHistory;
    auto browser = [&](std::uint64_t sequence, const std::string& remote,
                       const std::string& executable, int secondsOffset) {
        auto value = observation(sequence, rescue::Severity::Info, "network", secondsOffset);
        value.pid = 701;
        value.attributes.emplace("backend", "conntrack");
        value.attributes.emplace("network_event", "connection_opened");
        value.attributes.emplace("remote_endpoint", remote);
        value.attributes.emplace("start_time_ticks", "900");
        value.attributes.emplace("executable", executable);
        browserHistory.push_back(value);
        rescue::correlateObservationBounded(browserHistory.back(), findings, browserHistory,
                                            browserCases, 8U, 120);
    };
    browser(40U, "203.0.113.40:443", "/snap/firefox/999/usr/lib/firefox/firefox", 40);
    browser(41U, "203.0.113.41:443", "/snap/firefox/999/usr/lib/firefox/firefox", 41);
    browser(42U, "203.0.113.42:443", "/snap/firefox/999/usr/lib/firefox/firefox", 42);
    require(browserCases.count("pid:701:900:kernel-network-burst") == 0U,
            "recognized packaged browser fan-out must not create a standalone generic burst case");

    std::map<std::string, rescue::IncidentCase> forgedBrowserCases;
    std::vector<rescue::Observation> forgedBrowserHistory;
    auto forgedBrowser = [&](std::uint64_t sequence, const std::string& remote, int secondsOffset) {
        auto value = observation(sequence, rescue::Severity::Info, "network", secondsOffset);
        value.pid = 702;
        value.attributes.emplace("backend", "conntrack");
        value.attributes.emplace("network_event", "connection_opened");
        value.attributes.emplace("remote_endpoint", remote);
        value.attributes.emplace("start_time_ticks", "901");
        value.attributes.emplace("executable", "/tmp/firefox");
        forgedBrowserHistory.push_back(value);
        rescue::correlateObservationBounded(forgedBrowserHistory.back(), findings,
                                            forgedBrowserHistory, forgedBrowserCases, 8U, 120);
    };
    forgedBrowser(50U, "203.0.113.50:443", 50);
    forgedBrowser(51U, "203.0.113.51:443", 51);
    forgedBrowser(52U, "203.0.113.52:443", 52);
    require(forgedBrowserCases.count("pid:702:901:kernel-network-burst") == 1U,
            "a browser-looking executable outside recognized packaged roots must fail closed");

    // Browser workload context never weakens the independent exact-identity
    // executable-memory/network correlation.
    std::map<std::string, rescue::Finding> browserFindings;
    rescue::Finding browserWx;
    browserWx.active = true;
    browserWx.category = "memory";
    browserFindings.emplace("memory-wx:703:902", browserWx);
    std::map<std::string, rescue::IncidentCase> browserSignalCases;
    std::vector<rescue::Observation> browserSignalHistory;
    for (std::uint64_t sequence = 60U; sequence <= 62U; ++sequence) {
        auto value = observation(sequence, rescue::Severity::Info, "network",
                                 static_cast<int>(sequence));
        value.pid = 703;
        value.attributes.emplace("backend", "conntrack");
        value.attributes.emplace("network_event", "connection_opened");
        value.attributes.emplace("remote_endpoint",
                                 "203.0.113." + std::to_string(sequence) + ":443");
        value.attributes.emplace("start_time_ticks", "902");
        value.attributes.emplace("executable", "/usr/lib/firefox/firefox");
        browserSignalHistory.push_back(value);
        rescue::correlateObservationBounded(browserSignalHistory.back(), browserFindings,
                                            browserSignalHistory, browserSignalCases, 8U, 120);
    }
    require(browserSignalCases.count("pid:703:902:executable-memory-network") == 1U &&
                browserSignalCases.at("pid:703:902:executable-memory-network").severity ==
                    rescue::Severity::High,
            "browser workload context must not suppress independent suspicious-memory correlation");
    require(browserSignalCases.count("pid:703:902:kernel-network-burst") == 0U,
            "the redundant generic browser burst remains suppressed when a stronger exact signal exists");

    std::map<std::string, rescue::IncidentCase> bounded;
    rescue::correlateObservationBounded(network, findings, history, bounded, 1U, 120);
    rescue::correlateObservationBounded(package, findings, history, bounded, 1U, 120);
    require(bounded.size() == 1U, "incident count must respect configured bound");

    const std::time_t later = incidents.at("global:package-integrity").lastSeen + 301;
    findings.clear();
    const auto resolved = rescue::refreshIncidentCases(incidents, findings, later, 300);
    require(std::find(resolved.begin(), resolved.end(), "global:package-integrity") != resolved.end() &&
                !incidents.at("global:package-integrity").active &&
                incidents.at("global:package-integrity").resolvedAt == later,
            "inactive supporting state resolves an incident after the configured interval");

    rescue::Finding packageFinding;
    packageFinding.active = true;
    packageFinding.category = "package-integrity";
    findings.emplace("package:test", packageFinding);
    rescue::Finding activeMemory;
    activeMemory.active = true;
    activeMemory.category = "memory";
    findings.emplace("memory-wx:42:12345", activeMemory);
    incidents.at("global:package-integrity").active = true;
    incidents.at("global:package-integrity").resolvedAt = 0;
    const auto held = rescue::refreshIncidentCases(incidents, findings, later + 301, 300);
    require(std::find(held.begin(), held.end(), "global:package-integrity") == held.end() &&
                incidents.at("global:package-integrity").active,
            "active supporting state prevents automatic incident resolution");

    require(std::find(held.begin(), held.end(), "pid:42:12345:executable-memory-network") == held.end() &&
                incidents.at("pid:42:12345:executable-memory-network").active,
            "active executable-memory state prevents automatic memory/network incident resolution");

    const auto previousOccurrences = incidents.at("global:package-integrity").occurrenceCount;
    rescue::correlateObservationBounded(package, findings, history, incidents, 8U, 120);
    require(incidents.at("global:package-integrity").occurrenceCount == previousOccurrences + 1U &&
                incidents.at("global:package-integrity").active,
            "repeated evidence reopens and increments the existing bounded incident");

    std::cout << "Correlation tests passed.\n";
    return 0;
}
