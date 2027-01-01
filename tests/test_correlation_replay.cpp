#include "rescue/correlation.hpp"
#include "rescue/observation.hpp"

#include <cstdlib>
#include <fstream>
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
}

int main() {
    std::ifstream input("tests/fixtures/correlation-replay.jsonl");
    require(static_cast<bool>(input), "replay fixture must open");
    std::map<std::string, rescue::Finding> findings;
    std::map<std::string, rescue::IncidentCase> incidents;
    std::vector<rescue::Observation> history;
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty()) continue;
        const auto parsed = rescue::observationFromJson(line);
        require(parsed.observation.has_value(), "replay observation must parse");
        history.push_back(*parsed.observation);
        rescue::correlateObservationBounded(history.back(), findings, history,
                                             incidents, 16U, 120);
    }
    const auto found = incidents.find("pid:55:777:kernel-network-burst");
    require(found != incidents.end(), "replayed conntrack burst must create a case");
    require(found->second.confidence == "medium" &&
                found->second.evidenceSequences ==
                    std::vector<std::uint64_t>({101U, 102U, 103U}),
            "replayed case must preserve ordered evidence sequences");
    require(found->second.signals.count("kernel-network-events") == 1U &&
                found->second.signals.count("multiple-remote-endpoints") == 1U &&
                found->second.signals.count("exact-process-identity") == 1U,
            "replayed case must preserve explainable signals");
    std::cout << "Correlation replay tests passed.\n";
    return 0;
}
