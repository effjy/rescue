#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

namespace rescue {

void correlateObservationBounded(const Observation& observation,
                                 const std::map<std::string, Finding>& findings,
                                 const std::vector<Observation>& history,
                                 std::map<std::string, IncidentCase>& incidents,
                                 std::size_t maximumCases,
                                 int windowSeconds);

std::vector<std::string> refreshIncidentCases(
    std::map<std::string, IncidentCase>& incidents,
    const std::map<std::string, Finding>& findings,
    std::time_t now,
    int resolveSeconds);

} // namespace rescue
