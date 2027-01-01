#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace rescue {

struct ObservationParseLimits {
    std::size_t maxInputBytes{1024 * 1024};
    std::size_t maxDepth{32};
    std::size_t maxStringBytes{64 * 1024};
    std::size_t maxAttributes{128};
};

struct ObservationParseResult {
    std::optional<Observation> observation;
    std::string error;
};

std::string observationToJson(const Observation& observation);
ObservationParseResult observationFromJson(
    std::string_view json,
    const ObservationParseLimits& limits = ObservationParseLimits{});

std::time_t observationWallTime(const Observation& observation);

} // namespace rescue
