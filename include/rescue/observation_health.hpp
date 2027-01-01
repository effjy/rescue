#pragma once

#include "rescue/executable_memory_provenance.hpp"
#include "rescue/network_events.hpp"
#include "rescue/process_events.hpp"

#include <cstdint>

namespace rescue {

// Bounded retention-ring turnover is not observation loss by itself. Loss is
// represented only by explicit producer/kernel/socket/cursor loss signals.
inline std::uint64_t processEventLossTotal(const ProcessEventBatch& health,
                                           std::uint64_t cursorLoss) {
    return health.droppedEvents + cursorLoss;
}

inline std::uint64_t networkEventLossTotal(const NetworkEventBatch& health,
                                           std::uint64_t cursorLoss) {
    return health.droppedEvents + cursorLoss;
}

inline bool processEventStreamHealthy(const ProcessEventBatch& health,
                                      std::uint64_t cursorLoss) {
    return health.available && health.subscribed &&
           processEventLossTotal(health, cursorLoss) == 0U;
}

inline bool executableMemoryObservationComplete(
    const ExecutableMemoryProvenanceSnapshot& snapshot) {
    return snapshot.memoryCoverageComplete && snapshot.boundedOmitted == 0U;
}

} // namespace rescue
