#pragma once

#include "rescue/collector_protocol.hpp"
#include "rescue/types.hpp"

namespace rescue {

void mergeBaselineCalibrationSnapshot(Baseline& inventory,
                                      const CollectorSnapshot& snapshot);
void replaceBaselinePolicySnapshot(Baseline& inventory,
                                   const CollectorSnapshot& snapshot);

} // namespace rescue
