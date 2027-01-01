#include "rescue/runtime.hpp"

#include <atomic>

namespace rescue {
namespace {
std::atomic<bool> stopFlag{false};
}

void handleSignal(int) {
    stopFlag.store(true);
}

bool stopRequested() {
    return stopFlag.load();
}

void resetStopRequest() {
    stopFlag.store(false);
}

} // namespace rescue
