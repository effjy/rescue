#pragma once

namespace rescue {

void handleSignal(int signalNumber);
bool stopRequested();
void resetStopRequest();

} // namespace rescue
