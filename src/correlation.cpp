#include "rescue/app.hpp"

#include "rescue/correlation.hpp"

namespace rescue {

void RescueApp::correlateObservation(const Observation& observation) {
    const auto challenge = observation.attributes.find("coverage_challenge_id");
    const auto challengeTelemetry = observation.attributes.find("coverage_challenge_telemetry");
    if (observation.source == "coverage-challenge" || challenge != observation.attributes.end() ||
        (challengeTelemetry != observation.attributes.end() && challengeTelemetry->second == "true")) {
        return;
    }
    correlateObservationBounded(observation, findings_, observations_, incidents_,
                                options_.maxIncidentCases, options_.incidentWindowSeconds);
}

} // namespace rescue
