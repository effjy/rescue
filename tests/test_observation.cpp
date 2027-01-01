#include "rescue/observation.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

rescue::Observation sampleObservation() {
    rescue::Observation observation;
    observation.sequence = 42;
    observation.wallTime = rescue::WallClock::time_point(std::chrono::milliseconds(1700000000123LL));
    observation.monotonicNanoseconds = 987654321ULL;
    observation.type = rescue::ObservationType::Process;
    observation.severity = rescue::Severity::Medium;
    observation.source = "process";
    observation.message = "Started test <process> \"safely\"";
    observation.pid = 1234;
    observation.parentPid = 12;
    observation.uid = 1000;
    observation.attributes = {{"executable", "/tmp/test"}, {"unicode", "Rescue 🛡"}};
    return observation;
}

void testRoundTrip() {
    const auto original = sampleObservation();
    const std::string json = rescue::observationToJson(original);
    const auto parsed = rescue::observationFromJson(json);
    expect(parsed.observation.has_value(), "serialized observation parses successfully");
    if (!parsed.observation) return;
    const auto& value = *parsed.observation;
    expect(value.schemaVersion == rescue::kObservationSchemaVersion, "schema version round-trips");
    expect(value.sequence == original.sequence, "sequence round-trips");
    expect(value.monotonicNanoseconds == original.monotonicNanoseconds,
           "monotonic timestamp round-trips");
    expect(value.type == original.type, "observation type round-trips");
    expect(value.severity == original.severity, "severity round-trips");
    expect(value.source == original.source, "source round-trips");
    expect(value.message == original.message, "message round-trips");
    expect(value.pid == original.pid, "PID round-trips");
    expect(value.parentPid == original.parentPid, "parent PID round-trips");
    expect(value.uid == original.uid, "UID round-trips");
    expect(value.attributes == original.attributes, "attributes round-trip");
}

void testUnknownFieldCompatibility() {
    std::string json = rescue::observationToJson(sampleObservation());
    json.insert(json.size() - 1, ",\"future_field\":{\"nested\":[1,true,null]}");
    const auto parsed = rescue::observationFromJson(json);
    expect(parsed.observation.has_value(), "unknown fields are ignored for forward compatibility");
}

void testMalformedInput() {
    const auto malformed = rescue::observationFromJson("{\"schema_version\":1");
    expect(!malformed.observation, "unterminated JSON is rejected");
    expect(!malformed.error.empty(), "malformed JSON returns an error message");

    const auto duplicate = rescue::observationFromJson(
        "{\"schema_version\":1,\"schema_version\":1}");
    expect(!duplicate.observation, "duplicate JSON keys are rejected");
}

void testSchemaAndLimits() {
    std::string json = rescue::observationToJson(sampleObservation());
    const std::string old = "\"schema_version\":1";
    json.replace(json.find(old), old.size(), "\"schema_version\":99");
    const auto unsupported = rescue::observationFromJson(json);
    expect(!unsupported.observation, "unsupported schema versions are rejected");

    rescue::ObservationParseLimits small;
    small.maxInputBytes = 20;
    const auto oversized = rescue::observationFromJson(
        rescue::observationToJson(sampleObservation()), small);
    expect(!oversized.observation, "input byte limit is enforced");

    rescue::ObservationParseLimits shallow;
    shallow.maxDepth = 2;
    std::string nested = rescue::observationToJson(sampleObservation());
    nested.insert(nested.size() - 1, ",\"future\":{\"a\":{\"b\":1}}");
    const auto tooDeep = rescue::observationFromJson(nested, shallow);
    expect(!tooDeep.observation, "nesting depth limit is enforced even for unknown fields");

    rescue::ObservationParseLimits fewAttributes;
    fewAttributes.maxAttributes = 1;
    const auto tooManyAttributes = rescue::observationFromJson(
        rescue::observationToJson(sampleObservation()), fewAttributes);
    expect(!tooManyAttributes.observation, "attribute count limit is enforced");
}

void testRequiredFields() {
    const auto missing = rescue::observationFromJson(
        "{\"schema_version\":1,\"sequence\":1,\"wall_time_unix_ms\":0,"
        "\"monotonic_ns\":0,\"type\":\"system\",\"severity\":\"INFO\","
        "\"source\":\"test\"}");
    expect(!missing.observation, "missing message field is rejected");
}

} // namespace

int main() {
    testRoundTrip();
    testUnknownFieldCompatibility();
    testMalformedInput();
    testSchemaAndLimits();
    testRequiredFields();

    if (failures != 0) {
        std::cerr << failures << " observation test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue observation tests passed.\n";
    return EXIT_SUCCESS;
}
