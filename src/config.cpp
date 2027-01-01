#include "rescue/config.hpp"
#include "rescue/default_config_text.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>

namespace rescue {
namespace {

std::string lowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

bool parseInteger(const std::string& value, long long& result) {
    const std::string cleaned = trim(value);
    if (cleaned.empty()) return false;
    const auto conversion = std::from_chars(cleaned.data(), cleaned.data() + cleaned.size(), result);
    return conversion.ec == std::errc{} && conversion.ptr == cleaned.data() + cleaned.size();
}

bool parseBoolean(const std::string& value, bool& result) {
    const std::string cleaned = lowerCopy(trim(value));
    if (cleaned == "true" || cleaned == "yes" || cleaned == "on" || cleaned == "1") {
        result = true;
        return true;
    }
    if (cleaned == "false" || cleaned == "no" || cleaned == "off" || cleaned == "0") {
        result = false;
        return true;
    }
    return false;
}

bool decodeQuotedValue(const std::string& input, std::string& output, std::string& error) {
    if (input.size() < 2 || input.front() != '"' || input.back() != '"') {
        error = "quoted value is missing a closing quote";
        return false;
    }
    output.clear();
    for (std::size_t index = 1; index + 1 < input.size(); ++index) {
        const char character = input[index];
        if (character != '\\') {
            output.push_back(character);
            continue;
        }
        if (index + 2 >= input.size()) {
            error = "incomplete escape in quoted value";
            return false;
        }
        const char escaped = input[++index];
        switch (escaped) {
            case '\\': output.push_back('\\'); break;
            case '"': output.push_back('"'); break;
            case 'n': output.push_back('\n'); break;
            case 'r': output.push_back('\r'); break;
            case 't': output.push_back('\t'); break;
            default:
                error = std::string("unsupported escape \\") + escaped + " in quoted value";
                return false;
        }
    }
    return true;
}

bool parseStringValue(const std::string& raw, std::string& value, std::string& error) {
    const std::string cleaned = trim(raw);
    if (cleaned.empty()) {
        value.clear();
        return true;
    }
    if (cleaned.front() == '"') return decodeQuotedValue(cleaned, value, error);
    value = cleaned;
    return true;
}

bool assignInteger(const std::string& fullKey, const std::string& raw,
                   long long minimum, long long maximum, int& destination,
                   ConfigError& error, std::size_t line) {
    long long value = 0;
    if (!parseInteger(raw, value)) {
        error = {line, fullKey + " must be an integer"};
        return false;
    }
    if (value < minimum || value > maximum) {
        error = {line, fullKey + " must be between " + std::to_string(minimum) +
                       " and " + std::to_string(maximum)};
        return false;
    }
    destination = static_cast<int>(value);
    return true;
}

bool assignSize(const std::string& fullKey, const std::string& raw,
                std::size_t minimum, std::size_t maximum, std::size_t& destination,
                ConfigError& error, std::size_t line) {
    long long value = 0;
    if (!parseInteger(raw, value) || value < 0) {
        error = {line, fullKey + " must be a non-negative integer"};
        return false;
    }
    const auto converted = static_cast<unsigned long long>(value);
    if (converted < minimum || converted > maximum) {
        error = {line, fullKey + " must be between " + std::to_string(minimum) +
                       " and " + std::to_string(maximum)};
        return false;
    }
    destination = static_cast<std::size_t>(converted);
    return true;
}

bool assignBoolean(const std::string& fullKey, const std::string& raw,
                   bool& destination, ConfigError& error, std::size_t line) {
    if (!parseBoolean(raw, destination)) {
        error = {line, fullKey + " must be true or false"};
        return false;
    }
    return true;
}

} // namespace

std::string defaultConfigText() {
    return generated::kDefaultConfigText;
}

bool parseConfig(std::istream& input, Options& options, ConfigError& error) {
    std::string section;
    std::set<std::string> seenKeys;
    std::string line;
    std::size_t lineNumber = 0;

    while (std::getline(input, line)) {
        ++lineNumber;
        std::string cleaned = trim(line);
        if (cleaned.empty() || cleaned.front() == '#' || cleaned.front() == ';') continue;

        if (cleaned.front() == '[') {
            if (cleaned.back() != ']') {
                error = {lineNumber, "section header is missing closing ']'"};
                return false;
            }
            section = lowerCopy(trim(cleaned.substr(1, cleaned.size() - 2)));
            if (section != "monitor" && section != "observations" &&
                section != "reports" && section != "archive" &&
                section != "persistence" && section != "baseline" && section != "collector" &&
                section != "coverage" && section != "correlation" && section != "ui") {
                error = {lineNumber, "unknown configuration section '" + section + "'"};
                return false;
            }
            continue;
        }

        const std::size_t equals = cleaned.find('=');
        if (equals == std::string::npos) {
            error = {lineNumber, "expected key = value"};
            return false;
        }
        if (section.empty()) {
            error = {lineNumber, "configuration key appears before any section"};
            return false;
        }

        const std::string key = lowerCopy(trim(cleaned.substr(0, equals)));
        const std::string rawValue = cleaned.substr(equals + 1);
        if (key.empty()) {
            error = {lineNumber, "configuration key cannot be empty"};
            return false;
        }
        const std::string fullKey = section + "." + key;
        if (!seenKeys.insert(fullKey).second) {
            error = {lineNumber, "duplicate configuration key '" + fullKey + "'"};
            return false;
        }

        if (fullKey == "monitor.calibration_seconds") {
            if (!assignInteger(fullKey, rawValue, 1, 3600, options.calibrationSeconds, error, lineNumber)) return false;
        } else if (fullKey == "monitor.refresh_ms") {
            if (!assignInteger(fullKey, rawValue, 50, 5000, options.refreshMs, error, lineNumber)) return false;
        } else if (fullKey == "monitor.process_scan_ms") {
            if (!assignInteger(fullKey, rawValue, 100, 60000, options.processScanMs, error, lineNumber)) return false;
        } else if (fullKey == "monitor.socket_scan_ms") {
            if (!assignInteger(fullKey, rawValue, 100, 60000, options.socketScanMs, error, lineNumber)) return false;
        } else if (fullKey == "monitor.integrity_scan_ms") {
            if (!assignInteger(fullKey, rawValue, 500, 600000, options.integrityScanMs, error, lineNumber)) return false;
        } else if (fullKey == "monitor.mismatch_scan_ms") {
            if (!assignInteger(fullKey, rawValue, 1000, 600000, options.mismatchScanMs, error, lineNumber)) return false;
        } else if (fullKey == "monitor.metrics_scan_ms") {
            if (!assignInteger(fullKey, rawValue, 100, 60000, options.metricsScanMs, error, lineNumber)) return false;
        } else if (fullKey == "observations.max_entries") {
            if (!assignSize(fullKey, rawValue, 100, 1000000, options.maxObservations, error, lineNumber)) return false;
        } else if (fullKey == "observations.trim_entries") {
            if (!assignSize(fullKey, rawValue, 1, 1000000, options.trimObservations, error, lineNumber)) return false;
        } else if (fullKey == "observations.max_json_bytes") {
            if (!assignSize(fullKey, rawValue, 1024, 16 * 1024 * 1024,
                            options.maxObservationJsonBytes, error, lineNumber)) return false;
        } else if (fullKey == "observations.max_json_depth") {
            if (!assignSize(fullKey, rawValue, 4, 128,
                            options.maxObservationJsonDepth, error, lineNumber)) return false;
        } else if (fullKey == "observations.max_string_bytes") {
            if (!assignSize(fullKey, rawValue, 256, 1024 * 1024,
                            options.maxObservationStringBytes, error, lineNumber)) return false;
        } else if (fullKey == "observations.max_attributes") {
            if (!assignSize(fullKey, rawValue, 0, 4096,
                            options.maxObservationAttributes, error, lineNumber)) return false;
        } else if (fullKey == "reports.directory") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            if (value.empty()) {
                error = {lineNumber, fullKey + " cannot be empty"};
                return false;
            }
            options.reportDirectory = value;
        } else if (fullKey == "reports.include_structured_metadata") {
            if (!assignBoolean(fullKey, rawValue, options.includeStructuredMetadata, error, lineNumber)) return false;
        } else if (fullKey == "reports.recent_observation_rows") {
            if (!assignSize(fullKey, rawValue, 0, 100000,
                            options.reportRecentObservationRows, error, lineNumber)) return false;
        } else if (fullKey == "reports.priority_observation_rows") {
            if (!assignSize(fullKey, rawValue, 0, 100000,
                            options.reportPriorityObservationRows, error, lineNumber)) return false;
        } else if (fullKey == "reports.persistence_rows") {
            if (!assignSize(fullKey, rawValue, 0, 100000,
                            options.reportPersistenceRows, error, lineNumber)) return false;
        } else if (fullKey == "reports.memory_map_rows") {
            if (!assignSize(fullKey, rawValue, 0, 100000,
                            options.reportMemoryMapRows, error, lineNumber)) return false;
        } else if (fullKey == "reports.evidence_private_key") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            options.evidencePrivateKeyPath = value;
        } else if (fullKey == "reports.evidence_directory") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            options.evidenceDirectory = value;
        } else if (fullKey == "reports.evidence_rotate_seconds") {
            if (!assignInteger(fullKey, rawValue, 0, 86400,
                               options.evidenceRotateSeconds, error, lineNumber)) return false;
        } else if (fullKey == "archive.enabled") {
            if (!assignBoolean(fullKey, rawValue, options.archiveEnabled, error, lineNumber)) return false;
        } else if (fullKey == "archive.directory") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            options.archiveDirectory = value;
        } else if (fullKey == "archive.segment_bytes") {
            if (!assignSize(fullKey, rawValue, 64U * 1024U, 1024U * 1024U * 1024U,
                            options.archiveSegmentBytes, error, lineNumber)) return false;
        } else if (fullKey == "archive.segment_seconds") {
            if (!assignInteger(fullKey, rawValue, 30, 86400,
                               options.archiveSegmentSeconds, error, lineNumber)) return false;
        } else if (fullKey == "archive.max_bytes") {
            if (!assignSize(fullKey, rawValue, 16U * 1024U * 1024U,
                            static_cast<std::size_t>(1024ULL * 1024ULL * 1024ULL * 1024ULL),
                            options.archiveMaxBytes, error, lineNumber)) return false;
        } else if (fullKey == "archive.compression_level") {
            if (!assignInteger(fullKey, rawValue, 1, 9,
                               options.archiveCompressionLevel, error, lineNumber)) return false;
        } else if (fullKey == "archive.flush_records") {
            if (!assignSize(fullKey, rawValue, 1, 100000,
                            options.archiveFlushRecords, error, lineNumber)) return false;
        } else if (fullKey == "persistence.watch_max") {
            if (!assignSize(fullKey, rawValue, 32, 1048576,
                            options.persistenceWatchMax, error, lineNumber)) return false;
        } else if (fullKey == "persistence.watch_rebuild_seconds") {
            if (!assignInteger(fullKey, rawValue, 10, 86400,
                               options.persistenceWatchRebuildSeconds, error, lineNumber)) return false;
        } else if (fullKey == "baseline.path") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            options.baselinePath = value;
        } else if (fullKey == "baseline.public_key") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            options.baselinePublicKeyPath = value;
        } else if (fullKey == "baseline.strict") {
            if (!assignBoolean(fullKey, rawValue, options.strictBaseline, error, lineNumber)) return false;
        } else if (fullKey == "baseline.max_file_bytes") {
            if (!assignSize(fullKey, rawValue, 4096, 256 * 1024 * 1024,
                            options.baselineMaxFileBytes, error, lineNumber)) return false;
        } else if (fullKey == "baseline.max_entries") {
            if (!assignSize(fullKey, rawValue, 100, 1000000,
                            options.baselineMaxEntries, error, lineNumber)) return false;
        } else if (fullKey == "collector.mode") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            value = lowerCopy(value);
            const auto mode = collectorModeFromName(value);
            if (!mode) {
                error = {lineNumber, fullKey + " must be auto, direct, or socket"};
                return false;
            }
            options.collectorMode = *mode;
        } else if (fullKey == "collector.socket") {
            std::string value;
            std::string parseError;
            if (!parseStringValue(rawValue, value, parseError)) {
                error = {lineNumber, fullKey + ": " + parseError};
                return false;
            }
            if (value.empty()) {
                error = {lineNumber, fullKey + " cannot be empty"};
                return false;
            }
            options.collectorSocketPath = value;
        } else if (fullKey == "collector.require") {
            if (!assignBoolean(fullKey, rawValue, options.requireCollector, error, lineNumber)) return false;
        } else if (fullKey == "collector.allow_unprivileged_peer") {
            if (!assignBoolean(fullKey, rawValue, options.allowUnprivilegedCollector, error, lineNumber)) return false;
        } else if (fullKey == "collector.max_frame_bytes") {
            if (!assignSize(fullKey, rawValue, 4096, 64 * 1024 * 1024,
                            options.collectorMaxFrameBytes, error, lineNumber)) return false;
        } else if (fullKey == "collector.process_event_poll_ms") {
            if (!assignInteger(fullKey, rawValue, 50, 5000,
                               options.processEventPollMs, error, lineNumber)) return false;
        } else if (fullKey == "collector.process_event_max_batch") {
            if (!assignSize(fullKey, rawValue, 1, 10000,
                            options.processEventMaxBatch, error, lineNumber)) return false;
        } else if (fullKey == "collector.process_event_loss_resolve_seconds") {
            if (!assignInteger(fullKey, rawValue, 30, 86400,
                               options.processEventLossResolveSeconds, error, lineNumber)) return false;
        } else if (fullKey == "collector.process_reconciliation_escalation_scans") {
            if (!assignInteger(fullKey, rawValue, 2, 100,
                               options.processReconciliationEscalationScans,
                               error, lineNumber)) return false;
        } else if (fullKey == "collector.process_reconciliation_stale_scans") {
            if (!assignInteger(fullKey, rawValue, 1, 100,
                               options.processReconciliationStaleScans,
                               error, lineNumber)) return false;
        } else if (fullKey == "collector.process_reconciliation_max_details") {
            if (!assignSize(fullKey, rawValue, 1, 1024,
                            options.processReconciliationMaxDetails,
                            error, lineNumber)) return false;
        } else if (fullKey == "collector.network_event_poll_ms") {
            if (!assignInteger(fullKey, rawValue, 50, 5000,
                               options.networkEventPollMs, error, lineNumber)) return false;
        } else if (fullKey == "collector.network_event_max_batch") {
            if (!assignSize(fullKey, rawValue, 1, 10000,
                            options.networkEventMaxBatch, error, lineNumber)) return false;
        } else if (fullKey == "coverage.active_challenges") {
            if (!assignBoolean(fullKey, rawValue, options.coverageChallengesEnabled,
                               error, lineNumber)) return false;
        } else if (fullKey == "coverage.challenge_interval_seconds") {
            if (!assignInteger(fullKey, rawValue, 10, 86400,
                               options.coverageChallengeIntervalSeconds, error, lineNumber)) return false;
        } else if (fullKey == "coverage.challenge_jitter_seconds") {
            if (!assignInteger(fullKey, rawValue, 0, 3600,
                               options.coverageChallengeJitterSeconds, error, lineNumber)) return false;
        } else if (fullKey == "coverage.challenge_lifetime_ms") {
            if (!assignInteger(fullKey, rawValue, 1000, 10000,
                               options.coverageChallengeLifetimeMs, error, lineNumber)) return false;
        } else if (fullKey == "coverage.challenge_deadline_ms") {
            if (!assignInteger(fullKey, rawValue, 2000, 30000,
                               options.coverageChallengeDeadlineMs, error, lineNumber)) return false;
        } else if (fullKey == "coverage.challenge_max_per_watch") {
            if (!assignSize(fullKey, rawValue, 1, 1000,
                            options.coverageChallengeMaxPerWatch, error, lineNumber)) return false;
        } else if (fullKey == "correlation.max_cases") {
            if (!assignSize(fullKey, rawValue, 1, 10000,
                            options.maxIncidentCases, error, lineNumber)) return false;
        } else if (fullKey == "correlation.window_seconds") {
            if (!assignInteger(fullKey, rawValue, 1, 3600,
                               options.incidentWindowSeconds, error, lineNumber)) return false;
        } else if (fullKey == "correlation.resolve_seconds") {
            if (!assignInteger(fullKey, rawValue, 30, 86400,
                               options.incidentResolveSeconds, error, lineNumber)) return false;
        } else if (fullKey == "ui.color") {
            if (!assignBoolean(fullKey, rawValue, options.color, error, lineNumber)) return false;
        } else {
            error = {lineNumber, "unknown configuration key '" + fullKey + "'"};
            return false;
        }
    }

    std::string validationError;
    if (!validateOptions(options, validationError)) {
        error = {lineNumber, validationError};
        return false;
    }
    return true;
}

bool loadConfigFile(const std::string& path, Options& options, ConfigError& error) {
    std::ifstream input(path);
    if (!input) {
        error = {0, "could not open configuration file '" + path + "'"};
        return false;
    }
    if (!parseConfig(input, options, error)) return false;
    options.configPath = path;
    options.configLoaded = true;
    return true;
}

bool validateOptions(const Options& options, std::string& error) {
    if (options.trimObservations > options.maxObservations) {
        error = "observations.trim_entries cannot exceed observations.max_entries";
        return false;
    }
    if (options.reportDirectory.empty()) {
        error = "reports.directory cannot be empty";
        return false;
    }
    if (options.archiveEnabled && options.archiveSegmentBytes == 0U) {
        error = "archive.segment_bytes must be greater than zero";
        return false;
    }
    if (options.evidenceRotateSeconds > 0 &&
        (options.evidencePrivateKeyPath.empty() || options.evidenceDirectory.empty())) {
        error = "evidence rotation requires reports.evidence_private_key and reports.evidence_directory";
        return false;
    }
    if (options.baselinePath.empty() != options.baselinePublicKeyPath.empty()) {
        error = "baseline.path and baseline.public_key must either both be set or both be empty";
        return false;
    }
    if (options.collectorSocketPath.empty()) {
        error = "collector.socket cannot be empty";
        return false;
    }
    if (options.requireCollector && options.collectorMode == CollectorMode::Direct) {
        error = "collector.require cannot be true when collector.mode is direct";
        return false;
    }
    if (options.coverageChallengeJitterSeconds > options.coverageChallengeIntervalSeconds / 2) {
        error = "coverage.challenge_jitter_seconds cannot exceed half the challenge interval";
        return false;
    }
    if (options.coverageChallengeDeadlineMs < options.coverageChallengeLifetimeMs + 500) {
        error = "coverage.challenge_deadline_ms must be at least 500 ms longer than challenge_lifetime_ms";
        return false;
    }
    return true;
}

} // namespace rescue
