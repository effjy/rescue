#include "rescue/persistence_semantics.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace rescue {
namespace {


bool allCharacters(const std::string& value, bool (*predicate)(unsigned char)) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [&](char character) {
        return predicate(static_cast<unsigned char>(character));
    });
}

bool decimalCharacter(unsigned char character) {
    return std::isdigit(character) != 0;
}

bool octalCharacter(unsigned char character) {
    return character >= static_cast<unsigned char>('0') &&
           character <= static_cast<unsigned char>('7');
}

bool hexadecimalCharacter(unsigned char character) {
    return std::isxdigit(character) != 0;
}

template <typename Integer>
bool parseInteger(const std::string& value, int base, Integer& result) {
    if (value.empty()) return false;
    const char* const begin = value.data();
    const char* const end = begin + value.size();
    const auto parsed = std::from_chars(begin, end, result, base);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

bool validMode(const std::string& value) {
    if (value.empty() || value.size() > 4U ||
        !allCharacters(value, octalCharacter)) return false;
    std::uint32_t parsed = 0U;
    return parseInteger(value, 8, parsed) && parsed <= 07777U;
}

bool validUnsignedDecimal(const std::string& value, std::uint64_t maximum) {
    if (!allCharacters(value, decimalCharacter)) return false;
    std::uint64_t parsed = 0U;
    return parseInteger(value, 10, parsed) && parsed <= maximum;
}

bool validSignedDecimal(const std::string& value) {
    if (value.empty()) return false;
    std::int64_t parsed = 0;
    return parseInteger(value, 10, parsed);
}

struct ParsedFingerprint {
    std::map<std::string, std::string> fields;
    std::string kind;
    bool complete{false};
    std::string error;
};

ParsedFingerprint parseFingerprint(const std::string& value) {
    ParsedFingerprint parsed;
    if (value.empty() || value == "missing") {
        parsed.error = "fingerprint is absent";
        return parsed;
    }

    std::size_t offset = 0U;
    while (offset <= value.size()) {
        const std::size_t end = value.find(';', offset);
        const std::string token = value.substr(
            offset, end == std::string::npos ? std::string::npos : end - offset);
        if (token.empty()) {
            parsed.error = "fingerprint contains an empty field";
            return parsed;
        }
        const std::size_t equals = token.find('=');
        if (equals == std::string::npos || equals == 0U) {
            parsed.error = "fingerprint contains a malformed field";
            return parsed;
        }
        const std::string key = token.substr(0U, equals);
        const std::string fieldValue = token.substr(equals + 1U);
        if (!parsed.fields.emplace(key, fieldValue).second) {
            parsed.error = "fingerprint contains a duplicate field";
            return parsed;
        }
        if (end == std::string::npos) break;
        offset = end + 1U;
    }

    static const std::set<std::string> allowed = {
        "mode", "uid", "gid", "size", "mtime", "sha256", "target", "type",
        "category", "setuid", "setgid", "capability"
    };
    for (const auto& [key, fieldValue] : parsed.fields) {
        (void)fieldValue;
        if (allowed.find(key) == allowed.end()) {
            parsed.error = "fingerprint contains unknown field " + key;
            return parsed;
        }
    }

    static const std::vector<std::string> required = {
        "mode", "uid", "gid", "size", "mtime", "category"
    };
    for (const auto& key : required) {
        if (parsed.fields.find(key) == parsed.fields.end()) {
            parsed.error = "fingerprint is missing required field " + key;
            return parsed;
        }
    }
    if (!validMode(parsed.fields.at("mode")) ||
        !validUnsignedDecimal(parsed.fields.at("uid"),
                              std::numeric_limits<std::uint32_t>::max()) ||
        !validUnsignedDecimal(parsed.fields.at("gid"),
                              std::numeric_limits<std::uint32_t>::max()) ||
        !validUnsignedDecimal(parsed.fields.at("size"),
                              static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) ||
        !validSignedDecimal(parsed.fields.at("mtime"))) {
        parsed.error = "fingerprint contains invalid required field values";
        return parsed;
    }
    static const std::set<std::string> categories = {
        "apt-release", "apt-source", "apt-trust", "authorized-keys", "cron",
        "desktop-autostart", "dynamic-loader", "nss", "package-database", "pam",
        "privileged-executable", "shell-startup", "ssh", "systemd-system",
        "systemd-user", "systemd-user-vendor", "systemd-vendor", "user-cron"
    };
    if (categories.find(parsed.fields.at("category")) == categories.end()) {
        parsed.error = "fingerprint contains unknown persistence category " +
            parsed.fields.at("category");
        return parsed;
    }
    for (const auto* flag : {"setuid", "setgid"}) {
        const auto found = parsed.fields.find(flag);
        if (found != parsed.fields.end() && found->second != "true") {
            parsed.error = std::string("fingerprint contains invalid ") + flag + " flag";
            return parsed;
        }
    }
    const auto capability = parsed.fields.find("capability");
    if (capability != parsed.fields.end() &&
        (!allCharacters(capability->second, hexadecimalCharacter) ||
         capability->second.size() % 2U != 0U ||
         capability->second.size() > 512U)) {
        parsed.error = "fingerprint contains invalid capability encoding";
        return parsed;
    }

    const bool hasHash = parsed.fields.find("sha256") != parsed.fields.end();
    const bool hasTarget = parsed.fields.find("target") != parsed.fields.end();
    const bool hasOther = parsed.fields.find("type") != parsed.fields.end();
    const unsigned int kindCount = static_cast<unsigned int>(hasHash) +
        static_cast<unsigned int>(hasTarget) + static_cast<unsigned int>(hasOther);
    if (kindCount != 1U) {
        parsed.error = "fingerprint does not identify exactly one file type";
        return parsed;
    }

    if (hasHash) {
        parsed.kind = "regular";
        const std::string& hash = parsed.fields.at("sha256");
        if (hash.size() != 64U || !allCharacters(hash, hexadecimalCharacter)) {
            parsed.error = "regular-file content hash is unavailable or malformed";
            return parsed;
        }
    } else if (hasTarget) {
        parsed.kind = "symlink";
        if (parsed.fields.at("target").empty()) {
            parsed.error = "symlink target is unavailable";
            return parsed;
        }
    } else {
        parsed.kind = "other";
        parsed.error = "non-regular persistence entry cannot be content-equivalence classified";
        return parsed;
    }

    parsed.complete = true;
    return parsed;
}

std::string normalizedField(const ParsedFingerprint& parsed, const std::string& key) {
    const auto found = parsed.fields.find(key);
    if (found != parsed.fields.end()) return found->second;
    if (key == "setuid" || key == "setgid") return "false";
    if (key == "capability") return "none";
    return {};
}

void compareField(const ParsedFingerprint& baseline, const ParsedFingerprint& current,
                  const std::string& key, std::vector<std::string>& changed) {
    if (normalizedField(baseline, key) != normalizedField(current, key)) {
        changed.push_back(key);
    }
}

} // namespace

PersistenceChangeAssessment assessPersistenceChange(
    const std::string& baselineFingerprint,
    const std::string& currentFingerprint) {
    PersistenceChangeAssessment assessment;
    if (baselineFingerprint == currentFingerprint) {
        assessment.classification = PersistenceChangeClass::Unchanged;
        assessment.reason = "fingerprints are byte-for-byte identical";
        return assessment;
    }

    const ParsedFingerprint baseline = parseFingerprint(baselineFingerprint);
    const ParsedFingerprint current = parseFingerprint(currentFingerprint);
    if (!baseline.complete || !current.complete) {
        assessment.classification = PersistenceChangeClass::IncompleteComparison;
        assessment.reason = !baseline.complete
            ? "baseline " + baseline.error
            : "current " + current.error;
        return assessment;
    }

    if (baseline.kind != current.kind) {
        assessment.classification = PersistenceChangeClass::SecurityRelevantChange;
        assessment.changedFields.push_back("file_type");
        assessment.reason = "persistence entry changed file type";
        return assessment;
    }

    static const std::vector<std::string> securityFields = {
        "mode", "uid", "gid", "size", "category", "setuid", "setgid", "capability"
    };
    for (const auto& field : securityFields) {
        compareField(baseline, current, field, assessment.changedFields);
    }
    if (baseline.kind == "regular") {
        compareField(baseline, current, "sha256", assessment.changedFields);
    } else if (baseline.kind == "symlink") {
        compareField(baseline, current, "target", assessment.changedFields);
    }

    if (!assessment.changedFields.empty()) {
        assessment.classification = PersistenceChangeClass::SecurityRelevantChange;
        assessment.reason = "content or security metadata changed";
        return assessment;
    }

    if (normalizedField(baseline, "mtime") != normalizedField(current, "mtime")) {
        assessment.changedFields.push_back("mtime");
    }
    assessment.classification = PersistenceChangeClass::ContentEquivalentRewrite;
    assessment.reason = assessment.changedFields.empty()
        ? "complete security-relevant fields are equivalent"
        : "only non-security timestamp metadata changed";
    return assessment;
}

PersistencePolicyDecision decidePersistencePolicy(
    const std::string& baselineFingerprint,
    const std::string& currentFingerprint) {
    PersistencePolicyDecision decision;
    decision.assessment = assessPersistenceChange(baselineFingerprint, currentFingerprint);
    if (decision.assessment.classification == PersistenceChangeClass::Unchanged) {
        decision.createFinding = false;
    } else if (decision.assessment.classification ==
               PersistenceChangeClass::ContentEquivalentRewrite) {
        decision.createFinding = false;
        decision.emitInformationalObservation = true;
    }
    return decision;
}

const char* persistenceChangeClassName(PersistenceChangeClass classification) {
    switch (classification) {
        case PersistenceChangeClass::Unchanged: return "unchanged";
        case PersistenceChangeClass::ContentEquivalentRewrite: return "content-equivalent-rewrite";
        case PersistenceChangeClass::SecurityRelevantChange: return "security-relevant-change";
        case PersistenceChangeClass::IncompleteComparison: return "incomplete-comparison";
    }
    return "incomplete-comparison";
}

std::string persistenceChangedFieldsText(const PersistenceChangeAssessment& assessment) {
    std::ostringstream output;
    for (std::size_t index = 0U; index < assessment.changedFields.size(); ++index) {
        if (index != 0U) output << ',';
        output << assessment.changedFields[index];
    }
    return output.str();
}

} // namespace rescue
