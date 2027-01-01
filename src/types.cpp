#include "rescue/types.hpp"

#include <algorithm>
#include <cctype>
#include <limits>

namespace rescue {
namespace {

std::string lowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

} // namespace


const char* collectorModeName(CollectorMode mode) {
    switch (mode) {
        case CollectorMode::Auto: return "auto";
        case CollectorMode::Direct: return "direct";
        case CollectorMode::Socket: return "socket";
    }
    return "auto";
}

std::optional<CollectorMode> collectorModeFromName(const std::string& value) {
    if (value == "auto") return CollectorMode::Auto;
    if (value == "direct") return CollectorMode::Direct;
    if (value == "socket") return CollectorMode::Socket;
    return std::nullopt;
}

const char* severityName(Severity severity) {
    switch (severity) {
        case Severity::Info: return "INFO";
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
    }
    return "INFO";
}

std::optional<Severity> severityFromName(const std::string& name) {
    const std::string value = lowerCopy(name);
    if (value == "info") return Severity::Info;
    if (value == "low") return Severity::Low;
    if (value == "medium") return Severity::Medium;
    if (value == "high") return Severity::High;
    return std::nullopt;
}

int severityColor(Severity severity) {
    switch (severity) {
        case Severity::Info: return 6;
        case Severity::Low: return 2;
        case Severity::Medium: return 3;
        case Severity::High: return 4;
    }
    return 1;
}


PackageIntegrityState packageIntegrityStateFromValue(const std::string& value) {
    const auto separator = value.find(';');
    const std::string prefix = value.substr(0U, separator);
    if (prefix == "ok") return PackageIntegrityState::Verified;
    if (prefix == "mismatch") return PackageIntegrityState::Mismatch;
    if (prefix == "missing") return PackageIntegrityState::Missing;
    if (prefix == "owned-unverified") return PackageIntegrityState::OwnedUnverified;
    if (prefix == "unowned") return PackageIntegrityState::Unowned;
    return PackageIntegrityState::Unknown;
}

const char* packageIntegrityStateName(PackageIntegrityState state) {
    switch (state) {
        case PackageIntegrityState::Verified: return "verified";
        case PackageIntegrityState::Mismatch: return "mismatch";
        case PackageIntegrityState::Missing: return "missing";
        case PackageIntegrityState::OwnedUnverified: return "owned-unverified";
        case PackageIntegrityState::Unowned: return "unowned";
        case PackageIntegrityState::Unknown: return "unknown";
    }
    return "unknown";
}

bool packageIntegrityStateIsFailure(PackageIntegrityState state) {
    return state == PackageIntegrityState::Mismatch ||
           state == PackageIntegrityState::Missing;
}

PackageIntegrityCounts countPackageIntegrityStates(
    const std::map<std::string, std::string>& packageIntegrity) {
    PackageIntegrityCounts counts;
    for (const auto& [key, value] : packageIntegrity) {
        (void)key;
        switch (packageIntegrityStateFromValue(value)) {
            case PackageIntegrityState::Verified: ++counts.verified; break;
            case PackageIntegrityState::Mismatch: ++counts.mismatches; break;
            case PackageIntegrityState::Missing: ++counts.missing; break;
            case PackageIntegrityState::OwnedUnverified: ++counts.ownedUnverified; break;
            case PackageIntegrityState::Unowned: ++counts.unowned; break;
            case PackageIntegrityState::Unknown: ++counts.unknown; break;
        }
    }
    return counts;
}

int integrityScoreFromFindings(const std::map<std::string, Finding>& findings) {
    std::map<std::string, int> categoryPenalties;
    for (const auto& [key, finding] : findings) {
        (void)key;
        if (!finding.active) continue;
        int penalty = 0;
        switch (finding.severity) {
            case Severity::High: penalty = 25; break;
            case Severity::Medium: penalty = 10; break;
            case Severity::Low: penalty = 3; break;
            case Severity::Info: break;
        }
        if (penalty == 0) continue;
        const std::string category = finding.category.empty() ? "uncategorized" : finding.category;
        auto& current = categoryPenalties[category];
        current = std::max(current, penalty);
    }
    int score = 100;
    for (const auto& [category, penalty] : categoryPenalties) {
        (void)category;
        score -= penalty;
    }
    return std::max(0, score);
}

const char* observationTypeName(ObservationType type) {
    switch (type) {
        case ObservationType::Lifecycle: return "lifecycle";
        case ObservationType::Calibration: return "calibration";
        case ObservationType::Configuration: return "configuration";
        case ObservationType::Visibility: return "visibility";
        case ObservationType::Filesystem: return "filesystem";
        case ObservationType::Process: return "process";
        case ObservationType::Network: return "network";
        case ObservationType::Kernel: return "kernel";
        case ObservationType::Mount: return "mount";
        case ObservationType::Integrity: return "integrity";
        case ObservationType::Heuristic: return "heuristic";
        case ObservationType::UserInterface: return "ui";
        case ObservationType::Report: return "report";
        case ObservationType::CollectorHealth: return "collector_health";
        case ObservationType::System: return "system";
    }
    return "system";
}

std::optional<ObservationType> observationTypeFromName(const std::string& name) {
    const std::string value = lowerCopy(name);
    if (value == "lifecycle") return ObservationType::Lifecycle;
    if (value == "calibration") return ObservationType::Calibration;
    if (value == "configuration") return ObservationType::Configuration;
    if (value == "visibility") return ObservationType::Visibility;
    if (value == "filesystem") return ObservationType::Filesystem;
    if (value == "process") return ObservationType::Process;
    if (value == "network") return ObservationType::Network;
    if (value == "kernel") return ObservationType::Kernel;
    if (value == "mount") return ObservationType::Mount;
    if (value == "integrity") return ObservationType::Integrity;
    if (value == "heuristic") return ObservationType::Heuristic;
    if (value == "ui" || value == "user_interface") return ObservationType::UserInterface;
    if (value == "report") return ObservationType::Report;
    if (value == "collector_health" || value == "collector") return ObservationType::CollectorHealth;
    if (value == "system") return ObservationType::System;
    return std::nullopt;
}

ObservationType observationTypeFromSource(const std::string& source) {
    if (source == "startup" || source == "shutdown") return ObservationType::Lifecycle;
    if (source == "calibration") return ObservationType::Calibration;
    if (source == "configuration") return ObservationType::Configuration;
    if (source == "visibility" || source == "memory") return ObservationType::Visibility;
    if (source == "filesystem") return ObservationType::Filesystem;
    if (source == "process") return ObservationType::Process;
    if (source == "network") return ObservationType::Network;
    if (source == "kernel") return ObservationType::Kernel;
    if (source == "mount") return ObservationType::Mount;
    if (source == "integrity" || source == "baseline" ||
        source == "package-integrity" || source == "package-policy") {
        return ObservationType::Integrity;
    }
    if (source == "heuristic" || source == "temporal-graph") return ObservationType::Heuristic;
    if (source == "ui") return ObservationType::UserInterface;
    if (source == "report") return ObservationType::Report;
    if (source == "collector") return ObservationType::CollectorHealth;
    return ObservationType::System;
}

} // namespace rescue
