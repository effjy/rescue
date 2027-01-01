#include "rescue/types.hpp"

#include <cstdlib>
#include <iostream>
#include <map>
#include <string>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

rescue::Finding finding(rescue::Severity severity, const std::string& category) {
    rescue::Finding value;
    value.severity = severity;
    value.category = category;
    value.active = true;
    return value;
}
}

int main() {
    using rescue::PackageIntegrityState;
    require(rescue::packageIntegrityStateFromValue("ok;package=a") ==
                PackageIntegrityState::Verified,
            "ok state is verified");
    require(rescue::packageIntegrityStateFromValue("mismatch;package=a") ==
                PackageIntegrityState::Mismatch,
            "mismatch state is classified");
    require(rescue::packageIntegrityStateFromValue("missing;package=a") ==
                PackageIntegrityState::Missing,
            "missing state is classified");
    require(rescue::packageIntegrityStateFromValue("owned-unverified;package=a") ==
                PackageIntegrityState::OwnedUnverified,
            "owned-unverified is a coverage state");
    require(rescue::packageIntegrityStateFromValue("unowned;package=none") ==
                PackageIntegrityState::Unowned,
            "unowned is a coverage state");
    require(rescue::packageIntegrityStateFromValue("future-state;value=1") ==
                PackageIntegrityState::Unknown,
            "unknown encodings remain explicit");

    require(rescue::packageIntegrityStateIsFailure(PackageIntegrityState::Mismatch),
            "mismatch is a checksum failure");
    require(rescue::packageIntegrityStateIsFailure(PackageIntegrityState::Missing),
            "missing is a checksum failure");
    require(!rescue::packageIntegrityStateIsFailure(PackageIntegrityState::OwnedUnverified),
            "owned-unverified is not a checksum failure");
    require(!rescue::packageIntegrityStateIsFailure(PackageIntegrityState::Unowned),
            "unowned is not a checksum failure");

    std::map<std::string, std::string> reportFixture;
    for (int index = 0; index < 106; ++index) {
        reportFixture.emplace("ok-" + std::to_string(index), "ok;package=fixture");
    }
    for (int index = 0; index < 434; ++index) {
        reportFixture.emplace("owned-" + std::to_string(index),
                              "owned-unverified;package=fixture");
    }
    for (int index = 0; index < 500; ++index) {
        reportFixture.emplace("unowned-" + std::to_string(index), "unowned;package=none");
    }
    const rescue::PackageIntegrityCounts counts =
        rescue::countPackageIntegrityStates(reportFixture);
    require(counts.verified == 106U && counts.ownedUnverified == 434U &&
                counts.unowned == 500U && counts.mismatches == 0U &&
                counts.missing == 0U && counts.unknown == 0U,
            "the reported 106/434/500 state mix contains zero checksum failures");

    std::map<std::string, rescue::Finding> findings;
    for (int index = 0; index < 100; ++index) {
        findings.emplace("policy-" + std::to_string(index),
                         finding(rescue::Severity::Medium, "package-policy"));
    }
    require(rescue::integrityScoreFromFindings(findings) == 90,
            "repeated findings in one category receive one bounded score penalty");
    findings.emplace("checksum-1",
                     finding(rescue::Severity::High, "package-integrity"));
    findings.emplace("checksum-2",
                     finding(rescue::Severity::High, "package-integrity"));
    require(rescue::integrityScoreFromFindings(findings) == 65,
            "duplicate checksum failures do not multiply the category penalty");
    findings.emplace("process-loss", finding(rescue::Severity::Low, "collector"));
    require(rescue::integrityScoreFromFindings(findings) == 62,
            "independent categories still contribute to the score");

    std::cout << "Package-integrity classification and scoring tests passed.\n";
    return 0;
}
