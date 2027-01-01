#include "rescue/baseline_diff.hpp"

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
}

int main() {
    rescue::Baseline approved;
    approved.persistenceEntries["/etc/systemd/system/a.service"] = "sha256:old";
    approved.persistenceEntries["/etc/cron.d/old"] = "sha256:removed";
    approved.packageIntegrity["pkg-a"] = "version=1;status=ok";
    approved.listeners.insert("tcp4 127.0.0.1:22");
    approved.kernelTaint = 0;

    rescue::Baseline current = approved;
    current.persistenceEntries["/etc/systemd/system/a.service"] = "sha256:new";
    current.persistenceEntries.erase("/etc/cron.d/old");
    current.persistenceEntries["/etc/systemd/system/new.service"] = "sha256:added";
    current.packageIntegrity["pkg-b"] = "version=2;status=owned-unverified";
    current.listeners.insert("tcp4 0.0.0.0:4444");
    current.kernelTaint = 1;

    const auto policy = rescue::compareBaselines(approved, current, true);
    expect(policy.policyOnly, "policy diff is marked policy-only");
    expect(policy.added() == 2U, "policy diff counts two additions");
    expect(policy.removed() == 1U, "policy diff counts one removal");
    expect(policy.changed() == 1U, "policy diff counts one change");
    expect(policy.entries.size() == 4U, "policy diff excludes runtime inventory");

    const std::string json = rescue::baselineDiffToJson(policy, "approved", "candidate");
    expect(json.find("\"approved_uuid\": \"approved\"") != std::string::npos,
           "JSON diff carries approved UUID");
    expect(json.find("new.service") != std::string::npos,
           "JSON diff carries added persistence entry");
    expect(json.find("0.0.0.0:4444") == std::string::npos,
           "policy JSON excludes runtime listener changes");

    const auto full = rescue::compareBaselines(approved, current, false);
    expect(!full.policyOnly, "full diff is marked full inventory");
    expect(full.added() == 3U, "full diff includes listener addition");
    expect(full.changed() == 2U, "full diff includes kernel-taint change");
    expect(rescue::baselineDiffToText(full).find("kernel_taint") != std::string::npos,
           "text diff describes kernel-taint change");

    if (failures != 0) {
        std::cerr << failures << " baseline-diff test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "Baseline diff tests passed.\n";
    return EXIT_SUCCESS;
}
