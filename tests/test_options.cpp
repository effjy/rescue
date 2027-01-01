#include "rescue/options.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

rescue::ParseResult parse(std::vector<std::string> arguments) {
    std::vector<char*> pointers;
    pointers.reserve(arguments.size());
    for (auto& argument : arguments) pointers.push_back(argument.data());
    return rescue::parseOptions(static_cast<int>(pointers.size()), pointers.data());
}

std::string temporaryFile(const std::string& contents = "test") {
    char path[] = "/tmp/rescue-options-file-XXXXXX";
    const int descriptor = ::mkstemp(path);
    if (descriptor < 0) return "";
    if (!contents.empty()) {
        const ssize_t written = ::write(descriptor, contents.data(), contents.size());
        (void)written;
    }
    ::close(descriptor);
    return path;
}

std::string temporaryDirectory() {
    char path[] = "/tmp/rescue-options-home-XXXXXX";
    char* result = ::mkdtemp(path);
    return result ? std::string(result) : std::string{};
}

std::string temporaryConfig() {
    char path[] = "/tmp/rescue-options-XXXXXX";
    const int descriptor = ::mkstemp(path);
    if (descriptor < 0) return "";
    ::close(descriptor);
    std::ofstream output(path);
    output << "[monitor]\ncalibration_seconds = 15\nrefresh_ms = 500\n"
              "[reports]\ndirectory = .\n"
              "[ui]\ncolor = true\n";
    return path;
}

void testConfigAndCliPrecedence() {
    const std::string path = temporaryConfig();
    expect(!path.empty(), "temporary configuration file is created");
    if (path.empty()) return;

    const std::string evidenceKey = temporaryFile();
    expect(!evidenceKey.empty(), "temporary evidence key placeholder is created");
    const auto result = parse({"rescue", "--config", path, "--calibration", "7",
                               "--refresh", "100", "--collector", "socket",
                               "--collector-socket", "/tmp/collector.sock",
                               "--require-collector", "--allow-unprivileged-collector",
                               "--collector-max-frame", "4194304",
                               "--process-event-poll", "80",
                               "--process-event-batch", "256",
                               "--network-event-poll", "90",
                               "--network-event-batch", "128",
                               "--evidence-key", evidenceKey,
                               "--evidence-dir", "/tmp", "--evidence-rotate", "60",
                               "--persistence-watch-max", "4096",
                               "--persistence-watch-rebuild", "120", "--no-color"});
    expect(result.shouldRun, "valid explicit configuration allows execution");
    expect(result.options.configLoaded, "explicit configuration is marked loaded");
    expect(result.options.configPath == path, "loaded configuration path is retained");
    expect(result.options.calibrationSeconds == 7,
           "command-line calibration overrides configuration");
    expect(result.options.refreshMs == 100,
           "command-line refresh overrides configuration");
    expect(result.options.collectorMode == rescue::CollectorMode::Socket &&
               result.options.collectorSocketPath == "/tmp/collector.sock" &&
               result.options.requireCollector && result.options.allowUnprivilegedCollector,
           "collector command-line overrides parse");
    expect(result.options.collectorMaxFrameBytes == 4194304,
           "collector max-frame override parses");
    expect(result.options.processEventPollMs == 80 &&
               result.options.processEventMaxBatch == 256,
           "process-event command-line overrides parse");
    expect(result.options.networkEventPollMs == 90 &&
               result.options.networkEventMaxBatch == 128,
           "network-event command-line overrides parse");
    expect(result.options.evidencePrivateKeyPath == evidenceKey &&
               result.options.evidenceDirectory == "/tmp" &&
               result.options.evidenceRotateSeconds == 60,
           "periodic evidence settings parse");
    expect(result.options.persistenceWatchMax == 4096U &&
               result.options.persistenceWatchRebuildSeconds == 120,
           "recursive persistence-watch settings parse");
    expect(!result.options.color, "command-line no-color overrides configuration");
    ::unlink(path.c_str());
    if (!evidenceKey.empty()) ::unlink(evidenceKey.c_str());
}

void testNoConfig() {
    const auto result = parse({"rescue", "--no-config", "--calibration", "3"});
    expect(result.shouldRun, "--no-config runs with built-in defaults");
    expect(!result.options.configLoaded, "--no-config does not mark a configuration loaded");
    expect(result.options.calibrationSeconds == 3, "runtime override works without config");
}

void testDefaultOperatorProfile() {
    const char* oldHomeValue = std::getenv("HOME");
    const std::string oldHome = oldHomeValue ? std::string(oldHomeValue) : std::string{};
    const bool hadHome = oldHomeValue != nullptr;
    const std::string home = temporaryDirectory();
    expect(!home.empty(), "temporary HOME is created for default profile test");
    if (home.empty()) return;
    ::setenv("HOME", home.c_str(), 1);

    const auto touch = [&](const std::string& name) {
        std::ofstream output(home + "/" + name);
        output << "placeholder";
    };
    touch("approved.baseline");
    touch("baseline-public.pem");
    touch("rescue-evidence-private.pem");

    const auto automatic = parse({"rescue", "--no-config"});
    expect(automatic.shouldRun &&
               automatic.options.baselinePath == home + "/approved.baseline" &&
               automatic.options.baselinePublicKeyPath == home + "/baseline-public.pem" &&
               automatic.options.evidencePrivateKeyPath == home + "/rescue-evidence-private.pem",
           "bare rescue applies the complete default operator profile");

    const auto doctor = parse({"rescue", "doctor", "--no-config"});
    expect(doctor.shouldRun && doctor.command == rescue::CommandKind::Doctor &&
               doctor.options.baselinePath == home + "/approved.baseline" &&
               doctor.options.baselinePublicKeyPath == home + "/baseline-public.pem" &&
               doctor.options.evidencePrivateKeyPath == home + "/rescue-evidence-private.pem",
           "doctor applies the same complete default operator profile as bare rescue");

    ::unlink((home + "/rescue-evidence-private.pem").c_str());
    const auto incomplete = parse({"rescue", "--no-config"});
    expect(incomplete.shouldRun && incomplete.options.baselinePath.empty() &&
               incomplete.options.evidencePrivateKeyPath.empty(),
           "incomplete default profile is never partially auto-applied");

    ::unlink((home + "/approved.baseline").c_str());
    ::unlink((home + "/baseline-public.pem").c_str());
    ::rmdir(home.c_str());
    if (hadHome) ::setenv("HOME", oldHome.c_str(), 1);
    else ::unsetenv("HOME");
}

void testBaselineCommands() {
    const auto keygen = parse({"rescue", "baseline", "keygen", "--no-config",
                               "--private", "/tmp/private.pem", "--public", "/tmp/public.pem"});
    expect(keygen.shouldRun && keygen.command == rescue::CommandKind::BaselineKeygen,
           "baseline keygen command parses");
    expect(keygen.baseline.privateKeyPath == "/tmp/private.pem" &&
           keygen.baseline.publicKeyPath == "/tmp/public.pem",
           "keygen paths are retained");

    const auto create = parse({"rescue", "baseline", "create", "--no-config",
                               "--calibration", "2", "--portable", "--output", "/tmp/base.json"});
    expect(create.shouldRun && create.command == rescue::CommandKind::BaselineCreate,
           "baseline create command parses");
    expect(create.options.calibrationSeconds == 2 && create.baseline.portable,
           "create-specific settings parse");

    const auto setup = parse({"rescue", "baseline", "setup", "--no-config",
                              "--calibration", "5"});
    expect(setup.shouldRun && setup.command == rescue::CommandKind::BaselineSetup &&
               setup.options.calibrationSeconds == 5,
           "guided default baseline setup command parses");

    const auto approve = parse({"rescue", "baseline", "approve", "--no-config",
                                "/tmp/base.json", "--key", "/tmp/private.pem"});
    expect(approve.shouldRun && approve.command == rescue::CommandKind::BaselineApprove,
           "baseline approve command parses");

    const auto monitor = parse({"rescue", "monitor", "--no-config", "--baseline",
                                "/tmp/base.json", "--key", "/tmp/public.pem",
                                "--strict-baseline"});
    expect(monitor.shouldRun && monitor.options.strictBaseline,
           "explicit monitor baseline options parse");

    const auto evidence = parse({"rescue", "evidence", "verify", "/tmp/evidence.jsonl",
                                 "--key", "/tmp/evidence-public.pem",
                                 "--report", "/tmp/moved report.html"});
    expect(evidence.shouldRun && evidence.command == rescue::CommandKind::EvidenceVerify &&
               evidence.evidence.reportPath == "/tmp/moved report.html" &&
               evidence.evidence.verifyReport,
           "evidence report override parses");
    const auto evidenceOnly = parse({"rescue", "evidence", "verify", "/tmp/evidence.jsonl",
                                     "--key", "/tmp/evidence-public.pem",
                                     "--no-report-check"});
    expect(evidenceOnly.shouldRun && !evidenceOnly.evidence.verifyReport,
           "explicit evidence-only verification parses");
    const auto unsignedEvidence = parse({"rescue", "evidence", "verify",
                                         "/tmp/unsigned-evidence.jsonl",
                                         "--no-report-check"});
    expect(unsignedEvidence.shouldRun &&
               unsignedEvidence.command == rescue::CommandKind::EvidenceVerify &&
               unsignedEvidence.evidence.publicKeyPath.empty() &&
               !unsignedEvidence.evidence.verifyReport,
           "unsigned legacy evidence verification parses without a key");

    const auto evidenceIndex = parse({"rescue", "evidence", "verify-index",
                                      "/tmp/report.evidence.index.json",
                                      "--report", "/tmp/moved report.html",
                                      "--no-report-check"});
    expect(evidenceIndex.shouldRun &&
               evidenceIndex.command == rescue::CommandKind::EvidenceVerifyIndex &&
               evidenceIndex.evidence.inputPath == "/tmp/report.evidence.index.json" &&
               evidenceIndex.evidence.reportPath == "/tmp/moved report.html" &&
               !evidenceIndex.evidence.verifyReport &&
               evidenceIndex.evidence.publicKeyPath.empty(),
           "unsigned segmented evidence-index verification parses");
    const auto signedEvidenceIndex = parse({"rescue", "evidence", "verify-index",
                                            "/tmp/report.evidence.index.json",
                                            "--key", "/tmp/evidence-public.pem"});
    expect(signedEvidenceIndex.shouldRun &&
               signedEvidenceIndex.command == rescue::CommandKind::EvidenceVerifyIndex &&
               signedEvidenceIndex.evidence.publicKeyPath == "/tmp/evidence-public.pem",
           "signed segmented evidence-index verification parses");

    const auto diff = parse({"rescue", "baseline", "diff", "/tmp/base.json",
                             "--no-config", "--key", "/tmp/public.pem",
                             "--output", "/tmp/diff.json", "--all"});
    expect(diff.shouldRun && diff.command == rescue::CommandKind::BaselineDiff &&
               diff.baseline.diffAll && diff.baseline.diffOutputPath == "/tmp/diff.json",
           "baseline diff review command parses");

    const auto update = parse({"rescue", "baseline", "update", "/tmp/base.json",
                               "--no-config", "--key", "/tmp/public.pem",
                               "--output", "/tmp/candidate.json",
                               "--diff-output", "/tmp/candidate.diff.json",
                               "--calibration", "4", "--force"});
    expect(update.shouldRun && update.command == rescue::CommandKind::BaselineUpdate &&
               update.options.calibrationSeconds == 4 && update.baseline.force,
           "reviewed baseline update command parses");

    const auto evidenceChain = parse({"rescue", "evidence", "verify-chain",
                                      "/tmp/segment0.jsonl", "/tmp/segment1.jsonl",
                                      "--key", "/tmp/evidence-public.pem"});
    expect(evidenceChain.shouldRun &&
               evidenceChain.command == rescue::CommandKind::EvidenceVerifyChain &&
               evidenceChain.evidence.inputPaths.size() == 2U,
           "multi-segment evidence verification parses");

    const auto doctor = parse({"rescue", "doctor", "--no-config", "--collector", "socket",
                               "--collector-socket", "/tmp/collector.sock",
                               "--allow-unprivileged-collector"});
    expect(doctor.shouldRun && doctor.command == rescue::CommandKind::Doctor &&
               doctor.options.collectorMode == rescue::CollectorMode::Socket,
           "read-only doctor command parses monitor and collector settings");


    const auto archiveInspect = parse({"rescue", "archive", "inspect", "--no-config", "/tmp"});
    expect(archiveInspect.shouldRun &&
               archiveInspect.command == rescue::CommandKind::ArchiveInspect &&
               archiveInspect.archive.inputPath == "/tmp",
           "observation archive inspect command parses");

    const auto archiveVerify = parse({"rescue", "archive", "verify", "--no-config", "/tmp"});
    expect(archiveVerify.shouldRun &&
               archiveVerify.command == rescue::CommandKind::ArchiveVerify &&
               archiveVerify.archive.inputPath == "/tmp",
           "observation archive verify command parses");

    const auto archiveQuery = parse({"rescue", "archive", "query", "--no-config", "/tmp",
                                     "--severity", "MEDIUM,HIGH", "--type", "process",
                                     "--source", "collector", "--pid", "42",
                                     "--from-sequence", "10", "--to-sequence", "100",
                                     "--limit", "25", "--output", "/tmp/query.jsonl"});
    expect(archiveQuery.shouldRun &&
               archiveQuery.command == rescue::CommandKind::ArchiveQuery &&
               archiveQuery.archive.severities.size() == 2U &&
               archiveQuery.archive.type == "process" &&
               archiveQuery.archive.source == "collector" &&
               archiveQuery.archive.pid == 42 &&
               archiveQuery.archive.minimumSequence == 10U &&
               archiveQuery.archive.maximumSequence == 100U &&
               archiveQuery.archive.limit == 25U &&
               archiveQuery.archive.outputPath == "/tmp/query.jsonl",
           "observation archive query filters parse");

    const auto coverage = parse({"rescue", "coverage", "--no-config", "/tmp"});
    expect(coverage.shouldRun && coverage.command == rescue::CommandKind::CoverageLedger &&
               coverage.coverage.inputPath == "/tmp",
           "Coverage Ledger command parses");

    const auto posture = parse({"rescue", "posture", "--no-config", "/tmp"});
    expect(posture.shouldRun && posture.command == rescue::CommandKind::TrustPosture &&
               posture.coverage.inputPath == "/tmp",
           "Trust Posture / Sensor Epoch command parses");

    const auto prove = parse({"rescue", "prove", "no-remote-network", "--no-config", "/tmp",
                              "--pid", "4242", "--start-time", "987654",
                              "--from-sequence", "10", "--to-sequence", "100"});
    expect(prove.shouldRun && prove.command == rescue::CommandKind::ProveNoNetwork &&
               prove.provable.inputPath == "/tmp" && prove.provable.pid == 4242 &&
               prove.provable.startTimeTicks == 987654U &&
               prove.provable.minimumSequence == 10U &&
               prove.provable.maximumSequence == 100U,
           "exact-identity no-remote-network Provable Answer command parses");

    const auto proveCapsule = parse({"rescue", "prove", "no-remote-network", "--no-config", "/tmp",
                                     "--pid", "4242", "--start-time", "987654",
                                     "--capsule", "/tmp/proof.jsonl",
                                     "--evidence-index", "/tmp/report.evidence.index.json",
                                     "--evidence-key", "/tmp/public.pem", "--force"});
    expect(proveCapsule.shouldRun &&
               proveCapsule.provable.capsulePath == "/tmp/proof.jsonl" &&
               proveCapsule.provable.evidenceIndexPath == "/tmp/report.evidence.index.json" &&
               proveCapsule.provable.evidencePublicKeyPath == "/tmp/public.pem" &&
               proveCapsule.provable.force,
           "Provable Answer Proof Capsule export/evidence binding options parse");

    const auto proofVerify = parse({"rescue", "proof", "verify", "/tmp/proof.jsonl",
                                    "--no-config", "--archive", "/tmp",
                                    "--evidence-index", "/tmp/report.evidence.index.json"});
    expect(proofVerify.shouldRun && proofVerify.command == rescue::CommandKind::ProofVerify &&
               proofVerify.proof.inputPath == "/tmp/proof.jsonl" &&
               proofVerify.proof.archiveDirectory == "/tmp" &&
               proofVerify.proof.evidenceIndexPath == "/tmp/report.evidence.index.json",
           "Proof Capsule source-replay verification command parses");
}

void testWatchResumeCommands() {
    const auto list = parse({"rescue", "--resume"});
    expect(list.shouldRun && list.command == rescue::CommandKind::WatchResumeList,
           "bare --resume lists active watch sessions");

    const std::string sessionId = "9a7874c0-746b-4d2c-b075-92d95eb43e15";
    const auto attach = parse({"rescue", "--resume", sessionId});
    expect(attach.shouldRun && attach.command == rescue::CommandKind::WatchResumeAttach &&
               attach.watch.sessionId == sessionId,
           "--resume SESSION_ID selects an exact watch");

    const auto extra = parse({"rescue", "--resume", sessionId, "extra"});
    expect(!extra.shouldRun && extra.exitCode != 0,
           "extra --resume arguments are rejected");
}


void testInvestigationCommand() {
    const auto investigate = parse({"rescue", "investigate", "--no-config",
                                    "--pid", "4242", "--start-time", "987654",
                                    "--session", "9a7874c0", "--history-limit", "64",
                                    "--collector", "socket",
                                    "--collector-socket", "/tmp/rescue-investigate.sock",
                                    "--allow-unprivileged-collector"});
    expect(investigate.shouldRun &&
               investigate.command == rescue::CommandKind::Investigate &&
               investigate.investigation.pid == 4242 &&
               investigate.investigation.startTimeTicks == 987654U &&
               investigate.investigation.sessionId == "9a7874c0" &&
               investigate.investigation.historyLimit == 64U &&
               investigate.options.collectorMode == rescue::CollectorMode::Socket &&
               investigate.options.collectorSocketPath == "/tmp/rescue-investigate.sock",
           "bounded exact-identity investigate command parses");

    const auto missingPid = parse({"rescue", "investigate", "--no-config"});
    expect(!missingPid.shouldRun && missingPid.exitCode != 0,
           "investigate command requires a PID");

    const auto badHistory = parse({"rescue", "investigate", "--no-config",
                                   "--pid", "42", "--history-limit", "5000"});
    expect(!badHistory.shouldRun && badHistory.exitCode != 0,
           "investigate history retention remains bounded");

    const auto finalized = parse({"rescue", "investigate", "--no-config",
                                  "--archive", "/tmp", "--pid", "4242",
                                  "--start-time", "987654", "--history-limit", "32"});
    expect(finalized.shouldRun &&
               finalized.investigation.archiveDirectory == "/tmp" &&
               finalized.investigation.startTimeTicks == 987654U,
           "finalized archive investigation parses with exact identity");

    const auto finalizedMissingIdentity = parse({"rescue", "investigate", "--no-config",
                                                 "--archive", "/tmp", "--pid", "4242"});
    expect(!finalizedMissingIdentity.shouldRun && finalizedMissingIdentity.exitCode != 0,
           "finalized archive investigation requires start-time identity");

    const auto conflictingSources = parse({"rescue", "investigate", "--no-config",
                                           "--archive", "/tmp", "--session", "abc",
                                           "--pid", "4242", "--start-time", "987654"});
    expect(!conflictingSources.shouldRun && conflictingSources.exitCode != 0,
           "active-session and finalized-archive history sources are mutually exclusive");
}

void testInvalidCombinations() {
    std::cerr << "[expected rejection diagnostics begin]\n";
    const auto conflict = parse({"rescue", "--config", "/tmp/nope", "--no-config"});
    expect(!conflict.shouldRun && conflict.exitCode != 0,
           "--config and --no-config conflict is rejected");

    const auto missing = parse({"rescue", "--config", "/tmp/rescue-does-not-exist"});
    expect(!missing.shouldRun && missing.exitCode != 0,
           "missing explicit configuration is rejected");

    const auto unmatched = parse({"rescue", "--no-config", "--baseline", "/tmp/base.json"});
    expect(!unmatched.shouldRun && unmatched.exitCode != 0,
           "monitor baseline without a public key is rejected");


    const auto badCollector = parse({"rescue", "--no-config", "--collector", "magic"});
    expect(!badCollector.shouldRun && badCollector.exitCode != 0,
           "unknown collector mode is rejected");

    const auto directRequired = parse({"rescue", "--no-config", "--collector", "direct",
                                       "--require-collector"});
    expect(!directRequired.shouldRun && directRequired.exitCode != 0,
           "direct mode cannot require a collector");

    const auto incompleteKeygen = parse({"rescue", "baseline", "keygen", "--no-config",
                                         "--private", "/tmp/private.pem"});
    expect(!incompleteKeygen.shouldRun && incompleteKeygen.exitCode != 0,
           "incomplete keygen command is rejected");

    const auto badRotation = parse({"rescue", "--no-config", "--evidence-rotate", "60"});
    expect(!badRotation.shouldRun && badRotation.exitCode != 0,
           "periodic evidence rotation requires a key and directory");

    const auto incompleteChain = parse({"rescue", "evidence", "verify-chain",
                                        "/tmp/one.jsonl", "--key", "/tmp/public.pem"});
    expect(!incompleteChain.shouldRun && incompleteChain.exitCode != 0,
           "evidence chain verification requires at least two segments");


    const auto invalidArchiveRange = parse({"rescue", "archive", "query", "--no-config", "/tmp",
                                            "--from-sequence", "100", "--to-sequence", "10"});
    expect(!invalidArchiveRange.shouldRun && invalidArchiveRange.exitCode != 0,
           "invalid observation archive sequence range is rejected");
    std::cerr << "[expected rejection diagnostics end]\n";
}

} // namespace

int main() {
    testConfigAndCliPrecedence();
    testNoConfig();
    testDefaultOperatorProfile();
    testBaselineCommands();
    testWatchResumeCommands();
    testInvestigationCommand();
    testInvalidCombinations();

    if (failures != 0) {
        std::cerr << failures << " option test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue option tests passed.\n";
    return EXIT_SUCCESS;
}
