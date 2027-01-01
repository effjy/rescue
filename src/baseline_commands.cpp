#include "rescue/baseline_commands.hpp"

#include "rescue/baseline.hpp"
#include "rescue/baseline_diff.hpp"
#include "rescue/baseline_capture.hpp"
#include "rescue/collector_protocol.hpp"
#include "rescue/collectors.hpp"
#include "rescue/operator_defaults.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"

#include <chrono>
#include <iostream>
#include <optional>
#include <set>
#include <sys/stat.h>
#include <string>
#include <sys/utsname.h>
#include <thread>
#include <unistd.h>

namespace rescue {
namespace {

BaselineDocument collectCandidate(const Options& options, bool portable, std::string& error) {
    BaselineDocument document;
    document.metadata.uuid = generateBaselineUuid();
    if (document.metadata.uuid.empty()) {
        error = "could not generate baseline UUID";
        return document;
    }
    document.metadata.createdAtUnixMs = unixTimeMilliseconds();
    document.metadata.rescueVersion = kVersion;
    document.metadata.osName = detectOsName();
    document.metadata.portable = portable;
    document.metadata.calibrationSeconds = options.calibrationSeconds;
    document.metadata.provenance = "verified-root-collector-calibration";
    document.metadata.policy = "operator-approval-required";

    struct utsname systemName{};
    if (::uname(&systemName) == 0) {
        document.metadata.hostname = systemName.nodename;
        document.metadata.kernel = std::string(systemName.sysname) + " " +
                                   systemName.release + " " + systemName.machine;
    } else {
        document.metadata.hostname = "unknown";
        document.metadata.kernel = "unknown";
    }

    if (!portable) {
        document.metadata.hostBinding = currentHostBinding();
        if (document.metadata.hostBinding.empty()) {
            error = "host binding is unavailable because no machine-id could be read; "
                    "use --portable only when portability is intentional";
            return document;
        }
    }

    // Baselines that will later be compared with privileged runtime snapshots must be
    // captured through the same verified root collector observation plane. Falling back
    // to direct unprivileged scans can turn 'unreadable' into a false integrity drift as
    // soon as monitoring obtains privileged visibility.
    CollectorClient collector(options.collectorSocketPath, options.collectorMaxFrameBytes, false);
    // Baseline calibration is a multi-request transaction. Keep the verified collector
    // alive for the entire capture so its short on-demand idle timeout cannot expire
    // between calibration snapshots and trigger repeated socket activations/systemd
    // start-rate limiting. This reuses the existing authenticated lease mechanism; it
    // changes no collector protocol, read authority, or baseline evidence semantics.
    if (!collector.openWatchLease(error)) {
        error = "verified root collector is required for baseline creation: " + error;
        return document;
    }
    CollectorSnapshot snapshot;
    if (!collector.requestSnapshot(snapshot, error)) {
        error = "verified root collector is required for baseline creation: " + error;
        return document;
    }
    if (!collector.health().peerVerified || collector.health().peerUid != 0 ||
        snapshot.collectorUid != 0) {
        error = "baseline creation refused because the collector peer is not verified as root";
        return document;
    }

    mergeBaselineCalibrationSnapshot(document.inventory, snapshot);
    const auto started = Clock::now();
    const auto ends = started + std::chrono::seconds(options.calibrationSeconds);
    int lastPrintedSecond = -1;
    while (Clock::now() < ends) {
        const int elapsed = static_cast<int>(std::chrono::duration_cast<std::chrono::seconds>(
            Clock::now() - started).count());
        if (elapsed != lastPrintedSecond) {
            lastPrintedSecond = elapsed;
            std::cerr << "\rCollecting baseline through verified root collector: "
                      << std::min(options.calibrationSeconds, elapsed) << "/"
                      << options.calibrationSeconds << " seconds" << std::flush;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        if (Clock::now() >= ends) break;
        CollectorSnapshot next;
        std::string snapshotError;
        if (!collector.requestSnapshot(next, snapshotError)) {
            std::cerr << '\n';
            error = "collector continuity failed during baseline calibration: " + snapshotError;
            return document;
        }
        if (!collector.health().peerVerified || collector.health().peerUid != 0 ||
            next.collectorUid != 0) {
            std::cerr << '\n';
            error = "collector identity changed or is no longer verified as root during baseline calibration";
            return document;
        }
        snapshot = std::move(next);
        mergeBaselineCalibrationSnapshot(document.inventory, snapshot);
    }
    std::cerr << "\rCollecting baseline through verified root collector: "
              << options.calibrationSeconds << "/" << options.calibrationSeconds
              << " seconds\n";

    // The final policy-sensitive inventory comes from the same final privileged snapshot
    // used above. This keeps critical-file, persistence, mount and sysctl visibility
    // symmetric with normal collector-backed monitoring.
    replaceBaselinePolicySnapshot(document.inventory, snapshot);
    for (const auto& [path, fingerprint] : document.inventory.criticalHashes) {
        if (fileFingerprintUnstable(fingerprint)) {
            error = "baseline creation refused because descriptor-bound fingerprinting was "
                    "unstable for critical file " + path + "; retry when the object is stable";
            return document;
        }
    }
    for (const auto& [entry, fingerprint] : document.inventory.persistenceEntries) {
        if (fileFingerprintUnstable(fingerprint)) {
            error = "baseline creation refused because descriptor-bound fingerprinting was "
                    "unstable for persistence entry " + entry + "; retry when the object is stable";
            return document;
        }
    }
    return document;
}

void printInventory(const BaselineDocument& document) {
    std::cout << "Inventory:\n"
              << "  listeners: " << document.inventory.listeners.size() << '\n'
              << "  remote endpoints: " << document.inventory.remotes.size() << '\n'
              << "  kernel modules: " << document.inventory.modules.size() << '\n'
              << "  mounts: " << document.inventory.mounts.size() << '\n'
              << "  process executables: " << document.inventory.processExecutables.size() << '\n'
              << "  critical files: " << document.inventory.criticalHashes.size() << '\n'
              << "  sysctls: " << document.inventory.sysctls.size() << '\n'
              << "  persistence entries: " << document.inventory.persistenceEntries.size() << '\n'
              << "  package policy entries: " << document.inventory.packageIntegrity.size() << '\n'
              << "  kernel taint: " << document.inventory.kernelTaint << '\n';
}


bool regularFile(const std::string& path) {
    struct stat status{};
    return !path.empty() && ::stat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode);
}

bool ensureDefaultKeyPair(const std::string& privatePath, const std::string& publicPath,
                          const std::string& label, std::string& error) {
    const bool havePrivate = regularFile(privatePath);
    const bool havePublic = regularFile(publicPath);
    if (havePrivate != havePublic) {
        error = label + " keypair is incomplete; expected both " + privatePath + " and " + publicPath;
        return false;
    }
    if (havePrivate) {
        if (::access(privatePath.c_str(), R_OK) != 0 || ::access(publicPath.c_str(), R_OK) != 0) {
            error = label + " keypair exists but is not readable by the current user; fix ownership/permissions instead of running Rescue with sudo";
            return false;
        }
        std::cout << "Reusing existing " << label << " keypair.\n";
        return true;
    }
    std::string keyId;
    if (!generateEd25519KeyPair(privatePath, publicPath, false, keyId, error)) {
        error = "could not generate " + label + " keypair: " + error;
        return false;
    }
    std::cout << "Generated " << label << " Ed25519 keypair (key ID " << keyId << ").\n";
    return true;
}

int keygen(const ParseResult& parsed) {
    std::string keyId;
    std::string error;
    if (!generateEd25519KeyPair(parsed.baseline.privateKeyPath,
                                parsed.baseline.publicKeyPath,
                                parsed.baseline.force, keyId, error)) {
        std::cerr << "Key generation failed: " << error << '\n';
        return 1;
    }
    std::cout << "Generated Ed25519 key pair.\n"
              << "Private key: " << parsed.baseline.privateKeyPath << " (mode 0600)\n"
              << "Public key:  " << parsed.baseline.publicKeyPath << "\n"
              << "Key ID:      " << keyId << '\n';
    return 0;
}

int create(const ParseResult& parsed) {
    std::string error;
    BaselineDocument document = collectCandidate(parsed.options, parsed.baseline.portable, error);
    if (!error.empty()) {
        std::cerr << "Baseline collection failed: " << error << '\n';
        return 1;
    }
    if (!atomicWriteFile(parsed.baseline.outputPath,
                         baselineDocumentToJson(document, true), 0600U,
                         parsed.baseline.force, error)) {
        std::cerr << "Could not save baseline candidate: " << error << '\n';
        return 1;
    }
    std::cout << "Unsigned baseline candidate created: " << parsed.baseline.outputPath << '\n'
              << "Baseline UUID: " << document.metadata.uuid << '\n'
              << "Host mode: " << (document.metadata.portable ? "portable" : "host-bound") << '\n'
              << "Next step: rescue baseline approve " << parsed.baseline.outputPath
              << " --key PRIVATE_KEY\n";
    printInventory(document);
    return 0;
}


int setupDefaults(const ParseResult& parsed) {
    const OperatorDefaultPaths paths = operatorDefaultPaths();
    if (paths.baselinePath.empty()) {
        std::cerr << "Default baseline setup requires HOME to be set.\n";
        return 1;
    }

    std::cout << "Rescue default operator setup\n"
              << "  baseline:          " << paths.baselinePath << '\n'
              << "  baseline private:  " << paths.baselinePrivateKeyPath << '\n'
              << "  baseline public:   " << paths.baselinePublicKeyPath << '\n'
              << "  evidence private:  " << paths.evidencePrivateKeyPath << '\n'
              << "  evidence public:   " << paths.evidencePublicKeyPath << "\n\n"
              << "The baseline will be captured through the verified root collector.\n"
              << "Existing keypairs are reused; no key file is overwritten.\n";
    if (regularFile(paths.baselinePath)) {
        std::cout << "An existing approved baseline is present. It will remain untouched unless "
                     "you explicitly approve the new candidate.\n";
    }

    std::string error;
    BaselineDocument document = collectCandidate(parsed.options, false, error);
    if (!error.empty()) {
        std::cerr << "Default baseline setup failed: " << error << '\n';
        return 1;
    }

    std::cout << "\nCandidate captured successfully.\n"
              << "Baseline UUID: " << document.metadata.uuid << '\n'
              << "Observation plane: " << document.metadata.provenance << '\n';
    printInventory(document);
    std::cout << "\nType APPROVE to sign and install this candidate as "
              << paths.baselinePath << ".\n"
              << "Anything else cancels without replacing the existing baseline.\n> "
              << std::flush;

    if (::isatty(STDIN_FILENO) == 0) {
        std::cerr << "\nGuided baseline setup requires an interactive terminal. "
                     "Use the explicit baseline commands for scripted workflows.\n";
        return 1;
    }
    std::string confirmation;
    if (!std::getline(std::cin, confirmation) || confirmation != "APPROVE") {
        std::cout << "Baseline setup cancelled; no baseline was replaced and no keys were changed.\n";
        return 2;
    }

    if (!ensureDefaultKeyPair(paths.baselinePrivateKeyPath, paths.baselinePublicKeyPath,
                              "baseline", error)) {
        std::cerr << "Default baseline setup failed: " << error << '\n';
        return 1;
    }
    if (!ensureDefaultKeyPair(paths.evidencePrivateKeyPath, paths.evidencePublicKeyPath,
                              "evidence", error)) {
        std::cerr << "Default baseline setup failed: " << error << '\n';
        return 1;
    }

    document.metadata.approvedAtUnixMs = unixTimeMilliseconds();
    document.metadata.policy = "operator-approved";
    document.signature.reset();
    if (!signBaseline(document, paths.baselinePrivateKeyPath, error)) {
        std::cerr << "Default baseline signing failed: " << error << '\n';
        return 1;
    }
    const BaselineStatus status = verifyBaselineForHost(document, paths.baselinePublicKeyPath);
    if (status.state != BaselineState::SignedValid) {
        std::cerr << "Default baseline verification failed before install: " << status.message << '\n';
        return 1;
    }
    if (!atomicWriteFile(paths.baselinePath, baselineDocumentToJson(document, true), 0600U,
                         true, error)) {
        std::cerr << "Could not install approved baseline: " << error << '\n';
        return 1;
    }

    std::cout << "\nDefault operator profile is ready.\n"
              << "Baseline state: " << baselineStateDisplay(status.state) << '\n'
              << "Baseline UUID: " << document.metadata.uuid << '\n'
              << "Next time, start a signed watch with simply:\n\n"
              << "  rescue\n\n"
              << "Bare 'rescue' will auto-use the default baseline/public key/evidence private key "
                 "while the complete profile is present.\n";
    return 0;
}

int inspect(const ParseResult& parsed) {
    const BaselineParseLimits limits{parsed.options.baselineMaxFileBytes, 32U,
                                     256U * 1024U, parsed.options.baselineMaxEntries};
    const auto loaded = loadBaselineFile(parsed.baseline.inputPath, limits);
    if (!loaded.document) {
        std::cerr << "Baseline inspection failed: " << loaded.error << '\n';
        return 1;
    }
    const auto& document = *loaded.document;
    const bool currentHostMatches = document.metadata.portable ||
        (!document.metadata.hostBinding.empty() &&
         document.metadata.hostBinding == currentHostBinding());
    std::cout << "Rescue baseline\n"
              << "  path: " << parsed.baseline.inputPath << '\n'
              << "  schema: " << document.metadata.schemaVersion << '\n'
              << "  UUID: " << document.metadata.uuid << '\n'
              << "  created: " << formatUnixMilliseconds(document.metadata.createdAtUnixMs) << '\n'
              << "  approved: "
              << (document.metadata.approvedAtUnixMs
                      ? formatUnixMilliseconds(*document.metadata.approvedAtUnixMs)
                      : std::string("not approved")) << '\n'
              << "  Rescue version: " << document.metadata.rescueVersion << '\n'
              << "  host: " << document.metadata.hostname << '\n'
              << "  OS: " << document.metadata.osName << '\n'
              << "  kernel: " << document.metadata.kernel << '\n'
              << "  binding: " << (document.metadata.portable ? "portable" : "host-bound") << '\n'
              << "  current host match: " << (currentHostMatches ? "yes" : "no") << '\n'
              << "  provenance: " << document.metadata.provenance << '\n'
              << "  policy: " << document.metadata.policy << '\n'
              << "  signature: " << (document.signature ? "present (not verified)" : "absent") << '\n';
    if (document.signature) {
        std::cout << "  signature algorithm: " << document.signature->algorithm << '\n'
                  << "  signer key ID: " << document.signature->keyId << '\n';
    }
    printInventory(document);
    return 0;
}

int approve(const ParseResult& parsed) {
    const BaselineParseLimits limits{parsed.options.baselineMaxFileBytes, 32U,
                                     256U * 1024U, parsed.options.baselineMaxEntries};
    auto loaded = loadBaselineFile(parsed.baseline.inputPath, limits);
    if (!loaded.document) {
        std::cerr << "Could not load baseline candidate: " << loaded.error << '\n';
        return 1;
    }
    BaselineDocument document = std::move(*loaded.document);
    if (document.signature && !parsed.baseline.force) {
        std::cerr << "Baseline is already signed; use --force only for an intentional re-approval.\n";
        return 1;
    }
    if (!document.metadata.portable) {
        const std::string host = currentHostBinding();
        if (host.empty() || host != document.metadata.hostBinding) {
            std::cerr << "Refusing to approve: baseline host binding does not match this host.\n";
            return 1;
        }
    }
    document.metadata.approvedAtUnixMs = unixTimeMilliseconds();
    document.metadata.policy = "operator-approved";
    document.signature.reset();
    std::string error;
    if (!signBaseline(document, parsed.baseline.privateKeyPath, error)) {
        std::cerr << "Baseline signing failed: " << error << '\n';
        return 1;
    }
    const std::string destination = parsed.baseline.outputPath.empty()
        ? parsed.baseline.inputPath : parsed.baseline.outputPath;
    const bool samePath = destination == parsed.baseline.inputPath;
    if (!atomicWriteFile(destination, baselineDocumentToJson(document, true), 0600U,
                         samePath || parsed.baseline.force, error)) {
        std::cerr << "Could not save approved baseline: " << error << '\n';
        return 1;
    }
    std::cout << "Approved and signed baseline: " << destination << '\n'
              << "Baseline UUID: " << document.metadata.uuid << '\n'
              << "Signer key ID: " << document.signature->keyId << '\n';
    return 0;
}

int verify(const ParseResult& parsed) {
    const BaselineParseLimits limits{parsed.options.baselineMaxFileBytes, 32U,
                                     256U * 1024U, parsed.options.baselineMaxEntries};
    const auto loaded = loadBaselineFile(parsed.baseline.inputPath, limits);
    if (!loaded.document) {
        std::cerr << "Baseline verification failed: " << loaded.error << '\n';
        return 1;
    }
    const BaselineStatus status = verifyBaselineForHost(*loaded.document,
                                                        parsed.baseline.publicKeyPath);
    std::cout << "Baseline state: " << baselineStateDisplay(status.state) << '\n'
              << "Message: " << status.message << '\n'
              << "Baseline UUID: " << loaded.document->metadata.uuid << '\n';
    if (!status.keyId.empty()) std::cout << "Key ID: " << status.keyId << '\n';
    if (status.state == BaselineState::SignedValid) return 0;
    if (status.state == BaselineState::HostMismatch && parsed.baseline.allowHostMismatch) {
        std::cout << "Host mismatch accepted for this verification command only.\n";
        return 0;
    }
    return status.state == BaselineState::HostMismatch ? 3 : 2;
}


std::optional<BaselineDocument> loadVerifiedApprovedBaseline(const ParseResult& parsed,
                                                              std::string& error) {
    const BaselineParseLimits limits{parsed.options.baselineMaxFileBytes, 32U,
                                     256U * 1024U, parsed.options.baselineMaxEntries};
    const auto loaded = loadBaselineFile(parsed.baseline.inputPath, limits);
    if (!loaded.document) {
        error = loaded.error;
        return std::nullopt;
    }
    const BaselineStatus status = verifyBaselineForHost(*loaded.document,
                                                        parsed.baseline.publicKeyPath);
    if (status.state != BaselineState::SignedValid &&
        !(status.state == BaselineState::HostMismatch && parsed.baseline.allowHostMismatch)) {
        error = status.message;
        return std::nullopt;
    }
    return *loaded.document;
}

std::optional<Baseline> currentPolicyInventory(const Options& options, std::string& error) {
    CollectorClient collector(options.collectorSocketPath, options.collectorMaxFrameBytes, false);
    CollectorSnapshot snapshot;
    if (!collector.requestSnapshot(snapshot, error)) {
        error = "verified root collector is required for baseline diff: " + error;
        return std::nullopt;
    }
    if (!collector.health().peerVerified || collector.health().peerUid != 0 ||
        snapshot.collectorUid != 0) {
        error = "baseline diff refused because the collector peer is not verified as root";
        return std::nullopt;
    }
    Baseline current;
    current.persistenceEntries = snapshot.persistence.entries;
    current.packageIntegrity = snapshot.persistence.packageIntegrity;
    return current;
}

int diffApproved(const ParseResult& parsed) {
    std::string error;
    const auto approved = loadVerifiedApprovedBaseline(parsed, error);
    if (!approved) {
        std::cerr << "Baseline diff failed: " << error << '\n';
        return 2;
    }

    Baseline current;
    if (parsed.baseline.diffAll) {
        BaselineDocument candidate = collectCandidate(parsed.options,
                                                      approved->metadata.portable, error);
        if (!error.empty()) {
            std::cerr << "Current inventory collection failed: " << error << '\n';
            return 1;
        }
        current = std::move(candidate.inventory);
    } else {
        const auto policy = currentPolicyInventory(parsed.options, error);
        if (!policy) {
            std::cerr << "Current policy collection failed: " << error << '\n';
            return 1;
        }
        current = *policy;
    }
    const BaselineDiff diff = compareBaselines(approved->inventory, current,
                                               !parsed.baseline.diffAll);
    std::cout << "Approved baseline UUID: " << approved->metadata.uuid << '\n'
              << baselineDiffToText(diff);
    if (!parsed.baseline.diffOutputPath.empty()) {
        if (!atomicWriteFile(parsed.baseline.diffOutputPath,
                             baselineDiffToJson(diff, approved->metadata.uuid, "live-current"),
                             0600U, true, error)) {
            std::cerr << "Could not write baseline diff: " << error << '\n';
            return 1;
        }
        std::cout << "Reviewable diff JSON: " << parsed.baseline.diffOutputPath << '\n';
    }
    return 0;
}

int updateCandidate(const ParseResult& parsed) {
    std::string error;
    const auto approved = loadVerifiedApprovedBaseline(parsed, error);
    if (!approved) {
        std::cerr << "Baseline update failed: " << error << '\n';
        return 2;
    }

    BaselineDocument candidate = collectCandidate(parsed.options,
                                                  approved->metadata.portable, error);
    if (!error.empty()) {
        std::cerr << "Updated inventory collection failed: " << error << '\n';
        return 1;
    }
    candidate.metadata.provenance = "reviewed-update-from:" + approved->metadata.uuid;
    candidate.metadata.policy = "operator-approval-required";
    candidate.signature.reset();

    if (!atomicWriteFile(parsed.baseline.outputPath,
                         baselineDocumentToJson(candidate, true), 0600U,
                         parsed.baseline.force, error)) {
        std::cerr << "Could not save updated baseline candidate: " << error << '\n';
        return 1;
    }

    const BaselineDiff diff = compareBaselines(approved->inventory, candidate.inventory,
                                               !parsed.baseline.diffAll);
    const std::string diffPath = parsed.baseline.diffOutputPath.empty()
        ? parsed.baseline.outputPath + ".diff.json" : parsed.baseline.diffOutputPath;
    if (!atomicWriteFile(diffPath,
                         baselineDiffToJson(diff, approved->metadata.uuid,
                                            candidate.metadata.uuid),
                         0600U, true, error)) {
        std::cerr << "Candidate was saved, but its diff could not be written: " << error << '\n';
        return 1;
    }

    std::cout << "Unsigned update candidate created: " << parsed.baseline.outputPath << '\n'
              << "Source approved UUID: " << approved->metadata.uuid << '\n'
              << "Candidate UUID: " << candidate.metadata.uuid << '\n'
              << baselineDiffToText(diff)
              << "Reviewable diff JSON: " << diffPath << '\n'
              << "Nothing was approved or signed. Inspect both files before running baseline approve.\n";
    return 0;
}

} // namespace

int executeBaselineCommand(const ParseResult& parsed) {
    switch (parsed.command) {
        case CommandKind::BaselineKeygen: return keygen(parsed);
        case CommandKind::BaselineCreate: return create(parsed);
        case CommandKind::BaselineSetup: return setupDefaults(parsed);
        case CommandKind::BaselineInspect: return inspect(parsed);
        case CommandKind::BaselineApprove: return approve(parsed);
        case CommandKind::BaselineVerify: return verify(parsed);
        case CommandKind::BaselineDiff: return diffApproved(parsed);
        case CommandKind::BaselineUpdate: return updateCandidate(parsed);
        case CommandKind::EvidenceVerify:
        case CommandKind::EvidenceVerifyChain:
        case CommandKind::EvidenceVerifyIndex:
        case CommandKind::ArchiveInspect:
        case CommandKind::ArchiveVerify:
        case CommandKind::ArchiveQuery:
        case CommandKind::CoverageLedger:
        case CommandKind::TrustPosture:
        case CommandKind::ProveNoNetwork:
        case CommandKind::ProofVerify:
        case CommandKind::Investigate:
        case CommandKind::Doctor:
        case CommandKind::Monitor:
        case CommandKind::WatchResumeList:
        case CommandKind::WatchResumeAttach: break;
    }
    std::cerr << "Internal error: monitor command passed to baseline dispatcher\n";
    return 1;
}

} // namespace rescue
