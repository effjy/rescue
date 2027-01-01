#include "rescue/options.hpp"

#include "rescue/config.hpp"
#include "rescue/operator_defaults.hpp"
#include "rescue/version.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace rescue {
namespace {

bool fileExists(const std::string& path) {
    struct stat status{};
    return ::stat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode);
}

bool directoryExists(const std::string& path) {
    struct stat status{};
    return ::stat(path.c_str(), &status) == 0 && S_ISDIR(status.st_mode);
}

std::optional<int> parseBoundedInt(const std::string& text, int minimum, int maximum,
                                   const std::string& label) {
    try {
        std::size_t consumed = 0;
        const long long value = std::stoll(text, &consumed, 10);
        if (consumed != text.size() || value < minimum || value > maximum) throw std::out_of_range(label);
        return static_cast<int>(value);
    } catch (...) {
        std::cerr << label << " must be between " << minimum << " and " << maximum << '\n';
        return std::nullopt;
    }
}

std::optional<std::size_t> parseBoundedSize(const std::string& text, std::size_t minimum,
                                           std::size_t maximum, const std::string& label) {
    try {
        std::size_t consumed = 0;
        const unsigned long long value = std::stoull(text, &consumed, 10);
        if (consumed != text.size() || value < minimum || value > maximum) throw std::out_of_range(label);
        return static_cast<std::size_t>(value);
    } catch (...) {
        std::cerr << label << " must be between " << minimum << " and " << maximum << '\n';
        return std::nullopt;
    }
}

bool isHelp(const std::string& argument) {
    return argument == "-h" || argument == "--help";
}

} // namespace

void printHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " - heuristic Linux system integrity monitor\n\n"
        << "Usage:\n"
        << "  " << executableName << " [monitor] [options]\n"
        << "  " << executableName << " --resume [SESSION_ID]\n"
        << "  " << executableName << " doctor [monitor options]\n"
        << "  " << executableName << " baseline <command> [options]\n"
        << "  " << executableName << " evidence verify FILE [--key PUBLIC_KEY]\n"
        << "  " << executableName << " evidence verify-chain FILE... --key PUBLIC_KEY\n"
        << "  " << executableName << " evidence verify-index INDEX [--key PUBLIC_KEY]\n"
        << "  " << executableName << " archive inspect SESSION_DIR\n"
        << "  " << executableName << " archive verify SESSION_DIR\n"
        << "  " << executableName << " archive query SESSION_DIR [filters]\n"
        << "  " << executableName << " coverage SESSION_DIR\n"
        << "  " << executableName << " posture SESSION_DIR\n"
        << "  " << executableName << " prove no-remote-network SESSION_DIR --pid PID --start-time TICKS [range]\n"
        << "  " << executableName << " investigate --pid PID [options]\n\n"
        << "Monitor configuration:\n"
        << "  --config PATH          Load PATH instead of /etc/rescue/rescue.conf\n"
        << "  --no-config            Ignore all configuration files\n"
        << "  --dump-default-config  Print the built-in configuration and exit\n\n"
        << "Monitor overrides:\n"
        << "  --calibration SECONDS  Ephemeral baseline learning time (default: 30)\n"
        << "  --refresh MS           UI refresh delay in milliseconds (default: 250)\n"
        << "  --report-dir PATH      Directory for HTML reports\n"
        << "  --baseline PATH        Load a persistent signed baseline\n"
        << "  --key PUBLIC_KEY       Ed25519 public key for --baseline\n"
        << "  --strict-baseline      Refuse fallback if baseline validation fails\n"
        << "  --collector MODE       auto, direct, or socket\n"
        << "  --collector-socket P   Unix collector socket path\n"
        << "  --require-collector    Fail startup unless collector is available\n"
        << "  --allow-unprivileged-collector  Development/testing only\n"
        << "  --collector-max-frame BYTES     Protocol payload limit\n"
        << "  --process-event-poll MS         Event batch poll interval\n"
        << "  --process-event-batch N         Maximum process events requested per batch\n"
        << "  --network-event-poll MS         Network delta batch poll interval\n"
        << "  --network-event-batch N         Maximum network events requested per batch\n"
        << "  --evidence-key PRIVATE_KEY      Sign evidence checkpoints with Ed25519\n"
        << "  --evidence-dir PATH             Directory for periodic signed checkpoints\n"
        << "  --evidence-rotate SECONDS       Rotate/export evidence periodically (0 disables)\n"
        << "  --persistence-watch-max N       Maximum recursive inotify watches\n"
        << "  --persistence-watch-rebuild SEC Periodic watch-tree rebuild interval\n"
        << "  --no-color             Disable terminal colors\n"
        << "  Bare 'rescue' automatically uses the complete default operator profile in ~/ when present.\n"
        << "  --resume               List active persistent watch sessions\n"
        << "  --resume SESSION_ID    Attach to one exact active watch\n"
        << "  -h, --help             Show this help\n\n"
        << "Runtime keys: R report, K process/network challenge, F tmpfs/filesystem challenge, d detach, i investigate, p pause view, c clear, h help, q detach/stop menu\n\n"
        << "Run '" << executableName << " doctor --help' for the read-only preflight.\n"
        << "Run '" << executableName << " baseline --help' for baseline commands.\n"
        << "Run '" << executableName << " evidence --help' for evidence verification.\n"
        << "Run '" << executableName << " archive --help' for full-session archive queries.\n"
        << "Run '" << executableName << " coverage --help' for the Coverage Ledger.\n"
        << "Run '" << executableName << " posture --help' for Trust Posture / Sensor Epoch.\n"
        << "Run '" << executableName << " prove --help' for bounded Provable Answers.\n"
        << "Run '" << executableName << " proof --help' for Proof Capsule verification.\n"
        << "Run '" << executableName << " investigate --help' for process drill-down.\n";
}

void printDoctorHelp(const char* executableName) {
    std::cout << kDisplayVersion << " operational preflight\n\n"
              << "Usage: " << executableName << " doctor [monitor options]\n\n"
              << "Validates configuration, output directories, signed baseline, collector\n"
              << "protocol/session health, and event-loss counters without starting curses.\n"
              << "Exit codes: 0 ready, 2 warnings/degraded, 3 failed preflight.\n";
}

void printBaselineHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " baseline management\n\n"
        << "Commands:\n"
        << "  " << executableName << " baseline keygen --private PATH --public PATH [--force]\n"
        << "  " << executableName << " baseline setup [--calibration SEC]\n"
        << "      One-time guided setup using ~/approved.baseline and default key names.\n"
        << "  " << executableName << " baseline create --output PATH [--calibration SEC] [--portable] [--force]\n"
        << "  " << executableName << " baseline inspect PATH\n"
        << "  " << executableName << " baseline approve PATH --key PRIVATE_KEY [--output PATH] [--force]\n"
        << "  " << executableName << " baseline verify PATH --key PUBLIC_KEY [--allow-host-mismatch]\n"
        << "  " << executableName << " baseline diff PATH --key PUBLIC_KEY [--output JSON] [--all]\n"
        << "  " << executableName << " baseline update PATH --key PUBLIC_KEY --output PATH [--diff-output JSON] [--calibration SEC] [--force]\n\n"
        << "'diff' never changes policy. 'update' creates an unsigned review candidate.\n"
        << "Candidates are unsigned until 'approve' signs them with Ed25519.\n"
        << "Private keys are written mode 0600 and are never stored in baseline files.\n";
}

void printEvidenceHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " evidence verification\n\n"
        << "Usage:\n"
        << "  " << executableName << " evidence verify FILE [--key PUBLIC_KEY] [options]\n"
        << "  " << executableName << " evidence verify-chain FILE... --key PUBLIC_KEY\n"
        << "  " << executableName << " evidence verify-index INDEX [--key PUBLIC_KEY] [options]\n"
        << "  " << executableName << " archive inspect SESSION_DIR\n"
        << "  " << executableName << " archive verify SESSION_DIR\n"
        << "  " << executableName << " archive query SESSION_DIR [filters]\n"

        << "Options:\n"
        << "  --report FILE       Verify FILE against the signed report hash\n"
        << "  --no-report-check   Verify only the chain and checkpoint signature\n\n"
        << "Single-file verify accepts signed or unsigned Evidence v1-v3; unsigned success is\n"
        << "internal integrity only. verify-chain remains signed and requires its public key.\n"
        << "verify-index validates every bounded segment, exact sequence coverage, segment\n"
        << "membership/order/hashes, cross-segment checkpoint continuity, and the HTML report\n"
        << "binding. A public key is required only when the index is signed. Unsigned indexes\n"
        << "are reported as internally valid but unauthenticated. Exit code 2 means invalid.\n";
}

void printArchiveHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " observation archive tools\n\n"
        << "Usage:\n"
        << "  " << executableName << " archive inspect SESSION_DIR\n"
        << "  " << executableName << " archive verify SESSION_DIR\n"
        << "  " << executableName << " archive query SESSION_DIR [filters]\n"

        << "'verify' requires a finalized archive and validates manifest consistency,\n"
        << "private modes, exact segment membership, SHA-256 hashes, gzip integrity,\n"
        << "record counts, and contiguous observation sequence coverage.\n\n"
        << "Query filters:\n"
        << "  --severity LIST       Comma-separated INFO,LOW,MEDIUM,HIGH\n"
        << "  --type TYPE           Exact observation type\n"
        << "  --source SOURCE       Exact observation source\n"
        << "  --pid PID             Exact process ID\n"
        << "  --from-sequence N     Minimum observation sequence\n"
        << "  --to-sequence N       Maximum observation sequence\n"
        << "  --limit N             Maximum matching records (default 10000)\n"
        << "  --output PATH         Write JSONL output mode 0600 instead of stdout\n\n"
        << "Archive queries read rotated gzip segments without loading the full session\n"
        << "into memory. The archive is raw session history, not a signed evidence bundle.\n";
}


void printCoverageHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " Coverage Ledger v1\n\n"
        << "Usage:\n"
        << "  " << executableName << " coverage SESSION_DIR\n\n"
        << "Verifies one finalized schema-v1 observation archive, replays it within explicit\n"
        << "segment/record/line bounds, and emits sequence-bounded coverage intervals for\n"
        << "archive continuity, exact process-identity telemetry, and network telemetry.\n\n"
        << "Coverage states are complete, reconciled, degraded, lost, unavailable, or\n"
        << "indeterminate. Coverage is sensor trust, not malware suspicion.\n";
}


void printPostureHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " Trust Posture / Sensor Epoch v1\n\n"
        << "Usage:\n"
        << "  " << executableName << " posture SESSION_DIR\n\n"
        << "Verifies one finalized observation archive and reports the first defensible\n"
        << "coverage epoch for each supported sensor domain plus bounded host/detector\n"
        << "posture facts recorded by Rescue. Unknown or unavailable posture is preserved\n"
        << "explicitly; these facts are corroborating context, not a root-of-trust claim.\n";
}

void printProveHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " Provable Answers v1\n\n"
        << "Usage:\n"
        << "  " << executableName
        << " prove no-remote-network SESSION_DIR --pid PID --start-time TICKS [range]\n\n"
        << "Range options:\n"
        << "  --from-sequence N     First observation sequence (default: archive start)\n"
        << "  --to-sequence N       Last observation sequence (default: archive end)\n"
        << "  --capsule PATH        Export deterministic Proof Capsule v3 mode 0600\n"
        << "  --evidence-index P    Bind one already-verifiable Evidence index by SHA-256\n"
        << "  --evidence-key P      Public key required when that Evidence index is signed\n"
        << "  --force               Replace an existing capsule output file\n\n"
        << "Returns one explicit result: PROVEN-WITHIN-COVERAGE, DISPROVEN, or\n"
        << "INDETERMINATE. The no-remote-network claim is exact PID/start-time bound and requires\n"
        << "verified archive continuity plus sufficient process/network coverage. Ambiguous\n"
        << "PID-only, unattributed, summarized, or loss-affected network evidence blocks a\n"
        << "negative proof rather than being guessed away.\n";
}

void printProofHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " Proof Capsule v1/v2/v3 verification\n\n"
        << "Usage:\n"
        << "  " << executableName << " proof verify CAPSULE [--archive SESSION_DIR] [evidence]\n\n"
        << "Evidence options:\n"
        << "  --evidence-index P    Reverify an Evidence index binding stored in the capsule\n"
        << "  --evidence-key P      Public key required when that Evidence index is signed\n\n"
        << "Schema v1 capsules remain supported for historical replay. New v2 capsules add\n"
        << "Sensor Epoch and Trust Posture context without changing the no-remote-network-v1\n"
        << "claim derivation. Without --archive, verifies capsule structure, dependency-graph\n"
        << "connectivity, and the capsule payload SHA-256 trailer only. The trailer is self-consistency, not\n"
        << "authentication: a complete rewrite can recompute an unkeyed hash. With --archive,\n"
        << "Rescue re-verifies\n"
        << "the finalized archive, recomputes the claim and dependency graph from raw archived\n"
        << "observations, rebuilds the canonical capsule, and requires an exact byte match.\n";
}

void printInvestigationHelp(const char* executableName) {
    std::cout
        << kDisplayVersion << " process investigation\n\n"
        << "Usage:\n"
        << "  " << executableName << " investigate --pid PID [live/active-watch options]\n"
        << "  " << executableName << " investigate --archive SESSION_DIR --pid PID --start-time TICKS [options]\n\n"
        << "Options:\n"
        << "  --start-time TICKS    Require this exact /proc start-time identity\n"
        << "  --session SESSION_ID  Add flushed history from one active watch\n"
        << "  --archive SESSION_DIR  Investigate one verified finalized archive\n"
        << "  --history-limit N     Maximum identity-bound observations (default: 256)\n"
        << "  --collector MODE      auto, direct, or socket\n"
        << "  --collector-socket P  Unix collector socket path\n"
        << "  --require-collector   Refuse degraded direct fallback\n"
        << "  --allow-unprivileged-collector  Development/testing only\n"
        << "  --collector-max-frame BYTES     Protocol payload limit\n\n"
        << "Finalized archive mode requires --archive, --pid, and --start-time together.\n"
        << "The command is read-only. Live mode obtains one bounded snapshot and can add flushed\n"
        << "active-watch history. Finalized mode verifies the private schema-v1 archive before and\n"
        << "after bounded replay, reconstructs only exact-identity contexts Rescue actually archived,\n"
        << "and labels omissions instead of guessing current state, ancestry, mappings, or sockets.\n"
        << "Archive sequence references are not claimed as signed evidence membership without an index.\n";
}

ParseResult parseOptions(int argc, char** argv) {
    ParseResult result;
    int startIndex = 1;

    if (argc > 1 && std::string(argv[1]) == "--resume") {
        if (argc == 2) {
            result.command = CommandKind::WatchResumeList;
            result.shouldRun = true;
            return result;
        }
        if (argc == 3 && !isHelp(argv[2]) && std::string(argv[2]).rfind("-", 0U) != 0U) {
            result.command = CommandKind::WatchResumeAttach;
            result.watch.sessionId = argv[2];
            result.shouldRun = true;
            return result;
        }
        if (argc == 3 && isHelp(argv[2])) {
            printHelp(argv[0]);
            return result;
        }
        std::cerr << "Usage: " << argv[0] << " --resume [SESSION_ID]\n";
        result.exitCode = 1;
        return result;
    }

    if (argc > 1 && std::string(argv[1]) == "monitor") {
        result.command = CommandKind::Monitor;
        startIndex = 2;
    } else if (argc > 1 && std::string(argv[1]) == "doctor") {
        result.command = CommandKind::Doctor;
        startIndex = 2;
    } else if (argc > 1 && std::string(argv[1]) == "baseline") {
        if (argc == 2 || isHelp(argv[2])) {
            printBaselineHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        const std::string operation = argv[2];
        if (operation == "keygen") result.command = CommandKind::BaselineKeygen;
        else if (operation == "create") result.command = CommandKind::BaselineCreate;
        else if (operation == "setup") result.command = CommandKind::BaselineSetup;
        else if (operation == "inspect") result.command = CommandKind::BaselineInspect;
        else if (operation == "approve") result.command = CommandKind::BaselineApprove;
        else if (operation == "verify") result.command = CommandKind::BaselineVerify;
        else if (operation == "diff") result.command = CommandKind::BaselineDiff;
        else if (operation == "update") result.command = CommandKind::BaselineUpdate;
        else {
            std::cerr << "Unknown baseline command: " << operation << '\n';
            printBaselineHelp(argv[0]);
            result.exitCode = 1;
            return result;
        }
        startIndex = 3;
    } else if (argc > 1 && std::string(argv[1]) == "evidence") {
        if (argc == 2 || isHelp(argv[2])) {
            printEvidenceHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        const std::string operation = argv[2];
        if (operation == "verify") result.command = CommandKind::EvidenceVerify;
        else if (operation == "verify-chain") result.command = CommandKind::EvidenceVerifyChain;
        else if (operation == "verify-index") result.command = CommandKind::EvidenceVerifyIndex;
        else {
            std::cerr << "Unknown evidence command: " << operation << '\n';
            printEvidenceHelp(argv[0]);
            result.exitCode = 1;
            return result;
        }
        startIndex = 3;
    } else if (argc > 1 && std::string(argv[1]) == "investigate") {
        result.command = CommandKind::Investigate;
        startIndex = 2;
    } else if (argc > 1 && std::string(argv[1]) == "archive") {
        if (argc == 2 || isHelp(argv[2])) {
            printArchiveHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        const std::string operation = argv[2];
        if (operation == "inspect") result.command = CommandKind::ArchiveInspect;
        else if (operation == "verify") result.command = CommandKind::ArchiveVerify;
        else if (operation == "query") result.command = CommandKind::ArchiveQuery;
        else {
            std::cerr << "Unknown archive command: " << operation << '\n';
            printArchiveHelp(argv[0]);
            result.exitCode = 1;
            return result;
        }
        startIndex = 3;
    }
 else if (argc > 1 && std::string(argv[1]) == "coverage") {
        if (argc == 2 || isHelp(argv[2])) {
            printCoverageHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        result.command = CommandKind::CoverageLedger;
        startIndex = 2;
    } else if (argc > 1 && std::string(argv[1]) == "posture") {
        if (argc == 2 || isHelp(argv[2])) {
            printPostureHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        result.command = CommandKind::TrustPosture;
        startIndex = 2;
    } else if (argc > 1 && std::string(argv[1]) == "prove") {
        if (argc == 2 || isHelp(argv[2])) {
            printProveHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        const std::string operation = argv[2];
        if (operation != "no-remote-network") {
            std::cerr << "Unknown prove command: " << operation << '\n';
            printProveHelp(argv[0]);
            result.exitCode = 1;
            return result;
        }
        result.command = CommandKind::ProveNoNetwork;
        startIndex = 3;
    } else if (argc > 1 && std::string(argv[1]) == "proof") {
        if (argc == 2 || isHelp(argv[2])) {
            printProofHelp(argv[0]);
            result.exitCode = argc == 2 ? 1 : 0;
            return result;
        }
        const std::string operation = argv[2];
        if (operation != "verify") {
            std::cerr << "Unknown proof command: " << operation << '\n';
            printProofHelp(argv[0]);
            result.exitCode = 1;
            return result;
        }
        result.command = CommandKind::ProofVerify;
        startIndex = 3;
    }

    for (int index = startIndex; index < argc; ++index) {
        const std::string argument = argv[index];
        if (isHelp(argument)) {
            if (result.command == CommandKind::Monitor) printHelp(argv[0]);
            else if (result.command == CommandKind::Doctor) printDoctorHelp(argv[0]);
            else if (result.command == CommandKind::EvidenceVerify ||
                     result.command == CommandKind::EvidenceVerifyChain ||
                     result.command == CommandKind::EvidenceVerifyIndex) printEvidenceHelp(argv[0]);
            else if (result.command == CommandKind::ArchiveInspect ||
                     result.command == CommandKind::ArchiveVerify ||
                     result.command == CommandKind::ArchiveQuery) printArchiveHelp(argv[0]);
            else if (result.command == CommandKind::CoverageLedger) printCoverageHelp(argv[0]);
            else if (result.command == CommandKind::TrustPosture) printPostureHelp(argv[0]);
            else if (result.command == CommandKind::ProveNoNetwork) printProveHelp(argv[0]);
            else if (result.command == CommandKind::ProofVerify) printProofHelp(argv[0]);
            else if (result.command == CommandKind::Investigate) printInvestigationHelp(argv[0]);
            else printBaselineHelp(argv[0]);
            result.exitCode = 0;
            return result;
        }
        if (argument == "--dump-default-config") {
            if (result.command != CommandKind::Monitor) {
                std::cerr << "--dump-default-config is only valid for monitor mode\n";
                result.exitCode = 1;
                return result;
            }
            std::cout << defaultConfigText();
            result.exitCode = 0;
            return result;
        }
    }

    bool explicitConfig = false;
    bool noConfig = false;
    std::string configPath = result.options.configPath;
    for (int index = startIndex; index < argc; ++index) {
        const std::string argument = argv[index];
        if (argument == "--config") {
            if (index + 1 >= argc) {
                std::cerr << "--config requires a path\n";
                result.exitCode = 1;
                return result;
            }
            configPath = argv[++index];
            explicitConfig = true;
        } else if (argument == "--no-config") {
            noConfig = true;
        }
    }
    if (explicitConfig && noConfig) {
        std::cerr << "--config and --no-config cannot be used together\n";
        result.exitCode = 1;
        return result;
    }
    if (!noConfig && (explicitConfig || fileExists(configPath))) {
        ConfigError error;
        if (!loadConfigFile(configPath, result.options, error)) {
            std::cerr << "Configuration error";
            if (error.line != 0) std::cerr << " on line " << error.line;
            std::cerr << ": " << error.message << '\n';
            result.exitCode = 1;
            return result;
        }
    } else {
        result.options.configPath = configPath;
    }

    bool positionalConsumed = false;
    for (int index = startIndex; index < argc; ++index) {
        const std::string argument = argv[index];
        auto requireValue = [&](const std::string& name) -> std::optional<std::string> {
            if (index + 1 >= argc) {
                std::cerr << name << " requires a value\n";
                return std::nullopt;
            }
            return std::string(argv[++index]);
        };

        if (isHelp(argument)) {
            if (result.command == CommandKind::Monitor) printHelp(argv[0]);
            else if (result.command == CommandKind::Doctor) printDoctorHelp(argv[0]);
            else if (result.command == CommandKind::EvidenceVerify ||
                     result.command == CommandKind::EvidenceVerifyChain ||
                     result.command == CommandKind::EvidenceVerifyIndex) printEvidenceHelp(argv[0]);
            else if (result.command == CommandKind::ArchiveInspect ||
                     result.command == CommandKind::ArchiveVerify ||
                     result.command == CommandKind::ArchiveQuery) printArchiveHelp(argv[0]);
            else if (result.command == CommandKind::CoverageLedger) printCoverageHelp(argv[0]);
            else if (result.command == CommandKind::TrustPosture) printPostureHelp(argv[0]);
            else if (result.command == CommandKind::ProveNoNetwork) printProveHelp(argv[0]);
            else if (result.command == CommandKind::ProofVerify) printProofHelp(argv[0]);
            else if (result.command == CommandKind::Investigate) printInvestigationHelp(argv[0]);
            else printBaselineHelp(argv[0]);
            result.exitCode = 0;
            return result;
        }
        if (argument == "--config") { ++index; continue; }
        if (argument == "--no-config") continue;
        if (argument == "--dump-default-config") {
            if (result.command != CommandKind::Monitor) {
                std::cerr << "--dump-default-config is only valid for monitor mode\n";
                result.exitCode = 1;
                return result;
            }
            std::cout << defaultConfigText();
            result.exitCode = 0;
            return result;
        }
        if (argument == "--calibration") {
            if (result.command != CommandKind::Monitor &&
                result.command != CommandKind::Doctor &&
                result.command != CommandKind::BaselineCreate &&
                result.command != CommandKind::BaselineSetup &&
                result.command != CommandKind::BaselineUpdate) {
                std::cerr << "--calibration is only valid for monitor, doctor, baseline create/setup, or baseline update\n";
                result.exitCode = 1;
                return result;
            }
            const auto value = requireValue(argument);
            if (!value) { result.exitCode = 1; return result; }
            const auto parsed = parseBoundedInt(*value, 1, 3600, "Calibration");
            if (!parsed) { result.exitCode = 1; return result; }
            result.options.calibrationSeconds = *parsed;
            continue;
        }

        if (result.command == CommandKind::Investigate) {
            if (argument == "--pid") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedInt(*value, 1, 4194304, "Investigation PID");
                if (!parsed) { result.exitCode = 1; return result; }
                result.investigation.pid = *parsed;
            } else if (argument == "--start-time") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 1U,
                    static_cast<std::size_t>(1000000000000000ULL), "Process start time");
                if (!parsed) { result.exitCode = 1; return result; }
                result.investigation.startTimeTicks = static_cast<std::uint64_t>(*parsed);
            } else if (argument == "--session") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.investigation.sessionId = *value;
            } else if (argument == "--archive") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.investigation.archiveDirectory = *value;
            } else if (argument == "--history-limit") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 1U, 4096U,
                                                     "Investigation history limit");
                if (!parsed) { result.exitCode = 1; return result; }
                result.investigation.historyLimit = *parsed;
            } else if (argument == "--collector") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto mode = collectorModeFromName(*value);
                if (!mode) {
                    std::cerr << "--collector must be auto, direct, or socket\n";
                    result.exitCode = 1;
                    return result;
                }
                result.options.collectorMode = *mode;
            } else if (argument == "--collector-socket") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.collectorSocketPath = *value;
            } else if (argument == "--require-collector") {
                result.options.requireCollector = true;
            } else if (argument == "--allow-unprivileged-collector") {
                result.options.allowUnprivilegedCollector = true;
            } else if (argument == "--collector-max-frame") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 4096U, 64U * 1024U * 1024U,
                                                     "Collector max frame");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.collectorMaxFrameBytes = *parsed;
            } else if (argument == "--no-color") {
                result.options.color = false;
            } else {
                std::cerr << "Unknown investigate option: " << argument << '\n';
                printInvestigationHelp(argv[0]);
                result.exitCode = 1;
                return result;
            }
            continue;
        }

        if (result.command == CommandKind::Monitor || result.command == CommandKind::Doctor) {
            if (argument == "--refresh") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedInt(*value, 50, 5000, "Refresh");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.refreshMs = *parsed;
            } else if (argument == "--report-dir") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.reportDirectory = *value;
            } else if (argument == "--baseline") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.baselinePath = *value;
            } else if (argument == "--key") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.baselinePublicKeyPath = *value;
            } else if (argument == "--strict-baseline") {
                result.options.strictBaseline = true;
            } else if (argument == "--collector") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto mode = collectorModeFromName(*value);
                if (!mode) {
                    std::cerr << "--collector must be auto, direct, or socket\n";
                    result.exitCode = 1;
                    return result;
                }
                result.options.collectorMode = *mode;
            } else if (argument == "--collector-socket") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.collectorSocketPath = *value;
            } else if (argument == "--require-collector") {
                result.options.requireCollector = true;
            } else if (argument == "--allow-unprivileged-collector") {
                result.options.allowUnprivilegedCollector = true;
            } else if (argument == "--collector-max-frame") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 4096U, 64U * 1024U * 1024U,
                                                     "Collector max frame");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.collectorMaxFrameBytes = *parsed;
            } else if (argument == "--process-event-poll") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedInt(*value, 50, 5000, "Process event poll");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.processEventPollMs = *parsed;
            } else if (argument == "--process-event-batch") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 1U, 10000U,
                                                     "Process event batch");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.processEventMaxBatch = *parsed;
            } else if (argument == "--network-event-poll") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedInt(*value, 50, 5000, "Network event poll");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.networkEventPollMs = *parsed;
            } else if (argument == "--network-event-batch") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 1U, 10000U,
                                                     "Network event batch");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.networkEventMaxBatch = *parsed;
            } else if (argument == "--evidence-key") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.evidencePrivateKeyPath = *value;
            } else if (argument == "--evidence-dir") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                result.options.evidenceDirectory = *value;
            } else if (argument == "--evidence-rotate") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedInt(*value, 0, 86400, "Evidence rotation");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.evidenceRotateSeconds = *parsed;
            } else if (argument == "--persistence-watch-max") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedSize(*value, 32U, 1048576U,
                                                     "Persistence watch maximum");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.persistenceWatchMax = *parsed;
            } else if (argument == "--persistence-watch-rebuild") {
                const auto value = requireValue(argument);
                if (!value) { result.exitCode = 1; return result; }
                const auto parsed = parseBoundedInt(*value, 10, 86400,
                                                    "Persistence watch rebuild");
                if (!parsed) { result.exitCode = 1; return result; }
                result.options.persistenceWatchRebuildSeconds = *parsed;
            } else if (argument == "--no-color") {
                result.options.color = false;
            } else {
                std::cerr << "Unknown runtime option: " << argument << '\n';
                printHelp(argv[0]);
                result.exitCode = 1;
                return result;
            }
            continue;
        }

        if (!argument.empty() && argument.front() != '-') {
            if (result.command == CommandKind::CoverageLedger || result.command == CommandKind::TrustPosture) {
                if (positionalConsumed) {
                    std::cerr << "Unexpected positional argument: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                result.coverage.inputPath = argument;
                positionalConsumed = true;
                continue;
            }
            if (result.command == CommandKind::ProveNoNetwork) {
                if (positionalConsumed) {
                    std::cerr << "Unexpected positional argument: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                result.provable.inputPath = argument;
                positionalConsumed = true;
                continue;
            }
            if (result.command == CommandKind::ProofVerify) {
                if (positionalConsumed) {
                    std::cerr << "Unexpected positional argument: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                result.proof.inputPath = argument;
                positionalConsumed = true;
                continue;
            }
            if (result.command == CommandKind::ArchiveInspect ||
                result.command == CommandKind::ArchiveVerify ||
                result.command == CommandKind::ArchiveQuery) {
                if (positionalConsumed) {
                    std::cerr << "Unexpected positional argument: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                result.archive.inputPath = argument;
                positionalConsumed = true;
                continue;
            }
            if (result.command == CommandKind::EvidenceVerifyChain) {
                result.evidence.inputPaths.push_back(argument);
                continue;
            }
            if (positionalConsumed ||
                (result.command != CommandKind::BaselineInspect &&
                 result.command != CommandKind::BaselineApprove &&
                 result.command != CommandKind::BaselineVerify &&
                 result.command != CommandKind::BaselineDiff &&
                 result.command != CommandKind::BaselineUpdate &&
                 result.command != CommandKind::EvidenceVerify &&
                 result.command != CommandKind::EvidenceVerifyIndex)) {
                std::cerr << "Unexpected positional argument: " << argument << '\n';
                result.exitCode = 1;
                return result;
            }
            if (result.command == CommandKind::EvidenceVerify ||
                result.command == CommandKind::EvidenceVerifyIndex) result.evidence.inputPath = argument;
            else result.baseline.inputPath = argument;
            positionalConsumed = true;
            continue;
        }

        switch (result.command) {
            case CommandKind::BaselineKeygen:
                if (argument == "--private") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.privateKeyPath = *value;
                } else if (argument == "--public") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.publicKeyPath = *value;
                } else if (argument == "--force") result.baseline.force = true;
                else { std::cerr << "Unknown keygen option: " << argument << '\n'; result.exitCode = 1; return result; }
                break;
            case CommandKind::BaselineCreate:
                if (argument == "--output") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.outputPath = *value;
                } else if (argument == "--portable") result.baseline.portable = true;
                else if (argument == "--force") result.baseline.force = true;
                else { std::cerr << "Unknown create option: " << argument << '\n'; result.exitCode = 1; return result; }
                break;
            case CommandKind::BaselineSetup:
                std::cerr << "Unknown setup option: " << argument << '\n';
                result.exitCode = 1;
                return result;
            case CommandKind::BaselineInspect:
                std::cerr << "Unknown inspect option: " << argument << '\n';
                result.exitCode = 1;
                return result;
            case CommandKind::BaselineApprove:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.privateKeyPath = *value;
                } else if (argument == "--output") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.outputPath = *value;
                } else if (argument == "--force") result.baseline.force = true;
                else { std::cerr << "Unknown approve option: " << argument << '\n'; result.exitCode = 1; return result; }
                break;
            case CommandKind::BaselineVerify:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.publicKeyPath = *value;
                } else if (argument == "--allow-host-mismatch") result.baseline.allowHostMismatch = true;
                else { std::cerr << "Unknown verify option: " << argument << '\n'; result.exitCode = 1; return result; }
                break;
            case CommandKind::BaselineDiff:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.publicKeyPath = *value;
                } else if (argument == "--output") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.diffOutputPath = *value;
                } else if (argument == "--all") result.baseline.diffAll = true;
                else if (argument == "--allow-host-mismatch") result.baseline.allowHostMismatch = true;
                else { std::cerr << "Unknown diff option: " << argument << '\n'; result.exitCode = 1; return result; }
                break;
            case CommandKind::BaselineUpdate:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.publicKeyPath = *value;
                } else if (argument == "--output") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.outputPath = *value;
                } else if (argument == "--diff-output") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.baseline.diffOutputPath = *value;
                } else if (argument == "--all") result.baseline.diffAll = true;
                else if (argument == "--force") result.baseline.force = true;
                else { std::cerr << "Unknown update option: " << argument << '\n'; result.exitCode = 1; return result; }
                break;
            case CommandKind::EvidenceVerify:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.evidence.publicKeyPath = *value;
                } else if (argument == "--report") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.evidence.reportPath = *value;
                } else if (argument == "--no-report-check") {
                    result.evidence.verifyReport = false;
                } else {
                    std::cerr << "Unknown evidence verify option: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                break;
            case CommandKind::EvidenceVerifyIndex:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.evidence.publicKeyPath = *value;
                } else if (argument == "--report") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.evidence.reportPath = *value;
                } else if (argument == "--no-report-check") {
                    result.evidence.verifyReport = false;
                } else {
                    std::cerr << "Unknown evidence-index option: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                break;
            case CommandKind::EvidenceVerifyChain:
                if (argument == "--key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.evidence.publicKeyPath = *value;
                } else {
                    std::cerr << "Unknown evidence-chain option: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                break;
            case CommandKind::ArchiveInspect:
                std::cerr << "Unknown archive inspect option: " << argument << '\n';
                result.exitCode = 1;
                return result;
            case CommandKind::ArchiveVerify:
                std::cerr << "Unknown archive verify option: " << argument << '\n';
                result.exitCode = 1;
                return result;
            case CommandKind::ArchiveQuery:
                if (argument == "--severity") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    std::size_t start = 0U;
                    while (start <= value->size()) {
                        const std::size_t comma = value->find(',', start);
                        const std::string name = value->substr(
                            start, comma == std::string::npos ? std::string::npos : comma - start);
                        const auto severity = severityFromName(name);
                        if (!severity) {
                            std::cerr << "Unknown archive severity: " << name << '\n';
                            result.exitCode = 1;
                            return result;
                        }
                        if (std::find(result.archive.severities.begin(),
                                      result.archive.severities.end(), *severity) ==
                            result.archive.severities.end()) {
                            result.archive.severities.push_back(*severity);
                        }
                        if (comma == std::string::npos) break;
                        start = comma + 1U;
                    }
                } else if (argument == "--type") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.archive.type = *value;
                } else if (argument == "--source") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.archive.source = *value;
                } else if (argument == "--pid") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    const auto parsed = parseBoundedInt(*value, 0, 4194304, "Archive PID");
                    if (!parsed) { result.exitCode = 1; return result; }
                    result.archive.pid = *parsed;
                } else if (argument == "--from-sequence" || argument == "--to-sequence") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    const auto parsed = parseBoundedSize(*value, 1U,
                        static_cast<std::size_t>(1000000000000ULL), "Archive sequence");
                    if (!parsed) { result.exitCode = 1; return result; }
                    if (argument == "--from-sequence") result.archive.minimumSequence = *parsed;
                    else result.archive.maximumSequence = *parsed;
                } else if (argument == "--limit") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    const auto parsed = parseBoundedSize(*value, 1U, 1000000U, "Archive limit");
                    if (!parsed) { result.exitCode = 1; return result; }
                    result.archive.limit = *parsed;
                } else if (argument == "--output") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.archive.outputPath = *value;
                } else {
                    std::cerr << "Unknown archive query option: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                break;
            case CommandKind::CoverageLedger:
                std::cerr << "Unknown coverage option: " << argument << '\n';
                result.exitCode = 1;
                return result;
            case CommandKind::TrustPosture:
                std::cerr << "Unknown posture option: " << argument << '\n';
                result.exitCode = 1;
                return result;
            case CommandKind::ProveNoNetwork:
                if (argument == "--pid") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    const auto parsed = parseBoundedInt(*value, 1, 4194304, "Provable Answer PID");
                    if (!parsed) { result.exitCode = 1; return result; }
                    result.provable.pid = *parsed;
                } else if (argument == "--start-time") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    const auto parsed = parseBoundedSize(*value, 1U,
                        static_cast<std::size_t>(1000000000000000ULL), "Process start time");
                    if (!parsed) { result.exitCode = 1; return result; }
                    result.provable.startTimeTicks = static_cast<std::uint64_t>(*parsed);
                } else if (argument == "--from-sequence" || argument == "--to-sequence") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    const auto parsed = parseBoundedSize(*value, 1U,
                        static_cast<std::size_t>(1000000000000ULL), "Provable Answer sequence");
                    if (!parsed) { result.exitCode = 1; return result; }
                    if (argument == "--from-sequence") result.provable.minimumSequence = *parsed;
                    else result.provable.maximumSequence = *parsed;
                } else if (argument == "--capsule") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.provable.capsulePath = *value;
                } else if (argument == "--evidence-index") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.provable.evidenceIndexPath = *value;
                } else if (argument == "--evidence-key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.provable.evidencePublicKeyPath = *value;
                } else if (argument == "--force") {
                    result.provable.force = true;
                } else {
                    std::cerr << "Unknown no-remote-network proof option: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                break;
            case CommandKind::ProofVerify:
                if (argument == "--archive") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.proof.archiveDirectory = *value;
                } else if (argument == "--evidence-index") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.proof.evidenceIndexPath = *value;
                } else if (argument == "--evidence-key") {
                    const auto value = requireValue(argument);
                    if (!value) { result.exitCode = 1; return result; }
                    result.proof.evidencePublicKeyPath = *value;
                } else {
                    std::cerr << "Unknown proof verify option: " << argument << '\n';
                    result.exitCode = 1;
                    return result;
                }
                break;
            case CommandKind::Investigate:
            case CommandKind::Monitor:
            case CommandKind::Doctor:
            case CommandKind::WatchResumeList:
            case CommandKind::WatchResumeAttach: break;
        }
    }

    std::string validationError;
    if (!validateOptions(result.options, validationError)) {
        std::cerr << "Configuration error: " << validationError << '\n';
        result.exitCode = 1;
        return result;
    }

    if ((result.command == CommandKind::Monitor || result.command == CommandKind::Doctor) &&
        result.options.baselinePath.empty() &&
        result.options.baselinePublicKeyPath.empty() &&
        result.options.evidencePrivateKeyPath.empty()) {
        const OperatorDefaultPaths defaults = operatorDefaultPaths();
        if (operatorDefaultMonitorProfileComplete(defaults)) {
            result.options.baselinePath = defaults.baselinePath;
            result.options.baselinePublicKeyPath = defaults.baselinePublicKeyPath;
            result.options.evidencePrivateKeyPath = defaults.evidencePrivateKeyPath;
        }
    }

    switch (result.command) {
        case CommandKind::Monitor:
            if (!directoryExists(result.options.reportDirectory)) {
                std::cerr << "Report directory does not exist or is not a directory: "
                          << result.options.reportDirectory << '\n';
                result.exitCode = 1;
                return result;
            }
            if (result.options.baselinePath.empty() != result.options.baselinePublicKeyPath.empty()) {
                std::cerr << "--baseline and --key must be supplied together\n";
                result.exitCode = 1;
                return result;
            }
            if (!result.options.evidencePrivateKeyPath.empty() &&
                (!fileExists(result.options.evidencePrivateKeyPath) ||
                 ::access(result.options.evidencePrivateKeyPath.c_str(), R_OK) != 0)) {
                std::cerr << "Evidence private key does not exist or is not readable: "
                          << result.options.evidencePrivateKeyPath << '\n';
                result.exitCode = 1;
                return result;
            }
            if (!result.options.evidenceDirectory.empty() &&
                !directoryExists(result.options.evidenceDirectory)) {
                std::cerr << "Evidence directory does not exist or is not a directory: "
                          << result.options.evidenceDirectory << '\n';
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::Doctor:
            if (result.options.baselinePath.empty() != result.options.baselinePublicKeyPath.empty()) {
                std::cerr << "--baseline and --key must be supplied together\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::Investigate:
            if (result.investigation.pid <= 0) {
                std::cerr << "investigate requires --pid PID\n";
                result.exitCode = 1;
                return result;
            }
            if (!result.investigation.archiveDirectory.empty() &&
                !result.investigation.sessionId.empty()) {
                std::cerr << "--archive and --session are mutually exclusive\n";
                result.exitCode = 1;
                return result;
            }
            if (!result.investigation.archiveDirectory.empty()) {
                if (result.investigation.startTimeTicks == 0U) {
                    std::cerr << "finalized archive investigation requires --start-time TICKS\n";
                    result.exitCode = 1;
                    return result;
                }
                if (!directoryExists(result.investigation.archiveDirectory)) {
                    std::cerr << "Finalized archive directory does not exist: "
                              << result.investigation.archiveDirectory << '\n';
                    result.exitCode = 1;
                    return result;
                }
            }
            break;
        case CommandKind::BaselineKeygen:
            if (result.baseline.privateKeyPath.empty() || result.baseline.publicKeyPath.empty()) {
                std::cerr << "baseline keygen requires --private and --public\n";
                result.exitCode = 1;
                return result;
            }
            if (result.baseline.privateKeyPath == result.baseline.publicKeyPath) {
                std::cerr << "private and public key paths must differ\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::BaselineSetup:
            break;
        case CommandKind::BaselineCreate:
            if (result.baseline.outputPath.empty()) {
                std::cerr << "baseline create requires --output\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::BaselineInspect:
            if (result.baseline.inputPath.empty()) {
                std::cerr << "baseline inspect requires a baseline path\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::BaselineApprove:
            if (result.baseline.inputPath.empty() || result.baseline.privateKeyPath.empty()) {
                std::cerr << "baseline approve requires a path and --key PRIVATE_KEY\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::BaselineVerify:
            if (result.baseline.inputPath.empty() || result.baseline.publicKeyPath.empty()) {
                std::cerr << "baseline verify requires a path and --key PUBLIC_KEY\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::BaselineDiff:
            if (result.baseline.inputPath.empty() || result.baseline.publicKeyPath.empty()) {
                std::cerr << "baseline diff requires a path and --key PUBLIC_KEY\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::BaselineUpdate:
            if (result.baseline.inputPath.empty() || result.baseline.publicKeyPath.empty() ||
                result.baseline.outputPath.empty()) {
                std::cerr << "baseline update requires a path, --key PUBLIC_KEY, and --output PATH\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::EvidenceVerify:
            if (result.evidence.inputPath.empty()) {
                std::cerr << "evidence verify requires a file\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::EvidenceVerifyIndex:
            if (result.evidence.inputPath.empty()) {
                std::cerr << "evidence verify-index requires an index file\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::EvidenceVerifyChain:
            if (result.evidence.inputPaths.size() < 2U || result.evidence.publicKeyPath.empty()) {
                std::cerr << "evidence verify-chain requires at least two files and --key PUBLIC_KEY\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::CoverageLedger:
            if (result.coverage.inputPath.empty() || !directoryExists(result.coverage.inputPath)) {
                std::cerr << "coverage requires a readable finalized SESSION_DIR\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::TrustPosture:
            if (result.coverage.inputPath.empty() || !directoryExists(result.coverage.inputPath)) {
                std::cerr << "posture requires a readable finalized SESSION_DIR\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::ProveNoNetwork:
            if (result.provable.inputPath.empty() || !directoryExists(result.provable.inputPath)) {
                std::cerr << "prove no-remote-network requires a readable finalized SESSION_DIR\n";
                result.exitCode = 1;
                return result;
            }
            if (result.provable.pid <= 0 || result.provable.startTimeTicks == 0U) {
                std::cerr << "prove no-remote-network requires --pid PID and --start-time TICKS\n";
                result.exitCode = 1;
                return result;
            }
            if (result.provable.maximumSequence > 0U &&
                result.provable.minimumSequence > result.provable.maximumSequence) {
                std::cerr << "provable-answer sequence range is invalid\n";
                result.exitCode = 1;
                return result;
            }
            if (!result.provable.evidencePublicKeyPath.empty() &&
                result.provable.evidenceIndexPath.empty()) {
                std::cerr << "--evidence-key requires --evidence-index\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::ProofVerify:
            if (result.proof.inputPath.empty()) {
                std::cerr << "proof verify requires a CAPSULE file\n";
                result.exitCode = 1;
                return result;
            }
            if (!result.proof.archiveDirectory.empty() &&
                !directoryExists(result.proof.archiveDirectory)) {
                std::cerr << "proof verify --archive requires a readable finalized SESSION_DIR\n";
                result.exitCode = 1;
                return result;
            }
            if (!result.proof.evidencePublicKeyPath.empty() &&
                result.proof.evidenceIndexPath.empty()) {
                std::cerr << "proof verify --evidence-key requires --evidence-index\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::ArchiveInspect:
        case CommandKind::ArchiveVerify:
        case CommandKind::ArchiveQuery:
            if (result.archive.inputPath.empty() || !directoryExists(result.archive.inputPath)) {
                std::cerr << "archive command requires a readable SESSION_DIR\n";
                result.exitCode = 1;
                return result;
            }
            if (result.archive.maximumSequence > 0U &&
                result.archive.minimumSequence > result.archive.maximumSequence) {
                std::cerr << "archive sequence range is invalid\n";
                result.exitCode = 1;
                return result;
            }
            break;
        case CommandKind::WatchResumeList:
        case CommandKind::WatchResumeAttach:
            break;
    }

    result.shouldRun = true;
    result.exitCode = 0;
    return result;
}

} // namespace rescue
