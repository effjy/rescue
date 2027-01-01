#pragma once

#include "rescue/types.hpp"

#include <string>
#include <vector>

namespace rescue {

enum class CommandKind {
    Monitor,
    Doctor,
    BaselineKeygen,
    BaselineCreate,
    BaselineSetup,
    BaselineInspect,
    BaselineApprove,
    BaselineVerify,
    BaselineDiff,
    BaselineUpdate,
    EvidenceVerify,
    EvidenceVerifyChain,
    EvidenceVerifyIndex,
    ArchiveInspect,
    ArchiveVerify,
    ArchiveQuery,
    CoverageLedger,
    TrustPosture,
    ProveNoNetwork,
    ProofVerify,
    Investigate,
    WatchResumeList,
    WatchResumeAttach
};

struct BaselineCommandOptions {
    std::string inputPath;
    std::string outputPath;
    std::string privateKeyPath;
    std::string publicKeyPath;
    std::string diffOutputPath;
    bool diffAll{false};
    bool portable{false};
    bool force{false};
    bool allowHostMismatch{false};
};

struct EvidenceCommandOptions {
    std::string inputPath;
    std::vector<std::string> inputPaths;
    std::string publicKeyPath;
    std::string reportPath;
    bool verifyReport{true};
};


struct ArchiveCommandOptions {
    std::string inputPath;
    std::string outputPath;
    std::vector<Severity> severities;
    std::string type;
    std::string source;
    int pid{-1};
    std::uint64_t minimumSequence{0};
    std::uint64_t maximumSequence{0};
    std::size_t limit{10000U};
};

struct CoverageCommandOptions {
    std::string inputPath;
};

struct ProvableAnswerCommandOptions {
    std::string inputPath;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t minimumSequence{0U};
    std::uint64_t maximumSequence{0U};
    std::string capsulePath;
    std::string evidenceIndexPath;
    std::string evidencePublicKeyPath;
    bool force{false};
};

struct ProofCommandOptions {
    std::string inputPath;
    std::string archiveDirectory;
    std::string evidenceIndexPath;
    std::string evidencePublicKeyPath;
};

struct InvestigationCommandOptions {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::string sessionId;
    std::string archiveDirectory;
    std::size_t historyLimit{256U};
};

struct WatchCommandOptions {
    std::string sessionId;
};

struct ParseResult {
    Options options;
    CommandKind command{CommandKind::Monitor};
    BaselineCommandOptions baseline;
    EvidenceCommandOptions evidence;
    ArchiveCommandOptions archive;
    CoverageCommandOptions coverage;
    ProvableAnswerCommandOptions provable;
    ProofCommandOptions proof;
    InvestigationCommandOptions investigation;
    WatchCommandOptions watch;
    bool shouldRun{false};
    int exitCode{0};
};

void printHelp(const char* executableName);
void printDoctorHelp(const char* executableName);
void printBaselineHelp(const char* executableName);
void printEvidenceHelp(const char* executableName);
void printArchiveHelp(const char* executableName);
void printCoverageHelp(const char* executableName);
void printPostureHelp(const char* executableName);
void printProveHelp(const char* executableName);
void printProofHelp(const char* executableName);
void printInvestigationHelp(const char* executableName);
ParseResult parseOptions(int argc, char** argv);

} // namespace rescue
