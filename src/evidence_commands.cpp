#include "rescue/evidence_commands.hpp"

#include "rescue/evidence.hpp"

#include <iostream>

namespace rescue {

int executeEvidenceCommand(const ParseResult& parsed) {
    std::string summary;
    std::string error;
    if (parsed.command == CommandKind::EvidenceVerifyIndex) {
        if (!verifyEvidenceIndex(parsed.evidence.inputPath,
                                 parsed.evidence.publicKeyPath,
                                 summary, error, parsed.evidence.reportPath,
                                 parsed.evidence.verifyReport)) {
            std::cerr << "Evidence-index verification failed: " << error << '\n';
            return 2;
        }
        std::cout << "Evidence state: " << summary << '\n';
        return 0;
    }
    if (parsed.command == CommandKind::EvidenceVerifyChain) {
        if (!verifyEvidenceBundleChain(parsed.evidence.inputPaths,
                                       parsed.evidence.publicKeyPath,
                                       summary, error)) {
            std::cerr << "Evidence-chain verification failed: " << error << '\n';
            return 2;
        }
        std::cout << "Evidence state: " << summary << '\n';
        return 0;
    }
    if (!verifyEvidenceBundle(parsed.evidence.inputPath, parsed.evidence.publicKeyPath,
                              summary, error, parsed.evidence.reportPath,
                              parsed.evidence.verifyReport)) {
        std::cerr << "Evidence verification failed: " << error << '\n';
        return 2;
    }
    std::cout << "Evidence state: " << summary << '\n';
    return 0;
}

} // namespace rescue
