#include "rescue/app.hpp"
#include "rescue/archive_commands.hpp"
#include "rescue/baseline_commands.hpp"
#include "rescue/coverage_command.hpp"
#include "rescue/evidence_commands.hpp"
#include "rescue/investigation_command.hpp"
#include "rescue/doctor.hpp"
#include "rescue/options.hpp"
#include "rescue/runtime.hpp"
#include "rescue/watch_session.hpp"

#include <csignal>

int main(int argc, char** argv) {
    std::signal(SIGINT, rescue::handleSignal);
    std::signal(SIGTERM, rescue::handleSignal);
    rescue::resetStopRequest();

    const rescue::ParseResult parsed = rescue::parseOptions(argc, argv);
    if (!parsed.shouldRun) return parsed.exitCode;
    if (parsed.command == rescue::CommandKind::Doctor) {
        return rescue::executeDoctorCommand(parsed);
    }
    if (parsed.command == rescue::CommandKind::WatchResumeList) {
        return rescue::listPersistentWatches();
    }
    if (parsed.command == rescue::CommandKind::WatchResumeAttach) {
        return rescue::resumePersistentWatch(parsed.watch.sessionId);
    }
    if (parsed.command == rescue::CommandKind::Investigate) {
        return rescue::executeInvestigationCommand(parsed);
    }
    if (parsed.command == rescue::CommandKind::EvidenceVerify ||
        parsed.command == rescue::CommandKind::EvidenceVerifyChain ||
        parsed.command == rescue::CommandKind::EvidenceVerifyIndex) {
        return rescue::executeEvidenceCommand(parsed);
    }
    if (parsed.command == rescue::CommandKind::ArchiveInspect ||
        parsed.command == rescue::CommandKind::ArchiveVerify ||
        parsed.command == rescue::CommandKind::ArchiveQuery) {
        return rescue::executeArchiveCommand(parsed);
    }
    if (parsed.command == rescue::CommandKind::CoverageLedger ||
        parsed.command == rescue::CommandKind::TrustPosture ||
        parsed.command == rescue::CommandKind::ProveNoNetwork ||
        parsed.command == rescue::CommandKind::ProofVerify) {
        return rescue::executeCoverageCommand(parsed);
    }
    if (parsed.command != rescue::CommandKind::Monitor) {
        return rescue::executeBaselineCommand(parsed);
    }

    return rescue::launchPersistentWatch(parsed.options);
}
