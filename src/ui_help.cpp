#include "rescue/ui_help.hpp"

#include "rescue/types.hpp"
#include "rescue/version.hpp"

namespace rescue {

std::vector<std::string> terminalHelpLines() {
    return {
        "R  Save a complete HTML report without stopping the watch",
        "K  Run process/network Active Coverage Challenge (process-loopback-udp-v1)",
        "F  Run filesystem Active Coverage Challenge (tmpfs-file-lifecycle-v1)",
        "d  Detach this terminal; the persistent watch continues",
        "p  Pause/resume only the observation list display (monitoring continues)",
        "c  Clear the in-memory observation history",
        "h  Toggle this help panel",
        "i  Investigate a current process identity; repeat or use arrows to cycle",
        "q  Open the explicit detach-or-stop menu",
        "",
        std::string(kDisplayVersion) + " uses structured observation schema v" +
            std::to_string(kObservationSchemaVersion) + ".",
        "CN_PROC captures process exec/exit events; /proc snapshots reconcile loss and fallback.",
        "Socket inodes are mapped to PID, executable, namespace, and cgroup when visible.",
        "Executable /proc maps expose anonymous, memfd, deleted, and writable+executable regions.",
        "It detects observable changes, not invisible kernel compromise."
    };
}

} // namespace rescue
