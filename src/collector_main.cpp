#include "rescue/collector_protocol.hpp"
#include "rescue/runtime.hpp"
#include "rescue/version.hpp"

#include <cerrno>
#include <charconv>
#include <csignal>
#include <iostream>
#include <string>

namespace {

bool parseOctalMode(const std::string& value, unsigned int& mode) {
    if (value.empty() || value.size() > 4U) return false;
    unsigned int parsed = 0;
    for (char character : value) {
        if (character < '0' || character > '7') return false;
        parsed = parsed * 8U + static_cast<unsigned int>(character - '0');
    }
    if (parsed > 0777U) return false;
    mode = parsed;
    return true;
}

void help(const char* executable) {
    std::cout << rescue::kDisplayVersion << " privileged collector\n\n"
              << "Usage: " << executable << " [options]\n\n"
              << "  --socket PATH        Unix SOCK_SEQPACKET path\n"
              << "  --socket-mode MODE   Octal socket mode, default 0660\n"
              << "  --socket-group NAME  Group owning the socket, default rescue\n"
              << "  --max-frame BYTES          Maximum protocol payload\n"
              << "  --process-event-buffer N   Retained process events (128-1000000)\n"
              << "  --network-event-buffer N   Retained network events (128-1000000)\n"
              << "  --network-sample-ms N      /proc/net reconciliation interval (50-5000 ms)\n"
              << "  --idle-exit-ms N           Exit with no active watch lease (0 or 100-60000 ms)\n"
              << "  --network-backend MODE     auto, conntrack, or polling\n"
              << "  --memory-map-process-limit N  Maximum processes scanned per snapshot\n"
              << "  --memory-map-record-limit N   Maximum executable mappings retained, default 16384\n"
              << "  --memory-map-per-process N    Maximum mappings retained per process, default 512\n"
              << "  --memory-map-line-limit N     Maximum /proc maps lines parsed per snapshot\n"
              << "  --memory-map-scan-ms N        Minimum refresh interval (250-60000 ms)\n"
              << "  --no-process-events        Disable CN_PROC; snapshots remain active\n"
              << "  --no-network-events        Disable network delta event stream\n"
              << "  --allow-non-root           Development only; permit non-root server\n"
              << "  -h, --help           Show this help\n";
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, rescue::handleSignal);
    std::signal(SIGTERM, rescue::handleSignal);
    rescue::resetStopRequest();
    rescue::CollectorServerOptions options;
    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];
        auto value = [&](const std::string& name) -> std::string {
            if (index + 1 >= argc) {
                std::cerr << name << " requires a value\n";
                return {};
            }
            return argv[++index];
        };
        if (argument == "-h" || argument == "--help") { help(argv[0]); return 0; }
        if (argument == "--allow-non-root") { options.allowNonRoot = true; continue; }
        if (argument == "--no-process-events") { options.processEventsEnabled = false; continue; }
        if (argument == "--no-network-events") { options.networkEventsEnabled = false; continue; }
        if (argument == "--socket") {
            options.socketPath = value(argument);
            if (options.socketPath.empty()) return 1;
        } else if (argument == "--socket-mode") {
            const std::string text = value(argument);
            if (!parseOctalMode(text, options.socketMode)) {
                std::cerr << "invalid socket mode: " << text << '\n'; return 1;
            }
        } else if (argument == "--socket-group") {
            options.socketGroup = value(argument);
        } else if (argument == "--max-frame") {
            const std::string text = value(argument);
            std::size_t parsed = 0;
            const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
                parsed < 4096U || parsed > 64U * 1024U * 1024U) {
                std::cerr << "invalid max frame size: " << text << '\n'; return 1;
            }
            options.maxFrameBytes = parsed;
        } else if (argument == "--process-event-buffer") {
            const std::string text = value(argument);
            std::size_t parsed = 0;
            const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
                parsed < 128U || parsed > 1000000U) {
                std::cerr << "invalid process event buffer: " << text << '\n'; return 1;
            }
            options.processEventBuffer = parsed;
        } else if (argument == "--network-event-buffer") {
            const std::string text = value(argument);
            std::size_t parsed = 0;
            const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
                parsed < 128U || parsed > 1000000U) {
                std::cerr << "invalid network event buffer: " << text << '\n'; return 1;
            }
            options.networkEventBuffer = parsed;
        } else if (argument == "--network-backend") {
            options.networkBackend = value(argument);
            if (options.networkBackend != "auto" && options.networkBackend != "conntrack" &&
                options.networkBackend != "polling") {
                std::cerr << "invalid network backend: " << options.networkBackend << '\n'; return 1;
            }
        } else if (argument == "--memory-map-process-limit" ||
                   argument == "--memory-map-record-limit" ||
                   argument == "--memory-map-per-process" ||
                   argument == "--memory-map-line-limit" ||
                   argument == "--memory-map-scan-ms") {
            const std::string text = value(argument);
            std::size_t parsed = 0U;
            const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
            const std::size_t minimum = argument == "--memory-map-scan-ms" ? 250U : 1U;
            const std::size_t maximum = argument == "--memory-map-line-limit"
                                            ? 10'000'000U
                                            : (argument == "--memory-map-scan-ms" ? 60'000U
                                                                                  : 1'000'000U);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
                parsed < minimum || parsed > maximum) {
                std::cerr << "invalid " << argument << ": " << text << '\n'; return 1;
            }
            if (argument == "--memory-map-process-limit") {
                options.memoryMapLimits.maximumProcesses = parsed;
            } else if (argument == "--memory-map-record-limit") {
                options.memoryMapLimits.maximumRecords = parsed;
            } else if (argument == "--memory-map-per-process") {
                options.memoryMapLimits.maximumRecordsPerProcess = parsed;
            } else if (argument == "--memory-map-line-limit") {
                options.memoryMapLimits.maximumLines = parsed;
            } else {
                options.memoryMapLimits.scanIntervalMs = static_cast<int>(parsed);
            }
        } else if (argument == "--network-sample-ms") {
            const std::string text = value(argument);
            int parsed = 0;
            const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
                parsed < 50 || parsed > 5000) {
                std::cerr << "invalid network sample interval: " << text << '\n'; return 1;
            }
            options.networkSampleMs = parsed;
        } else if (argument == "--idle-exit-ms") {
            const std::string text = value(argument);
            int parsed = 0;
            const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() ||
                (parsed != 0 && (parsed < 100 || parsed > 60000))) {
                std::cerr << "invalid idle exit interval: " << text << '\n'; return 1;
            }
            options.idleExitMs = parsed;
        } else {
            std::cerr << "unknown collector option: " << argument << '\n';
            help(argv[0]);
            return 1;
        }
    }
    return rescue::runCollectorServer(options);
}
