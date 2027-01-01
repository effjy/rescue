#include "rescue/app.hpp"

#include "rescue/observation.hpp"
#include "rescue/types.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"
#include "rescue/ui_help.hpp"
#include "rescue/watch_session.hpp"

#include <algorithm>
#include <cmath>
#include <ncurses.h>
#include <string>
#include <utility>
#include <vector>

namespace rescue {

void RescueApp::setupCurses() {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    timeout(options_.refreshMs);
    curs_set(0);

    if (options_.color && has_colors()) {
        start_color();
        use_default_colors();
        init_pair(1, COLOR_WHITE, -1);
        init_pair(2, COLOR_GREEN, -1);
        init_pair(3, COLOR_YELLOW, -1);
        init_pair(4, COLOR_RED, -1);
        init_pair(5, COLOR_CYAN, -1);
        init_pair(6, COLOR_BLUE, -1);
        init_pair(7, COLOR_MAGENTA, -1);
    }
}


void RescueApp::refreshAttachedTerminal() {
    // A resumed client is a fresh terminal that has not seen ncurses' original
    // alternate-screen and color initialization. Re-enter program mode and
    // force a complete redraw instead of sending only incremental diffs.
    (void)endwin();
    (void)refresh();
    clearok(stdscr, TRUE);
    touchwin(stdscr);
}

void RescueApp::drawBox(int y, int x, int height, int width,
                        const std::string& title, int color) {
    if (height < 2 || width < 4) return;
    attron(COLOR_PAIR(color));
    mvhline(y, x + 1, ACS_HLINE, width - 2);
    mvhline(y + height - 1, x + 1, ACS_HLINE, width - 2);
    mvvline(y + 1, x, ACS_VLINE, height - 2);
    mvvline(y + 1, x + width - 1, ACS_VLINE, height - 2);
    mvaddch(y, x, ACS_ULCORNER);
    mvaddch(y, x + width - 1, ACS_URCORNER);
    mvaddch(y + height - 1, x, ACS_LLCORNER);
    mvaddch(y + height - 1, x + width - 1, ACS_LRCORNER);
    if (!title.empty() && width > static_cast<int>(title.size()) + 4) {
        mvprintw(y, x + 2, " %s ", title.c_str());
    }
    attroff(COLOR_PAIR(color));
}

void RescueApp::drawBar(int y, int x, int width, double percentValue, int color) {
    percentValue = std::clamp(percentValue, 0.0, 100.0);
    const int filled = static_cast<int>(std::round((percentValue / 100.0) * width));
    attron(COLOR_PAIR(color));
    for (int index = 0; index < width; ++index) {
        mvaddch(y, x + index, index < filled ? ACS_CKBOARD : ACS_BULLET);
    }
    attroff(COLOR_PAIR(color));
}

std::string RescueApp::truncate(const std::string& value, int width) const {
    if (width <= 0) return "";
    if (static_cast<int>(value.size()) <= width) return value;
    if (width <= 3) return value.substr(0, static_cast<std::size_t>(width));
    return value.substr(0, static_cast<std::size_t>(width - 3)) + "...";
}

void RescueApp::draw() {
    erase();
    int rows = 0;
    int columns = 0;
    getmaxyx(stdscr, rows, columns);
    if (rows < 24 || columns < 80) {
        attron(COLOR_PAIR(4) | A_BOLD);
        mvprintw(1, 2, "Rescue needs a terminal of at least 80x24. Current: %dx%d",
                 columns, rows);
        attroff(COLOR_PAIR(4) | A_BOLD);
        mvprintw(3, 2, "Resize the terminal, or press q for detach/stop options.");
        refresh();
        return;
    }

    attron(COLOR_PAIR(5) | A_BOLD);
    mvprintw(0, 2, "RESCUE %s", kVersion);
    attroff(COLOR_PAIR(5) | A_BOLD);
    const std::time_t wallNow = std::time(nullptr);
    const std::string clock = timeString(wallNow, "%Y-%m-%d %H:%M:%S");
    const std::int64_t nowUnixMs = static_cast<std::int64_t>(wallNow) * 1000LL;
    const std::string watchElapsed = options_.watchSessionStartedUnixMs > 0
        ? formatWatchElapsed(options_.watchSessionStartedUnixMs, nowUnixMs)
        : std::string{"unknown"};
    const std::string clockAndWatch = clock + " | Watch " + watchElapsed;
    const int rightStart = std::max(2, columns - static_cast<int>(clockAndWatch.size()) - 2);
    const int taglineStart = 22;
    const int taglineWidth = std::max(0, rightStart - taglineStart - 1);
    if (taglineWidth > 0) {
        mvprintw(0, taglineStart, "%s",
                 truncate("Heuristic System Integrity Monitor", taglineWidth).c_str());
    }
    mvprintw(0, rightStart, "%s", clockAndWatch.c_str());

    const int score = integrityScore();
    const int scoreColor = score >= 90 ? 2 : (score >= 65 ? 3 : 4);
    attron(COLOR_PAIR(scoreColor) | A_BOLD);
    mvprintw(1, 2, "Triage signal: %3d/100", score);
    attroff(COLOR_PAIR(scoreColor) | A_BOLD);
    mvprintw(1, 30, "Active findings: %d", activeFindingCount());
    mvprintw(1, std::max(22, columns - 58),
             "R report d detach i inspect p pause c clear h help q menu");

    const auto validity = assessmentValidity();
    if (calibrating_) {
        const double elapsed = std::chrono::duration<double>(Clock::now() - startedAt_).count();
        const double progress = 100.0 * elapsed / static_cast<double>(options_.calibrationSeconds);
        attron(COLOR_PAIR(4) | A_BOLD);
        mvprintw(2, 2, "ASSESSMENT INADMISSIBLE");
        attroff(COLOR_PAIR(4) | A_BOLD);
        drawBar(2, 27, std::min(20, columns - 67), progress, 3);
        const std::string status = baselineRuntimeLabel() + " | " +
            std::to_string(static_cast<int>(std::min(100.0, progress))) +
            "% | Do not interact";
        mvprintw(2, std::min(columns - 36, 50), "%s",
                 truncate(status, columns - std::min(columns - 36, 50) - 2).c_str());
    } else {
        const int baselineColor = persistentBaselineActive_ ? 2 :
            (options_.baselinePath.empty() ? 6 : 4);
        const int validityColor = validity.state == AssessmentValidityState::Validated ? 2 :
            (validity.state == AssessmentValidityState::Degraded ? 3 : 4);
        attron(COLOR_PAIR(validityColor) | A_BOLD);
        mvprintw(2, 2, "ASSESSMENT %s", assessmentValidityStateName(validity.state));
        attroff(COLOR_PAIR(validityColor) | A_BOLD);
        mvprintw(2, 23, "%s | ", enhancedVisibility() ? "enhanced" : "standard");
        attron(COLOR_PAIR(baselineColor) | A_BOLD);
        mvprintw(2, 36, "%s", baselineRuntimeLabel().c_str());
        attroff(COLOR_PAIR(baselineColor) | A_BOLD);
        if (paused_) mvprintw(2, std::min(columns - 27, 58), "| OBSERVATION VIEW PAUSED");
    }

    if (quitPrompt_) {
        attron(COLOR_PAIR(3) | A_BOLD);
        mvprintw(3, 2, "DETACH OR STOP?  d detach and continue  s stop and finalize  Esc cancel");
        attroff(COLOR_PAIR(3) | A_BOLD);
    } else if (!options_.watchSessionId.empty()) {
        mvprintw(3, 2, "Watch session: %s",
                 truncate(options_.watchSessionId, std::max(1, columns - 18)).c_str());
    }

    const int topY = 4;
    const int panelHeight = 12;
    const int leftWidth = columns / 2;
    drawBox(topY, 0, panelHeight, leftWidth, "LIVE TELEMETRY", 5);
    drawBox(topY, leftWidth, panelHeight, columns - leftWidth,
            "ACTIVE HEURISTIC FINDINGS", 7);

    const int barWidth = std::max(10, leftWidth - 30);
    mvprintw(topY + 2, 2, "CPU     %5.1f%%", metrics_.cpuPercent);
    drawBar(topY + 2, 16, barWidth, metrics_.cpuPercent,
            metrics_.cpuPercent > 90 ? 4 : (metrics_.cpuPercent > 70 ? 3 : 2));
    mvprintw(topY + 3, 2, "Memory  %5.1f%%", metrics_.memoryPercent);
    drawBar(topY + 3, 16, barWidth, metrics_.memoryPercent,
            metrics_.memoryPercent > 90 ? 4 : (metrics_.memoryPercent > 75 ? 3 : 2));
    mvprintw(topY + 4, 2, "Disk /  %5.1f%%", metrics_.diskPercent);
    drawBar(topY + 4, 16, barWidth, metrics_.diskPercent,
            metrics_.diskPercent > 95 ? 4 : (metrics_.diskPercent > 80 ? 3 : 2));
    mvprintw(topY + 6, 2, "Load: %.2f / %.2f / %.2f",
             metrics_.load1, metrics_.load5, metrics_.load15);
    mvprintw(topY + 7, 2, "Network: IN %-12s OUT %-12s",
             humanBytes(metrics_.netInBytesPerSec).c_str(),
             humanBytes(metrics_.netOutBytesPerSec).c_str());
    mvprintw(topY + 8, 2, "Processes: %d (%d root)   Uptime: %s",
             metrics_.processCount, metrics_.rootProcessCount,
             humanDuration(metrics_.uptimeSeconds).c_str());
    const std::string socketMemoryLine =
        "Sockets: " + std::to_string(metrics_.listenerCount) + " listening / " +
        std::to_string(metrics_.establishedCount) + " established | owner map " +
        std::to_string(sockets_.attributed) + "/" + std::to_string(sockets_.records.size()) +
        " | MemX " + std::to_string(memoryMaps_.records.size()) + "/" +
        std::to_string(memoryMaps_.executableMappings) +
        " wx=" + std::to_string(memoryMaps_.writableExecutableMappings) +
        " jit=" + std::to_string(memoryMapPolicyCounts_.expectedJitWritableExecutable) +
        " unexpl=" + std::to_string(memoryMapPolicyCounts_.unexplainedWritableExecutable) +
        " del=" + std::to_string(memoryMaps_.deletedExecutableMappings) +
        " unread=" + std::to_string(memoryMaps_.unreadableProcesses) +
        (memoryMaps_.truncated ? " TRUNC" : "");
    mvprintw(topY + 9, 2, "%s", truncate(socketMemoryLine, leftWidth - 4).c_str());
    const std::string collectorLine =
        "Peq=" + std::to_string(contentEquivalentPersistence_.size()) + " | Kernel: " +
        std::to_string(metrics_.moduleCount) + " modules  " +
        std::to_string(metrics_.mountCount) + " mounts  taint=" +
        std::to_string(metrics_.kernelTaint) + "  Collector: " +
        collectorRuntimeLabel() + "  ProcEvt: " + processEventRuntimeLabel() +
        "  seen=" + std::to_string(processEventsApplied_) +
        " loss=" + std::to_string(processEventHealth_.droppedEvents +
                                   processEventCursorLost_) +
        " thr=" + std::to_string(processReconciler_.stats().threadLifecycleEventsIgnored) +
        " rec=" + std::to_string(lastProcessReconciliation_.activeIssueCount) +
        "  NetEvt: " + networkEventRuntimeLabel() +
        " loss=" + std::to_string(networkEventHealth_.droppedEvents +
                                   networkEventCursorLost_) +
        "  Watch=" + std::to_string(lastWatcherHealth_.activeWatches) + "/" +
        std::to_string(lastWatcherHealth_.maximumWatches) +
        " ov=" + std::to_string(lastWatcherHealth_.queueOverflows) +
        "  EvSeg=" + std::to_string(evidenceChain_.segmentIndex());
    mvprintw(topY + 10, 2, "%s", truncate(collectorLine, leftWidth - 4).c_str());

    int findingY = topY + 2;
    const int findingWidth = columns - leftWidth - 4;
    std::vector<std::pair<std::string, Finding>> active;
    for (const auto& item : findings_) {
        if (item.second.active) active.push_back(item);
    }
    std::sort(active.begin(), active.end(), [](const auto& left, const auto& right) {
        if (left.second.severity != right.second.severity) {
            return static_cast<int>(left.second.severity) > static_cast<int>(right.second.severity);
        }
        return left.second.firstSeen > right.second.firstSeen;
    });

    if (active.empty()) {
        attron(COLOR_PAIR(2));
        mvprintw(findingY, leftWidth + 2, "No active heuristic findings.");
        mvprintw(findingY + 1, leftWidth + 2,
                 "This is encouraging, but not proof of a clean kernel.");
        attroff(COLOR_PAIR(2));
    } else {
        for (const auto& [key, finding] : active) {
            (void)key;
            if (findingY >= topY + panelHeight - 1) break;
            attron(COLOR_PAIR(severityColor(finding.severity)) | A_BOLD);
            mvprintw(findingY, leftWidth + 2, "%-6s", severityName(finding.severity));
            attroff(COLOR_PAIR(severityColor(finding.severity)) | A_BOLD);
            mvprintw(findingY, leftWidth + 10, "%s",
                     truncate(finding.message, findingWidth - 8).c_str());
            ++findingY;
        }
        if (static_cast<int>(active.size()) > panelHeight - 3) {
            mvprintw(topY + panelHeight - 2, leftWidth + 2, "+ %d more findings",
                     static_cast<int>(active.size()) - (panelHeight - 3));
        }
    }

    const int observationsY = topY + panelHeight;
    const int observationsHeight = rows - observationsY;
    const std::string lowerTitle = showInvestigation_ ? "PROCESS INVESTIGATION" :
        (showHelp_ ? "HELP" : "REAL-TIME SYSTEM OBSERVATIONS");
    drawBox(observationsY, 0, observationsHeight, columns, lowerTitle, 5);
    if (showInvestigation_) drawInvestigation(observationsY + 1, observationsHeight - 2, columns - 2);
    else if (showHelp_) drawHelp(observationsY + 1, observationsHeight - 2, columns - 2);
    else drawObservations(observationsY + 1, observationsHeight - 2, columns - 2);

    refresh();
}

void RescueApp::drawObservations(int y, int height, int width) {
    if (height <= 0) return;
    if (observations_.empty()) {
        mvprintw(y, 2, "No observations recorded yet.");
        return;
    }

    const std::size_t visibleCount = paused_
        ? std::min(pausedObservationCount_, observations_.size())
        : observations_.size();
    int row = 0;
    auto observation = observations_.begin() + static_cast<std::ptrdiff_t>(visibleCount);
    while (observation != observations_.begin() && row < height) {
        --observation;
        attron(COLOR_PAIR(severityColor(observation->severity)) |
               (observation->severity == Severity::High ? A_BOLD : A_NORMAL));
        mvprintw(y + row, 2, "%s %-6s", timeString(observationWallTime(*observation)).c_str(),
                 severityName(observation->severity));
        attroff(COLOR_PAIR(severityColor(observation->severity)) |
                (observation->severity == Severity::High ? A_BOLD : A_NORMAL));
        const std::string text = "[" + observation->source + "] " + observation->message;
        mvprintw(y + row, 17, "%s", truncate(text, width - 17).c_str());
        ++row;
    }
}

void RescueApp::drawHelp(int y, int height, int width) {
    const std::vector<std::string> lines = terminalHelpLines();
    for (int index = 0; index < height && index < static_cast<int>(lines.size()); ++index) {
        mvprintw(y + index, 2, "%s",
                 truncate(lines[static_cast<std::size_t>(index)], width - 2).c_str());
    }
}

} // namespace rescue
