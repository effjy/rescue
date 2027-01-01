#include "rescue/ui_help.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

bool contains(const std::vector<std::string>& lines, const std::string& needle) {
    return std::any_of(lines.begin(), lines.end(), [&](const std::string& line) {
        return line.find(needle) != std::string::npos;
    });
}

} // namespace

int main() {
    try {
        const auto lines = rescue::terminalHelpLines();
        expect(contains(lines, "K  Run process/network Active Coverage Challenge"),
               "help must advertise manual K process/network challenge");
        expect(contains(lines, "process-loopback-udp-v1"),
               "help must name the K challenge template");
        expect(contains(lines, "F  Run filesystem Active Coverage Challenge"),
               "help must advertise manual F filesystem challenge");
        expect(contains(lines, "tmpfs-file-lifecycle-v1"),
               "help must name the F challenge template");
        std::cout << "Terminal help contract tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Terminal help contract test failed: " << error.what() << '\n';
        return 1;
    }
}
