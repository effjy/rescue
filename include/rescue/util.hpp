#pragma once

#include <ctime>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace rescue {

std::string trim(const std::string& value);
std::string readFirstLine(const std::string& path);
std::string readLink(const std::string& path);
bool parseProcessStartTimeTicks(const std::string& statLine, std::uint64_t& startTimeTicks);
std::uint64_t readProcessStartTimeTicks(int pid);
bool processGenerationStable(std::uint64_t expectedStartTimeTicks,
                             std::uint64_t beforeStartTimeTicks,
                             std::uint64_t afterStartTimeTicks);
std::string timeString(std::time_t value, const char* format = "%H:%M:%S");
std::string nowFileStamp();
std::string uniqueFileStamp();
std::string canonicalFrame(const std::vector<std::string>& fields);
std::string humanBytes(double value);
std::string humanDuration(long long seconds);
std::string htmlEscape(const std::string& input);
std::string sha256File(const std::string& path);
std::string fileFingerprint(const std::string& path);
bool fileFingerprintUnstable(const std::string& fingerprint);
bool containsAny(const std::string& text, const std::vector<std::string>& needles);
bool isSuspiciousExecutablePath(const std::string& path);
std::string setDifferenceSummary(const std::set<int>& left, const std::set<int>& right);
std::string detectOsName();
std::string detectUserName();
std::string generateUuidV4();

} // namespace rescue
