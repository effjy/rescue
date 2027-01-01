#include "rescue/util.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <cstdint>
#include <chrono>
#include <charconv>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <pwd.h>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace rescue {

std::string trim(const std::string& value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::string readFirstLine(const std::string& path) {
    std::ifstream input(path);
    std::string line;
    if (input && std::getline(input, line)) return trim(line);
    return "";
}

std::string readLink(const std::string& path) {
    std::vector<char> buffer(4096);
    const ssize_t count = ::readlink(path.c_str(), buffer.data(), buffer.size() - 1);
    if (count < 0) return "";
    buffer[static_cast<std::size_t>(count)] = '\0';
    return std::string(buffer.data());
}

bool parseProcessStartTimeTicks(const std::string& statLine, std::uint64_t& startTimeTicks) {
    const auto open = statLine.find('(');
    const auto close = statLine.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open ||
        close + 2U > statLine.size()) return false;
    std::istringstream fields(statLine.substr(close + 2U));
    std::string token;
    constexpr std::size_t startTimeIndex = 22U - 3U;
    for (std::size_t index = 0U; index <= startTimeIndex; ++index) {
        if (!(fields >> token)) return false;
    }
    std::uint64_t parsedStart = 0U;
    const auto parsed = std::from_chars(token.data(), token.data() + token.size(), parsedStart);
    if (parsed.ec != std::errc{} || parsed.ptr != token.data() + token.size() ||
        parsedStart == 0U) return false;
    startTimeTicks = parsedStart;
    return true;
}

std::uint64_t readProcessStartTimeTicks(int pid) {
    if (pid <= 0) return 0U;
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    std::uint64_t start = 0U;
    if (!std::getline(stat, line) || !parseProcessStartTimeTicks(line, start)) return 0U;
    return start;
}

bool processGenerationStable(std::uint64_t expectedStartTimeTicks,
                             std::uint64_t beforeStartTimeTicks,
                             std::uint64_t afterStartTimeTicks) {
    return expectedStartTimeTicks != 0U &&
           beforeStartTimeTicks == expectedStartTimeTicks &&
           afterStartTimeTicks == expectedStartTimeTicks;
}

std::string timeString(std::time_t value, const char* format) {
    std::tm brokenDown{};
    localtime_r(&value, &brokenDown);
    char buffer[64]{};
    std::strftime(buffer, sizeof(buffer), format, &brokenDown);
    return buffer;
}

std::string nowFileStamp() {
    return timeString(std::time(nullptr), "%Y%m%d-%H%M%S");
}

std::string uniqueFileStamp() {
    static std::atomic<std::uint64_t> sequence{0U};
    const std::uint64_t localSequence = sequence.fetch_add(1U, std::memory_order_relaxed);
    const std::string random = generateUuidV4();
    if (!random.empty()) {
        return nowFileStamp() + "-" + random + "-" + std::to_string(localSequence);
    }
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return nowFileStamp() + "-" + std::to_string(micros) + "-pid" +
        std::to_string(static_cast<long long>(::getpid())) + "-" +
        std::to_string(localSequence);
}

std::string canonicalFrame(const std::vector<std::string>& fields) {
    std::ostringstream output;
    output << "rescue-frame-v1:" << fields.size() << ':';
    for (const auto& field : fields) {
        output << field.size() << ':';
        output.write(field.data(), static_cast<std::streamsize>(field.size()));
    }
    return output.str();
}

std::string humanBytes(double value) {
    static const char* units[] = {"B/s", "KB/s", "MB/s", "GB/s", "TB/s"};
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    std::ostringstream output;
    output << std::fixed << std::setprecision(value >= 100.0 ? 0 : (value >= 10.0 ? 1 : 2))
           << value << ' ' << units[unit];
    return output.str();
}

std::string humanDuration(long long seconds) {
    const long long days = seconds / 86400;
    seconds %= 86400;
    const long long hours = seconds / 3600;
    seconds %= 3600;
    const long long minutes = seconds / 60;
    seconds %= 60;
    std::ostringstream output;
    if (days > 0) output << days << "d ";
    output << std::setfill('0') << std::setw(2) << hours << ':'
           << std::setw(2) << minutes << ':' << std::setw(2) << seconds;
    return output.str();
}

std::string htmlEscape(const std::string& input) {
    std::string output;
    output.reserve(input.size());
    for (char character : input) {
        switch (character) {
            case '&': output += "&amp;"; break;
            case '<': output += "&lt;"; break;
            case '>': output += "&gt;"; break;
            case '"': output += "&quot;"; break;
            case '\'': output += "&#39;"; break;
            default: output += character; break;
        }
    }
    return output;
}

std::string sha256File(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return "unreadable";

    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) return "hash-error";
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digestLength = 0;

    bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1;
    std::vector<char> buffer(64 * 1024);
    while (ok && input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0) {
            ok = EVP_DigestUpdate(context, buffer.data(), static_cast<std::size_t>(count)) == 1;
        }
    }
    if (ok) ok = EVP_DigestFinal_ex(context, digest, &digestLength) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) return "hash-error";

    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int index = 0; index < digestLength; ++index) {
        output << std::setw(2) << static_cast<int>(digest[index]);
    }
    return output.str();
}

namespace {

std::string fingerprintMetadata(const struct stat& status) {
    std::ostringstream metadata;
    metadata << "mode=" << std::oct << (status.st_mode & 07777) << std::dec
             << ";uid=" << status.st_uid << ";gid=" << status.st_gid
             << ";size=" << status.st_size << ";mtime=" << status.st_mtime;
    return metadata.str();
}

bool sameFingerprintObject(const struct stat& before, const struct stat& after) {
    return before.st_dev == after.st_dev &&
           before.st_ino == after.st_ino &&
           before.st_mode == after.st_mode &&
           before.st_uid == after.st_uid &&
           before.st_gid == after.st_gid &&
           before.st_nlink == after.st_nlink &&
           before.st_size == after.st_size &&
           before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
           before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
           before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
           before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
}

std::string sha256Descriptor(int descriptor) {
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) return "hash-error";
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digestLength = 0;

    bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1;
    std::vector<unsigned char> buffer(64U * 1024U);
    while (ok) {
        const ssize_t count = ::read(descriptor, buffer.data(), buffer.size());
        if (count > 0) {
            ok = EVP_DigestUpdate(context, buffer.data(), static_cast<std::size_t>(count)) == 1;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        ok = false;
    }
    if (ok) ok = EVP_DigestFinal_ex(context, digest, &digestLength) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) return "hash-error";

    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int index = 0; index < digestLength; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(digest[index]);
    }
    return output.str();
}

bool pathRaceOpenError(int error) {
    return error == ENOENT || error == ENOTDIR || error == ELOOP;
}

std::string symlinkTargetDescriptor(int descriptor, bool& ok) {
    constexpr std::size_t maximumTargetBytes = 64U * 1024U;
    std::vector<char> buffer(maximumTargetBytes + 1U);
    while (true) {
        const ssize_t count = ::readlinkat(descriptor, "", buffer.data(), maximumTargetBytes);
        if (count >= 0) {
            const std::size_t length = static_cast<std::size_t>(count);
            if (length >= maximumTargetBytes) {
                ok = false;
                return {};
            }
            ok = true;
            return std::string(buffer.data(), length);
        }
        if (errno == EINTR) continue;
        ok = false;
        return {};
    }
}

} // namespace

std::string fileFingerprint(const std::string& path) {
    struct stat pathStatus{};
    if (::lstat(path.c_str(), &pathStatus) != 0) return "missing";

    if (S_ISLNK(pathStatus.st_mode)) {
        // Bind symlink metadata and target text to the same O_PATH descriptor.
        // Linux readlinkat(fd, "", ...) reads the target of the symlink object
        // referenced by an O_PATH|O_NOFOLLOW descriptor, avoiding a second
        // pathname resolution after lstat().
        const int descriptor = ::open(path.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (descriptor < 0) {
            if (pathRaceOpenError(errno)) {
                return fingerprintMetadata(pathStatus) + ";target=unstable";
            }
            return fingerprintMetadata(pathStatus) + ";target=";
        }

        struct stat before{};
        if (::fstat(descriptor, &before) != 0 || !S_ISLNK(before.st_mode) ||
            !sameFingerprintObject(pathStatus, before)) {
            (void)::close(descriptor);
            return fingerprintMetadata(pathStatus) + ";target=unstable";
        }

        bool targetOk = false;
        const std::string target = symlinkTargetDescriptor(descriptor, targetOk);
        struct stat after{};
        const bool haveAfter = ::fstat(descriptor, &after) == 0;
        (void)::close(descriptor);

        struct stat finalPathStatus{};
        const bool haveFinalPath = ::lstat(path.c_str(), &finalPathStatus) == 0;
        if (!targetOk || !haveAfter || !sameFingerprintObject(before, after) ||
            !haveFinalPath || !sameFingerprintObject(after, finalPathStatus)) {
            return fingerprintMetadata(before) + ";target=unstable";
        }
        return fingerprintMetadata(before) + ";target=" + target;
    }
    if (!S_ISREG(pathStatus.st_mode)) {
        return fingerprintMetadata(pathStatus) + ";type=other";
    }

    // Bind content hashing to one no-follow descriptor. O_NONBLOCK prevents a
    // pathname swap from turning the expected regular file into a blocking FIFO
    // between lstat() and open(); it has no effect on ordinary regular files.
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) {
        if (errno == EACCES || errno == EPERM) {
            return fingerprintMetadata(pathStatus) + ";sha256=unreadable";
        }
        if (pathRaceOpenError(errno)) {
            return fingerprintMetadata(pathStatus) + ";sha256=unstable";
        }
        return fingerprintMetadata(pathStatus) + ";sha256=hash-error";
    }

    struct stat before{};
    if (::fstat(descriptor, &before) != 0) {
        (void)::close(descriptor);
        return fingerprintMetadata(pathStatus) + ";sha256=hash-error";
    }
    if (!S_ISREG(before.st_mode)) {
        (void)::close(descriptor);
        return fingerprintMetadata(before) + ";sha256=unstable";
    }

    const std::string digest = sha256Descriptor(descriptor);
    struct stat after{};
    const bool haveAfter = ::fstat(descriptor, &after) == 0;
    (void)::close(descriptor);

    if (digest == "hash-error") return fingerprintMetadata(before) + ";sha256=hash-error";
    if (!haveAfter || !sameFingerprintObject(before, after)) {
        return fingerprintMetadata(before) + ";sha256=unstable";
    }
    return fingerprintMetadata(before) + ";sha256=" + digest;
}

bool fileFingerprintUnstable(const std::string& fingerprint) {
    return fingerprint.find("sha256=unstable") != std::string::npos ||
           fingerprint.find("target=unstable") != std::string::npos;
}

bool containsAny(const std::string& text, const std::vector<std::string>& needles) {
    return std::any_of(needles.begin(), needles.end(), [&](const std::string& needle) {
        return text.find(needle) != std::string::npos;
    });
}

bool isSuspiciousExecutablePath(const std::string& path) {
    if (path.empty()) return false;
    return containsAny(path, {"/tmp/", "/var/tmp/", "/dev/shm/", " (deleted)", "/memfd:"});
}

std::string setDifferenceSummary(const std::set<int>& left, const std::set<int>& right) {
    std::vector<int> difference;
    std::set_difference(left.begin(), left.end(), right.begin(), right.end(),
                        std::back_inserter(difference));
    std::ostringstream output;
    for (std::size_t index = 0; index < difference.size() && index < 8; ++index) {
        if (index != 0) output << ',';
        output << difference[index];
    }
    if (difference.size() > 8) output << ",...";
    return output.str();
}

std::string detectOsName() {
    std::ifstream input("/etc/os-release");
    std::string line;
    while (std::getline(input, line)) {
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            std::string value = line.substr(12);
            if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
                value = value.substr(1, value.size() - 2);
            }
            return value;
        }
    }
    return "Linux";
}

std::string detectUserName() {
    if (const passwd* password = ::getpwuid(::geteuid())) return password->pw_name;
    return std::to_string(::geteuid());
}

std::string generateUuidV4() {
    unsigned char bytes[16]{};
    if (RAND_bytes(bytes, static_cast<int>(sizeof(bytes))) != 1) return {};
    bytes[6] = static_cast<unsigned char>((bytes[6] & 0x0FU) | 0x40U);
    bytes[8] = static_cast<unsigned char>((bytes[8] & 0x3FU) | 0x80U);
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (std::size_t index = 0; index < sizeof(bytes); ++index) {
        if (index == 4U || index == 6U || index == 8U || index == 10U) output << '-';
        output << std::setw(2) << static_cast<unsigned int>(bytes[index]);
    }
    return output.str();
}

} // namespace rescue
