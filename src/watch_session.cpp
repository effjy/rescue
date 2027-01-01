#include "rescue/watch_session.hpp"

#include "rescue/app.hpp"
#include "rescue/runtime.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <optional>
#include <poll.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <fcntl.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

constexpr std::uint32_t kWatchPacketMagic = 0x52575331U; // RWS1
constexpr std::size_t kMaximumPacketPayload = 64U * 1024U;
constexpr std::size_t kMaximumDescriptorBytes = 64U * 1024U;
constexpr int kAttachHandshakeTimeoutMs = 2000;
constexpr int kBrokerPollMs = 200;

enum class PacketType : std::uint16_t {
    Attach = 1U,
    Input = 2U,
    Resize = 3U,
    Output = 4U,
    Detached = 5U,
    Stopped = 6U,
    Error = 7U
};

struct PacketHeader {
    std::uint32_t magic{kWatchPacketMagic};
    std::uint16_t version{kWatchTransportVersion};
    std::uint16_t type{0U};
    std::uint32_t payloadBytes{0U};
};

static_assert(sizeof(PacketHeader) == 12U, "watch packet header must be stable");

struct TerminalSize {
    std::uint16_t rows{24U};
    std::uint16_t columns{80U};
};

static_assert(sizeof(TerminalSize) == 4U, "watch terminal size payload must be stable");

enum class ReceiveResult { Ok, WouldBlock, Closed, Error };

struct Packet {
    PacketType type{PacketType::Error};
    std::vector<unsigned char> payload;
};

struct SessionFile {
    WatchSessionDescriptor descriptor;
    std::string descriptorPath;
};

std::int64_t unixMillisecondsNow() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

bool writeAll(int fileDescriptor, const void* data, std::size_t size) {
    const auto* bytes = static_cast<const unsigned char*>(data);
    std::size_t offset = 0U;
    while (offset < size) {
        const ssize_t written = ::write(fileDescriptor, bytes + offset, size - offset);
        if (written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool readAll(int fileDescriptor, void* data, std::size_t size) {
    auto* bytes = static_cast<unsigned char*>(data);
    std::size_t offset = 0U;
    while (offset < size) {
        const ssize_t received = ::read(fileDescriptor, bytes + offset, size - offset);
        if (received > 0) {
            offset += static_cast<std::size_t>(received);
            continue;
        }
        if (received < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool writeTextFileAtomic(const std::string& path, const std::string& data,
                         std::string& error) {
    const std::string temporary = path + ".tmp-" +
        std::to_string(static_cast<long long>(::getpid())) + "-" +
        std::to_string(static_cast<long long>(unixMillisecondsNow()));
    const int fileDescriptor = ::open(temporary.c_str(),
                                      O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                                      0600U);
    if (fileDescriptor < 0) {
        error = "could not create watch descriptor temporary file: " +
            std::string(std::strerror(errno));
        return false;
    }
    bool ok = writeAll(fileDescriptor, data.data(), data.size());
    if (ok && ::fsync(fileDescriptor) != 0) ok = false;
    const int savedError = errno;
    (void)::close(fileDescriptor);
    if (!ok) {
        (void)::unlink(temporary.c_str());
        error = "could not write watch descriptor: " +
            std::string(std::strerror(savedError));
        return false;
    }
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        error = "could not publish watch descriptor: " +
            std::string(std::strerror(errno));
        (void)::unlink(temporary.c_str());
        return false;
    }
    (void)::chmod(path.c_str(), 0600U);
    return true;
}

std::string jsonEscape(const std::string& input) {
    std::ostringstream output;
    for (const char character : input) {
        const unsigned char value = static_cast<unsigned char>(character);
        switch (value) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (value < 0x20U) {
                    output << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                           << static_cast<unsigned int>(value) << std::dec;
                } else {
                    output << static_cast<char>(value);
                }
                break;
        }
    }
    return output.str();
}

bool parseHexDigit(char value, unsigned int& digit) {
    if (value >= '0' && value <= '9') digit = static_cast<unsigned int>(value - '0');
    else if (value >= 'a' && value <= 'f') digit = 10U + static_cast<unsigned int>(value - 'a');
    else if (value >= 'A' && value <= 'F') digit = 10U + static_cast<unsigned int>(value - 'A');
    else return false;
    return true;
}

bool decodeJsonStringAt(const std::string& text, std::size_t quote,
                        std::string& value, std::size_t& next, std::string& error) {
    if (quote >= text.size() || text[quote] != '"') return false;
    value.clear();
    for (std::size_t index = quote + 1U; index < text.size(); ++index) {
        const char character = text[index];
        if (character == '"') {
            next = index + 1U;
            return true;
        }
        if (character != '\\') {
            value.push_back(character);
            continue;
        }
        if (++index >= text.size()) {
            error = "unterminated JSON escape";
            return false;
        }
        switch (text[index]) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                if (index + 4U >= text.size()) {
                    error = "short JSON Unicode escape";
                    return false;
                }
                unsigned int codepoint = 0U;
                for (std::size_t offset = 1U; offset <= 4U; ++offset) {
                    unsigned int digit = 0U;
                    if (!parseHexDigit(text[index + offset], digit)) {
                        error = "invalid JSON Unicode escape";
                        return false;
                    }
                    codepoint = (codepoint << 4U) | digit;
                }
                index += 4U;
                if (codepoint <= 0x7FU) value.push_back(static_cast<char>(codepoint));
                else {
                    // Runtime paths and identifiers are expected to be UTF-8 already. Preserve
                    // non-ASCII escapes in a safe replacement form instead of accepting malformed
                    // byte sequences into control paths.
                    value.push_back('?');
                }
                break;
            }
            default:
                error = "invalid JSON escape";
                return false;
        }
    }
    error = "unterminated JSON string";
    return false;
}

std::optional<std::size_t> findJsonValue(const std::string& text, const std::string& key) {
    const std::string marker = "\"" + key + "\"";
    const std::size_t keyPosition = text.find(marker);
    if (keyPosition == std::string::npos) return std::nullopt;
    const std::size_t colon = text.find(':', keyPosition + marker.size());
    if (colon == std::string::npos) return std::nullopt;
    std::size_t value = colon + 1U;
    while (value < text.size() &&
           (text[value] == ' ' || text[value] == '\t' || text[value] == '\r' ||
            text[value] == '\n')) ++value;
    return value;
}

bool extractString(const std::string& text, const std::string& key,
                   std::string& value, std::string& error) {
    const auto position = findJsonValue(text, key);
    if (!position || *position >= text.size() || text[*position] != '"') {
        error = "missing string field: " + key;
        return false;
    }
    std::size_t next = 0U;
    return decodeJsonStringAt(text, *position, value, next, error);
}

bool extractInteger(const std::string& text, const std::string& key,
                    long long& value, std::string& error) {
    const auto position = findJsonValue(text, key);
    if (!position) {
        error = "missing integer field: " + key;
        return false;
    }
    std::size_t end = *position;
    if (end < text.size() && text[end] == '-') ++end;
    while (end < text.size() && text[end] >= '0' && text[end] <= '9') ++end;
    if (end == *position || (end == *position + 1U && text[*position] == '-')) {
        error = "invalid integer field: " + key;
        return false;
    }
    try {
        std::size_t consumed = 0U;
        value = std::stoll(text.substr(*position, end - *position), &consumed, 10);
        if (consumed != end - *position) throw std::invalid_argument(key);
    } catch (...) {
        error = "invalid integer field: " + key;
        return false;
    }
    return true;
}

bool extractBool(const std::string& text, const std::string& key,
                 bool& value, std::string& error) {
    const auto position = findJsonValue(text, key);
    if (!position) {
        error = "missing boolean field: " + key;
        return false;
    }
    if (text.compare(*position, 4U, "true") == 0) {
        value = true;
        return true;
    }
    if (text.compare(*position, 5U, "false") == 0) {
        value = false;
        return true;
    }
    error = "invalid boolean field: " + key;
    return false;
}

bool secureDirectory(const std::string& path, uid_t owner, std::string& error) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        if (errno != ENOENT) {
            error = "could not inspect watch runtime directory: " +
                std::string(std::strerror(errno));
            return false;
        }
        if (::mkdir(path.c_str(), 0700U) != 0) {
            error = "could not create watch runtime directory: " +
                std::string(std::strerror(errno));
            return false;
        }
        if (::lstat(path.c_str(), &status) != 0) {
            error = "could not inspect created watch runtime directory";
            return false;
        }
    }
    if (!S_ISDIR(status.st_mode) || S_ISLNK(status.st_mode)) {
        error = "watch runtime path is not a real directory: " + path;
        return false;
    }
    if (status.st_uid != owner) {
        error = "watch runtime directory is not owned by the current user: " + path;
        return false;
    }
    if ((status.st_mode & 0077U) != 0U) {
        if (::chmod(path.c_str(), 0700U) != 0) {
            error = "watch runtime directory is accessible by other users: " + path;
            return false;
        }
    }
    return true;
}

std::string watchRuntimeDirectory(std::string& error) {
    const uid_t owner = ::geteuid();
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    if (xdg && *xdg != '\0') {
        struct stat baseStatus{};
        const std::string base(xdg);
        if (::lstat(base.c_str(), &baseStatus) == 0 && S_ISDIR(baseStatus.st_mode) &&
            !S_ISLNK(baseStatus.st_mode) && baseStatus.st_uid == owner &&
            (baseStatus.st_mode & 0022U) == 0U) {
            const std::string runtime = base + "/rescue";
            if (secureDirectory(runtime, owner, error)) return runtime;
            return {};
        }
    }
    const std::string fallback = "/tmp/rescue-" +
        std::to_string(static_cast<unsigned long long>(owner));
    if (!secureDirectory(fallback, owner, error)) return {};
    return fallback;
}

std::string descriptorPath(const std::string& runtimeDirectory,
                           const std::string& sessionId) {
    return runtimeDirectory + "/watch-" + sessionId + ".json";
}

std::string socketPath(const std::string& runtimeDirectory,
                       const std::string& sessionId) {
    return runtimeDirectory + "/watch-" + sessionId + ".sock";
}

bool processAlive(long long pid) {
    if (pid <= 1LL || pid > static_cast<long long>(std::numeric_limits<pid_t>::max())) return false;
    if (::kill(static_cast<pid_t>(pid), 0) == 0) return true;
    return errno == EPERM;
}

bool safeReadFile(const std::string& path, std::string& data, std::string& error) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0 || !S_ISREG(status.st_mode) ||
        S_ISLNK(status.st_mode)) {
        error = "watch descriptor is not a regular file";
        return false;
    }
    if (status.st_uid != ::geteuid() || (status.st_mode & 0077U) != 0U) {
        error = "watch descriptor permissions are unsafe";
        return false;
    }
    if (status.st_size < 0 || static_cast<std::uint64_t>(status.st_size) >
        kMaximumDescriptorBytes) {
        error = "watch descriptor is too large";
        return false;
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        error = "could not read watch descriptor";
        return false;
    }
    data.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
    return input.good() || input.eof();
}

bool isSocketOwnedByUser(const std::string& path) {
    struct stat status{};
    return ::lstat(path.c_str(), &status) == 0 && S_ISSOCK(status.st_mode) &&
        !S_ISLNK(status.st_mode) && status.st_uid == ::geteuid();
}

std::vector<SessionFile> activeSessionFiles(const std::string& runtimeDirectory,
                                            bool removeStale) {
    std::vector<SessionFile> sessions;
    std::error_code filesystemError;
    for (const auto& entry : fs::directory_iterator(runtimeDirectory, filesystemError)) {
        if (filesystemError) break;
        const std::string name = entry.path().filename().string();
        if (name.rfind("watch-", 0U) != 0U || name.size() < 12U ||
            name.substr(name.size() - 5U) != ".json") continue;
        std::string text;
        std::string error;
        if (!safeReadFile(entry.path().string(), text, error)) continue;
        WatchSessionDescriptor descriptor;
        if (!watchDescriptorFromJson(text, descriptor, error)) continue;
        const std::string expectedDescriptor = descriptorPath(runtimeDirectory, descriptor.sessionId);
        const std::string expectedSocket = socketPath(runtimeDirectory, descriptor.sessionId);
        if (entry.path().string() != expectedDescriptor || descriptor.socketPath != expectedSocket) {
            continue;
        }
        const bool active = processAlive(descriptor.brokerPid) &&
            isSocketOwnedByUser(descriptor.socketPath);
        if (!active) {
            if (removeStale) {
                if (descriptor.socketPath == expectedSocket) (void)::unlink(expectedSocket.c_str());
                (void)::unlink(expectedDescriptor.c_str());
            }
            continue;
        }
        sessions.push_back({descriptor, expectedDescriptor});
    }
    std::sort(sessions.begin(), sessions.end(), [](const SessionFile& left,
                                                    const SessionFile& right) {
        return left.descriptor.startedUnixMs < right.descriptor.startedUnixMs;
    });
    return sessions;
}

std::uint64_t archiveRecordCount(const std::string& directory) {
    if (directory.empty()) return 0U;
    std::ifstream input(fs::path(directory) / "session.json", std::ios::binary);
    if (!input) return 0U;
    std::string text((std::istreambuf_iterator<char>(input)),
                     std::istreambuf_iterator<char>());
    long long records = 0LL;
    std::string error;
    if (!extractInteger(text, "records", records, error) || records < 0LL) return 0U;
    return static_cast<std::uint64_t>(records);
}

std::string formatStartTime(std::int64_t unixMilliseconds) {
    const std::time_t seconds = static_cast<std::time_t>(unixMilliseconds / 1000LL);
    return timeString(seconds, "%Y-%m-%d %H:%M:%S");
}

bool sendPacket(int fileDescriptor, PacketType type, const void* payload,
                std::size_t payloadBytes) {
    if (payloadBytes > kMaximumPacketPayload) return false;
    PacketHeader header;
    header.type = static_cast<std::uint16_t>(type);
    header.payloadBytes = static_cast<std::uint32_t>(payloadBytes);
    std::vector<unsigned char> message(sizeof(header) + payloadBytes);
    std::memcpy(message.data(), &header, sizeof(header));
    if (payloadBytes > 0U) {
        std::memcpy(message.data() + sizeof(header), payload, payloadBytes);
    }
    const ssize_t sent = ::send(fileDescriptor, message.data(), message.size(), MSG_NOSIGNAL);
    return sent == static_cast<ssize_t>(message.size());
}

bool sendPacket(int fileDescriptor, PacketType type, const std::string& payload) {
    return sendPacket(fileDescriptor, type, payload.data(), payload.size());
}

ReceiveResult receivePacket(int fileDescriptor, Packet& packet, std::string& error) {
    std::array<unsigned char, sizeof(PacketHeader) + kMaximumPacketPayload> buffer{};
    iovec vector{};
    vector.iov_base = buffer.data();
    vector.iov_len = buffer.size();
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    const ssize_t received = ::recvmsg(fileDescriptor, &message, 0);
    if (received == 0) return ReceiveResult::Closed;
    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return ReceiveResult::WouldBlock;
        if (errno == EINTR) return ReceiveResult::WouldBlock;
        error = std::string("watch transport receive failed: ") + std::strerror(errno);
        return ReceiveResult::Error;
    }
    if ((message.msg_flags & MSG_TRUNC) != 0) {
        error = "watch transport packet exceeds the bounded frame size";
        return ReceiveResult::Error;
    }
    if (static_cast<std::size_t>(received) < sizeof(PacketHeader)) {
        error = "watch transport packet is shorter than its header";
        return ReceiveResult::Error;
    }
    PacketHeader header{};
    std::memcpy(&header, buffer.data(), sizeof(header));
    if (header.magic != kWatchPacketMagic || header.version != kWatchTransportVersion) {
        error = "watch transport protocol mismatch";
        return ReceiveResult::Error;
    }
    if (header.payloadBytes > kMaximumPacketPayload ||
        sizeof(PacketHeader) + static_cast<std::size_t>(header.payloadBytes) !=
            static_cast<std::size_t>(received)) {
        error = "watch transport packet length is invalid";
        return ReceiveResult::Error;
    }
    if (header.type < static_cast<std::uint16_t>(PacketType::Attach) ||
        header.type > static_cast<std::uint16_t>(PacketType::Error)) {
        error = "watch transport packet type is invalid";
        return ReceiveResult::Error;
    }
    packet.type = static_cast<PacketType>(header.type);
    packet.payload.assign(buffer.begin() + static_cast<std::ptrdiff_t>(sizeof(PacketHeader)),
                          buffer.begin() + received);
    return ReceiveResult::Ok;
}

bool setNonBlocking(int fileDescriptor) {
    const int flags = ::fcntl(fileDescriptor, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fileDescriptor, F_SETFL, flags | O_NONBLOCK) == 0;
}

TerminalSize currentTerminalSize() {
    struct winsize window{};
    if (::ioctl(STDIN_FILENO, TIOCGWINSZ, &window) == 0 &&
        window.ws_row > 0U && window.ws_col > 0U) {
        return {window.ws_row, window.ws_col};
    }
    return {};
}

void applyTerminalSize(int ptyMaster, const TerminalSize& size) {
    struct winsize window{};
    window.ws_row = size.rows;
    window.ws_col = size.columns;
    // TIOCSWINSZ sends SIGWINCH to the foreground process group when the
    // dimensions change. Do not send a second signal explicitly.
    (void)::ioctl(ptyMaster, TIOCSWINSZ, &window);
}

bool requestTerminalRedraw(int ptyMaster) {
    const unsigned char redraw = 12U; // Ctrl-L, handled only as a UI redraw request.
    return writeAll(ptyMaster, &redraw, 1U);
}

class RawTerminal {
public:
    bool enable(std::string& error) {
        if (!::isatty(STDIN_FILENO) || !::isatty(STDOUT_FILENO)) {
            error = "resuming a watch requires an interactive terminal";
            return false;
        }
        if (::tcgetattr(STDIN_FILENO, &saved_) != 0) {
            error = "could not inspect terminal settings";
            return false;
        }
        struct termios raw = saved_;
        ::cfmakeraw(&raw);
        if (::tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
            error = "could not enter raw terminal mode";
            return false;
        }
        active_ = true;
        return true;
    }

    ~RawTerminal() {
        restore();
    }

    void restore() {
        if (active_) {
            (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
            active_ = false;
        }
    }

private:
    struct termios saved_{};
    bool active_{false};
};

int connectSessionSocket(const std::string& path, std::string& error) {
    if (path.size() >= sizeof(sockaddr_un::sun_path)) {
        error = "watch socket path is too long";
        return -1;
    }
    const int socketDescriptor = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (socketDescriptor < 0) {
        error = "could not create watch client socket";
        return -1;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
    if (::connect(socketDescriptor, reinterpret_cast<const sockaddr*>(&address),
                  sizeof(address)) != 0) {
        error = "could not connect to watch session: " + std::string(std::strerror(errno));
        (void)::close(socketDescriptor);
        return -1;
    }
    return socketDescriptor;
}

int attachTerminal(const WatchSessionDescriptor& descriptor) {
    std::string error;
    const int socketDescriptor = connectSessionSocket(descriptor.socketPath, error);
    if (socketDescriptor < 0) {
        std::cerr << error << '\n';
        return 2;
    }
    const TerminalSize initialSize = currentTerminalSize();
    if (!sendPacket(socketDescriptor, PacketType::Attach, &initialSize, sizeof(initialSize))) {
        std::cerr << "could not send watch attachment handshake\n";
        (void)::close(socketDescriptor);
        return 2;
    }
    if (!setNonBlocking(socketDescriptor)) {
        std::cerr << "could not configure the watch attachment socket\n";
        (void)::close(socketDescriptor);
        return 2;
    }

    RawTerminal terminal;
    if (!terminal.enable(error)) {
        std::cerr << error << '\n';
        (void)::close(socketDescriptor);
        return 2;
    }

    TerminalSize previousSize = initialSize;
    std::string finalMessage;
    int exitCode = 0;
    bool done = false;
    while (!done && !stopRequested()) {
        pollfd descriptors[2]{};
        descriptors[0].fd = socketDescriptor;
        descriptors[0].events = POLLIN | POLLHUP | POLLERR;
        descriptors[1].fd = STDIN_FILENO;
        descriptors[1].events = POLLIN | POLLHUP | POLLERR;
        const int ready = ::poll(descriptors, 2U, kBrokerPollMs);
        if (ready < 0 && errno != EINTR) {
            finalMessage = "Watch attachment failed: " + std::string(std::strerror(errno));
            exitCode = 2;
            break;
        }

        const TerminalSize currentSize = currentTerminalSize();
        if (currentSize.rows != previousSize.rows || currentSize.columns != previousSize.columns) {
            if (!sendPacket(socketDescriptor, PacketType::Resize,
                            &currentSize, sizeof(currentSize))) {
                finalMessage = "Watch attachment was disconnected.";
                exitCode = 2;
                break;
            }
            previousSize = currentSize;
        }

        if ((descriptors[1].revents & POLLIN) != 0) {
            std::array<unsigned char, 4096U> input{};
            const ssize_t count = ::read(STDIN_FILENO, input.data(), input.size());
            if (count > 0) {
                if (!sendPacket(socketDescriptor, PacketType::Input, input.data(),
                                static_cast<std::size_t>(count))) {
                    finalMessage = "Watch attachment was disconnected.";
                    exitCode = 2;
                    break;
                }
            } else if (count == 0) {
                finalMessage = "Detached from Rescue watch " + descriptor.sessionId + ".";
                break;
            }
        }
        if ((descriptors[1].revents & (POLLHUP | POLLERR)) != 0) {
            finalMessage = "Detached from Rescue watch " + descriptor.sessionId + ".";
            break;
        }

        if ((descriptors[0].revents & POLLIN) != 0) {
            while (true) {
                Packet packet;
                const ReceiveResult result = receivePacket(socketDescriptor, packet, error);
                if (result == ReceiveResult::WouldBlock) break;
                if (result == ReceiveResult::Closed) {
                    done = true;
                    break;
                }
                if (result == ReceiveResult::Error) {
                    finalMessage = error;
                    exitCode = 2;
                    done = true;
                    break;
                }
                const std::string payload(packet.payload.begin(), packet.payload.end());
                if (packet.type == PacketType::Output) {
                    if (!writeAll(STDOUT_FILENO, packet.payload.data(), packet.payload.size())) {
                        done = true;
                        break;
                    }
                } else if (packet.type == PacketType::Detached) {
                    finalMessage = payload.empty()
                        ? "Detached from Rescue watch " + descriptor.sessionId + "."
                        : payload;
                    done = true;
                } else if (packet.type == PacketType::Stopped) {
                    finalMessage = payload.empty() ? "Rescue watch stopped." : payload;
                    done = true;
                } else if (packet.type == PacketType::Error) {
                    finalMessage = payload.empty() ? "Watch attachment was rejected." : payload;
                    exitCode = 2;
                    done = true;
                }
            }
        }
        if ((descriptors[0].revents & (POLLHUP | POLLERR)) != 0 && !done) {
            finalMessage = "Watch attachment closed.";
            done = true;
        }
    }

    (void)::close(socketDescriptor);
    terminal.restore();
    if (stopRequested() && finalMessage.empty()) {
        finalMessage = "Detached from Rescue watch " + descriptor.sessionId + ".";
    }
    if (!finalMessage.empty()) std::cout << "\n" << finalMessage << "\n";
    return exitCode;
}

bool writeDescriptor(const std::string& path, const WatchSessionDescriptor& descriptor) {
    std::string error;
    return writeTextFileAtomic(path, watchDescriptorToJson(descriptor), error);
}

int createListener(const std::string& path, std::string& error) {
    if (path.size() >= sizeof(sockaddr_un::sun_path)) {
        error = "watch socket path is too long";
        return -1;
    }
    const int listener = ::socket(AF_UNIX,
                                  SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listener < 0) {
        error = "could not create watch broker socket";
        return -1;
    }
    (void)::unlink(path.c_str());
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
    if (::bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        error = "could not bind watch broker socket: " + std::string(std::strerror(errno));
        (void)::close(listener);
        return -1;
    }
    if (::chmod(path.c_str(), 0600U) != 0 || ::listen(listener, 4) != 0) {
        error = "could not secure or listen on watch broker socket";
        (void)::close(listener);
        (void)::unlink(path.c_str());
        return -1;
    }
    return listener;
}

int createPty(std::string& slavePath, std::string& error) {
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) {
        error = "could not allocate persistent watch pseudo-terminal: " +
            std::string(std::strerror(errno));
        if (master >= 0) (void)::close(master);
        return -1;
    }
    const char* path = ::ptsname(master);
    if (!path) {
        error = "could not identify persistent watch pseudo-terminal";
        (void)::close(master);
        return -1;
    }
    slavePath = path;
    return master;
}

bool peerIsCurrentUser(int socketDescriptor) {
    struct ucred credentials{};
    socklen_t length = sizeof(credentials);
    return ::getsockopt(socketDescriptor, SOL_SOCKET, SO_PEERCRED,
                        &credentials, &length) == 0 &&
        length == sizeof(credentials) && credentials.uid == ::geteuid();
}

void closeClient(int& client, WatchSessionDescriptor& descriptor,
                 const std::string& descriptorFile) {
    if (client >= 0) {
        (void)::close(client);
        client = -1;
    }
    if (descriptor.attached) {
        descriptor.attached = false;
        (void)writeDescriptor(descriptorFile, descriptor);
    }
}

void notifyAndCloseClient(int& client, PacketType type, const std::string& message,
                          WatchSessionDescriptor& descriptor,
                          const std::string& descriptorFile) {
    if (descriptor.attached) {
        descriptor.attached = false;
        (void)writeDescriptor(descriptorFile, descriptor);
    }
    if (client >= 0) {
        (void)sendPacket(client, type, message);
        (void)::close(client);
        client = -1;
    }
}

void processControlLine(const std::string& line, int& client,
                        WatchSessionDescriptor& descriptor,
                        const std::string& descriptorFile) {
    if (line == "DETACH") {
        notifyAndCloseClient(client, PacketType::Detached,
            "Detached from Rescue watch " + descriptor.sessionId +
            ".\nMonitoring continues in the background.\nResume with:\n  rescue --resume " +
            descriptor.sessionId,
            descriptor, descriptorFile);
        return;
    }
    const std::size_t tab = line.find('\t');
    const std::string command = line.substr(0U, tab);
    const std::string value = tab == std::string::npos ? std::string{} : line.substr(tab + 1U);
    if (command == "ARCHIVE" && value.find('\n') == std::string::npos &&
        value.find('\r') == std::string::npos) {
        descriptor.archiveDirectory = value;
        (void)writeDescriptor(descriptorFile, descriptor);
    }
}

void redirectBrokerStandardStreams() {
    const int nullDescriptor = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nullDescriptor < 0) return;
    (void)::dup2(nullDescriptor, STDIN_FILENO);
    (void)::dup2(nullDescriptor, STDOUT_FILENO);
    (void)::dup2(nullDescriptor, STDERR_FILENO);
    if (nullDescriptor > STDERR_FILENO) (void)::close(nullDescriptor);
}

[[noreturn]] void runWatchEngine(const Options& options, const std::string& slavePath,
                                 int listener, int master, int controlRead,
                                 int controlWrite, int readyWrite,
                                 const std::string& sessionId,
                                 std::int64_t sessionStartedUnixMs) {
    (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (::getppid() == 1) std::_Exit(2);
    (void)::close(listener);
    (void)::close(master);
    (void)::close(controlRead);
    (void)::close(readyWrite);
    if (::setsid() < 0) std::_Exit(2);
    const int slave = ::open(slavePath.c_str(), O_RDWR | O_CLOEXEC);
    if (slave < 0) std::_Exit(2);
    (void)::ioctl(slave, TIOCSCTTY, 0);
    if (::dup2(slave, STDIN_FILENO) < 0 || ::dup2(slave, STDOUT_FILENO) < 0 ||
        ::dup2(slave, STDERR_FILENO) < 0) {
        std::_Exit(2);
    }
    if (slave > STDERR_FILENO) (void)::close(slave);

    Options childOptions = options;
    childOptions.watchSessionId = sessionId;
    childOptions.watchSessionStartedUnixMs = sessionStartedUnixMs;
    childOptions.watchControlFd = controlWrite;
    childOptions.persistentWatchChild = true;
    resetStopRequest();
    RescueApp application(childOptions);
    const int code = application.run();
    (void)::close(controlWrite);
    std::exit(code);
}

[[noreturn]] void runBroker(const Options& options, WatchSessionDescriptor descriptor,
                            const std::string& descriptorFile, int listener,
                            int master, const std::string& slavePath,
                            int controlRead, int controlWrite, int readyWrite) {
    (void)::setsid();
    (void)::signal(SIGHUP, SIG_IGN);
    (void)::signal(SIGPIPE, SIG_IGN);
    redirectBrokerStandardStreams();

    const pid_t enginePid = ::fork();
    if (enginePid < 0) {
        const char failure = 'E';
        (void)writeAll(readyWrite, &failure, 1U);
        std::_Exit(2);
    }
    if (enginePid == 0) {
        runWatchEngine(options, slavePath, listener, master, controlRead,
                       controlWrite, readyWrite, descriptor.sessionId,
                       descriptor.startedUnixMs);
    }

    (void)::close(controlWrite);
    descriptor.brokerPid = static_cast<long long>(::getpid());
    descriptor.enginePid = static_cast<long long>(enginePid);
    descriptor.attached = false;
    if (!writeDescriptor(descriptorFile, descriptor)) {
        (void)::kill(enginePid, SIGTERM);
        const char failure = 'E';
        (void)writeAll(readyWrite, &failure, 1U);
        std::_Exit(2);
    }
    const char ready = 'R';
    (void)writeAll(readyWrite, &ready, 1U);
    (void)::close(readyWrite);

    int client = -1;
    std::string controlBuffer;
    bool childExited = false;
    bool ptyClosed = false;
    int exitDrainPolls = 0;

    while (true) {
        if (stopRequested() && !childExited) (void)::kill(enginePid, SIGTERM);

        std::array<pollfd, 4U> descriptors{};
        nfds_t count = 0U;
        const nfds_t listenerIndex = count;
        descriptors[count++] = {listener, POLLIN, 0};
        const nfds_t ptyIndex = count;
        descriptors[count++] = {master, POLLIN | POLLHUP | POLLERR, 0};
        const nfds_t controlIndex = count;
        descriptors[count++] = {controlRead, POLLIN | POLLHUP | POLLERR, 0};
        std::optional<nfds_t> clientIndex;
        if (client >= 0) {
            clientIndex = count;
            descriptors[count++] = {client, POLLIN | POLLHUP | POLLERR, 0};
        }
        const int readyCount = ::poll(descriptors.data(), count, kBrokerPollMs);
        if (readyCount < 0 && errno != EINTR) break;

        if ((descriptors[listenerIndex].revents & POLLIN) != 0) {
            while (true) {
                const int accepted = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
                if (accepted < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                    break;
                }
                if (!peerIsCurrentUser(accepted)) {
                    (void)sendPacket(accepted, PacketType::Error,
                                     "Watch attachment rejected: peer UID mismatch.");
                    (void)::close(accepted);
                    continue;
                }
                pollfd handshakePoll{accepted, POLLIN, 0};
                if (::poll(&handshakePoll, 1U, kAttachHandshakeTimeoutMs) <= 0) {
                    (void)::close(accepted);
                    continue;
                }
                Packet handshake;
                std::string error;
                const ReceiveResult received = receivePacket(accepted, handshake, error);
                if (received != ReceiveResult::Ok || handshake.type != PacketType::Attach ||
                    handshake.payload.size() != sizeof(TerminalSize)) {
                    (void)sendPacket(accepted, PacketType::Error,
                                     "Watch attachment handshake is invalid.");
                    (void)::close(accepted);
                    continue;
                }
                if (client >= 0) {
                    (void)sendPacket(accepted, PacketType::Error,
                                     "This Rescue watch is already attached to another terminal.");
                    (void)::close(accepted);
                    continue;
                }
                TerminalSize size{};
                std::memcpy(&size, handshake.payload.data(), sizeof(size));
                if (size.rows == 0U || size.columns == 0U) size = {};
                applyTerminalSize(master, size);
                (void)setNonBlocking(accepted);
                client = accepted;
                descriptor.attached = true;
                (void)writeDescriptor(descriptorFile, descriptor);
                if (!requestTerminalRedraw(master)) {
                    notifyAndCloseClient(client, PacketType::Error,
                                         "Could not redraw the resumed Rescue terminal.",
                                         descriptor, descriptorFile);
                }
            }
        }

        if ((descriptors[ptyIndex].revents & POLLIN) != 0) {
            while (true) {
                std::array<unsigned char, 16384U> output{};
                const ssize_t bytes = ::read(master, output.data(), output.size());
                if (bytes > 0) {
                    if (client >= 0 && !sendPacket(client, PacketType::Output,
                                                   output.data(),
                                                   static_cast<std::size_t>(bytes))) {
                        closeClient(client, descriptor, descriptorFile);
                    }
                    continue;
                }
                if (bytes == 0 || (bytes < 0 && errno == EIO)) ptyClosed = true;
                if (bytes < 0 && errno == EINTR) continue;
                break;
            }
        }
        if ((descriptors[ptyIndex].revents & (POLLHUP | POLLERR)) != 0) ptyClosed = true;

        if ((descriptors[controlIndex].revents & POLLIN) != 0) {
            std::array<char, 4096U> input{};
            const ssize_t bytes = ::read(controlRead, input.data(), input.size());
            if (bytes > 0) {
                controlBuffer.append(input.data(), static_cast<std::size_t>(bytes));
                while (true) {
                    const std::size_t newline = controlBuffer.find('\n');
                    if (newline == std::string::npos) break;
                    processControlLine(controlBuffer.substr(0U, newline), client,
                                       descriptor, descriptorFile);
                    controlBuffer.erase(0U, newline + 1U);
                }
                if (controlBuffer.size() > 65536U) controlBuffer.clear();
            }
        }

        if (clientIndex) {
            const short events = descriptors[*clientIndex].revents;
            if ((events & POLLIN) != 0) {
                while (client >= 0) {
                    Packet packet;
                    std::string error;
                    const ReceiveResult received = receivePacket(client, packet, error);
                    if (received == ReceiveResult::WouldBlock) break;
                    if (received == ReceiveResult::Closed || received == ReceiveResult::Error) {
                        closeClient(client, descriptor, descriptorFile);
                        break;
                    }
                    if (packet.type == PacketType::Input) {
                        if (!packet.payload.empty() &&
                            !writeAll(master, packet.payload.data(), packet.payload.size())) {
                            closeClient(client, descriptor, descriptorFile);
                            break;
                        }
                    } else if (packet.type == PacketType::Resize &&
                               packet.payload.size() == sizeof(TerminalSize)) {
                        TerminalSize size{};
                        std::memcpy(&size, packet.payload.data(), sizeof(size));
                        if (size.rows > 0U && size.columns > 0U) {
                            applyTerminalSize(master, size);
                        }
                    } else {
                        notifyAndCloseClient(client, PacketType::Error,
                                             "Unexpected watch transport message.",
                                             descriptor, descriptorFile);
                    }
                }
            }
            if (client >= 0 && (events & (POLLHUP | POLLERR)) != 0) {
                closeClient(client, descriptor, descriptorFile);
            }
        }

        if (!childExited) {
            int status = 0;
            const pid_t waited = ::waitpid(enginePid, &status, WNOHANG);
            if (waited == enginePid) childExited = true;
        }
        if (childExited) {
            ++exitDrainPolls;
            if (ptyClosed || exitDrainPolls >= 5) {
                notifyAndCloseClient(client, PacketType::Stopped,
                    "Rescue watch " + descriptor.sessionId + " stopped and finalized.",
                    descriptor, descriptorFile);
                break;
            }
        }
    }

    if (!childExited) {
        (void)::kill(enginePid, SIGTERM);
        for (int attempt = 0; attempt < 20; ++attempt) {
            int status = 0;
            if (::waitpid(enginePid, &status, WNOHANG) == enginePid) {
                childExited = true;
                break;
            }
            ::usleep(50000U);
        }
        if (!childExited) {
            (void)::kill(enginePid, SIGKILL);
            int status = 0;
            (void)::waitpid(enginePid, &status, 0);
        }
    }
    closeClient(client, descriptor, descriptorFile);
    (void)::close(controlRead);
    (void)::close(master);
    (void)::close(listener);
    (void)::unlink(descriptor.socketPath.c_str());
    (void)::unlink(descriptorFile.c_str());
    std::_Exit(0);
}

std::optional<SessionFile> resolveSession(const std::string& requested,
                                          const std::vector<SessionFile>& sessions,
                                          std::string& error) {
    if (requested.empty()) {
        error = "a watch session ID is required";
        return std::nullopt;
    }
    std::vector<SessionFile> matches;
    for (const auto& session : sessions) {
        if (session.descriptor.sessionId == requested) return session;
        if (session.descriptor.sessionId.rfind(requested, 0U) == 0U) matches.push_back(session);
    }
    if (matches.empty()) {
        error = "no active Rescue watch matches session ID: " + requested;
        return std::nullopt;
    }
    if (matches.size() > 1U) {
        error = "watch session ID prefix is ambiguous: " + requested;
        return std::nullopt;
    }
    return matches.front();
}

} // namespace

std::string formatWatchElapsed(std::int64_t startedUnixMs, std::int64_t nowUnixMs) {
    if (startedUnixMs <= 0 || nowUnixMs < startedUnixMs) return "unknown";
    const std::uint64_t seconds = static_cast<std::uint64_t>((nowUnixMs - startedUnixMs) / 1000LL);
    const std::uint64_t days = seconds / 86400U;
    const std::uint64_t hours = (seconds / 3600U) % 24U;
    const std::uint64_t minutes = (seconds / 60U) % 60U;
    const std::uint64_t remainder = seconds % 60U;
    std::ostringstream output;
    output << std::setfill('0');
    if (days > 0U) output << days << "d " << std::setw(2) << hours;
    else output << std::setw(2) << (seconds / 3600U);
    output << ':' << std::setw(2) << minutes << ':' << std::setw(2) << remainder;
    return output.str();
}

bool validWatchSessionId(const std::string& value) {
    if (value.size() != 36U) return false;
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return false;
            continue;
        }
        const char character = value[index];
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) return false;
    }
    return value[14] == '4' && (value[19] == '8' || value[19] == '9' ||
                               value[19] == 'a' || value[19] == 'b');
}

std::string watchDescriptorToJson(const WatchSessionDescriptor& descriptor) {
    std::ostringstream output;
    output << "{\n"
           << "  \"format\": \"rescue-watch-session\",\n"
           << "  \"schema_version\": " << descriptor.schemaVersion << ",\n"
           << "  \"rescue_version\": \"" << jsonEscape(descriptor.rescueVersion) << "\",\n"
           << "  \"session_id\": \"" << jsonEscape(descriptor.sessionId) << "\",\n"
           << "  \"broker_pid\": " << descriptor.brokerPid << ",\n"
           << "  \"engine_pid\": " << descriptor.enginePid << ",\n"
           << "  \"started_unix_ms\": " << descriptor.startedUnixMs << ",\n"
           << "  \"socket_path\": \"" << jsonEscape(descriptor.socketPath) << "\",\n"
           << "  \"archive_directory\": \"" << jsonEscape(descriptor.archiveDirectory) << "\",\n"
           << "  \"attached\": " << (descriptor.attached ? "true" : "false") << "\n"
           << "}\n";
    return output.str();
}

bool watchDescriptorFromJson(const std::string& text, WatchSessionDescriptor& descriptor,
                             std::string& error) {
    if (text.size() > kMaximumDescriptorBytes) {
        error = "watch descriptor exceeds the size limit";
        return false;
    }
    std::string format;
    long long schema = 0LL;
    long long brokerPid = -1LL;
    long long enginePid = -1LL;
    long long started = 0LL;
    if (!extractString(text, "format", format, error) ||
        !extractInteger(text, "schema_version", schema, error) ||
        !extractString(text, "rescue_version", descriptor.rescueVersion, error) ||
        !extractString(text, "session_id", descriptor.sessionId, error) ||
        !extractInteger(text, "broker_pid", brokerPid, error) ||
        !extractInteger(text, "engine_pid", enginePid, error) ||
        !extractInteger(text, "started_unix_ms", started, error) ||
        !extractString(text, "socket_path", descriptor.socketPath, error) ||
        !extractString(text, "archive_directory", descriptor.archiveDirectory, error) ||
        !extractBool(text, "attached", descriptor.attached, error)) return false;
    if (format != "rescue-watch-session" || schema != kWatchSessionSchemaVersion ||
        !validWatchSessionId(descriptor.sessionId) || brokerPid <= 1LL || enginePid <= 1LL ||
        started <= 0LL || descriptor.socketPath.empty()) {
        error = "watch descriptor metadata is invalid";
        return false;
    }
    descriptor.schemaVersion = static_cast<std::uint32_t>(schema);
    descriptor.brokerPid = brokerPid;
    descriptor.enginePid = enginePid;
    descriptor.startedUnixMs = started;
    return true;
}

bool sendWatchControlMessage(int fileDescriptor, const std::string& command,
                             const std::string& value) {
    if (fileDescriptor < 0 || command.empty() || command.size() > 64U ||
        command.find('\n') != std::string::npos || command.find('\r') != std::string::npos ||
        command.find('\t') != std::string::npos || value.size() > 32768U ||
        value.find('\n') != std::string::npos || value.find('\r') != std::string::npos) {
        return false;
    }
    std::string message = command;
    if (!value.empty()) message += "\t" + value;
    message.push_back('\n');
    return writeAll(fileDescriptor, message.data(), message.size());
}

std::vector<WatchSessionDescriptor> discoverPersistentWatches(std::string& error) {
    const std::string runtimeDirectory = watchRuntimeDirectory(error);
    if (runtimeDirectory.empty()) return {};
    std::vector<WatchSessionDescriptor> descriptors;
    for (const auto& session : activeSessionFiles(runtimeDirectory, true)) {
        descriptors.push_back(session.descriptor);
    }
    return descriptors;
}

int listPersistentWatches() {
    std::string error;
    const std::string runtimeDirectory = watchRuntimeDirectory(error);
    if (runtimeDirectory.empty()) {
        std::cerr << error << '\n';
        return 2;
    }
    const auto sessions = activeSessionFiles(runtimeDirectory, true);
    if (sessions.empty()) {
        std::cout << "No active Rescue watch is available to resume.\n"
                  << "Start one with:\n  rescue --collector socket --require-collector\n";
        return 0;
    }

    std::cout << "Active Rescue watches\n\n"
              << "SESSION ID                            STARTED              DURATION    STATE      RECORDS\n";
    const std::int64_t now = unixMillisecondsNow();
    for (const auto& session : sessions) {
        const long long elapsedSeconds = std::max<long long>(
            0LL, (now - session.descriptor.startedUnixMs) / 1000LL);
        std::cout << session.descriptor.sessionId << " "
                  << formatStartTime(session.descriptor.startedUnixMs) << "  "
                  << std::setw(10) << humanDuration(elapsedSeconds) << "  "
                  << std::setw(9) << (session.descriptor.attached ? "attached" : "detached")
                  << "  " << archiveRecordCount(session.descriptor.archiveDirectory) << '\n';
        if (!session.descriptor.archiveDirectory.empty()) {
            std::cout << "  Archive: " << session.descriptor.archiveDirectory << '\n';
        }
    }
    std::cout << "\nResume with:\n  rescue --resume SESSION_ID\n";
    return 0;
}

int resumePersistentWatch(const std::string& sessionId) {
    std::string error;
    const std::string runtimeDirectory = watchRuntimeDirectory(error);
    if (runtimeDirectory.empty()) {
        std::cerr << error << '\n';
        return 2;
    }
    const auto sessions = activeSessionFiles(runtimeDirectory, true);
    const auto selected = resolveSession(sessionId, sessions, error);
    if (!selected) {
        std::cerr << error << '\n';
        return 2;
    }
    if (selected->descriptor.attached) {
        std::cerr << "Rescue watch " << selected->descriptor.sessionId
                  << " is already attached to another terminal.\n";
        return 2;
    }
    return attachTerminal(selected->descriptor);
}

int launchPersistentWatch(const Options& options) {
    if (!::isatty(STDIN_FILENO) || !::isatty(STDOUT_FILENO)) {
        RescueApp preflight(options);
        std::string startupError;
        int startupExitCode = 2;
        if (!preflight.startupReady(startupError, startupExitCode)) {
            std::cerr << startupError << '\n';
            return startupExitCode;
        }
        std::cerr << "Starting a persistent Rescue watch requires an interactive terminal.\n";
        return 2;
    }
    std::string error;
    const std::string runtimeDirectory = watchRuntimeDirectory(error);
    if (runtimeDirectory.empty()) {
        std::cerr << error << '\n';
        return 2;
    }
    const auto existing = activeSessionFiles(runtimeDirectory, true);
    if (!existing.empty()) {
        std::cerr << "An active Rescue watch already exists for this user.\n"
                  << "List it with:\n  rescue --resume\n";
        return 2;
    }

    const std::string sessionId = generateUuidV4();
    if (!validWatchSessionId(sessionId)) {
        std::cerr << "Could not generate a persistent watch session identity.\n";
        return 2;
    }
    WatchSessionDescriptor descriptor;
    descriptor.rescueVersion = kVersion;
    descriptor.sessionId = sessionId;
    descriptor.startedUnixMs = unixMillisecondsNow();
    descriptor.socketPath = socketPath(runtimeDirectory, sessionId);
    const std::string descriptorFile = descriptorPath(runtimeDirectory, sessionId);

    const int listener = createListener(descriptor.socketPath, error);
    if (listener < 0) {
        std::cerr << error << '\n';
        return 2;
    }
    std::string slavePath;
    const int master = createPty(slavePath, error);
    if (master < 0) {
        std::cerr << error << '\n';
        (void)::close(listener);
        (void)::unlink(descriptor.socketPath.c_str());
        return 2;
    }
    int controlPipe[2]{-1, -1};
    int readyPipe[2]{-1, -1};
    if (::pipe2(controlPipe, O_CLOEXEC) != 0 || ::pipe2(readyPipe, O_CLOEXEC) != 0) {
        std::cerr << "Could not create persistent watch control pipes.\n";
        if (controlPipe[0] >= 0) (void)::close(controlPipe[0]);
        if (controlPipe[1] >= 0) (void)::close(controlPipe[1]);
        if (readyPipe[0] >= 0) (void)::close(readyPipe[0]);
        if (readyPipe[1] >= 0) (void)::close(readyPipe[1]);
        (void)::close(master);
        (void)::close(listener);
        (void)::unlink(descriptor.socketPath.c_str());
        return 2;
    }

    const pid_t brokerPid = ::fork();
    if (brokerPid < 0) {
        std::cerr << "Could not start persistent watch broker.\n";
        (void)::close(controlPipe[0]);
        (void)::close(controlPipe[1]);
        (void)::close(readyPipe[0]);
        (void)::close(readyPipe[1]);
        (void)::close(master);
        (void)::close(listener);
        (void)::unlink(descriptor.socketPath.c_str());
        return 2;
    }
    if (brokerPid == 0) {
        (void)::close(readyPipe[0]);
        runBroker(options, descriptor, descriptorFile, listener, master, slavePath,
                  controlPipe[0], controlPipe[1], readyPipe[1]);
    }

    (void)::close(listener);
    (void)::close(master);
    (void)::close(controlPipe[0]);
    (void)::close(controlPipe[1]);
    (void)::close(readyPipe[1]);
    pollfd readyPoll{readyPipe[0], POLLIN | POLLHUP | POLLERR, 0};
    const int readyResult = ::poll(&readyPoll, 1U, 10000);
    char status = 'E';
    if (readyResult > 0 && (readyPoll.revents & POLLIN) != 0) {
        (void)readAll(readyPipe[0], &status, 1U);
    }
    (void)::close(readyPipe[0]);
    if (status != 'R') {
        std::cerr << "Persistent watch broker did not start successfully.\n";
        return 2;
    }

    descriptor.brokerPid = static_cast<long long>(brokerPid);
    // Reload the broker-published descriptor to obtain the engine PID.
    std::string descriptorText;
    if (!safeReadFile(descriptorFile, descriptorText, error) ||
        !watchDescriptorFromJson(descriptorText, descriptor, error)) {
        std::cerr << "Persistent watch started, but its descriptor could not be read: "
                  << error << '\n';
        return 2;
    }
    return attachTerminal(descriptor);
}

} // namespace rescue
