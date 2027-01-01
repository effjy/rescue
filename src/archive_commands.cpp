#include "rescue/archive_commands.hpp"

#include "rescue/archive_verify.hpp"
#include "rescue/observation.hpp"
#include "rescue/types.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kMaximumArchiveQueryLineBytes = 2U * 1024U * 1024U;

std::string canonicalSegmentName(std::uint64_t index) {
    std::ostringstream output;
    output << "events-" << std::setw(6) << std::setfill('0') << index << ".jsonl.gz";
    return output.str();
}

bool eventSegmentCandidate(const std::string& name) {
    return name.rfind("events-", 0U) == 0U && name.size() >= 9U &&
           name.compare(name.size() - 9U, 9U, ".jsonl.gz") == 0;
}

bool parseCanonicalSegmentIndex(const std::string& name, std::uint64_t& index) {
    if (name.size() != 22U || name.rfind("events-", 0U) != 0U ||
        name.compare(13U, 9U, ".jsonl.gz") != 0) return false;
    index = 0U;
    for (std::size_t offset = 7U; offset < 13U; ++offset) {
        const char character = name[offset];
        if (character < '0' || character > '9') return false;
        index = index * 10U + static_cast<std::uint64_t>(character - '0');
    }
    return canonicalSegmentName(index) == name;
}

std::vector<fs::path> eventSegments(const std::string& directory, std::string& error) {
    std::vector<std::pair<std::uint64_t, fs::path>> indexed;
    std::error_code filesystemError;
    if (!fs::is_directory(directory, filesystemError) || filesystemError) {
        error = "archive session is not a readable directory: " + directory;
        return {};
    }
    for (fs::directory_iterator iterator(directory,
                                         fs::directory_options::skip_permission_denied,
                                         filesystemError), end;
         iterator != end && !filesystemError; iterator.increment(filesystemError)) {
        const std::string name = iterator->path().filename().string();
        if (!eventSegmentCandidate(name)) continue;
        std::uint64_t index = 0U;
        if (!parseCanonicalSegmentIndex(name, index)) {
            error = "archive session contains a noncanonical event segment name: " + name;
            return {};
        }
        std::error_code statusError;
        const fs::file_status status = fs::symlink_status(iterator->path(), statusError);
        if (statusError || status.type() != fs::file_type::regular) {
            error = "archive event segment is not a regular file: " + iterator->path().string();
            return {};
        }
        indexed.emplace_back(index, iterator->path());
    }
    if (filesystemError) {
        error = "could not enumerate archive session: " + filesystemError.message();
        return {};
    }
    if (indexed.empty()) {
        error = "archive session contains no observation segments";
        return {};
    }
    std::sort(indexed.begin(), indexed.end(), [](const auto& left, const auto& right) {
        return left.first < right.first;
    });
    std::vector<fs::path> result;
    result.reserve(indexed.size());
    for (std::size_t position = 0U; position < indexed.size(); ++position) {
        if (indexed[position].first != static_cast<std::uint64_t>(position)) {
            error = "archive event segment indexes are not canonical and contiguous";
            return {};
        }
        result.push_back(indexed[position].second);
    }
    return result;
}

bool readGzipLine(gzFile stream, std::string& line, std::string& error) {
    line.clear();
    char buffer[16384];
    while (true) {
        char* result = ::gzgets(stream, buffer, static_cast<int>(sizeof(buffer)));
        if (!result) {
            int code = Z_OK;
            const char* message = ::gzerror(stream, &code);
            if (code != Z_OK && code != Z_STREAM_END) {
                error = std::string("gzip read failure: ") +
                        (message ? message : "unknown zlib error");
                return false;
            }
            return !line.empty();
        }
        line += buffer;
        if (!line.empty() && line.back() == '\n') return true;
        if (line.size() > kMaximumArchiveQueryLineBytes) {
            error = "archive record exceeds the 2 MiB query safety limit";
            return false;
        }
    }
}

bool matches(const Observation& observation, const ArchiveCommandOptions& options) {
    if (!options.severities.empty() &&
        std::find(options.severities.begin(), options.severities.end(), observation.severity) ==
            options.severities.end()) return false;
    if (!options.type.empty() && std::string(observationTypeName(observation.type)) != options.type) return false;
    if (!options.source.empty() && observation.source != options.source) return false;
    if (options.pid >= 0 && observation.pid != options.pid) return false;
    if (options.minimumSequence > 0U && observation.sequence < options.minimumSequence) return false;
    if (options.maximumSequence > 0U && observation.sequence > options.maximumSequence) return false;
    return true;
}

bool writeAll(int descriptor, const std::string& text, std::string& error) {
    std::size_t offset = 0U;
    while (offset < text.size()) {
        const ssize_t written = ::write(descriptor, text.data() + offset, text.size() - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            error = "archive query output write failed: " + std::string(std::strerror(errno));
            return false;
        }
        if (written == 0) {
            error = "archive query output write made no progress";
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

void unlinkPartialOutput(const std::string& path, dev_t device, ino_t inode) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) == 0 && !S_ISLNK(status.st_mode) &&
        status.st_dev == device && status.st_ino == inode) {
        (void)::unlink(path.c_str());
    }
}

void removePartialOutput(const std::string& path, int& descriptor,
                         dev_t device, ino_t inode) {
    if (descriptor >= 0) {
        (void)::close(descriptor);
        descriptor = -1;
    }
    unlinkPartialOutput(path, device, inode);
}

bool createExclusiveOutput(const std::string& path, int& descriptor,
                           dev_t& device, ino_t& inode, std::string& error) {
    descriptor = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600U);
    if (descriptor < 0) {
        if (errno == EEXIST || errno == ELOOP) {
            error = "archive query output already exists; refusing to overwrite: " + path;
        } else {
            error = "could not create archive query output '" + path + "': " +
                    std::strerror(errno);
        }
        return false;
    }
    struct stat status{};
    if (::fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode)) {
        error = "archive query output is not a regular file";
        removePartialOutput(path, descriptor, status.st_dev, status.st_ino);
        return false;
    }
    device = status.st_dev;
    inode = status.st_ino;
    if (::fchmod(descriptor, 0600U) != 0) {
        error = "could not set private archive query output permissions: " +
                std::string(std::strerror(errno));
        removePartialOutput(path, descriptor, device, inode);
        return false;
    }
    if (::fstat(descriptor, &status) != 0 || (status.st_mode & 0777U) != 0600U) {
        error = "archive query output did not retain mode 0600";
        removePartialOutput(path, descriptor, device, inode);
        return false;
    }
    return true;
}

int inspectArchive(const ArchiveCommandOptions& options) {
    const fs::path manifest = fs::path(options.inputPath) / "session.json";
    std::ifstream input(manifest);
    if (!input) {
        std::cerr << "Could not open archive manifest '" << manifest.string() << "': "
                  << std::strerror(errno) << '\n';
        return 2;
    }
    std::cout << input.rdbuf();
    return input.bad() ? 2 : 0;
}

int verifyArchive(const ArchiveCommandOptions& options) {
    const ArchiveVerificationResult verification = verifyObservationArchive(options.inputPath);
    if (!verification.valid) {
        std::cerr << "Archive verification failed for '" << options.inputPath << "':\n";
        for (const auto& error : verification.errors) std::cerr << "  - " << error << '\n';
        return 2;
    }
    std::cout << "Archive verification passed.\n"
              << "Rescue version: " << verification.rescueVersion << '\n'
              << "Host: " << verification.host << '\n'
              << "State: finalized\n"
              << "Segments: " << verification.segments << '\n'
              << "Observations: " << verification.records << '\n'
              << "Sequence coverage: " << verification.firstSequence << '-'
              << verification.lastSequence << " (contiguous)\n"
              << "Compressed bytes: " << verification.compressedBytes << '\n'
              << "Uncompressed bytes: " << verification.uncompressedBytes << '\n'
              << "Segment hashes, gzip streams, manifest metadata, and private modes: valid\n";
    return 0;
}

int queryArchive(const ArchiveCommandOptions& options) {
    std::string error;
    const auto segments = eventSegments(options.inputPath, error);
    if (segments.empty()) {
        std::cerr << "Archive query failed: " << error << '\n';
        return 2;
    }

    int outputDescriptor = -1;
    dev_t outputDevice{};
    ino_t outputInode{};
    if (!options.outputPath.empty() &&
        !createExclusiveOutput(options.outputPath, outputDescriptor,
                               outputDevice, outputInode, error)) {
        std::cerr << error << '\n';
        return 2;
    }
    auto fail = [&](const std::string& message) {
        if (outputDescriptor >= 0) {
            removePartialOutput(options.outputPath, outputDescriptor,
                                outputDevice, outputInode);
        }
        std::cerr << message << '\n';
        return 2;
    };

    std::size_t matched = 0U;
    std::size_t parsedRecords = 0U;
    bool haveSessionIdentity = false;
    std::string expectedHost;
    std::string expectedVersion;
    std::int64_t expectedStarted = 0;
    std::uint64_t expectedSequence = 0U;

    for (std::size_t segmentPosition = 0U; segmentPosition < segments.size(); ++segmentPosition) {
        const auto& path = segments[segmentPosition];
        gzFile stream = ::gzopen(path.c_str(), "rb");
        if (!stream) return fail("Could not open archive segment: " + path.string());

        std::string line;
        error.clear();
        if (!readGzipLine(stream, line, error)) {
            (void)::gzclose(stream);
            return fail("Archive query failed to read segment header in " + path.string() +
                        (error.empty() ? std::string() : ": " + error));
        }
        if (!line.empty() && line.back() == '\n') line.pop_back();
        ArchiveSegmentHeader header;
        if (!parseObservationArchiveSegmentHeader(line, header, error)) {
            (void)::gzclose(stream);
            return fail("Invalid archive segment header in " + path.string() + ": " + error);
        }
        const std::uint64_t expectedIndex = static_cast<std::uint64_t>(segmentPosition);
        if (header.segmentIndex != expectedIndex ||
            path.filename().string() != canonicalSegmentName(expectedIndex)) {
            (void)::gzclose(stream);
            return fail("Archive query segment index/name does not match canonical ordering: " +
                        path.string());
        }
        if (!haveSessionIdentity) {
            expectedHost = header.host;
            expectedVersion = header.rescueVersion;
            expectedStarted = header.sessionStartedUnixMs;
            expectedSequence = header.firstSequence;
            haveSessionIdentity = true;
        } else {
            if (header.host != expectedHost || header.rescueVersion != expectedVersion ||
                header.sessionStartedUnixMs != expectedStarted) {
                (void)::gzclose(stream);
                return fail("Archive query segment header does not match the session identity: " +
                            path.string());
            }
            if (header.firstSequence != expectedSequence) {
                (void)::gzclose(stream);
                return fail("Archive query detected a cross-segment sequence discontinuity at " +
                            path.string());
            }
        }

        std::uint64_t recordsInSegment = 0U;
        while (true) {
            error.clear();
            const bool haveLine = readGzipLine(stream, line, error);
            if (!haveLine) {
                if (!error.empty()) {
                    (void)::gzclose(stream);
                    return fail("Archive query failed in " + path.string() + ": " + error);
                }
                break;
            }
            if (!line.empty() && line.back() == '\n') line.pop_back();
            if (line.empty()) {
                (void)::gzclose(stream);
                return fail("Archive query encountered a blank observation line in " + path.string());
            }
            const auto parsed = observationFromJson(line);
            if (!parsed.observation) {
                (void)::gzclose(stream);
                return fail("Invalid observation in " + path.string() + ": " + parsed.error);
            }
            if (parsed.observation->sequence != expectedSequence) {
                (void)::gzclose(stream);
                return fail("Archive query sequence discontinuity in " + path.string() +
                            ": expected " + std::to_string(expectedSequence) + " got " +
                            std::to_string(parsed.observation->sequence));
            }
            if (recordsInSegment == 0U && parsed.observation->sequence != header.firstSequence) {
                (void)::gzclose(stream);
                return fail("Archive query first observation does not match its segment header: " +
                            path.string());
            }
            ++recordsInSegment;
            ++parsedRecords;
            if (expectedSequence == std::numeric_limits<std::uint64_t>::max()) {
                (void)::gzclose(stream);
                return fail("Archive query sequence counter overflow");
            }
            ++expectedSequence;

            if (matched >= options.limit || !matches(*parsed.observation, options)) continue;
            std::string encoded = observationToJson(*parsed.observation);
            encoded.push_back('\n');
            if (outputDescriptor >= 0) {
                if (!writeAll(outputDescriptor, encoded, error)) {
                    (void)::gzclose(stream);
                    return fail(error);
                }
            } else {
                std::cout << encoded;
                if (!std::cout) {
                    (void)::gzclose(stream);
                    return fail("Archive query output failed");
                }
            }
            ++matched;
        }

        const int closeResult = ::gzclose(stream);
        if (closeResult != Z_OK) {
            return fail("Archive query could not finalize gzip read: " + path.string());
        }
        if (recordsInSegment == 0U) {
            return fail("Archive query segment contains a header but no observations: " + path.string());
        }
    }

    if (outputDescriptor >= 0) {
        if (::fsync(outputDescriptor) != 0) {
            return fail("archive query output fsync failed: " + std::string(std::strerror(errno)));
        }
        const int descriptor = outputDescriptor;
        outputDescriptor = -1;
        if (::close(descriptor) != 0) {
            const std::string closeError = std::strerror(errno);
            unlinkPartialOutput(options.outputPath, outputDevice, outputInode);
            std::cerr << "archive query output close failed: " << closeError << '\n';
            return 2;
        }
    } else {
        std::cout.flush();
        if (!std::cout) return fail("Archive query output failed");
    }

    std::cerr << "Archive query validated " << segments.size()
              << " canonical segment header(s) and contiguous sequence coverage; matched "
              << matched << " of " << parsedRecords << " parsed observations";
    if (matched >= options.limit) std::cerr << " (output limit reached)";
    std::cerr << ".\n";
    return 0;
}

} // namespace

int executeArchiveCommand(const ParseResult& parsed) {
    if (parsed.command == CommandKind::ArchiveInspect) return inspectArchive(parsed.archive);
    if (parsed.command == CommandKind::ArchiveVerify) return verifyArchive(parsed.archive);
    if (parsed.command == CommandKind::ArchiveQuery) return queryArchive(parsed.archive);
    std::cerr << "Unsupported archive command\n";
    return 1;
}

} // namespace rescue
