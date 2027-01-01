#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>
#include <vector>
#include <zlib.h>

namespace rescue {

inline constexpr std::uint32_t kObservationArchiveSchemaVersion = 1U;

struct ObservationArchiveOptions {
    bool enabled{true};
    std::string rootDirectory{"."};
    std::size_t segmentUncompressedBytes{8U * 1024U * 1024U};
    int segmentSeconds{900};
    std::size_t maximumCompressedBytes{1024U * 1024U * 1024U};
    int compressionLevel{6};
    std::size_t flushRecords{256U};
};

struct ObservationArchiveSegment {
    std::uint64_t index{0};
    std::string fileName;
    std::uint64_t firstSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t records{0};
    std::uint64_t uncompressedBytes{0};
    std::uint64_t compressedBytes{0};
    std::int64_t openedUnixMs{0};
    std::int64_t closedUnixMs{0};
    std::string sha256;
};

struct ObservationArchiveHealth {
    bool enabled{false};
    bool active{false};
    bool stoppedByLimit{false};
    std::string sessionDirectory;
    std::uint64_t records{0};
    std::uint64_t segments{0};
    std::uint64_t rotations{0};
    std::uint64_t writeFailures{0};
    std::uint64_t compressedBytes{0};
    std::uint64_t uncompressedBytes{0};
    std::uint64_t currentSegmentRecords{0};
    std::uint64_t currentSegmentBytes{0};
    std::string lastError;
};

class ObservationArchive {
public:
    explicit ObservationArchive(ObservationArchiveOptions options = {});
    ~ObservationArchive();

    ObservationArchive(const ObservationArchive&) = delete;
    ObservationArchive& operator=(const ObservationArchive&) = delete;

    bool start(const std::string& host, const std::string& version,
               std::int64_t startedUnixMs, std::string& error);
    bool append(const Observation& observation, std::string& error);
    bool flush(std::string& error);
    bool sealForCheckpoint(std::string& error);
    bool finalize(std::string& error);

    const ObservationArchiveHealth& health() const { return health_; }
    const std::vector<ObservationArchiveSegment>& segments() const { return segments_; }
    std::string manifestPath() const;

private:
    bool openSegment(const Observation& firstObservation, std::string& error);
    bool closeSegment(std::string& error);
    bool writeManifest(bool final, std::string& error) const;
    bool shouldRotate(const Observation& observation, std::size_t encodedBytes) const;
    std::uint64_t directoryCompressedBytes() const;

    ObservationArchiveOptions options_;
    ObservationArchiveHealth health_;
    std::string host_;
    std::string version_;
    std::int64_t startedUnixMs_{0};
    std::int64_t finalizedUnixMs_{0};
    gzFile stream_{nullptr};
    ObservationArchiveSegment current_;
    std::vector<ObservationArchiveSegment> segments_;
};

} // namespace rescue
