#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

struct ArchiveVerificationResult {
    bool valid{false};
    std::string rescueVersion;
    std::string host;
    std::uint64_t records{0};
    std::uint64_t segments{0};
    std::uint64_t firstSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t compressedBytes{0};
    std::uint64_t uncompressedBytes{0};
    std::vector<std::string> errors;
};


struct ArchiveSegmentHeader {
    std::uint64_t schemaVersion{0};
    std::string rescueVersion;
    std::string host;
    std::int64_t sessionStartedUnixMs{0};
    std::uint64_t segmentIndex{0};
    std::uint64_t firstSequence{0};
};

bool parseObservationArchiveSegmentHeader(const std::string& line,
                                          ArchiveSegmentHeader& header,
                                          std::string& error);

ArchiveVerificationResult verifyObservationArchive(const std::string& sessionDirectory);

} // namespace rescue
