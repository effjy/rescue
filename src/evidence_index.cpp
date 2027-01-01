#include "rescue/evidence.hpp"

#include "rescue/baseline.hpp"
#include "rescue/observation.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <limits>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

std::string jsonEscape(const std::string& value) {
    std::ostringstream output;
    for (const char rawCharacter : value) {
        const auto character = static_cast<unsigned char>(rawCharacter);
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20U) {
                    output << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                           << static_cast<unsigned int>(character) << std::dec;
                } else {
                    output << static_cast<char>(character);
                }
        }
    }
    return output.str();
}

bool extractString(const std::string& line, const std::string& key, std::string& value) {
    const std::string marker = "\"" + key + "\":\"";
    const auto start = line.find(marker);
    if (start == std::string::npos) return false;
    std::size_t cursor = start + marker.size();
    value.clear();
    while (cursor < line.size()) {
        const char character = line[cursor++];
        if (character == '"') return true;
        if (character != '\\') {
            value.push_back(character);
            continue;
        }
        if (cursor >= line.size()) return false;
        const char escaped = line[cursor++];
        switch (escaped) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                if (cursor + 4U > line.size()) return false;
                unsigned int code = 0U;
                for (std::size_t index = 0U; index < 4U; ++index) {
                    const char digit = line[cursor++];
                    code <<= 4U;
                    if (digit >= '0' && digit <= '9') code += static_cast<unsigned int>(digit - '0');
                    else if (digit >= 'a' && digit <= 'f') code += 10U + static_cast<unsigned int>(digit - 'a');
                    else if (digit >= 'A' && digit <= 'F') code += 10U + static_cast<unsigned int>(digit - 'A');
                    else return false;
                }
                if (code > 0x7fU) return false;
                value.push_back(static_cast<char>(code));
                break;
            }
            default: return false;
        }
    }
    return false;
}

bool extractUnsigned(const std::string& line, const std::string& key, std::uint64_t& value) {
    const std::string marker = "\"" + key + "\":";
    const auto start = line.find(marker);
    if (start == std::string::npos) return false;
    const auto valueStart = start + marker.size();
    std::size_t consumed = 0U;
    try {
        value = std::stoull(line.substr(valueStart), &consumed, 10);
    } catch (...) {
        return false;
    }
    return consumed > 0U;
}

bool extractBool(const std::string& line, const std::string& key, bool& value) {
    const std::string marker = "\"" + key + "\":";
    const auto start = line.find(marker);
    if (start == std::string::npos) return false;
    const auto valueStart = start + marker.size();
    if (line.compare(valueStart, 4U, "true") == 0) {
        value = true;
        return true;
    }
    if (line.compare(valueStart, 5U, "false") == 0) {
        value = false;
        return true;
    }
    return false;
}

std::string base64Encode(const unsigned char* bytes, std::size_t size) {
    if (size == 0U) return {};
    std::string output(((size + 2U) / 3U) * 4U, '\0');
    const int count = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()), bytes,
                                      static_cast<int>(size));
    if (count <= 0) return {};
    output.resize(static_cast<std::size_t>(count));
    return output;
}

bool base64Decode(const std::string& input, std::vector<unsigned char>& output) {
    if (input.empty() || input.size() % 4U != 0U) return false;
    output.assign((input.size() / 4U) * 3U, 0U);
    const int count = EVP_DecodeBlock(output.data(),
                                      reinterpret_cast<const unsigned char*>(input.data()),
                                      static_cast<int>(input.size()));
    if (count < 0) return false;
    std::size_t size = static_cast<std::size_t>(count);
    if (!input.empty() && input.back() == '=') --size;
    if (input.size() > 1U && input[input.size() - 2U] == '=') --size;
    output.resize(size);
    return true;
}

PkeyPtr loadPrivateKey(const std::string& path, std::string& error) {
    BioPtr bio(BIO_new_file(path.c_str(), "rb"), BIO_free);
    if (!bio) {
        error = "could not open evidence-index private key: " + path;
        return {nullptr, EVP_PKEY_free};
    }
    EVP_PKEY* raw = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) {
        error = "could not parse evidence-index private key: " + path;
        return {nullptr, EVP_PKEY_free};
    }
    PkeyPtr key(raw, EVP_PKEY_free);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        error = "evidence-index private key is not Ed25519";
        return {nullptr, EVP_PKEY_free};
    }
    return key;
}

PkeyPtr loadPublicKey(const std::string& path, std::string& error) {
    BioPtr bio(BIO_new_file(path.c_str(), "rb"), BIO_free);
    if (!bio) {
        error = "could not open evidence-index public key: " + path;
        return {nullptr, EVP_PKEY_free};
    }
    EVP_PKEY* raw = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) {
        error = "could not parse evidence-index public key: " + path;
        return {nullptr, EVP_PKEY_free};
    }
    PkeyPtr key(raw, EVP_PKEY_free);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        error = "evidence-index public key is not Ed25519";
        return {nullptr, EVP_PKEY_free};
    }
    return key;
}

std::string keyIdentifier(EVP_PKEY* key) {
    const int length = i2d_PUBKEY(key, nullptr);
    if (length <= 0) return {};
    std::vector<unsigned char> der(static_cast<std::size_t>(length));
    unsigned char* pointer = der.data();
    if (i2d_PUBKEY(key, &pointer) != length) return {};
    return evidenceSha256(std::string(reinterpret_cast<const char*>(der.data()), der.size()));
}

bool signPayload(const std::string& payload, const std::string& privateKeyPath,
                 std::string& keyId, std::string& signature, std::string& error) {
    PkeyPtr key = loadPrivateKey(privateKeyPath, error);
    if (!key) return false;
    keyId = keyIdentifier(key.get());
    if (keyId.empty()) {
        error = "could not derive evidence-index signer key ID";
        return false;
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        error = "could not initialize Ed25519 evidence-index signature";
        return false;
    }
    std::size_t length = 0U;
    if (EVP_DigestSign(context.get(), nullptr, &length,
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) != 1) {
        error = "could not size Ed25519 evidence-index signature";
        return false;
    }
    std::vector<unsigned char> bytes(length);
    if (EVP_DigestSign(context.get(), bytes.data(), &length,
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) != 1) {
        error = "could not create Ed25519 evidence-index signature";
        return false;
    }
    bytes.resize(length);
    signature = base64Encode(bytes.data(), bytes.size());
    if (signature.empty()) {
        error = "could not encode evidence-index signature";
        return false;
    }
    return true;
}

bool verifyPayload(const std::string& payload, const std::string& signature,
                   const std::string& publicKeyPath, std::string& keyId,
                   std::string& error) {
    PkeyPtr key = loadPublicKey(publicKeyPath, error);
    if (!key) return false;
    keyId = keyIdentifier(key.get());
    std::vector<unsigned char> bytes;
    if (!base64Decode(signature, bytes)) {
        error = "invalid evidence-index signature encoding";
        return false;
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        error = "could not initialize evidence-index verification";
        return false;
    }
    const int verified = EVP_DigestVerify(
        context.get(), bytes.data(), bytes.size(),
        reinterpret_cast<const unsigned char*>(payload.data()), payload.size());
    if (verified != 1) {
        error = "evidence-index signature verification failed";
        return false;
    }
    return true;
}

bool readGzipLine(gzFile stream, std::string& line, std::string& error) {
    line.clear();
    std::array<char, 8192U> buffer{};
    while (true) {
        char* result = ::gzgets(stream, buffer.data(), static_cast<int>(buffer.size()));
        if (!result) {
            int zlibError = Z_OK;
            const char* message = ::gzerror(stream, &zlibError);
            if (zlibError != Z_OK && zlibError != Z_STREAM_END) {
                error = message ? message : "gzip read failed";
            }
            return !line.empty();
        }
        line.append(result);
        if (!line.empty() && line.back() == '\n') return true;
        if (line.size() > 16U * 1024U * 1024U) {
            error = "archive observation line exceeds evidence replay bound";
            return false;
        }
    }
}

std::string segmentPathPrefix(const std::string& indexPath) {
    constexpr const char* suffix = "index.json";
    if (indexPath.size() < std::char_traits<char>::length(suffix) ||
        indexPath.compare(indexPath.size() - std::char_traits<char>::length(suffix),
                          std::char_traits<char>::length(suffix), suffix) != 0) {
        return indexPath + ".segment.";
    }
    return indexPath.substr(0U, indexPath.size() - std::char_traits<char>::length(suffix));
}

std::string segmentPath(const std::string& prefix, std::uint64_t index) {
    std::ostringstream output;
    output << prefix << std::setw(6) << std::setfill('0') << index << ".jsonl";
    return output.str();
}

std::string indexPayload(const EvidenceBundleMetadata& metadata,
                         const std::vector<EvidenceIndexSegment>& segments,
                         std::uint64_t records, std::uint64_t omitted,
                         std::uint64_t firstSequence, std::uint64_t lastSequence,
                         const std::string& finalCheckpointHash) {
    std::ostringstream output;
    output << "rescue-evidence-index-v1\n"
           << metadata.host << '\n' << metadata.rescueVersion << '\n'
           << metadata.baselineUuid << '\n' << metadata.reportPath << '\n'
           << metadata.reportSha256 << '\n' << metadata.collectorSessionId << '\n'
           << metadata.collectorStartedUnixMs << '\n'
           << metadata.collectorRestartCount << '\n'
           << metadata.createdUnixMs << '\n'
           << segments.size() << '\n' << records << '\n' << omitted << '\n'
           << firstSequence << '\n' << lastSequence << '\n'
           << finalCheckpointHash;
    for (const auto& segment : segments) {
        output << '\n' << segment.index << '\n' << segment.fileName << '\n'
               << segment.sha256 << '\n' << segment.firstSequence << '\n'
               << segment.lastSequence << '\n' << segment.recordCount << '\n'
               << segment.chainAnchorHash << '\n' << segment.finalHash << '\n'
               << segment.previousCheckpointHash << '\n' << segment.checkpointHash << '\n'
               << (segment.signedCheckpoint ? "signed" : "unsigned");
    }
    return output.str();
}

void removeFiles(const std::vector<std::string>& paths) {
    for (const auto& path : paths) {
        std::error_code error;
        (void)fs::remove(path, error);
    }
}

bool privateRegularFile(const fs::path& path, std::string& error) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0 || !S_ISREG(status.st_mode) || S_ISLNK(status.st_mode)) {
        error = "evidence path is not a regular non-symlink file: " + path.string();
        return false;
    }
    if ((status.st_mode & 0077U) != 0U) {
        error = "evidence file permissions are not private: " + path.string();
        return false;
    }
    return true;
}

bool evidenceSegmentPrefix(const std::string& firstName, std::string& prefix) {
    constexpr const char* firstSuffix = "000000.jsonl";
    constexpr std::size_t suffixLength = 12U;
    if (firstName.size() <= suffixLength ||
        firstName.compare(firstName.size() - suffixLength, suffixLength, firstSuffix) != 0) {
        return false;
    }
    prefix = firstName.substr(0U, firstName.size() - suffixLength);
    return !prefix.empty();
}

std::string evidenceSegmentName(const std::string& prefix, std::uint64_t index) {
    std::ostringstream output;
    output << prefix << std::setw(6) << std::setfill('0') << index << ".jsonl";
    return output.str();
}

bool exactEvidenceSegmentMembership(const fs::path& directory,
                                    const std::set<std::string>& listedNames,
                                    const std::string& prefix, std::string& error) {
    std::set<std::string> discoveredNames;
    std::error_code iteratorError;
    fs::directory_iterator iterator(directory, iteratorError);
    if (iteratorError) {
        error = "could not enumerate evidence bundle directory: " + iteratorError.message();
        return false;
    }
    const std::size_t expectedLength = prefix.size() + 12U;
    const std::string suffix = ".jsonl";
    const fs::directory_iterator end;
    for (; iterator != end; iterator.increment(iteratorError)) {
        if (iteratorError) break;
        const std::string name = iterator->path().filename().string();
        if (name.size() != expectedLength || name.compare(0U, prefix.size(), prefix) != 0 ||
            name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }
        const std::string digits = name.substr(prefix.size(), 6U);
        if (!std::all_of(digits.begin(), digits.end(),
                         [](char value) { return value >= '0' && value <= '9'; })) {
            continue;
        }
        discoveredNames.insert(name);
    }
    if (iteratorError) {
        error = "could not completely enumerate evidence bundle directory: " + iteratorError.message();
        return false;
    }
    if (discoveredNames != listedNames) {
        error = "evidence bundle directory membership does not exactly match the index";
        return false;
    }
    return true;
}

} // namespace

EvidenceIndexWriteResult writeEvidenceIndexFromArchive(
    const std::string& sessionDirectory,
    const std::vector<std::string>& archiveSegmentFileNames,
    const std::string& indexPath,
    const EvidenceBundleMetadata& metadata,
    const std::string& privateKeyPath,
    std::size_t maximumRecordsPerSegment) {
    EvidenceIndexWriteResult result;
    result.indexPath = indexPath;
    if (sessionDirectory.empty() || archiveSegmentFileNames.empty()) {
        result.error = "full-session archive has no sealed segments for evidence replay";
        return result;
    }
    if (maximumRecordsPerSegment == 0U || maximumRecordsPerSegment > 1000000U) {
        result.error = "evidence segment record bound is invalid";
        return result;
    }
    if (metadata.reportPath.empty() || metadata.reportSha256.size() != 64U ||
        metadata.collectorSessionId.empty()) {
        result.error = "evidence index metadata is incomplete";
        return result;
    }

    const std::string prefix = segmentPathPrefix(indexPath);
    EvidenceChain chain(maximumRecordsPerSegment);
    std::vector<EvidenceIndexSegment> indexSegments;
    std::uint64_t expectedSequence = 0U;
    bool haveSequence = false;

    auto writeCurrent = [&]() -> bool {
        if (chain.size() == 0U) return true;
        const std::string path = segmentPath(prefix, chain.segmentIndex());
        const EvidenceWriteResult written = chain.writeBundle(path, metadata, privateKeyPath);
        if (!written.ok) {
            result.error = written.error;
            return false;
        }
        EvidenceIndexSegment entry;
        entry.index = written.segmentIndex;
        entry.fileName = fs::path(path).filename().string();
        entry.sha256 = evidenceFileSha256(path);
        entry.firstSequence = chain.records().front().sequence;
        entry.lastSequence = chain.records().back().sequence;
        entry.recordCount = static_cast<std::uint64_t>(chain.size());
        entry.chainAnchorHash = chain.records().front().previousHash;
        entry.finalHash = written.finalHash;
        entry.previousCheckpointHash = chain.previousCheckpointHash();
        entry.checkpointHash = written.checkpointHash;
        entry.signedCheckpoint = written.signedCheckpoint;
        if (entry.sha256.size() != 64U) {
            result.error = "could not hash evidence segment: " + path;
            return false;
        }
        result.segmentPaths.push_back(path);
        indexSegments.push_back(entry);
        if (!chain.rotateAfterCheckpoint(written)) {
            result.error = "could not rotate report evidence chain after segment write";
            return false;
        }
        return true;
    };

    for (std::size_t fileIndex = 0U; fileIndex < archiveSegmentFileNames.size(); ++fileIndex) {
        const std::string& fileName = archiveSegmentFileNames[fileIndex];
        if (fileName.empty() || fs::path(fileName).filename() != fileName) {
            result.error = "archive segment name is not canonical";
            removeFiles(result.segmentPaths);
            return result;
        }
        const fs::path archivePath = fs::path(sessionDirectory) / fileName;
        std::string archivePathError;
        if (!privateRegularFile(archivePath, archivePathError)) {
            result.error = "archive segment is not safe for evidence replay: " + archivePathError;
            removeFiles(result.segmentPaths);
            return result;
        }
        gzFile stream = ::gzopen(archivePath.c_str(), "rb");
        if (!stream) {
            result.error = "could not open archive segment for evidence replay: " + archivePath.string();
            removeFiles(result.segmentPaths);
            return result;
        }
        std::string readError;
        std::string line;
        bool firstLine = true;
        while (readGzipLine(stream, line, readError)) {
            if (firstLine) {
                firstLine = false;
                if (line.find("\"format\":\"rescue-observation-archive\"") == std::string::npos) {
                    readError = "archive segment header is invalid";
                    break;
                }
                continue;
            }
            if (!line.empty() && line.back() == '\n') line.pop_back();
            if (line.empty()) continue;
            const auto parsed = observationFromJson(line);
            if (!parsed.observation) {
                readError = "invalid archive observation during evidence replay: " + parsed.error;
                break;
            }
            const std::uint64_t sequence = parsed.observation->sequence;
            if (haveSequence && sequence != expectedSequence) {
                readError = "archive observation sequence is missing, duplicated, or reordered during evidence replay";
                break;
            }
            if (chain.size() == maximumRecordsPerSegment && !writeCurrent()) break;
            if (!haveSequence) {
                result.firstSequence = sequence;
                haveSequence = true;
            }
            chain.append(*parsed.observation);
            if (chain.droppedRecords() != 0U) {
                readError = "report evidence chain unexpectedly dropped a record";
                break;
            }
            result.lastSequence = sequence;
            ++result.recordCount;
            expectedSequence = sequence == std::numeric_limits<std::uint64_t>::max()
                ? sequence : sequence + 1U;
        }
        const int closeResult = ::gzclose(stream);
        if (!readError.empty() || closeResult != Z_OK || firstLine || !result.error.empty()) {
            if (result.error.empty()) {
                result.error = !readError.empty() ? readError :
                    (firstLine ? "archive segment is empty" : "archive gzip replay failed");
            }
            removeFiles(result.segmentPaths);
            return result;
        }
    }
    if (!writeCurrent()) {
        removeFiles(result.segmentPaths);
        return result;
    }
    if (indexSegments.empty() || result.recordCount == 0U) {
        result.error = "archive evidence replay produced no records";
        removeFiles(result.segmentPaths);
        return result;
    }

    result.segmentCount = static_cast<std::uint64_t>(indexSegments.size());
    result.omittedRecords = 0U;
    result.finalCheckpointHash = indexSegments.back().checkpointHash;
    const std::string payload = indexPayload(metadata, indexSegments, result.recordCount,
                                             result.omittedRecords, result.firstSequence,
                                             result.lastSequence, result.finalCheckpointHash);
    result.indexPayloadHash = evidenceSha256(payload);
    if (result.indexPayloadHash.size() != 64U) {
        result.error = "could not hash evidence index payload";
        removeFiles(result.segmentPaths);
        return result;
    }

    std::string signature;
    if (!privateKeyPath.empty()) {
        if (!signPayload(payload, privateKeyPath, result.keyId, signature, result.error)) {
            removeFiles(result.segmentPaths);
            return result;
        }
        result.signedIndex = true;
    }

    std::ostringstream output;
    output << "{\n"
           << "  \"format\":\"rescue-evidence-index\",\n"
           << "  \"schema_version\":" << kEvidenceIndexSchemaVersion << ",\n"
           << "  \"host\":\"" << jsonEscape(metadata.host) << "\",\n"
           << "  \"rescue_version\":\"" << jsonEscape(metadata.rescueVersion) << "\",\n"
           << "  \"baseline_uuid\":\"" << jsonEscape(metadata.baselineUuid) << "\",\n"
           << "  \"report_path\":\"" << jsonEscape(metadata.reportPath) << "\",\n"
           << "  \"report_sha256\":\"" << metadata.reportSha256 << "\",\n"
           << "  \"collector_session_id\":\"" << jsonEscape(metadata.collectorSessionId) << "\",\n"
           << "  \"collector_started_unix_ms\":" << metadata.collectorStartedUnixMs << ",\n"
           << "  \"collector_restart_count\":" << metadata.collectorRestartCount << ",\n"
           << "  \"created_unix_ms\":" << metadata.createdUnixMs << ",\n"
           << "  \"segment_count\":" << result.segmentCount << ",\n"
           << "  \"record_count\":" << result.recordCount << ",\n"
           << "  \"omitted_records\":" << result.omittedRecords << ",\n"
           << "  \"first_sequence\":" << result.firstSequence << ",\n"
           << "  \"last_sequence\":" << result.lastSequence << ",\n"
           << "  \"final_checkpoint_hash\":\"" << result.finalCheckpointHash << "\",\n"
           << "  \"segments\":[\n";
    for (std::size_t index = 0U; index < indexSegments.size(); ++index) {
        const auto& segment = indexSegments[index];
        output << "    {\"kind\":\"segment\",\"index\":" << segment.index
               << ",\"file\":\"" << jsonEscape(segment.fileName)
               << "\",\"sha256\":\"" << segment.sha256
               << "\",\"first_sequence\":" << segment.firstSequence
               << ",\"last_sequence\":" << segment.lastSequence
               << ",\"record_count\":" << segment.recordCount
               << ",\"chain_anchor_hash\":\"" << segment.chainAnchorHash
               << "\",\"final_hash\":\"" << segment.finalHash
               << "\",\"previous_checkpoint_hash\":\"" << segment.previousCheckpointHash
               << "\",\"checkpoint_hash\":\"" << segment.checkpointHash
               << "\",\"signed\":" << (segment.signedCheckpoint ? "true" : "false") << "}"
               << (index + 1U < indexSegments.size() ? "," : "") << "\n";
    }
    output << "  ],\n"
           << "  \"checkpoint\":{\"kind\":\"index_checkpoint\",\"payload_sha256\":\""
           << result.indexPayloadHash << "\",\"signature_algorithm\":\""
           << (result.signedIndex ? "Ed25519" : "none") << "\",\"key_id\":\""
           << result.keyId << "\",\"signature_base64\":\"" << signature << "\"}\n"
           << "}\n";
    if (!atomicWriteFile(indexPath, output.str(), 0600U, false, result.error)) {
        removeFiles(result.segmentPaths);
        return result;
    }
    result.ok = true;
    return result;
}

bool verifyEvidenceIndex(const std::string& indexPath,
                         const std::string& publicKeyPath,
                         std::string& summary, std::string& error,
                         const std::string& reportOverridePath,
                         bool verifyReport) {
    const fs::path indexFile(indexPath);
    if (!privateRegularFile(indexFile, error)) return false;
    std::error_code indexSizeError;
    const std::uintmax_t indexSize = fs::file_size(indexFile, indexSizeError);
    if (indexSizeError || indexSize == 0U || indexSize > 64U * 1024U * 1024U) {
        error = "evidence index size is outside the parser bound";
        return false;
    }
    std::ifstream input(indexPath, std::ios::binary);
    if (!input) {
        error = "could not open evidence index: " + indexPath;
        return false;
    }
    std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (content.size() != static_cast<std::size_t>(indexSize)) {
        error = "evidence index changed size while it was being read";
        return false;
    }
    std::string format, host, version, baselineUuid, reportPath, reportSha256;
    std::string collectorSessionId, finalCheckpointHash;
    std::uint64_t schema = 0U, collectorStarted = 0U, collectorRestarts = 0U, created = 0U;
    std::uint64_t segmentCount = 0U, recordCount = 0U, omitted = 0U, first = 0U, last = 0U;
    if (!extractString(content, "format", format) || format != "rescue-evidence-index" ||
        !extractUnsigned(content, "schema_version", schema) || schema != kEvidenceIndexSchemaVersion ||
        !extractString(content, "host", host) || !extractString(content, "rescue_version", version) ||
        !extractString(content, "baseline_uuid", baselineUuid) ||
        !extractString(content, "report_path", reportPath) ||
        !extractString(content, "report_sha256", reportSha256) ||
        !extractString(content, "collector_session_id", collectorSessionId) ||
        !extractUnsigned(content, "collector_started_unix_ms", collectorStarted) ||
        !extractUnsigned(content, "collector_restart_count", collectorRestarts) ||
        !extractUnsigned(content, "created_unix_ms", created) ||
        !extractUnsigned(content, "segment_count", segmentCount) ||
        !extractUnsigned(content, "record_count", recordCount) ||
        !extractUnsigned(content, "omitted_records", omitted) ||
        !extractUnsigned(content, "first_sequence", first) ||
        !extractUnsigned(content, "last_sequence", last) ||
        !extractString(content, "final_checkpoint_hash", finalCheckpointHash)) {
        error = "evidence index header is incomplete";
        return false;
    }
    if (host.empty() || version.empty() || collectorSessionId.empty() ||
        reportSha256.size() != 64U || finalCheckpointHash.size() != 64U ||
        segmentCount == 0U || segmentCount > 100000U || recordCount == 0U ||
        first == 0U || last < first || omitted != 0U) {
        error = "evidence index counters or identity fields are invalid";
        return false;
    }

    std::vector<EvidenceIndexSegment> segments;
    std::string checkpointLine;
    std::istringstream lines(content);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.find("\"kind\":\"segment\"") != std::string::npos) {
            EvidenceIndexSegment segment;
            if (!extractUnsigned(line, "index", segment.index) ||
                !extractString(line, "file", segment.fileName) ||
                !extractString(line, "sha256", segment.sha256) ||
                !extractUnsigned(line, "first_sequence", segment.firstSequence) ||
                !extractUnsigned(line, "last_sequence", segment.lastSequence) ||
                !extractUnsigned(line, "record_count", segment.recordCount) ||
                !extractString(line, "chain_anchor_hash", segment.chainAnchorHash) ||
                !extractString(line, "final_hash", segment.finalHash) ||
                !extractString(line, "previous_checkpoint_hash", segment.previousCheckpointHash) ||
                !extractString(line, "checkpoint_hash", segment.checkpointHash) ||
                !extractBool(line, "signed", segment.signedCheckpoint)) {
                error = "evidence index contains a malformed segment entry";
                return false;
            }
            segments.push_back(std::move(segment));
        } else if (line.find("\"kind\":\"index_checkpoint\"") != std::string::npos) {
            checkpointLine = line;
        }
    }
    if (segments.size() != static_cast<std::size_t>(segmentCount) || checkpointLine.empty()) {
        error = "evidence index segment count or checkpoint is incomplete";
        return false;
    }

    const fs::path directory = indexFile.parent_path().empty() ? fs::path(".") : indexFile.parent_path();
    std::set<std::string> listedNames;
    std::string segmentPrefix;
    if (!evidenceSegmentPrefix(segments.front().fileName, segmentPrefix)) {
        error = "evidence index first segment does not use the canonical numbered name";
        return false;
    }
    for (std::size_t index = 0U; index < segments.size(); ++index) {
        const std::string expectedName = evidenceSegmentName(segmentPrefix,
                                                              static_cast<std::uint64_t>(index));
        if (segments[index].fileName != expectedName) {
            error = "evidence index segment names are not canonical and contiguous";
            return false;
        }
        listedNames.insert(segments[index].fileName);
    }
    if (!exactEvidenceSegmentMembership(directory, listedNames, segmentPrefix, error)) return false;
    listedNames.clear();
    std::uint64_t actualRecords = 0U;
    std::uint64_t expectedSequence = first;
    EvidenceVerificationInfo previous;
    bool havePrevious = false;
    for (std::size_t index = 0U; index < segments.size(); ++index) {
        const EvidenceIndexSegment& entry = segments[index];
        if (entry.index != static_cast<std::uint64_t>(index) || entry.fileName.empty() ||
            fs::path(entry.fileName).filename() != entry.fileName ||
            !listedNames.insert(entry.fileName).second || entry.sha256.size() != 64U ||
            entry.chainAnchorHash.size() != 64U || entry.finalHash.size() != 64U ||
            entry.previousCheckpointHash.size() != 64U || entry.checkpointHash.size() != 64U) {
            error = "evidence index contains an invalid or duplicate segment entry";
            return false;
        }
        const fs::path path = directory / entry.fileName;
        if (!privateRegularFile(path, error)) return false;
        std::error_code segmentSizeError;
        const std::uintmax_t segmentSize = fs::file_size(path, segmentSizeError);
        const EvidenceVerificationLimits segmentLimits{};
        if (segmentSizeError || segmentSize == 0U ||
            segmentSize > segmentLimits.maximumFileBytes) {
            error = "evidence segment size is outside the verification bound: " + entry.fileName;
            return false;
        }
        if (evidenceFileSha256(path.string()) != entry.sha256) {
            error = "evidence segment SHA-256 does not match index: " + entry.fileName;
            return false;
        }
        EvidenceVerificationInfo current;
        std::string segmentSummary;
        if (!verifyEvidenceBundle(path.string(), publicKeyPath, segmentSummary, error,
                                  {}, false, &current)) {
            error = entry.fileName + ": " + error;
            return false;
        }
        if (current.segmentIndex != entry.index || current.firstSequence != entry.firstSequence ||
            current.lastSequence != entry.lastSequence || current.recordCount != entry.recordCount ||
            current.chainAnchorHash != entry.chainAnchorHash || current.finalHash != entry.finalHash ||
            current.previousCheckpointHash != entry.previousCheckpointHash ||
            current.checkpointHash != entry.checkpointHash ||
            current.signedCheckpoint != entry.signedCheckpoint || current.droppedRecords != 0U ||
            current.host != host || current.rescueVersion != version ||
            current.baselineUuid != baselineUuid || current.reportPath != reportPath ||
            current.reportSha256 != reportSha256 || current.collectorSessionId != collectorSessionId ||
            current.collectorStartedUnixMs != static_cast<std::int64_t>(collectorStarted) ||
            current.collectorRestartCount != collectorRestarts) {
            error = "evidence segment metadata does not match index: " + entry.fileName;
            return false;
        }
        if (current.firstSequence != expectedSequence || current.recordCount == 0U ||
            current.lastSequence - current.firstSequence + 1U != current.recordCount) {
            error = "evidence segment sequence coverage has a gap, overlap, or duplicate: " + entry.fileName;
            return false;
        }
        if (havePrevious &&
            (current.segmentIndex != previous.segmentIndex + 1U ||
             current.previousCheckpointHash != previous.checkpointHash ||
             current.chainAnchorHash != previous.finalHash)) {
            error = "evidence cross-segment chain continuity failed: " + entry.fileName;
            return false;
        }
        actualRecords += current.recordCount;
        expectedSequence = current.lastSequence == std::numeric_limits<std::uint64_t>::max()
            ? current.lastSequence : current.lastSequence + 1U;
        previous = current;
        havePrevious = true;
    }
    if (actualRecords != recordCount || segments.front().firstSequence != first ||
        segments.back().lastSequence != last || previous.checkpointHash != finalCheckpointHash ||
        last - first + 1U != recordCount) {
        error = "evidence index totals do not match verified segment coverage";
        return false;
    }

    const std::string checkedReport = reportOverridePath.empty() ? reportPath : reportOverridePath;
    std::string reportState = "NOT_CHECKED";
    if (verifyReport) {
        if (checkedReport.empty() || evidenceFileSha256(checkedReport) != reportSha256) {
            error = "report SHA-256 does not match evidence index";
            return false;
        }
        reportState = "VERIFIED";
    }

    std::string checkpointHash, algorithm, keyId, signature;
    if (!extractString(checkpointLine, "payload_sha256", checkpointHash) ||
        !extractString(checkpointLine, "signature_algorithm", algorithm) ||
        !extractString(checkpointLine, "key_id", keyId) ||
        !extractString(checkpointLine, "signature_base64", signature)) {
        error = "evidence index checkpoint is malformed";
        return false;
    }
    EvidenceBundleMetadata metadata;
    metadata.host = host;
    metadata.rescueVersion = version;
    metadata.baselineUuid = baselineUuid;
    metadata.reportPath = reportPath;
    metadata.reportSha256 = reportSha256;
    metadata.collectorSessionId = collectorSessionId;
    metadata.collectorStartedUnixMs = static_cast<std::int64_t>(collectorStarted);
    metadata.collectorRestartCount = collectorRestarts;
    metadata.createdUnixMs = static_cast<std::int64_t>(created);
    const std::string payload = indexPayload(metadata, segments, recordCount, omitted, first, last,
                                             finalCheckpointHash);
    const std::string actualCheckpointHash = evidenceSha256(payload);
    if (actualCheckpointHash != checkpointHash) {
        error = "evidence index payload hash does not match";
        return false;
    }
    const bool signedIndex = algorithm == "Ed25519";
    if (!signedIndex && algorithm != "none") {
        error = "unsupported evidence-index signature algorithm";
        return false;
    }
    if (signedIndex) {
        if (publicKeyPath.empty()) {
            error = "signed evidence-index verification requires a public key";
            return false;
        }
        std::string verifiedKeyId;
        if (!verifyPayload(payload, signature, publicKeyPath, verifiedKeyId, error)) return false;
        if (verifiedKeyId != keyId) {
            error = "evidence-index key ID does not match supplied public key";
            return false;
        }
    } else {
        if (!publicKeyPath.empty()) {
            error = "evidence index is unsigned; a supplied public key cannot authenticate it";
            return false;
        }
        if (!keyId.empty() || !signature.empty()) {
            error = "unsigned evidence index contains signature metadata";
            return false;
        }
    }

    summary = std::string(signedIndex ? "SIGNED/VALID INDEX" : "UNSIGNED/INTERNALLY VALID INDEX") +
              " segments=" + std::to_string(segmentCount) +
              " records=" + std::to_string(recordCount) +
              " sequences=" + std::to_string(first) + "-" + std::to_string(last) +
              " omitted=0 report=" + reportState +
              " final_checkpoint=" + finalCheckpointHash;
    return true;
}

} // namespace rescue
