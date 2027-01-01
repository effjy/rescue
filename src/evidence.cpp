#include "rescue/evidence.hpp"

#include "rescue/baseline.hpp"
#include "rescue/observation.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <memory>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace rescue {
namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;


enum class EvidenceLineReadResult { Line, End, Error };

class BoundedEvidenceReader {
public:
    BoundedEvidenceReader(const std::string& path, const EvidenceVerificationLimits& limits,
                          std::string& error)
        : limits_(limits) {
        descriptor_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (descriptor_ < 0) {
            error = "could not open evidence bundle: " + path + ": " + std::strerror(errno);
            return;
        }
        struct stat status{};
        if (::fstat(descriptor_, &status) != 0) {
            error = "could not stat evidence bundle: " + path + ": " + std::strerror(errno);
            closeDescriptor();
            return;
        }
        if (!S_ISREG(status.st_mode)) {
            error = "evidence bundle is not a regular file: " + path;
            closeDescriptor();
            return;
        }
        if (status.st_size <= 0) {
            error = "evidence bundle is empty";
            closeDescriptor();
            return;
        }
        const auto size = static_cast<std::uint64_t>(status.st_size);
        if (size > limits_.maximumFileBytes) {
            error = "evidence bundle exceeds the verification file-size bound";
            closeDescriptor();
            return;
        }
        initialSize_ = size;
        initialDevice_ = status.st_dev;
        initialInode_ = status.st_ino;
        valid_ = true;
    }

    BoundedEvidenceReader(const BoundedEvidenceReader&) = delete;
    BoundedEvidenceReader& operator=(const BoundedEvidenceReader&) = delete;

    ~BoundedEvidenceReader() { closeDescriptor(); }

    bool valid() const { return valid_; }

    EvidenceLineReadResult readLine(std::string& line, std::string& error) {
        line.clear();
        while (true) {
            for (std::size_t index = bufferBegin_; index < bufferEnd_; ++index) {
                if (buffer_[index] != '\n') continue;
                const std::size_t bytes = index - bufferBegin_;
                if (line.size() + bytes > limits_.maximumLineBytes) {
                    error = "evidence line exceeds the verification line-size bound";
                    return EvidenceLineReadResult::Error;
                }
                line.append(buffer_.data() + static_cast<std::ptrdiff_t>(bufferBegin_), bytes);
                bufferBegin_ = index + 1U;
                return EvidenceLineReadResult::Line;
            }

            if (bufferBegin_ < bufferEnd_) {
                const std::size_t bytes = bufferEnd_ - bufferBegin_;
                if (line.size() + bytes > limits_.maximumLineBytes) {
                    error = "evidence line exceeds the verification line-size bound";
                    return EvidenceLineReadResult::Error;
                }
                line.append(buffer_.data() + static_cast<std::ptrdiff_t>(bufferBegin_), bytes);
            }
            bufferBegin_ = 0U;
            bufferEnd_ = 0U;

            const ssize_t count = ::read(descriptor_, buffer_.data(), buffer_.size());
            if (count < 0) {
                if (errno == EINTR) continue;
                error = "could not read evidence bundle: " + std::string(std::strerror(errno));
                return EvidenceLineReadResult::Error;
            }
            if (count == 0) {
                reachedEnd_ = true;
                if (!line.empty()) return EvidenceLineReadResult::Line;
                return EvidenceLineReadResult::End;
            }
            const auto bytesRead = static_cast<std::uint64_t>(count);
            if (totalBytesRead_ > initialSize_ || bytesRead > initialSize_ - totalBytesRead_) {
                error = "evidence bundle grew while it was being verified";
                return EvidenceLineReadResult::Error;
            }
            totalBytesRead_ += bytesRead;
            bufferEnd_ = static_cast<std::size_t>(count);
        }
    }

    bool finish(std::string& error) {
        if (!valid_ || !reachedEnd_) {
            if (error.empty()) error = "evidence verification did not reach end of file";
            return false;
        }
        struct stat status{};
        if (::fstat(descriptor_, &status) != 0) {
            error = "could not re-stat evidence bundle: " + std::string(std::strerror(errno));
            return false;
        }
        if (!S_ISREG(status.st_mode) || status.st_dev != initialDevice_ ||
            status.st_ino != initialInode_ || status.st_size < 0 ||
            static_cast<std::uint64_t>(status.st_size) != initialSize_ ||
            totalBytesRead_ != initialSize_) {
            error = "evidence bundle changed size or identity while it was being verified";
            return false;
        }
        return true;
    }

private:
    void closeDescriptor() {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
            descriptor_ = -1;
        }
    }

    EvidenceVerificationLimits limits_{};
    int descriptor_{-1};
    bool valid_{false};
    bool reachedEnd_{false};
    std::uint64_t initialSize_{0U};
    std::uint64_t totalBytesRead_{0U};
    dev_t initialDevice_{};
    ino_t initialInode_{};
    std::array<char, 16384U> buffer_{};
    std::size_t bufferBegin_{0U};
    std::size_t bufferEnd_{0U};
};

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
    if (!bio) { error = "could not open evidence private key: " + path; return {nullptr, EVP_PKEY_free}; }
    EVP_PKEY* raw = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) { error = "could not parse evidence private key: " + path; return {nullptr, EVP_PKEY_free}; }
    PkeyPtr key(raw, EVP_PKEY_free);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        error = "evidence private key is not Ed25519";
        return {nullptr, EVP_PKEY_free};
    }
    return key;
}

PkeyPtr loadPublicKey(const std::string& path, std::string& error) {
    BioPtr bio(BIO_new_file(path.c_str(), "rb"), BIO_free);
    if (!bio) { error = "could not open evidence public key: " + path; return {nullptr, EVP_PKEY_free}; }
    EVP_PKEY* raw = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) { error = "could not parse evidence public key: " + path; return {nullptr, EVP_PKEY_free}; }
    PkeyPtr key(raw, EVP_PKEY_free);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        error = "evidence public key is not Ed25519";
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
    if (keyId.empty()) { error = "could not derive evidence signer key ID"; return false; }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        error = "could not initialize Ed25519 evidence signature";
        return false;
    }
    std::size_t length = 0;
    if (EVP_DigestSign(context.get(), nullptr, &length,
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) != 1) {
        error = "could not size Ed25519 evidence signature";
        return false;
    }
    std::vector<unsigned char> bytes(length);
    if (EVP_DigestSign(context.get(), bytes.data(), &length,
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) != 1) {
        error = "could not create Ed25519 evidence signature";
        return false;
    }
    bytes.resize(length);
    signature = base64Encode(bytes.data(), bytes.size());
    if (signature.empty()) { error = "could not encode evidence signature"; return false; }
    return true;
}

bool verifyPayload(const std::string& payload, const std::string& signature,
                   const std::string& publicKeyPath, std::string& keyId,
                   std::string& error) {
    PkeyPtr key = loadPublicKey(publicKeyPath, error);
    if (!key) return false;
    keyId = keyIdentifier(key.get());
    std::vector<unsigned char> bytes;
    if (!base64Decode(signature, bytes)) { error = "invalid evidence signature encoding"; return false; }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        error = "could not initialize evidence verification";
        return false;
    }
    const int verified = EVP_DigestVerify(
        context.get(), bytes.data(), bytes.size(),
        reinterpret_cast<const unsigned char*>(payload.data()), payload.size());
    if (verified != 1) { error = "evidence checkpoint signature verification failed"; return false; }
    return true;
}

std::string checkpointPayload(std::uint32_t schemaVersion,
                              const EvidenceBundleMetadata& metadata,
                              std::uint64_t count, std::uint64_t dropped,
                              std::uint64_t firstSequence, std::uint64_t lastSequence,
                              const std::string& anchorHash, const std::string& finalHash,
                              std::uint64_t segmentIndex,
                              const std::string& previousCheckpointHash) {
    std::ostringstream output;
    output << (schemaVersion >= 3U ? "rescue-evidence-checkpoint-v3\n"
              : (schemaVersion >= 2U ? "rescue-evidence-checkpoint-v2\n"
                                     : "rescue-evidence-checkpoint-v1\n"))
           << metadata.host << '\n' << metadata.rescueVersion << '\n'
           << metadata.baselineUuid << '\n' << metadata.reportPath << '\n'
           << metadata.reportSha256 << '\n' << metadata.createdUnixMs << '\n'
           << count << '\n' << dropped << '\n' << firstSequence << '\n'
           << lastSequence << '\n' << anchorHash << '\n' << finalHash;
    if (schemaVersion >= 2U) {
        output << '\n' << segmentIndex << '\n' << previousCheckpointHash;
    }
    if (schemaVersion >= 3U) {
        output << '\n' << metadata.collectorSessionId
               << '\n' << metadata.collectorStartedUnixMs
               << '\n' << metadata.collectorRestartCount;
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
                unsigned int code = 0;
                for (std::size_t index = 0; index < 4U; ++index) {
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

std::string fileSha256(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) return {};
    std::array<char, 64U * 1024U> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0 && EVP_DigestUpdate(context.get(), buffer.data(),
                                          static_cast<std::size_t>(count)) != 1) return {};
    }
    if (!input.eof()) return {};
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(context.get(), digest, &length) != 1) return {};
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int index = 0; index < length; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(digest[index]);
    }
    return output.str();
}

bool extractUnsigned(const std::string& line, const std::string& key, std::uint64_t& value) {
    const std::string marker = "\"" + key + "\":";
    const auto start = line.find(marker);
    if (start == std::string::npos) return false;
    const auto valueStart = start + marker.size();
    std::size_t consumed = 0;
    try {
        value = std::stoull(line.substr(valueStart), &consumed, 10);
    } catch (...) { return false; }
    return consumed > 0U;
}

} // namespace

std::string evidenceSha256(const std::string& data) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(context.get(), data.data(), data.size()) != 1) return {};
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(context.get(), digest, &length) != 1) return {};
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int index = 0; index < length; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(digest[index]);
    }
    return output.str();
}

std::string evidenceFileSha256(const std::string& path) {
    return fileSha256(path);
}

EvidenceChain::EvidenceChain(std::size_t maximumRecords)
    : maximumRecords_(std::max<std::size_t>(1U, maximumRecords)) {
    records_.reserve(maximumRecords_);
}

void EvidenceChain::append(const Observation& observation) {
    if (records_.size() >= maximumRecords_) {
        anchorHash_ = records_.front().recordHash;
        records_.erase(records_.begin());
        ++droppedRecords_;
    }
    EvidenceRecord record;
    record.sequence = observation.sequence;
    record.previousHash = previousHash_;
    record.observationJson = observationToJson(observation);
    record.recordHash = evidenceSha256("rescue-evidence-record-v1\n" +
                                       record.previousHash + "\n" + record.observationJson);
    if (record.recordHash.empty()) {
        ++droppedRecords_;
        return;
    }
    previousHash_ = record.recordHash;
    records_.push_back(std::move(record));
}

EvidenceWriteResult EvidenceChain::writeBundle(const std::string& path,
                                                const EvidenceBundleMetadata& metadata,
                                                const std::string& privateKeyPath) const {
    EvidenceWriteResult result;
    result.evidencePath = path;
    result.segmentIndex = segmentIndex_;
    const std::uint64_t first = records_.empty() ? 0U : records_.front().sequence;
    const std::uint64_t last = records_.empty() ? 0U : records_.back().sequence;
    result.finalHash = records_.empty() ? anchorHash_ : records_.back().recordHash;
    const std::string payload = checkpointPayload(
        kEvidenceSchemaVersion, metadata, records_.size(), droppedRecords_, first, last,
        anchorHash_, result.finalHash, segmentIndex_, previousCheckpointHash_);
    result.checkpointHash = evidenceSha256(payload);
    if (result.checkpointHash.empty()) {
        result.error = "could not hash evidence checkpoint payload";
        return result;
    }

    std::string signature;
    if (!privateKeyPath.empty()) {
        if (!signPayload(payload, privateKeyPath, result.keyId, signature, result.error)) return result;
        result.signedCheckpoint = true;
    }

    std::ostringstream output;
    output << "{\"format\":\"rescue-evidence\",\"schema_version\":"
           << kEvidenceSchemaVersion << ",\"host\":\"" << jsonEscape(metadata.host)
           << "\",\"rescue_version\":\"" << jsonEscape(metadata.rescueVersion)
           << "\",\"baseline_uuid\":\"" << jsonEscape(metadata.baselineUuid)
           << "\",\"report_path\":\"" << jsonEscape(metadata.reportPath)
           << "\",\"report_sha256\":\"" << jsonEscape(metadata.reportSha256)
           << "\",\"collector_session_id\":\"" << jsonEscape(metadata.collectorSessionId)
           << "\",\"collector_started_unix_ms\":" << metadata.collectorStartedUnixMs
           << ",\"collector_restart_count\":" << metadata.collectorRestartCount
           << ",\"chain_anchor_hash\":\"" << anchorHash_
           << "\",\"segment_index\":" << segmentIndex_
           << ",\"previous_checkpoint_hash\":\"" << previousCheckpointHash_ << "\"}\n";
    for (const auto& record : records_) {
        output << "{\"kind\":\"record\",\"sequence\":" << record.sequence
               << ",\"previous_hash\":\"" << record.previousHash
               << "\",\"record_hash\":\"" << record.recordHash
               << "\",\"observation\":" << record.observationJson << "}\n";
    }
    output << "{\"kind\":\"checkpoint\",\"created_unix_ms\":"
           << metadata.createdUnixMs << ",\"record_count\":" << records_.size()
           << ",\"dropped_records\":" << droppedRecords_
           << ",\"first_sequence\":" << first << ",\"last_sequence\":" << last
           << ",\"chain_anchor_hash\":\"" << anchorHash_
           << "\",\"final_hash\":\"" << result.finalHash
           << "\",\"segment_index\":" << segmentIndex_
           << ",\"previous_checkpoint_hash\":\"" << previousCheckpointHash_
           << "\",\"checkpoint_payload_sha256\":\"" << result.checkpointHash
           << "\",\"signature_algorithm\":\""
           << (result.signedCheckpoint ? "Ed25519" : "none")
           << "\",\"key_id\":\"" << result.keyId
           << "\",\"signature_base64\":\"" << signature << "\"}\n";

    if (!atomicWriteFile(path, output.str(), 0600U, false, result.error)) return result;
    result.ok = true;
    return result;
}

bool EvidenceChain::rotateAfterCheckpoint(const EvidenceWriteResult& result) {
    if (!result.ok || result.checkpointHash.size() != 64U ||
        result.segmentIndex != segmentIndex_) return false;
    records_.clear();
    droppedRecords_ = 0U;
    anchorHash_ = previousHash_;
    previousCheckpointHash_ = result.checkpointHash;
    ++segmentIndex_;
    return true;
}

bool verifyEvidenceBundle(const std::string& path, const std::string& publicKeyPath,
                          std::string& summary, std::string& error,
                          const std::string& reportOverridePath, bool verifyReport,
                          EvidenceVerificationInfo* information,
                          EvidenceVerificationLimits limits) {
    if (limits.maximumFileBytes == 0U || limits.maximumLineBytes == 0U ||
        limits.maximumRecords == 0U) {
        error = "evidence verification limits must be non-zero";
        return false;
    }
    BoundedEvidenceReader input(path, limits, error);
    if (!input.valid()) return false;
    std::string header;
    if (input.readLine(header, error) != EvidenceLineReadResult::Line ||
        header.find("\"format\":\"rescue-evidence\"") == std::string::npos) {
        if (error.empty()) error = "invalid evidence header";
        error = "invalid evidence header";
        return false;
    }

    std::uint64_t schemaRaw = 0U;
    if (!extractUnsigned(header, "schema_version", schemaRaw) ||
        schemaRaw < kMinimumEvidenceSchemaVersion || schemaRaw > kEvidenceSchemaVersion) {
        error = "unsupported evidence schema version";
        return false;
    }
    const auto schemaVersion = static_cast<std::uint32_t>(schemaRaw);
    std::string host, version, baselineUuid, reportPath, reportSha256, anchorHash;
    std::string collectorSessionId;
    std::uint64_t collectorStartedRaw = 0U;
    std::uint64_t collectorRestartCount = 0U;
    if (!extractString(header, "host", host) ||
        !extractString(header, "rescue_version", version) ||
        !extractString(header, "baseline_uuid", baselineUuid) ||
        !extractString(header, "report_path", reportPath) ||
        !extractString(header, "report_sha256", reportSha256) ||
        !extractString(header, "chain_anchor_hash", anchorHash)) {
        error = "evidence header is incomplete";
        return false;
    }
    std::uint64_t segmentIndex = 0U;
    std::string previousCheckpointHash(64U, '0');
    if (schemaVersion >= 3U &&
        (!extractString(header, "collector_session_id", collectorSessionId) ||
         !extractUnsigned(header, "collector_started_unix_ms", collectorStartedRaw) ||
         !extractUnsigned(header, "collector_restart_count", collectorRestartCount))) {
        error = "evidence v3 collector session header is incomplete";
        return false;
    }
    if (schemaVersion >= 2U &&
        (!extractUnsigned(header, "segment_index", segmentIndex) ||
         !extractString(header, "previous_checkpoint_hash", previousCheckpointHash))) {
        error = "evidence v2 segment header is incomplete";
        return false;
    }
    if (anchorHash.size() != 64U || previousCheckpointHash.size() != 64U ||
        (schemaVersion >= 3U && collectorSessionId.empty())) {
        error = "invalid evidence chain or checkpoint anchor";
        return false;
    }

    std::string expectedPrevious = anchorHash;
    std::uint64_t count = 0U;
    std::uint64_t first = 0U;
    std::uint64_t last = 0U;
    std::string checkpoint;
    std::string line;
    while (true) {
        const EvidenceLineReadResult readResult = input.readLine(line, error);
        if (readResult == EvidenceLineReadResult::Error) return false;
        if (readResult == EvidenceLineReadResult::End) break;
        if (line.find("\"kind\":\"checkpoint\"") != std::string::npos) {
            checkpoint = line;
            break;
        }
        if (count >= limits.maximumRecords) {
            error = "evidence record count exceeds the verification bound";
            return false;
        }
        if (line.find("\"kind\":\"record\"") == std::string::npos) {
            error = "unexpected evidence line";
            return false;
        }
        std::uint64_t sequence = 0U;
        std::string previous, hash;
        if (!extractUnsigned(line, "sequence", sequence) ||
            !extractString(line, "previous_hash", previous) ||
            !extractString(line, "record_hash", hash)) {
            error = "malformed evidence record";
            return false;
        }
        const std::string marker = "\"observation\":";
        const auto observationStart = line.find(marker);
        if (observationStart == std::string::npos || line.empty() || line.back() != '}') {
            error = "evidence record lacks observation";
            return false;
        }
        const std::string observation = line.substr(
            observationStart + marker.size(),
            line.size() - (observationStart + marker.size()) - 1U);
        const auto parsedObservation = observationFromJson(observation);
        if (!parsedObservation.observation) {
            error = "evidence record contains a malformed embedded observation";
            return false;
        }
        if (parsedObservation.observation->sequence != sequence) {
            error = "evidence outer sequence does not match the hash-chained observation sequence";
            return false;
        }
        if (previous != expectedPrevious ||
            evidenceSha256("rescue-evidence-record-v1\n" + previous + "\n" + observation) != hash) {
            error = "evidence hash chain verification failed at sequence " +
                    std::to_string(sequence);
            return false;
        }
        if (count == 0U) first = sequence;
        if (count > 0U && sequence <= last) {
            error = "evidence sequence numbers are not strictly increasing";
            return false;
        }
        last = sequence;
        ++count;
        expectedPrevious = hash;
    }
    if (checkpoint.empty()) { error = "evidence checkpoint is missing"; return false; }
    const EvidenceLineReadResult trailing = input.readLine(line, error);
    if (trailing == EvidenceLineReadResult::Error) return false;
    if (trailing != EvidenceLineReadResult::End) {
        error = "evidence checkpoint must be the final line; trailing data is not authenticated";
        return false;
    }
    if (!input.finish(error)) return false;

    std::uint64_t created = 0U, checkpointCount = 0U, dropped = 0U;
    std::uint64_t checkpointFirst = 0U, checkpointLast = 0U;
    std::uint64_t checkpointSegment = 0U;
    std::string finalHash, checkpointAnchor, checkpointPrevious(64U, '0');
    std::string checkpointHash, algorithm, keyId, signature;
    if (!extractUnsigned(checkpoint, "created_unix_ms", created) ||
        !extractUnsigned(checkpoint, "record_count", checkpointCount) ||
        !extractUnsigned(checkpoint, "dropped_records", dropped) ||
        !extractUnsigned(checkpoint, "first_sequence", checkpointFirst) ||
        !extractUnsigned(checkpoint, "last_sequence", checkpointLast) ||
        !extractString(checkpoint, "chain_anchor_hash", checkpointAnchor) ||
        !extractString(checkpoint, "final_hash", finalHash) ||
        !extractString(checkpoint, "checkpoint_payload_sha256", checkpointHash) ||
        !extractString(checkpoint, "signature_algorithm", algorithm) ||
        !extractString(checkpoint, "key_id", keyId) ||
        !extractString(checkpoint, "signature_base64", signature)) {
        error = "evidence checkpoint is malformed";
        return false;
    }
    if (schemaVersion >= 2U &&
        (!extractUnsigned(checkpoint, "segment_index", checkpointSegment) ||
         !extractString(checkpoint, "previous_checkpoint_hash", checkpointPrevious))) {
        error = "evidence v2 checkpoint is incomplete";
        return false;
    }
    if (checkpointCount != count || checkpointFirst != first || checkpointLast != last ||
        checkpointAnchor != anchorHash || finalHash != expectedPrevious ||
        checkpointSegment != segmentIndex || checkpointPrevious != previousCheckpointHash) {
        error = "evidence checkpoint counters do not match the chain";
        return false;
    }
    const bool signedCheckpoint = algorithm == "Ed25519";
    if (!signedCheckpoint && algorithm != "none") {
        error = "unsupported evidence signature algorithm";
        return false;
    }
    if (!signedCheckpoint && (!keyId.empty() || !signature.empty())) {
        error = "unsigned evidence checkpoint contains signature metadata";
        return false;
    }

    EvidenceBundleMetadata metadata;
    metadata.host = host;
    metadata.rescueVersion = version;
    metadata.baselineUuid = baselineUuid;
    metadata.reportPath = reportPath;
    metadata.reportSha256 = reportSha256;
    metadata.collectorSessionId = collectorSessionId;
    metadata.collectorStartedUnixMs = static_cast<std::int64_t>(collectorStartedRaw);
    metadata.collectorRestartCount = collectorRestartCount;
    metadata.createdUnixMs = static_cast<std::int64_t>(created);
    const std::string payload = checkpointPayload(
        schemaVersion, metadata, count, dropped, first, last, anchorHash, finalHash,
        segmentIndex, previousCheckpointHash);
    const std::string actualCheckpointHash = evidenceSha256(payload);
    if (actualCheckpointHash != checkpointHash) {
        error = "evidence checkpoint payload hash does not match";
        return false;
    }
    if (signedCheckpoint) {
        if (publicKeyPath.empty()) {
            error = "signed evidence verification requires a public key";
            return false;
        }
        std::string verifiedKeyId;
        if (!verifyPayload(payload, signature, publicKeyPath, verifiedKeyId, error)) return false;
        if (verifiedKeyId != keyId) {
            error = "evidence key ID does not match supplied public key";
            return false;
        }
    } else if (!publicKeyPath.empty()) {
        error = "evidence bundle is unsigned; a supplied public key cannot authenticate it";
        return false;
    }

    std::string reportState = "NOT_CHECKED";
    if (verifyReport) {
        const std::string checkedReport = reportOverridePath.empty() ? reportPath : reportOverridePath;
        if (checkedReport.empty()) {
            error = "evidence bundle does not identify a report path";
            return false;
        }
        const std::string actualReportHash = fileSha256(checkedReport);
        if (actualReportHash.empty()) {
            error = "could not read report for evidence verification: " + checkedReport;
            return false;
        }
        if (actualReportHash != reportSha256) {
            error = "report SHA-256 does not match the evidence checkpoint";
            return false;
        }
        reportState = "VERIFIED";
    }

    if (information != nullptr) {
        information->schemaVersion = schemaVersion;
        information->segmentIndex = segmentIndex;
        information->previousCheckpointHash = previousCheckpointHash;
        information->checkpointHash = actualCheckpointHash;
        information->chainAnchorHash = anchorHash;
        information->finalHash = finalHash;
        information->firstSequence = first;
        information->lastSequence = last;
        information->recordCount = count;
        information->droppedRecords = dropped;
        information->signedCheckpoint = signedCheckpoint;
        information->host = host;
        information->rescueVersion = version;
        information->baselineUuid = baselineUuid;
        information->reportPath = reportPath;
        information->reportSha256 = reportSha256;
        information->collectorSessionId = collectorSessionId;
        information->collectorStartedUnixMs = static_cast<std::int64_t>(collectorStartedRaw);
        information->collectorRestartCount = collectorRestartCount;
    }
    summary = std::string(signedCheckpoint ? "SIGNED/VALID" : "UNSIGNED/INTERNALLY VALID") +
              " schema=" + std::to_string(schemaVersion) +
              " segment=" + std::to_string(segmentIndex) +
              " records=" + std::to_string(count) + " final_hash=" + finalHash +
              (signedCheckpoint ? " key_id=" + keyId : "") + " report=" + reportState +
              (schemaVersion >= 3U ? " collector_session=" + collectorSessionId : "");
    return true;
}

bool verifyEvidenceBundleChain(const std::vector<std::string>& paths,
                               const std::string& publicKeyPath,
                               std::string& summary, std::string& error,
                               EvidenceVerificationLimits limits) {
    if (paths.empty()) { error = "no evidence bundles supplied"; return false; }
    EvidenceVerificationInfo previous;
    bool havePrevious = false;
    std::uint64_t totalRecords = 0U;
    for (const auto& path : paths) {
        EvidenceVerificationInfo current;
        std::string ignoredSummary;
        if (!verifyEvidenceBundle(path, publicKeyPath, ignoredSummary, error, {}, false, &current,
                                  limits)) {
            error = path + ": " + error;
            return false;
        }
        if (havePrevious) {
            if (current.schemaVersion < 2U) {
                error = "multi-bundle verification requires evidence schema v2";
                return false;
            }
            if (current.segmentIndex != previous.segmentIndex + 1U ||
                current.previousCheckpointHash != previous.checkpointHash ||
                current.chainAnchorHash != previous.finalHash ||
                (current.recordCount > 0U && previous.recordCount > 0U &&
                 current.firstSequence <= previous.lastSequence)) {
                error = "evidence bundle continuity failed at " + path;
                return false;
            }
        } else if (current.segmentIndex != 0U) {
            error = "first supplied evidence bundle is not segment 0";
            return false;
        }
        totalRecords += current.recordCount;
        previous = std::move(current);
        havePrevious = true;
    }
    summary = "SIGNED/VALID CHAIN segments=" + std::to_string(paths.size()) +
              " records=" + std::to_string(totalRecords) +
              " final_checkpoint=" + previous.checkpointHash;
    return true;
}

} // namespace rescue
