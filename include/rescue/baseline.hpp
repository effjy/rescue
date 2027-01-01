#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace rescue {

inline constexpr std::uint32_t kBaselineSchemaVersion = 2;
inline constexpr std::uint32_t kMinimumBaselineSchemaVersion = 1;
inline constexpr const char* kBaselineFormat = "rescue-baseline";
inline constexpr const char* kBaselineSignatureAlgorithm = "Ed25519";

struct BaselineMetadata {
    std::uint32_t schemaVersion{kBaselineSchemaVersion};
    std::string uuid;
    std::int64_t createdAtUnixMs{0};
    std::optional<std::int64_t> approvedAtUnixMs;
    std::string rescueVersion;
    std::string hostname;
    std::string osName;
    std::string kernel;
    std::string hostBinding;
    bool portable{false};
    int calibrationSeconds{0};
    std::string provenance{"live-calibration"};
    std::string policy{"operator-approval-required"};
};

struct BaselineSignature {
    std::string algorithm{kBaselineSignatureAlgorithm};
    std::string keyId;
    std::string valueBase64;
};

struct BaselineDocument {
    BaselineMetadata metadata;
    Baseline inventory;
    std::optional<BaselineSignature> signature;
};

enum class BaselineState {
    Ephemeral,
    SignedValid,
    SignedInvalid,
    HostMismatch,
    Unsigned,
    Absent,
    LoadError
};

struct BaselineStatus {
    BaselineState state{BaselineState::Ephemeral};
    std::string message{"Ephemeral calibration"};
    std::optional<BaselineMetadata> metadata;
    std::string keyId;
    bool signaturePresent{false};
    bool signatureValid{false};
    bool hostMatches{false};
};

struct BaselineParseLimits {
    std::size_t maxInputBytes{16U * 1024U * 1024U};
    std::size_t maxDepth{32};
    std::size_t maxStringBytes{256U * 1024U};
    std::size_t maxCollectionEntries{200000};
};

struct BaselineParseResult {
    std::optional<BaselineDocument> document;
    std::string error;
};

std::string baselineStateName(BaselineState state);
std::string baselineStateDisplay(BaselineState state);
std::string canonicalBaselinePayload(const BaselineDocument& document);
std::string baselineDocumentToJson(const BaselineDocument& document, bool pretty = true);
BaselineParseResult baselineDocumentFromJson(
    const std::string& json,
    const BaselineParseLimits& limits = BaselineParseLimits{});
BaselineParseResult loadBaselineFile(
    const std::string& path,
    const BaselineParseLimits& limits = BaselineParseLimits{});

std::string currentHostBinding();
std::string generateBaselineUuid();
std::int64_t unixTimeMilliseconds();
std::string formatUnixMilliseconds(std::int64_t milliseconds);

bool atomicWriteFile(const std::string& path, const std::string& data, unsigned int mode,
                     bool overwrite, std::string& error);

bool generateEd25519KeyPair(const std::string& privatePath, const std::string& publicPath,
                            bool overwrite, std::string& keyId, std::string& error);
bool signBaseline(BaselineDocument& document, const std::string& privateKeyPath,
                  std::string& error);
bool verifyBaselineSignature(const BaselineDocument& document,
                             const std::string& publicKeyPath,
                             std::string& keyId, std::string& error);
BaselineStatus verifyBaselineForHost(const BaselineDocument& document,
                                     const std::string& publicKeyPath);

} // namespace rescue
