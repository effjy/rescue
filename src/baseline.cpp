#include "rescue/baseline.hpp"

#include "rescue/util.hpp"
#include "rescue/version.hpp"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <initializer_list>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <variant>
#include <vector>

namespace rescue {
namespace {

struct JsonValue {
    using Object = std::map<std::string, JsonValue>;
    using Array = std::vector<JsonValue>;
    using Storage = std::variant<std::nullptr_t, bool, std::int64_t, double,
                                 std::string, Object, Array>;
    Storage value{nullptr};
};

class JsonParser {
public:
    JsonParser(std::string_view input, BaselineParseLimits limits)
        : input_(input), limits_(limits) {
        if (input_.size() > limits_.maxInputBytes) {
            throw std::runtime_error("baseline JSON exceeds configured byte limit");
        }
    }

    JsonValue parse() {
        skipWhitespace();
        JsonValue result = parseValue(0);
        skipWhitespace();
        if (position_ != input_.size()) fail("unexpected trailing data");
        return result;
    }

private:
    [[noreturn]] void fail(const std::string& message) const {
        throw std::runtime_error(message + " at byte " + std::to_string(position_));
    }

    void skipWhitespace() {
        while (position_ < input_.size()) {
            const char character = input_[position_];
            if (character != ' ' && character != '\t' && character != '\r' && character != '\n') break;
            ++position_;
        }
    }

    JsonValue parseValue(std::size_t depth) {
        if (depth > limits_.maxDepth) fail("JSON nesting exceeds configured depth limit");
        skipWhitespace();
        if (position_ >= input_.size()) fail("unexpected end of input");
        const char character = input_[position_];
        if (character == '{') return parseObject(depth + 1);
        if (character == '[') return parseArray(depth + 1);
        if (character == '"') return JsonValue{parseString()};
        if (character == 't') return parseLiteral("true", JsonValue{true});
        if (character == 'f') return parseLiteral("false", JsonValue{false});
        if (character == 'n') return parseLiteral("null", JsonValue{nullptr});
        if (character == '-' || (character >= '0' && character <= '9')) return parseNumber();
        fail("invalid JSON value");
    }

    JsonValue parseLiteral(std::string_view literal, JsonValue value) {
        if (input_.substr(position_, literal.size()) != literal) fail("invalid JSON literal");
        position_ += literal.size();
        return value;
    }

    JsonValue parseObject(std::size_t depth) {
        ++position_;
        JsonValue::Object object;
        skipWhitespace();
        if (consume('}')) return JsonValue{std::move(object)};
        while (true) {
            skipWhitespace();
            if (position_ >= input_.size() || input_[position_] != '"') {
                fail("object key must be a string");
            }
            std::string key = parseString();
            if (object.find(key) != object.end()) fail("duplicate object key");
            skipWhitespace();
            if (!consume(':')) fail("expected ':' after object key");
            object.emplace(std::move(key), parseValue(depth));
            skipWhitespace();
            if (consume('}')) break;
            if (!consume(',')) fail("expected ',' or '}' in object");
        }
        return JsonValue{std::move(object)};
    }

    JsonValue parseArray(std::size_t depth) {
        ++position_;
        JsonValue::Array array;
        skipWhitespace();
        if (consume(']')) return JsonValue{std::move(array)};
        while (true) {
            if (array.size() >= limits_.maxCollectionEntries) {
                fail("JSON array exceeds configured entry limit");
            }
            array.push_back(parseValue(depth));
            skipWhitespace();
            if (consume(']')) break;
            if (!consume(',')) fail("expected ',' or ']' in array");
        }
        return JsonValue{std::move(array)};
    }

    static void appendUtf8(std::string& output, std::uint32_t codepoint) {
        if (codepoint <= 0x7FU) {
            output.push_back(static_cast<char>(codepoint));
        } else if (codepoint <= 0x7FFU) {
            output.push_back(static_cast<char>(0xC0U | (codepoint >> 6U)));
            output.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
        } else if (codepoint <= 0xFFFFU) {
            output.push_back(static_cast<char>(0xE0U | (codepoint >> 12U)));
            output.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
            output.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
        } else {
            output.push_back(static_cast<char>(0xF0U | (codepoint >> 18U)));
            output.push_back(static_cast<char>(0x80U | ((codepoint >> 12U) & 0x3FU)));
            output.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
            output.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
        }
    }

    std::uint32_t parseHexQuad() {
        if (position_ + 4 > input_.size()) fail("incomplete unicode escape");
        std::uint32_t value = 0;
        for (int index = 0; index < 4; ++index) {
            const char character = input_[position_++];
            value <<= 4U;
            if (character >= '0' && character <= '9') value |= static_cast<std::uint32_t>(character - '0');
            else if (character >= 'a' && character <= 'f') value |= static_cast<std::uint32_t>(character - 'a' + 10);
            else if (character >= 'A' && character <= 'F') value |= static_cast<std::uint32_t>(character - 'A' + 10);
            else fail("invalid unicode escape");
        }
        return value;
    }

    std::string parseString() {
        if (!consume('"')) fail("expected string");
        std::string output;
        while (position_ < input_.size()) {
            const unsigned char character = static_cast<unsigned char>(input_[position_++]);
            if (character == '"') return output;
            if (character < 0x20U) fail("unescaped control character in string");
            if (character != '\\') {
                output.push_back(static_cast<char>(character));
            } else {
                if (position_ >= input_.size()) fail("incomplete string escape");
                const char escaped = input_[position_++];
                switch (escaped) {
                    case '"': output.push_back('"'); break;
                    case '\\': output.push_back('\\'); break;
                    case '/': output.push_back('/'); break;
                    case 'b': output.push_back('\b'); break;
                    case 'f': output.push_back('\f'); break;
                    case 'n': output.push_back('\n'); break;
                    case 'r': output.push_back('\r'); break;
                    case 't': output.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t codepoint = parseHexQuad();
                        if (codepoint >= 0xD800U && codepoint <= 0xDBFFU) {
                            if (position_ + 2 > input_.size() || input_[position_] != '\\' ||
                                input_[position_ + 1] != 'u') {
                                fail("high surrogate without low surrogate");
                            }
                            position_ += 2;
                            const std::uint32_t low = parseHexQuad();
                            if (low < 0xDC00U || low > 0xDFFFU) fail("invalid low surrogate");
                            codepoint = 0x10000U + ((codepoint - 0xD800U) << 10U) + (low - 0xDC00U);
                        } else if (codepoint >= 0xDC00U && codepoint <= 0xDFFFU) {
                            fail("unexpected low surrogate");
                        }
                        appendUtf8(output, codepoint);
                        break;
                    }
                    default: fail("invalid string escape");
                }
            }
            if (output.size() > limits_.maxStringBytes) fail("JSON string exceeds configured byte limit");
        }
        fail("unterminated string");
    }

    JsonValue parseNumber() {
        const std::size_t start = position_;
        if (input_[position_] == '-') ++position_;
        if (position_ >= input_.size()) fail("incomplete number");
        if (input_[position_] == '0') {
            ++position_;
        } else {
            if (input_[position_] < '1' || input_[position_] > '9') fail("invalid number");
            while (position_ < input_.size() && input_[position_] >= '0' && input_[position_] <= '9') ++position_;
        }
        bool floating = false;
        if (position_ < input_.size() && input_[position_] == '.') {
            floating = true;
            ++position_;
            if (position_ >= input_.size() || input_[position_] < '0' || input_[position_] > '9') fail("invalid fractional number");
            while (position_ < input_.size() && input_[position_] >= '0' && input_[position_] <= '9') ++position_;
        }
        if (position_ < input_.size() && (input_[position_] == 'e' || input_[position_] == 'E')) {
            floating = true;
            ++position_;
            if (position_ < input_.size() && (input_[position_] == '+' || input_[position_] == '-')) ++position_;
            if (position_ >= input_.size() || input_[position_] < '0' || input_[position_] > '9') fail("invalid exponent");
            while (position_ < input_.size() && input_[position_] >= '0' && input_[position_] <= '9') ++position_;
        }
        const std::string token(input_.substr(start, position_ - start));
        if (floating) {
            char* end = nullptr;
            const double value = std::strtod(token.c_str(), &end);
            if (!end || *end != '\0' || !std::isfinite(value)) fail("number is not finite");
            return JsonValue{value};
        }
        std::int64_t value = 0;
        const auto conversion = std::from_chars(token.data(), token.data() + token.size(), value);
        if (conversion.ec != std::errc{} || conversion.ptr != token.data() + token.size()) fail("integer is out of range");
        return JsonValue{value};
    }

    bool consume(char expected) {
        if (position_ < input_.size() && input_[position_] == expected) {
            ++position_;
            return true;
        }
        return false;
    }

    std::string_view input_;
    BaselineParseLimits limits_;
    std::size_t position_{0};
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
                           << static_cast<int>(character) << std::dec << std::setfill(' ');
                } else {
                    output << static_cast<char>(character);
                }
        }
    }
    return output.str();
}

const JsonValue::Object* asObject(const JsonValue& value) { return std::get_if<JsonValue::Object>(&value.value); }
const JsonValue::Array* asArray(const JsonValue& value) { return std::get_if<JsonValue::Array>(&value.value); }
const std::string* asString(const JsonValue& value) { return std::get_if<std::string>(&value.value); }
const std::int64_t* asInteger(const JsonValue& value) { return std::get_if<std::int64_t>(&value.value); }
const bool* asBoolean(const JsonValue& value) { return std::get_if<bool>(&value.value); }

const JsonValue* findMember(const JsonValue::Object& object, const std::string& key) {
    const auto found = object.find(key);
    return found == object.end() ? nullptr : &found->second;
}

bool requireOnlyKeys(const JsonValue::Object& object,
                     std::initializer_list<const char*> allowed,
                     const std::string& context, std::string& error) {
    std::set<std::string> names;
    for (const char* name : allowed) names.emplace(name);
    for (const auto& [key, value] : object) {
        (void)value;
        if (names.find(key) == names.end()) {
            error = "unknown field '" + key + "' in " + context;
            return false;
        }
    }
    return true;
}

bool requireObject(const JsonValue::Object& object, const std::string& key,
                   const JsonValue::Object*& value, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) { error = "missing required field '" + key + "'"; return false; }
    value = asObject(*member);
    if (!value) { error = "field '" + key + "' must be an object"; return false; }
    return true;
}

bool requireString(const JsonValue::Object& object, const std::string& key,
                   std::string& value, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) { error = "missing required field '" + key + "'"; return false; }
    const auto* string = asString(*member);
    if (!string) { error = "field '" + key + "' must be a string"; return false; }
    value = *string;
    return true;
}

bool requireInteger(const JsonValue::Object& object, const std::string& key,
                    std::int64_t& value, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) { error = "missing required field '" + key + "'"; return false; }
    const auto* integer = asInteger(*member);
    if (!integer) { error = "field '" + key + "' must be an integer"; return false; }
    value = *integer;
    return true;
}

bool requireBoolean(const JsonValue::Object& object, const std::string& key,
                    bool& value, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) { error = "missing required field '" + key + "'"; return false; }
    const auto* boolean = asBoolean(*member);
    if (!boolean) { error = "field '" + key + "' must be a boolean"; return false; }
    value = *boolean;
    return true;
}

bool parseStringSet(const JsonValue::Object& object, const std::string& key,
                    std::set<std::string>& destination, std::size_t maxEntries,
                    std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) { error = "missing required field '" + key + "'"; return false; }
    const auto* array = asArray(*member);
    if (!array) { error = "field '" + key + "' must be an array"; return false; }
    if (array->size() > maxEntries) { error = "field '" + key + "' exceeds configured entry limit"; return false; }
    for (const auto& item : *array) {
        const auto* string = asString(item);
        if (!string) { error = "field '" + key + "' must contain only strings"; return false; }
        if (!destination.insert(*string).second) { error = "field '" + key + "' contains a duplicate value"; return false; }
    }
    return true;
}

bool parseStringMap(const JsonValue::Object& object, const std::string& key,
                    std::map<std::string, std::string>& destination,
                    std::size_t maxEntries, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) { error = "missing required field '" + key + "'"; return false; }
    const auto* map = asObject(*member);
    if (!map) { error = "field '" + key + "' must be an object"; return false; }
    if (map->size() > maxEntries) { error = "field '" + key + "' exceeds configured entry limit"; return false; }
    for (const auto& [name, value] : *map) {
        const auto* string = asString(value);
        if (!string) { error = "field '" + key + "' values must be strings"; return false; }
        destination.emplace(name, *string);
    }
    return true;
}

void appendStringArray(std::ostringstream& output, const std::set<std::string>& values) {
    output << '[';
    bool first = true;
    for (const auto& value : values) {
        if (!first) output << ',';
        first = false;
        output << '"' << jsonEscape(value) << '"';
    }
    output << ']';
}

void appendStringMap(std::ostringstream& output, const std::map<std::string, std::string>& values) {
    output << '{';
    bool first = true;
    for (const auto& [key, value] : values) {
        if (!first) output << ',';
        first = false;
        output << '"' << jsonEscape(key) << "\":\"" << jsonEscape(value) << '"';
    }
    output << '}';
}

std::string hexDigest(const unsigned char* bytes, std::size_t size) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (std::size_t index = 0; index < size; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(bytes[index]);
    }
    return output.str();
}

std::string sha256Bytes(const unsigned char* bytes, std::size_t size) {
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digestLength = 0;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) return "";
    bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1;
    if (ok) ok = EVP_DigestUpdate(context, bytes, size) == 1;
    if (ok) ok = EVP_DigestFinal_ex(context, digest, &digestLength) == 1;
    EVP_MD_CTX_free(context);
    return ok ? hexDigest(digest, digestLength) : "";
}

std::string base64Encode(const unsigned char* bytes, std::size_t size) {
    if (size > static_cast<std::size_t>(std::numeric_limits<int>::max())) return "";
    std::string output(4U * ((size + 2U) / 3U), '\0');
    const int count = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()), bytes,
                                      static_cast<int>(size));
    if (count < 0) return "";
    output.resize(static_cast<std::size_t>(count));
    return output;
}

bool base64Decode(const std::string& input, std::vector<unsigned char>& output) {
    if (input.empty() || input.size() % 4U != 0U ||
        input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return false;
    output.assign((input.size() / 4U) * 3U, 0U);
    const int count = EVP_DecodeBlock(output.data(),
                                      reinterpret_cast<const unsigned char*>(input.data()),
                                      static_cast<int>(input.size()));
    if (count < 0) return false;
    std::size_t actual = static_cast<std::size_t>(count);
    if (!input.empty() && input.back() == '=') --actual;
    if (input.size() >= 2U && input[input.size() - 2U] == '=') --actual;
    output.resize(actual);
    return true;
}

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

PkeyPtr loadPrivateKey(const std::string& path, std::string& error) {
    BioPtr bio(BIO_new_file(path.c_str(), "rb"), BIO_free);
    if (!bio) { error = "could not open private key: " + path; return {nullptr, EVP_PKEY_free}; }
    EVP_PKEY* raw = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) { error = "could not parse private key: " + path; return {nullptr, EVP_PKEY_free}; }
    PkeyPtr key(raw, EVP_PKEY_free);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        error = "private key is not Ed25519";
        return {nullptr, EVP_PKEY_free};
    }
    return key;
}

PkeyPtr loadPublicKey(const std::string& path, std::string& error) {
    BioPtr bio(BIO_new_file(path.c_str(), "rb"), BIO_free);
    if (!bio) { error = "could not open public key: " + path; return {nullptr, EVP_PKEY_free}; }
    EVP_PKEY* raw = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) { error = "could not parse public key: " + path; return {nullptr, EVP_PKEY_free}; }
    PkeyPtr key(raw, EVP_PKEY_free);
    if (EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) {
        error = "public key is not Ed25519";
        return {nullptr, EVP_PKEY_free};
    }
    return key;
}

std::string publicKeyId(EVP_PKEY* key) {
    const int length = i2d_PUBKEY(key, nullptr);
    if (length <= 0) return "";
    std::vector<unsigned char> der(static_cast<std::size_t>(length));
    unsigned char* pointer = der.data();
    if (i2d_PUBKEY(key, &pointer) != length) return "";
    return sha256Bytes(der.data(), der.size());
}

bool bioToString(BIO* bio, std::string& output) {
    BUF_MEM* memory = nullptr;
    BIO_get_mem_ptr(bio, &memory);
    if (!memory || !memory->data || memory->length == 0) return false;
    output.assign(memory->data, memory->length);
    return true;
}

std::string parentDirectory(const std::string& path) {
    const auto slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return path.substr(0, slash);
}

bool writeAll(int descriptor, const std::string& data, std::string& error) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t count = ::write(descriptor, data.data() + offset, data.size() - offset);
        if (count < 0) {
            if (errno == EINTR) continue;
            error = std::strerror(errno);
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

bool fsyncDirectory(const std::string& path) {
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (descriptor < 0) return false;
    const bool ok = ::fsync(descriptor) == 0;
    ::close(descriptor);
    return ok;
}

} // namespace

std::string baselineStateName(BaselineState state) {
    switch (state) {
        case BaselineState::Ephemeral: return "ephemeral";
        case BaselineState::SignedValid: return "signed_valid";
        case BaselineState::SignedInvalid: return "signed_invalid";
        case BaselineState::HostMismatch: return "host_mismatch";
        case BaselineState::Unsigned: return "unsigned";
        case BaselineState::Absent: return "absent";
        case BaselineState::LoadError: return "load_error";
    }
    return "load_error";
}

std::string baselineStateDisplay(BaselineState state) {
    switch (state) {
        case BaselineState::Ephemeral: return "EPHEMERAL";
        case BaselineState::SignedValid: return "SIGNED/VALID";
        case BaselineState::SignedInvalid: return "SIGNED/INVALID";
        case BaselineState::HostMismatch: return "HOST MISMATCH";
        case BaselineState::Unsigned: return "UNSIGNED";
        case BaselineState::Absent: return "ABSENT";
        case BaselineState::LoadError: return "LOAD ERROR";
    }
    return "LOAD ERROR";
}

std::string canonicalBaselinePayload(const BaselineDocument& document) {
    const auto& metadata = document.metadata;
    const auto& inventory = document.inventory;
    std::ostringstream output;
    output << '{'
           << "\"format\":\"" << kBaselineFormat << '"'
           << ",\"schema_version\":" << metadata.schemaVersion
           << ",\"baseline_uuid\":\"" << jsonEscape(metadata.uuid) << '"'
           << ",\"created_at_unix_ms\":" << metadata.createdAtUnixMs
           << ",\"approved_at_unix_ms\":";
    if (metadata.approvedAtUnixMs) output << *metadata.approvedAtUnixMs;
    else output << "null";
    output << ",\"rescue_version\":\"" << jsonEscape(metadata.rescueVersion) << '"'
           << ",\"host\":{"
           << "\"binding\":\"" << jsonEscape(metadata.hostBinding) << '"'
           << ",\"hostname\":\"" << jsonEscape(metadata.hostname) << '"'
           << ",\"kernel\":\"" << jsonEscape(metadata.kernel) << '"'
           << ",\"os\":\"" << jsonEscape(metadata.osName) << '"'
           << ",\"portable\":" << (metadata.portable ? "true" : "false") << '}'
           << ",\"collection\":{"
           << "\"calibration_seconds\":" << metadata.calibrationSeconds
           << ",\"policy\":\"" << jsonEscape(metadata.policy) << '"'
           << ",\"provenance\":\"" << jsonEscape(metadata.provenance) << "\"}"
           << ",\"inventory\":{"
           << "\"critical_hashes\":";
    appendStringMap(output, inventory.criticalHashes);
    output << ",\"kernel_taint\":" << inventory.kernelTaint
           << ",\"listeners\":";
    appendStringArray(output, inventory.listeners);
    output << ",\"modules\":";
    appendStringArray(output, inventory.modules);
    output << ",\"mounts\":";
    appendStringArray(output, inventory.mounts);
    output << ",\"process_executables\":";
    appendStringArray(output, inventory.processExecutables);
    output << ",\"remotes\":";
    appendStringArray(output, inventory.remotes);
    output << ",\"sysctls\":";
    appendStringMap(output, inventory.sysctls);
    if (metadata.schemaVersion >= 2U) {
        output << ",\"persistence_entries\":";
        appendStringMap(output, inventory.persistenceEntries);
        output << ",\"package_integrity\":";
        appendStringMap(output, inventory.packageIntegrity);
    }
    output << "}}";
    return output.str();
}

std::string baselineDocumentToJson(const BaselineDocument& document, bool pretty) {
    const std::string payload = canonicalBaselinePayload(document);
    std::ostringstream output;
    if (!pretty) {
        output << "{\"payload\":" << payload << ",\"signature\":";
        if (document.signature) {
            output << "{\"algorithm\":\"" << jsonEscape(document.signature->algorithm)
                   << "\",\"key_id\":\"" << jsonEscape(document.signature->keyId)
                   << "\",\"value_base64\":\"" << jsonEscape(document.signature->valueBase64)
                   << "\"}";
        } else {
            output << "null";
        }
        output << '}';
        return output.str();
    }

    output << "{\n  \"payload\": " << payload << ",\n  \"signature\": ";
    if (document.signature) {
        output << "{\n    \"algorithm\": \"" << jsonEscape(document.signature->algorithm)
               << "\",\n    \"key_id\": \"" << jsonEscape(document.signature->keyId)
               << "\",\n    \"value_base64\": \"" << jsonEscape(document.signature->valueBase64)
               << "\"\n  }";
    } else {
        output << "null";
    }
    output << "\n}\n";
    return output.str();
}

BaselineParseResult baselineDocumentFromJson(const std::string& json,
                                             const BaselineParseLimits& limits) {
    BaselineParseResult result;
    try {
        const JsonValue root = JsonParser(json, limits).parse();
        const auto* envelope = asObject(root);
        if (!envelope) { result.error = "baseline JSON root must be an object"; return result; }
        if (!requireOnlyKeys(*envelope, {"payload", "signature"},
                             "baseline envelope", result.error)) return result;
        const JsonValue::Object* payload = nullptr;
        if (!requireObject(*envelope, "payload", payload, result.error)) return result;
        if (!requireOnlyKeys(*payload,
                             {"format", "schema_version", "baseline_uuid",
                              "created_at_unix_ms", "approved_at_unix_ms",
                              "rescue_version", "host", "collection", "inventory"},
                             "baseline payload", result.error)) return result;

        BaselineDocument document;
        std::string format;
        std::int64_t schemaVersion = 0;
        if (!requireString(*payload, "format", format, result.error) ||
            !requireInteger(*payload, "schema_version", schemaVersion, result.error) ||
            !requireString(*payload, "baseline_uuid", document.metadata.uuid, result.error) ||
            !requireInteger(*payload, "created_at_unix_ms", document.metadata.createdAtUnixMs, result.error) ||
            !requireString(*payload, "rescue_version", document.metadata.rescueVersion, result.error)) return result;
        if (format != kBaselineFormat) { result.error = "unsupported baseline format '" + format + "'"; return result; }
        if (schemaVersion < static_cast<std::int64_t>(kMinimumBaselineSchemaVersion) ||
            schemaVersion > static_cast<std::int64_t>(kBaselineSchemaVersion)) {
            result.error = "unsupported baseline schema version " + std::to_string(schemaVersion);
            return result;
        }
        document.metadata.schemaVersion = static_cast<std::uint32_t>(schemaVersion);
        if (document.metadata.uuid.empty() || document.metadata.uuid.size() > 128U) {
            result.error = "baseline_uuid is empty or too long";
            return result;
        }
        if (document.metadata.createdAtUnixMs < 0 || document.metadata.rescueVersion.empty()) {
            result.error = "baseline creation time and rescue_version must be valid";
            return result;
        }

        const JsonValue* approved = findMember(*payload, "approved_at_unix_ms");
        if (!approved) { result.error = "missing required field 'approved_at_unix_ms'"; return result; }
        if (!std::holds_alternative<std::nullptr_t>(approved->value)) {
            const auto* approvedValue = asInteger(*approved);
            if (!approvedValue) { result.error = "approved_at_unix_ms must be an integer or null"; return result; }
            if (*approvedValue < document.metadata.createdAtUnixMs) {
                result.error = "approved_at_unix_ms cannot precede creation time";
                return result;
            }
            document.metadata.approvedAtUnixMs = *approvedValue;
        }

        const JsonValue::Object* host = nullptr;
        if (!requireObject(*payload, "host", host, result.error)) return result;
        if (!requireOnlyKeys(*host, {"binding", "hostname", "kernel", "os", "portable"},
                             "host object", result.error)) return result;
        if (!requireString(*host, "binding", document.metadata.hostBinding, result.error) ||
            !requireString(*host, "hostname", document.metadata.hostname, result.error) ||
            !requireString(*host, "kernel", document.metadata.kernel, result.error) ||
            !requireString(*host, "os", document.metadata.osName, result.error) ||
            !requireBoolean(*host, "portable", document.metadata.portable, result.error)) return result;

        const JsonValue::Object* collection = nullptr;
        std::int64_t calibrationSeconds = 0;
        if (!requireObject(*payload, "collection", collection, result.error)) return result;
        if (!requireOnlyKeys(*collection, {"calibration_seconds", "policy", "provenance"},
                             "collection object", result.error)) return result;
        if (!requireInteger(*collection, "calibration_seconds", calibrationSeconds, result.error) ||
            !requireString(*collection, "policy", document.metadata.policy, result.error) ||
            !requireString(*collection, "provenance", document.metadata.provenance, result.error)) return result;
        if (calibrationSeconds < 0 || calibrationSeconds > 86400) {
            result.error = "calibration_seconds is out of range";
            return result;
        }
        document.metadata.calibrationSeconds = static_cast<int>(calibrationSeconds);

        const JsonValue::Object* inventory = nullptr;
        std::int64_t taint = 0;
        if (!requireObject(*payload, "inventory", inventory, result.error)) return result;
        if (schemaVersion >= 2) {
            if (!requireOnlyKeys(*inventory,
                                 {"critical_hashes", "kernel_taint", "listeners", "modules",
                                  "mounts", "process_executables", "remotes", "sysctls",
                                  "persistence_entries", "package_integrity"},
                                 "inventory object", result.error)) return result;
        } else if (!requireOnlyKeys(*inventory,
                                    {"critical_hashes", "kernel_taint", "listeners", "modules",
                                     "mounts", "process_executables", "remotes", "sysctls"},
                                    "inventory object", result.error)) return result;
        if (!parseStringMap(*inventory, "critical_hashes", document.inventory.criticalHashes,
                            limits.maxCollectionEntries, result.error) ||
            !requireInteger(*inventory, "kernel_taint", taint, result.error) ||
            !parseStringSet(*inventory, "listeners", document.inventory.listeners,
                            limits.maxCollectionEntries, result.error) ||
            !parseStringSet(*inventory, "modules", document.inventory.modules,
                            limits.maxCollectionEntries, result.error) ||
            !parseStringSet(*inventory, "mounts", document.inventory.mounts,
                            limits.maxCollectionEntries, result.error) ||
            !parseStringSet(*inventory, "process_executables", document.inventory.processExecutables,
                            limits.maxCollectionEntries, result.error) ||
            !parseStringSet(*inventory, "remotes", document.inventory.remotes,
                            limits.maxCollectionEntries, result.error) ||
            !parseStringMap(*inventory, "sysctls", document.inventory.sysctls,
                            limits.maxCollectionEntries, result.error)) return result;
        if (schemaVersion >= 2 &&
            (!parseStringMap(*inventory, "persistence_entries",
                             document.inventory.persistenceEntries,
                             limits.maxCollectionEntries, result.error) ||
             !parseStringMap(*inventory, "package_integrity",
                             document.inventory.packageIntegrity,
                             limits.maxCollectionEntries, result.error))) return result;
        if (taint < std::numeric_limits<int>::min() || taint > std::numeric_limits<int>::max()) {
            result.error = "kernel_taint is out of range";
            return result;
        }
        document.inventory.kernelTaint = static_cast<int>(taint);

        const JsonValue* signature = findMember(*envelope, "signature");
        if (!signature) { result.error = "missing required field 'signature'"; return result; }
        if (!std::holds_alternative<std::nullptr_t>(signature->value)) {
            const auto* signatureObject = asObject(*signature);
            if (!signatureObject) { result.error = "signature must be an object or null"; return result; }
            if (!requireOnlyKeys(*signatureObject,
                                 {"algorithm", "key_id", "value_base64"},
                                 "signature object", result.error)) return result;
            BaselineSignature parsedSignature;
            if (!requireString(*signatureObject, "algorithm", parsedSignature.algorithm, result.error) ||
                !requireString(*signatureObject, "key_id", parsedSignature.keyId, result.error) ||
                !requireString(*signatureObject, "value_base64", parsedSignature.valueBase64, result.error)) return result;
            document.signature = std::move(parsedSignature);
        }
        result.document = std::move(document);
        return result;
    } catch (const std::exception& exception) {
        result.error = exception.what();
        return result;
    }
}

BaselineParseResult loadBaselineFile(const std::string& path, const BaselineParseLimits& limits) {
    BaselineParseResult result;
    struct stat status{};
    if (::stat(path.c_str(), &status) != 0) {
        result.error = "could not stat baseline file '" + path + "': " + std::strerror(errno);
        return result;
    }
    if (!S_ISREG(status.st_mode)) {
        result.error = "baseline path is not a regular file: " + path;
        return result;
    }
    if (status.st_size < 0 || static_cast<unsigned long long>(status.st_size) > limits.maxInputBytes) {
        result.error = "baseline file exceeds configured byte limit";
        return result;
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) { result.error = "could not open baseline file: " + path; return result; }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    if (!input.good() && !input.eof()) { result.error = "could not read baseline file: " + path; return result; }
    return baselineDocumentFromJson(buffer.str(), limits);
}

std::string currentHostBinding() {
    std::string machineId = readFirstLine("/etc/machine-id");
    if (machineId.empty()) machineId = readFirstLine("/var/lib/dbus/machine-id");
    if (machineId.empty()) return "";
    const std::string material = std::string("rescue-host-binding-v1\0", 23) + machineId;
    return sha256Bytes(reinterpret_cast<const unsigned char*>(material.data()), material.size());
}

std::string generateBaselineUuid() {
    unsigned char bytes[16]{};
    if (RAND_bytes(bytes, static_cast<int>(sizeof(bytes))) != 1) return "";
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

std::int64_t unixTimeMilliseconds() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
}

std::string formatUnixMilliseconds(std::int64_t milliseconds) {
    const std::time_t seconds = static_cast<std::time_t>(milliseconds / 1000);
    return timeString(seconds, "%Y-%m-%d %H:%M:%S %Z");
}

bool atomicWriteFile(const std::string& path, const std::string& data, unsigned int mode,
                     bool overwrite, std::string& error) {
    if (path.empty()) { error = "output path is empty"; return false; }
    const std::string directory = parentDirectory(path);
    std::string temporary = directory + "/.rescue-write-XXXXXX";
    std::vector<char> name(temporary.begin(), temporary.end());
    name.push_back('\0');
    const int descriptor = ::mkstemp(name.data());
    if (descriptor < 0) { error = "could not create temporary file: " + std::string(std::strerror(errno)); return false; }
    temporary.assign(name.data());
    bool ok = ::fchmod(descriptor, static_cast<mode_t>(mode)) == 0;
    if (!ok) error = "could not set file permissions: " + std::string(std::strerror(errno));
    if (ok) ok = writeAll(descriptor, data, error);
    if (ok && ::fsync(descriptor) != 0) { error = "could not fsync temporary file: " + std::string(std::strerror(errno)); ok = false; }
    if (::close(descriptor) != 0 && ok) { error = "could not close temporary file: " + std::string(std::strerror(errno)); ok = false; }
    if (!ok) { ::unlink(temporary.c_str()); return false; }

    if (overwrite) {
        if (::rename(temporary.c_str(), path.c_str()) != 0) {
            error = "could not replace destination atomically: " + std::string(std::strerror(errno));
            ::unlink(temporary.c_str());
            return false;
        }
    } else {
        if (::link(temporary.c_str(), path.c_str()) != 0) {
            error = errno == EEXIST ? "destination already exists: " + path
                                    : "could not publish destination: " + std::string(std::strerror(errno));
            ::unlink(temporary.c_str());
            return false;
        }
        ::unlink(temporary.c_str());
    }
    (void)fsyncDirectory(directory);
    return true;
}

bool generateEd25519KeyPair(const std::string& privatePath, const std::string& publicPath,
                            bool overwrite, std::string& keyId, std::string& error) {
    if (privatePath.empty() || publicPath.empty() || privatePath == publicPath) {
        error = "private/public key destinations must be distinct non-empty paths";
        return false;
    }
    EVP_PKEY_CTX* rawContext = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!rawContext) { error = "OpenSSL could not create Ed25519 key context"; return false; }
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(rawContext, EVP_PKEY_CTX_free);
    if (EVP_PKEY_keygen_init(context.get()) != 1) { error = "OpenSSL Ed25519 key generation initialization failed"; return false; }
    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(context.get(), &rawKey) != 1 || !rawKey) { error = "OpenSSL Ed25519 key generation failed"; return false; }
    PkeyPtr key(rawKey, EVP_PKEY_free);
    keyId = publicKeyId(key.get());
    if (keyId.empty()) { error = "could not derive public-key identifier"; return false; }

    BioPtr privateBio(BIO_new(BIO_s_mem()), BIO_free);
    BioPtr publicBio(BIO_new(BIO_s_mem()), BIO_free);
    if (!privateBio || !publicBio ||
        PEM_write_bio_PrivateKey(privateBio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
        PEM_write_bio_PUBKEY(publicBio.get(), key.get()) != 1) {
        error = "could not encode Ed25519 key pair";
        return false;
    }
    std::string privatePem;
    std::string publicPem;
    if (!bioToString(privateBio.get(), privatePem) || !bioToString(publicBio.get(), publicPem)) {
        error = "could not extract encoded Ed25519 key pair";
        return false;
    }

    std::string suffix = generateUuidV4();
    if (suffix.empty()) suffix = std::to_string(unixTimeMilliseconds()) + "-" + std::to_string(::getpid());
    const std::string privateStage = privatePath + ".rescue-stage-" + suffix;
    const std::string publicStage = publicPath + ".rescue-stage-" + suffix;
    auto cleanupStages = [&]() {
        ::unlink(privateStage.c_str());
        ::unlink(publicStage.c_str());
    };
    if (!atomicWriteFile(privateStage, privatePem, 0600U, false, error)) {
        OPENSSL_cleanse(privatePem.data(), privatePem.size());
        return false;
    }
    OPENSSL_cleanse(privatePem.data(), privatePem.size());
    if (!atomicWriteFile(publicStage, publicPem, 0644U, false, error)) {
        cleanupStages();
        return false;
    }

    std::string validationError;
    PkeyPtr stagedPrivate = loadPrivateKey(privateStage, validationError);
    PkeyPtr stagedPublic = loadPublicKey(publicStage, validationError);
    if (!stagedPrivate || !stagedPublic || publicKeyId(stagedPrivate.get()) != keyId ||
        publicKeyId(stagedPublic.get()) != keyId) {
        cleanupStages();
        error = validationError.empty() ? "staged Ed25519 key pair validation failed" : validationError;
        return false;
    }

    if (!overwrite) {
        if (::link(privateStage.c_str(), privatePath.c_str()) != 0) {
            error = errno == EEXIST ? "destination already exists: " + privatePath
                                    : "could not publish private key: " + std::string(std::strerror(errno));
            cleanupStages();
            return false;
        }
        if (::link(publicStage.c_str(), publicPath.c_str()) != 0) {
            error = errno == EEXIST ? "destination already exists: " + publicPath
                                    : "could not publish public key: " + std::string(std::strerror(errno));
            ::unlink(privatePath.c_str());
            cleanupStages();
            return false;
        }
        cleanupStages();
        (void)fsyncDirectory(parentDirectory(privatePath));
        if (parentDirectory(publicPath) != parentDirectory(privatePath)) {
            (void)fsyncDirectory(parentDirectory(publicPath));
        }
        return true;
    }

    auto regularOrAbsent = [&](const std::string& path) {
        struct stat status{};
        if (::lstat(path.c_str(), &status) != 0) {
            if (errno == ENOENT) return true;
            error = "could not inspect key destination " + path + ": " + std::strerror(errno);
            return false;
        }
        if (!S_ISREG(status.st_mode)) {
            error = "key destination is not a regular file: " + path;
            return false;
        }
        return true;
    };
    if (!regularOrAbsent(privatePath) || !regularOrAbsent(publicPath)) {
        cleanupStages();
        return false;
    }

    const std::string privateBackup = privatePath + ".rescue-backup-" + suffix;
    const std::string publicBackup = publicPath + ".rescue-backup-" + suffix;
    bool privateBackedUp = false;
    bool publicBackedUp = false;
    bool privateCommitted = false;
    bool publicCommitted = false;
    auto backupIfPresent = [&](const std::string& path, const std::string& backup, bool& backedUp) {
        struct stat status{};
        if (::lstat(path.c_str(), &status) != 0) {
            if (errno == ENOENT) return true;
            error = "could not inspect key destination before replacement: " +
                std::string(std::strerror(errno));
            return false;
        }
        if (::rename(path.c_str(), backup.c_str()) != 0) {
            error = "could not stage existing key for replacement: " + std::string(std::strerror(errno));
            return false;
        }
        backedUp = true;
        return true;
    };
    auto restore = [&]() {
        if (publicCommitted) ::unlink(publicPath.c_str());
        if (privateCommitted) ::unlink(privatePath.c_str());
        if (publicBackedUp) (void)::rename(publicBackup.c_str(), publicPath.c_str());
        if (privateBackedUp) (void)::rename(privateBackup.c_str(), privatePath.c_str());
        cleanupStages();
        (void)fsyncDirectory(parentDirectory(privatePath));
        if (parentDirectory(publicPath) != parentDirectory(privatePath)) {
            (void)fsyncDirectory(parentDirectory(publicPath));
        }
    };

    if (!backupIfPresent(privatePath, privateBackup, privateBackedUp) ||
        !backupIfPresent(publicPath, publicBackup, publicBackedUp)) {
        restore();
        return false;
    }
    if (::rename(privateStage.c_str(), privatePath.c_str()) != 0) {
        error = "could not commit private key: " + std::string(std::strerror(errno));
        restore();
        return false;
    }
    privateCommitted = true;
    if (::rename(publicStage.c_str(), publicPath.c_str()) != 0) {
        error = "could not commit public key: " + std::string(std::strerror(errno));
        restore();
        return false;
    }
    publicCommitted = true;
    if (!fsyncDirectory(parentDirectory(privatePath)) ||
        (parentDirectory(publicPath) != parentDirectory(privatePath) &&
         !fsyncDirectory(parentDirectory(publicPath)))) {
        error = "could not fsync key-pair destination directory after commit";
        restore();
        return false;
    }
    if (privateBackedUp) ::unlink(privateBackup.c_str());
    if (publicBackedUp) ::unlink(publicBackup.c_str());
    return true;
}

bool signBaseline(BaselineDocument& document, const std::string& privateKeyPath,
                  std::string& error) {
    PkeyPtr key = loadPrivateKey(privateKeyPath, error);
    if (!key) return false;
    const std::string keyId = publicKeyId(key.get());
    if (keyId.empty()) { error = "could not derive signer key identifier"; return false; }
    const std::string payload = canonicalBaselinePayload(document);
    EVP_MD_CTX* rawContext = EVP_MD_CTX_new();
    if (!rawContext) { error = "OpenSSL could not allocate signing context"; return false; }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(rawContext, EVP_MD_CTX_free);
    if (EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        error = "OpenSSL Ed25519 signing initialization failed";
        return false;
    }
    std::size_t signatureLength = 0;
    if (EVP_DigestSign(context.get(), nullptr, &signatureLength,
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) != 1) {
        error = "OpenSSL could not size Ed25519 signature";
        return false;
    }
    std::vector<unsigned char> signature(signatureLength);
    if (EVP_DigestSign(context.get(), signature.data(), &signatureLength,
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) != 1) {
        error = "OpenSSL Ed25519 signing failed";
        return false;
    }
    signature.resize(signatureLength);
    const std::string encoded = base64Encode(signature.data(), signature.size());
    if (encoded.empty()) { error = "could not encode Ed25519 signature"; return false; }
    document.signature = BaselineSignature{kBaselineSignatureAlgorithm, keyId, encoded};
    return true;
}

bool verifyBaselineSignature(const BaselineDocument& document,
                             const std::string& publicKeyPath,
                             std::string& keyId, std::string& error) {
    if (!document.signature) { error = "baseline is unsigned"; return false; }
    if (document.signature->algorithm != kBaselineSignatureAlgorithm) {
        error = "unsupported signature algorithm '" + document.signature->algorithm + "'";
        return false;
    }
    PkeyPtr key = loadPublicKey(publicKeyPath, error);
    if (!key) return false;
    keyId = publicKeyId(key.get());
    if (keyId.empty()) { error = "could not derive verifier key identifier"; return false; }
    if (document.signature->keyId != keyId) {
        error = "baseline key identifier does not match supplied public key";
        return false;
    }
    std::vector<unsigned char> signature;
    if (!base64Decode(document.signature->valueBase64, signature)) {
        error = "baseline signature is not valid base64";
        return false;
    }
    const std::string payload = canonicalBaselinePayload(document);
    EVP_MD_CTX* rawContext = EVP_MD_CTX_new();
    if (!rawContext) { error = "OpenSSL could not allocate verification context"; return false; }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(rawContext, EVP_MD_CTX_free);
    if (EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        error = "OpenSSL Ed25519 verification initialization failed";
        return false;
    }
    const int verified = EVP_DigestVerify(context.get(), signature.data(), signature.size(),
                                          reinterpret_cast<const unsigned char*>(payload.data()),
                                          payload.size());
    if (verified != 1) {
        error = verified == 0 ? "baseline signature verification failed"
                              : "OpenSSL reported a signature verification error";
        return false;
    }
    return true;
}

BaselineStatus verifyBaselineForHost(const BaselineDocument& document,
                                     const std::string& publicKeyPath) {
    BaselineStatus status;
    status.metadata = document.metadata;
    status.signaturePresent = document.signature.has_value();
    if (document.signature) status.keyId = document.signature->keyId;
    if (!document.signature) {
        status.state = BaselineState::Unsigned;
        status.message = "Baseline candidate is unsigned";
        return status;
    }
    std::string verifiedKeyId;
    std::string error;
    if (!verifyBaselineSignature(document, publicKeyPath, verifiedKeyId, error)) {
        status.state = BaselineState::SignedInvalid;
        status.message = error;
        return status;
    }
    status.signatureValid = true;
    status.keyId = verifiedKeyId;
    if (!document.metadata.approvedAtUnixMs || document.metadata.policy != "operator-approved") {
        status.state = BaselineState::SignedInvalid;
        status.message = "Signature is valid, but the baseline is not marked operator-approved";
        return status;
    }
    if (document.metadata.portable) {
        status.hostMatches = true;
        status.state = BaselineState::SignedValid;
        status.message = "Valid portable signed baseline";
        return status;
    }
    const std::string current = currentHostBinding();
    status.hostMatches = !current.empty() && current == document.metadata.hostBinding;
    if (!status.hostMatches) {
        status.state = BaselineState::HostMismatch;
        status.message = current.empty() ? "Current host identity is unavailable"
                                         : "Baseline was created for a different host";
        return status;
    }
    status.state = BaselineState::SignedValid;
    status.message = "Signature and host binding are valid";
    return status;
}

} // namespace rescue
