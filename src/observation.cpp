#include "rescue/observation.hpp"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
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
    JsonParser(std::string_view input, ObservationParseLimits limits)
        : input_(input), limits_(limits) {
        if (input_.size() > limits_.maxInputBytes) {
            throw std::runtime_error("JSON input exceeds configured byte limit");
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
            if (output.size() > limits_.maxStringBytes) {
                fail("JSON string exceeds configured byte limit");
            }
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
            while (position_ < input_.size() && input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
        }

        bool floating = false;
        if (position_ < input_.size() && input_[position_] == '.') {
            floating = true;
            ++position_;
            if (position_ >= input_.size() || input_[position_] < '0' || input_[position_] > '9') {
                fail("invalid fractional number");
            }
            while (position_ < input_.size() && input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
        }
        if (position_ < input_.size() && (input_[position_] == 'e' || input_[position_] == 'E')) {
            floating = true;
            ++position_;
            if (position_ < input_.size() && (input_[position_] == '+' || input_[position_] == '-')) ++position_;
            if (position_ >= input_.size() || input_[position_] < '0' || input_[position_] > '9') {
                fail("invalid exponent");
            }
            while (position_ < input_.size() && input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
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
        if (conversion.ec != std::errc{} || conversion.ptr != token.data() + token.size()) {
            fail("integer is out of range");
        }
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
    ObservationParseLimits limits_;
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

const JsonValue::Object* asObject(const JsonValue& value) {
    return std::get_if<JsonValue::Object>(&value.value);
}

const std::string* asString(const JsonValue& value) {
    return std::get_if<std::string>(&value.value);
}

const std::int64_t* asInteger(const JsonValue& value) {
    return std::get_if<std::int64_t>(&value.value);
}

const JsonValue* findMember(const JsonValue::Object& object, const std::string& key) {
    const auto found = object.find(key);
    return found == object.end() ? nullptr : &found->second;
}

bool requireInteger(const JsonValue::Object& object, const std::string& key,
                    std::int64_t& value, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) {
        error = "missing required field '" + key + "'";
        return false;
    }
    const auto* integer = asInteger(*member);
    if (!integer) {
        error = "field '" + key + "' must be an integer";
        return false;
    }
    value = *integer;
    return true;
}

bool requireString(const JsonValue::Object& object, const std::string& key,
                   std::string& value, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member) {
        error = "missing required field '" + key + "'";
        return false;
    }
    const auto* string = asString(*member);
    if (!string) {
        error = "field '" + key + "' must be a string";
        return false;
    }
    value = *string;
    return true;
}

bool readOptionalInt(const JsonValue::Object& object, const std::string& key,
                     std::optional<int>& destination, std::string& error) {
    const JsonValue* member = findMember(object, key);
    if (!member || std::holds_alternative<std::nullptr_t>(member->value)) return true;
    const auto* integer = asInteger(*member);
    if (!integer || *integer < std::numeric_limits<int>::min() ||
        *integer > std::numeric_limits<int>::max()) {
        error = "field '" + key + "' must be a valid integer or null";
        return false;
    }
    destination = static_cast<int>(*integer);
    return true;
}

} // namespace

std::string observationToJson(const Observation& observation) {
    const auto wallMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
        observation.wallTime.time_since_epoch()).count();

    std::ostringstream output;
    output << '{'
           << "\"schema_version\":" << observation.schemaVersion
           << ",\"sequence\":" << observation.sequence
           << ",\"wall_time_unix_ms\":" << wallMilliseconds
           << ",\"monotonic_ns\":" << observation.monotonicNanoseconds
           << ",\"type\":\"" << observationTypeName(observation.type) << '"'
           << ",\"severity\":\"" << jsonEscape(severityName(observation.severity)) << '"'
           << ",\"source\":\"" << jsonEscape(observation.source) << '"'
           << ",\"message\":\"" << jsonEscape(observation.message) << '"';

    if (observation.pid) output << ",\"pid\":" << *observation.pid;
    if (observation.parentPid) output << ",\"parent_pid\":" << *observation.parentPid;
    if (observation.uid) output << ",\"uid\":" << *observation.uid;

    output << ",\"attributes\":{";
    bool first = true;
    for (const auto& [key, value] : observation.attributes) {
        if (!first) output << ',';
        first = false;
        output << '"' << jsonEscape(key) << "\":\"" << jsonEscape(value) << '"';
    }
    output << "}}";
    return output.str();
}

ObservationParseResult observationFromJson(std::string_view json,
                                           const ObservationParseLimits& limits) {
    ObservationParseResult result;
    try {
        const JsonValue root = JsonParser(json, limits).parse();
        const auto* object = asObject(root);
        if (!object) {
            result.error = "observation JSON root must be an object";
            return result;
        }

        std::int64_t schemaVersion = 0;
        std::int64_t sequence = 0;
        std::int64_t wallMilliseconds = 0;
        std::int64_t monotonicNanoseconds = 0;
        std::string typeName;
        std::string severityNameValue;
        Observation observation;

        if (!requireInteger(*object, "schema_version", schemaVersion, result.error) ||
            !requireInteger(*object, "sequence", sequence, result.error) ||
            !requireInteger(*object, "wall_time_unix_ms", wallMilliseconds, result.error) ||
            !requireInteger(*object, "monotonic_ns", monotonicNanoseconds, result.error) ||
            !requireString(*object, "type", typeName, result.error) ||
            !requireString(*object, "severity", severityNameValue, result.error) ||
            !requireString(*object, "source", observation.source, result.error) ||
            !requireString(*object, "message", observation.message, result.error)) {
            return result;
        }

        if (schemaVersion != static_cast<std::int64_t>(kObservationSchemaVersion)) {
            result.error = "unsupported observation schema version " + std::to_string(schemaVersion);
            return result;
        }
        if (sequence < 0 || monotonicNanoseconds < 0) {
            result.error = "sequence and monotonic_ns must be non-negative";
            return result;
        }

        const auto type = observationTypeFromName(typeName);
        if (!type) {
            result.error = "unknown observation type '" + typeName + "'";
            return result;
        }
        const auto severity = severityFromName(severityNameValue);
        if (!severity) {
            result.error = "unknown observation severity '" + severityNameValue + "'";
            return result;
        }

        observation.schemaVersion = static_cast<std::uint32_t>(schemaVersion);
        observation.sequence = static_cast<std::uint64_t>(sequence);
        observation.wallTime = WallClock::time_point(std::chrono::milliseconds(wallMilliseconds));
        observation.monotonicNanoseconds = static_cast<std::uint64_t>(monotonicNanoseconds);
        observation.type = *type;
        observation.severity = *severity;

        if (!readOptionalInt(*object, "pid", observation.pid, result.error) ||
            !readOptionalInt(*object, "parent_pid", observation.parentPid, result.error) ||
            !readOptionalInt(*object, "uid", observation.uid, result.error)) {
            return result;
        }

        if (const JsonValue* attributes = findMember(*object, "attributes")) {
            const auto* attributeObject = asObject(*attributes);
            if (!attributeObject) {
                result.error = "field 'attributes' must be an object";
                return result;
            }
            if (attributeObject->size() > limits.maxAttributes) {
                result.error = "observation attributes exceed configured count limit";
                return result;
            }
            for (const auto& [key, value] : *attributeObject) {
                const auto* string = asString(value);
                if (!string) {
                    result.error = "observation attribute values must be strings";
                    return result;
                }
                observation.attributes.emplace(key, *string);
            }
        }

        result.observation = std::move(observation);
        return result;
    } catch (const std::exception& exception) {
        result.error = exception.what();
        return result;
    }
}

std::time_t observationWallTime(const Observation& observation) {
    return WallClock::to_time_t(observation.wallTime);
}

} // namespace rescue
