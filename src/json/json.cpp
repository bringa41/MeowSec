#include "meowsec/json.hpp"

#include <algorithm>

namespace meowsec::json {

namespace {

// The maximum nesting depth of a document. The parser of nlohmann recurses,
// so the limit protects the stack of the tool.
constexpr int kMaxDepth = 200;

// The deepest nesting of the document, counted outside of the strings.
int nestingDepth(std::string_view text) {
    int depth = 0;
    int deepest = 0;
    bool inString = false;
    bool escaped = false;
    for (const char raw : text) {
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (raw == '\\') {
                escaped = true;
            } else if (raw == '"') {
                inString = false;
            }
            continue;
        }
        switch (raw) {
        case '"': inString = true; break;
        case '{':
        case '[':
            ++depth;
            deepest = std::max(deepest, depth);
            break;
        case '}':
        case ']':
            --depth;
            break;
        default: break;
        }
    }
    return deepest;
}

} // namespace

std::string ParseError::what() const {
    return "json parse error at offset " + std::to_string(offset) + ": " + message;
}

std::expected<Value, ParseError> parse(std::string_view text) {
    if (nestingDepth(text) > kMaxDepth) {
        return std::unexpected(ParseError{0, "maximum nesting depth exceeded"});
    }
    try {
        Value value = Value::parse(text.begin(), text.end());
        return value;
    } catch (const nlohmann::json::parse_error& error) {
        return std::unexpected(ParseError{error.byte, error.what()});
    } catch (const nlohmann::json::exception& error) {
        return std::unexpected(ParseError{0, error.what()});
    }
}

std::string asString(const Value& value, std::string_view fallback) {
    if (value.is_string()) {
        return value.get_ref<const std::string&>();
    }
    return std::string(fallback);
}

long long asInteger(const Value& value, long long fallback) {
    if (value.is_number_integer()) {
        return value.get<std::int64_t>();
    }
    if (value.is_number_unsigned()) {
        return static_cast<long long>(value.get<std::uint64_t>());
    }
    if (value.is_number_float()) {
        return static_cast<long long>(value.get<double>());
    }
    return fallback;
}

double asNumber(const Value& value, double fallback) {
    if (value.is_number()) {
        return value.get<double>();
    }
    return fallback;
}

bool asBoolean(const Value& value, bool fallback) {
    if (value.is_boolean()) {
        return value.get<bool>();
    }
    return fallback;
}

const Value* find(const Value& object, std::string_view key) {
    if (!object.is_object()) {
        return nullptr;
    }
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end()) {
        return nullptr;
    }
    return &(*iterator);
}

const Value& at(const Value& object, std::string_view key) {
    static const Value empty;
    const Value* found = find(object, key);
    return found != nullptr ? *found : empty;
}

std::string escape(std::string_view text) {
    const Value value = std::string(text);
    const std::string dumped = value.dump();
    // The dump of a string carries the surrounding quotes.
    if (dumped.size() >= 2) {
        return dumped.substr(1, dumped.size() - 2);
    }
    return {};
}

} // namespace meowsec::json
