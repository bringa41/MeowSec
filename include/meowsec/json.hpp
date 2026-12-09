// MeowSec - JSON value, parser and serializer.
//
// The implementation is nlohmann/json (MIT), pinned through the vcpkg
// manifest (see vcpkg.json). The value type is `nlohmann::ordered_json`: the
// insertion order of the object keys is preserved, so the reports stay byte
// stable and comparable.
//
// The namespace keeps the small set of helpers that MeowSec needs:
//
//   - parse() never throws, a malformed document is reported with the byte
//     offset of the error,
//   - the accessors (asString, asInteger, ...) return a fallback instead of
//     throwing, because the JSON can come from an external tool whose output
//     must never crash the tool.
//
// See docs/TECHNICAL_DECISIONS.md (ADR-0003, ADR-0012).
#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

namespace meowsec::json {

// The insertion order of the object keys is preserved.
using Value = nlohmann::ordered_json;

struct ParseError {
    std::size_t offset{};
    std::string message;
    [[nodiscard]] std::string what() const;
};

// Parses a document. Never throws.
[[nodiscard]] std::expected<Value, ParseError> parse(std::string_view text);

// Safe accessors. They never throw and return the fallback for a missing
// value or a value of a different type.
[[nodiscard]] std::string asString(const Value& value, std::string_view fallback = {});
[[nodiscard]] long long asInteger(const Value& value, long long fallback = 0);
[[nodiscard]] double asNumber(const Value& value, double fallback = 0.0);
[[nodiscard]] bool asBoolean(const Value& value, bool fallback = false);

// Object access that never throws: nullptr for a missing key, a null value
// for a missing key in at().
[[nodiscard]] const Value* find(const Value& object, std::string_view key);
[[nodiscard]] const Value& at(const Value& object, std::string_view key);

// Escapes a string like a JSON string, without the surrounding quotes.
[[nodiscard]] std::string escape(std::string_view text);

} // namespace meowsec::json
