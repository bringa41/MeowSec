// A small, self contained YARA rule engine.
//
// It implements a documented subset of the YARA language so that pattern
// matching keeps working on machines where the official YARA binaries are not
// installed. The supported subset is described in
// docs/TECHNICAL_DECISIONS.md (ADR-0005).
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace meowsec::miniyara {

struct StringModifier {
    bool nocase{false};
    bool wide{false};
    bool ascii{false};
    bool fullword{false};
    bool base64{false};
};

struct StringPattern {
    std::string identifier;         // "$a"
    std::string text;               // literal text (empty for hex patterns)
    std::vector<std::uint8_t> hex;  // hex pattern bytes
    std::vector<std::uint8_t> hexMask;  // 0xFF = exact byte, 0xF0 = high nibble only
    bool isHex{false};
    StringModifier modifiers;
};

struct RuleMeta {
    std::string author;
    std::string description;
    std::string reference;
    std::string severity;
};

struct Rule {
    std::string name;
    std::vector<std::string> tags;
    RuleMeta meta;
    std::vector<StringPattern> strings;
    std::string conditionExpression;
    bool supported{true};
    std::string unsupportedReason;
};

struct ParsedRules {
    std::vector<Rule> rules;
    std::vector<std::string> errors;
};

struct MatchResult {
    std::string ruleName;
    std::vector<std::string> matchedIdentifiers;
    std::vector<std::uint64_t> offsets;
    std::string tag;
    RuleMeta meta;
};

// Parses a rule file (or a rule collection). Unsupported syntax is reported
// instead of being silently ignored.
[[nodiscard]] ParsedRules parseRuleFile(const std::filesystem::path& file);
[[nodiscard]] ParsedRules parseRuleText(std::string_view text, std::string_view sourceName);

// Evaluates the rules against an in-memory buffer.
[[nodiscard]] std::vector<MatchResult> evaluate(const std::vector<Rule>& rules, const std::string& buffer,
                                                std::uint64_t fileSize, std::string& error);

} // namespace meowsec::miniyara
