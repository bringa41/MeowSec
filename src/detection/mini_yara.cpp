#include "meowsec/mini_yara.hpp"

#include "meowsec/text.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>

namespace meowsec::miniyara {

namespace {

// ---------------------------------------------------------------------------
// Lexing helpers
// ---------------------------------------------------------------------------

bool isIdentifierChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

std::string toLower(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

// Removes comments while keeping string literals intact.
std::string stripComments(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    bool inString = false;
    bool inChar = false;
    for (std::size_t i = 0; i < input.size();) {
        const char c = input[i];
        if (inString) {
            out += c;
            if (c == '\\' && i + 1 < input.size()) {
                out += input[i + 1];
                i += 2;
                continue;
            }
            if (c == '"') {
                inString = false;
            }
            ++i;
            continue;
        }
        if (inChar) {
            out += c;
            if (c == '\\' && i + 1 < input.size()) {
                out += input[i + 1];
                i += 2;
                continue;
            }
            if (c == '\'') {
                inChar = false;
            }
            ++i;
            continue;
        }
        if (c == '"') {
            inString = true;
            out += c;
            ++i;
            continue;
        }
        if (c == '\'') {
            inChar = true;
            out += c;
            ++i;
            continue;
        }
        if (c == '/' && i + 1 < input.size() && input[i + 1] == '/') {
            while (i < input.size() && input[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (c == '/' && i + 1 < input.size() && input[i + 1] == '*') {
            i += 2;
            while (i + 1 < input.size() && !(input[i] == '*' && input[i + 1] == '/')) {
                ++i;
            }
            i = std::min(i + 2, input.size());
            continue;
        }
        out += c;
        ++i;
    }
    return out;
}

std::string readFile(const std::filesystem::path& path, bool& ok) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        ok = false;
        return {};
    }
    std::ostringstream buffer;
    buffer << stream.rdbuf();
    ok = true;
    return buffer.str();
}

// ---------------------------------------------------------------------------
// String pattern matching
// ---------------------------------------------------------------------------

bool isWordChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

std::optional<std::size_t> findAscii(const std::string& haystack, const std::string& needle, bool nocase) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return std::nullopt;
    }
    if (!nocase) {
        const auto position = haystack.find(needle);
        if (position == std::string::npos) {
            return std::nullopt;
        }
        return position;
    }
    const std::string loweredHaystack = toLower(haystack);
    const std::string loweredNeedle = toLower(needle);
    const auto position = loweredHaystack.find(loweredNeedle);
    if (position == std::string::npos) {
        return std::nullopt;
    }
    return position;
}

std::optional<std::size_t> findWide(const std::string& haystack, const std::string& needle, bool nocase) {
    if (needle.empty() || haystack.size() < needle.size() * 2) {
        return std::nullopt;
    }
    const std::size_t length = needle.size();
    for (std::size_t offset = 0; offset + length * 2 <= haystack.size(); ++offset) {
        bool matched = true;
        for (std::size_t i = 0; i < length; ++i) {
            const char low = haystack[offset + i * 2];
            const char high = haystack[offset + i * 2 + 1];
            if (high != '\0') {
                matched = false;
                break;
            }
            char expected = needle[i];
            if (nocase) {
                expected = static_cast<char>(std::tolower(static_cast<unsigned char>(expected)));
                if (std::tolower(static_cast<unsigned char>(low)) !=
                    static_cast<unsigned char>(expected)) {
                    matched = false;
                    break;
                }
            } else if (low != expected) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return offset;
        }
    }
    return std::nullopt;
}

bool isWordBoundary(const std::string& haystack, std::size_t position, std::size_t length, bool wide) {
    const std::size_t step = wide ? 2 : 1;
    const std::size_t before = position >= step ? position - step : position;
    const bool leadingOk = position == 0 || !isWordChar(haystack[before]);
    const std::size_t after = position + length * step;
    const bool trailingOk = after >= haystack.size() || !isWordChar(haystack[after]);
    return leadingOk && trailingOk;
}

// ---------------------------------------------------------------------------
// Condition expression tree
// ---------------------------------------------------------------------------

enum class ExprKind { And, Or, Not, Truth, StringRef, StringAt, CountOf, FileSizeCmp, UintCmp };

struct Expr {
    ExprKind kind{ExprKind::Truth};
    bool truth{true};
    std::string identifier;          // $a
    std::string op;                  // ==, <, ...
    std::uint64_t left{};            // left operand of a comparison
    std::uint64_t right{};           // right operand of a comparison
    std::string uintFn{"uint8"};     // uint8 / uint16 / uint32
    std::uint64_t uintOffset{0};
    std::vector<std::unique_ptr<Expr>> children;
};

class ConditionParser {
public:
    explicit ConditionParser(const std::string& text) : text_(text) {}

    std::optional<std::unique_ptr<Expr>> parse(std::string& error) {
        auto expression = parseOr(error);
        if (!expression) {
            return std::nullopt;
        }
        skipSpaces();
        if (position_ != text_.size()) {
            error = "unexpected token at offset " + std::to_string(position_) + " in condition";
            return std::nullopt;
        }
        return expression;
    }

private:
    void skipSpaces() {
        while (position_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[position_])) != 0) {
            ++position_;
        }
    }

    bool consumeWord(const std::string& word) {
        skipSpaces();
        if (text_.compare(position_, word.size(), word) != 0) {
            return false;
        }
        const std::size_t after = position_ + word.size();
        if (after < text_.size() && isIdentifierChar(text_[after])) {
            return false;
        }
        position_ = after;
        return true;
    }

    bool consumeChar(char c) {
        skipSpaces();
        if (position_ < text_.size() && text_[position_] == c) {
            ++position_;
            return true;
        }
        return false;
    }

    std::optional<std::uint64_t> parseNumber(std::string& error) {
        skipSpaces();
        std::size_t start = position_;
        bool hex = false;
        if (position_ + 1 < text_.size() && text_[position_] == '0' &&
            (text_[position_ + 1] == 'x' || text_[position_ + 1] == 'X')) {
            hex = true;
            position_ += 2;
            start = position_;
        }
        while (position_ < text_.size() &&
               (std::isdigit(static_cast<unsigned char>(text_[position_])) != 0 ||
                (hex && std::isxdigit(static_cast<unsigned char>(text_[position_])) != 0) ||
                text_[position_] == 'x' || text_[position_] == 'X')) {
            ++position_;
        }
        if (start == position_) {
            error = "expected a number";
            return std::nullopt;
        }
        const std::string token = text_.substr(start, position_ - start);
        try {
            return std::stoull(token, nullptr, hex ? 16 : 10);
        } catch (const std::exception&) {
            error = "invalid number '" + token + "'";
            return std::nullopt;
        }
    }

    std::optional<std::unique_ptr<Expr>> parseOr(std::string& error) {
        auto left = parseAnd(error);
        if (!left) {
            return std::nullopt;
        }
        while (consumeWord("or")) {
            auto right = parseAnd(error);
            if (!right) {
                return std::nullopt;
            }
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::Or;
            node->children.push_back(std::move(*left));
            node->children.push_back(std::move(*right));
            left = std::move(node);
        }
        return left;
    }

    std::optional<std::unique_ptr<Expr>> parseAnd(std::string& error) {
        auto left = parseUnary(error);
        if (!left) {
            return std::nullopt;
        }
        while (consumeWord("and")) {
            auto right = parseUnary(error);
            if (!right) {
                return std::nullopt;
            }
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::And;
            node->children.push_back(std::move(*left));
            node->children.push_back(std::move(*right));
            left = std::move(node);
        }
        return left;
    }

    std::optional<std::unique_ptr<Expr>> parseUnary(std::string& error) {
        if (consumeWord("not")) {
            auto operand = parseUnary(error);
            if (!operand) {
                return std::nullopt;
            }
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::Not;
            node->children.push_back(std::move(*operand));
            return node;
        }
        return parsePrimary(error);
    }

    std::optional<std::unique_ptr<Expr>> parsePrimary(std::string& error) {
        skipSpaces();
        if (position_ >= text_.size()) {
            error = "unexpected end of condition";
            return std::nullopt;
        }

        if (consumeChar('(')) {
            auto inner = parseOr(error);
            if (!inner) {
                return std::nullopt;
            }
            if (!consumeChar(')')) {
                error = "expected ')'";
                return std::nullopt;
            }
            return inner;
        }

        if (consumeWord("true")) {
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::Truth;
            node->truth = true;
            return node;
        }
        if (consumeWord("false")) {
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::Truth;
            node->truth = false;
            return node;
        }

        if (consumeWord("any") || consumeWord("all")) {
            const bool all = text_.compare(position_ - 3, 3, "all") == 0;
            if (!consumeWord("of")) {
                error = "expected 'of' after 'any'/'all'";
                return std::nullopt;
            }
            if (!consumeWord("them")) {
                error = "expected 'them'";
                return std::nullopt;
            }
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::CountOf;
            node->truth = all; // 'all' == true means "all must match"
            node->left = all ? 0 : 1;
            return node;
        }

        if (text_[position_] >= '0' && text_[position_] <= '9') {
            const auto count = parseNumber(error);
            if (!count) {
                return std::nullopt;
            }
            if (!consumeWord("of") || !consumeWord("them")) {
                error = "expected '<n> of them'";
                return std::nullopt;
            }
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::CountOf;
            node->truth = false;
            node->left = *count;
            return node;
        }

        if (text_[position_] == '$') {
            ++position_;
            const std::size_t start = position_;
            while (position_ < text_.size() && isIdentifierChar(text_[position_])) {
                ++position_;
            }
            if (start == position_) {
                error = "expected string identifier after '$'";
                return std::nullopt;
            }
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::StringRef;
            node->identifier = "$" + text_.substr(start, position_ - start);
            if (consumeWord("at")) {
                const auto offset = parseNumber(error);
                if (!offset) {
                    return std::nullopt;
                }
                node->kind = ExprKind::StringAt;
                node->left = *offset;
            }
            return node;
        }

        if (consumeWord("filesize")) {
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::FileSizeCmp;
            if (!parseComparisonOperator(node->op, error)) {
                return std::nullopt;
            }
            const auto value = parseNumber(error);
            if (!value) {
                return std::nullopt;
            }
            node->right = *value;
            return node;
        }

        {
            std::string functionName;
            if (consumeWord("uint8")) {
                functionName = "uint8";
            } else if (consumeWord("uint16")) {
                functionName = "uint16";
            } else if (consumeWord("uint32")) {
                functionName = "uint32";
            }
            if (!functionName.empty()) {
            auto node = std::make_unique<Expr>();
            node->kind = ExprKind::UintCmp;
            node->uintFn = functionName;
            if (!consumeChar('(')) {
                error = "expected '(' after uint function";
                return std::nullopt;
            }
            const auto offset = parseNumber(error);
            if (!offset) {
                return std::nullopt;
            }
            if (!consumeChar(')')) {
                error = "expected ')' after uint offset";
                return std::nullopt;
            }
            if (!parseComparisonOperator(node->op, error)) {
                return std::nullopt;
            }
            const auto value = parseNumber(error);
            if (!value) {
                return std::nullopt;
            }
            node->uintOffset = *offset;
            node->right = *value;
            return node;
            }
        }

        error = "unsupported expression near '" + text_.substr(position_, 20) + "'";
        return std::nullopt;
    }

    bool parseComparisonOperator(std::string& op, std::string& error) {
        skipSpaces();
        static const char* kOperators[] = {"==", "!=", "<=", ">=", "<", ">"};
        for (const char* candidate : kOperators) {
            const std::size_t length = std::strlen(candidate);
            if (text_.compare(position_, length, candidate) == 0) {
                position_ += length;
                op = candidate;
                return true;
            }
        }
        error = "expected a comparison operator";
        return false;
    }

    const std::string& text_;
    std::size_t position_{0};
};

// ---------------------------------------------------------------------------
// Rule parsing
// ---------------------------------------------------------------------------

std::optional<std::string> parseQuotedString(const std::string& text, std::size_t& position) {
    if (position >= text.size() || text[position] != '"') {
        return std::nullopt;
    }
    ++position;
    std::string value;
    while (position < text.size()) {
        const char c = text[position++];
        if (c == '\\' && position < text.size()) {
            const char escaped = text[position++];
            switch (escaped) {
            case 'n': value += '\n'; break;
            case 'r': value += '\r'; break;
            case 't': value += '\t'; break;
            case '\\': value += '\\'; break;
            case '"': value += '"'; break;
            default: value += escaped; break;
            }
            continue;
        }
        if (c == '"') {
            return value;
        }
        value += c;
    }
    return std::nullopt;
}

bool parseMetaValue(const std::string& text, std::size_t& position, std::string& value) {
    const auto parsed = parseQuotedString(text, position);
    if (parsed) {
        value = *parsed;
        return true;
    }
    // Non quoted meta values (numbers, true/false).
    const std::size_t start = position;
    while (position < text.size() && text[position] != '\n' && text[position] != '}') {
        ++position;
    }
    value = std::string(text.substr(start, position - start));
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.pop_back();
    }
    return !value.empty();
}

bool parseHexPattern(const std::string& text, std::size_t& position, StringPattern& pattern) {
    if (position >= text.size() || text[position] != '{') {
        return false;
    }
    ++position;
    const std::size_t end = text.find('}', position);
    if (end == std::string::npos) {
        return false;
    }
    const std::string body = text.substr(position, end - position);
    position = end + 1;

    std::istringstream stream(body);
    std::string token;
    while (stream >> token) {
        if (token == "??") {
            pattern.hex.push_back(0x00);
            pattern.hexMask.push_back(0x00);
            continue;
        }
        if (token.size() == 2 && token != "??") {
            if (token[1] == '?') {
                try {
                    pattern.hex.push_back(static_cast<std::uint8_t>(std::stoul(std::string(1, token[0]), nullptr, 16) << 4));
                    pattern.hexMask.push_back(0xF0);
                    continue;
                } catch (const std::exception&) {
                    return false;
                }
            }
            if (token[0] == '?') {
                try {
                    pattern.hex.push_back(static_cast<std::uint8_t>(std::stoul(std::string(1, token[1]), nullptr, 16)));
                    pattern.hexMask.push_back(0x0F);
                    continue;
                } catch (const std::exception&) {
                    return false;
                }
            }
            try {
                pattern.hex.push_back(static_cast<std::uint8_t>(std::stoul(token, nullptr, 16)));
                pattern.hexMask.push_back(0xFF);
                continue;
            } catch (const std::exception&) {
                return false;
            }
        }
        if (token.size() == 1 && token[0] == '?') {
            pattern.hex.push_back(0x00);
            pattern.hexMask.push_back(0x00);
            continue;
        }
        return false;
    }
    pattern.isHex = true;
    return true;
}

void applyModifiers(const std::string& modifiers, StringPattern& pattern) {
    std::istringstream stream(modifiers);
    std::string modifier;
    while (stream >> modifier) {
        const std::string lowered = toLower(modifier);
        if (lowered == "nocase") pattern.modifiers.nocase = true;
        else if (lowered == "wide") pattern.modifiers.wide = true;
        else if (lowered == "ascii") pattern.modifiers.ascii = true;
        else if (lowered == "fullword") pattern.modifiers.fullword = true;
        else if (lowered == "base64") pattern.modifiers.base64 = true;
    }
}

} // namespace

ParsedRules parseRuleText(std::string_view text, std::string_view sourceName) {
    ParsedRules parsed;
    const std::string cleaned = stripComments(std::string(text));

    std::size_t position = 0;
    while (true) {
        const std::size_t rulePosition = cleaned.find("rule", position);
        if (rulePosition == std::string::npos) {
            break;
        }
        // Ensure the keyword is not part of another identifier.
        if (rulePosition > 0 && isIdentifierChar(cleaned[rulePosition - 1])) {
            position = rulePosition + 4;
            continue;
        }
        const std::size_t afterKeyword = rulePosition + 4;
        if (afterKeyword < cleaned.size() && isIdentifierChar(cleaned[afterKeyword])) {
            position = afterKeyword;
            continue;
        }

        std::size_t cursor = afterKeyword;
        while (cursor < cleaned.size() && std::isspace(static_cast<unsigned char>(cleaned[cursor])) != 0) {
            ++cursor;
        }
        const std::size_t nameStart = cursor;
        while (cursor < cleaned.size() && isIdentifierChar(cleaned[cursor])) {
            ++cursor;
        }
        if (nameStart == cursor) {
            position = afterKeyword;
            continue;
        }

        Rule rule;
        rule.name = cleaned.substr(nameStart, cursor - nameStart);

        // Optional tags.
        while (cursor < cleaned.size() && std::isspace(static_cast<unsigned char>(cleaned[cursor])) != 0) {
            ++cursor;
        }
        if (cursor < cleaned.size() && cleaned[cursor] == ':') {
            ++cursor;
            const std::size_t tagStart = cursor;
            while (cursor < cleaned.size() && cleaned[cursor] != '{') {
                ++cursor;
            }
            std::istringstream tagStream(cleaned.substr(tagStart, cursor - tagStart));
            std::string tag;
            while (tagStream >> tag) {
                rule.tags.push_back(tag);
            }
        }

        const std::size_t bodyStart = cleaned.find('{', cursor);
        if (bodyStart == std::string::npos) {
            parsed.errors.push_back(std::string(sourceName) + ": rule '" + rule.name +
                                    "' has no body block '{ ... }'");
            break;
        }

        // Find the matching closing brace.
        int depth = 0;
        std::size_t bodyEnd = std::string::npos;
        for (std::size_t i = bodyStart; i < cleaned.size(); ++i) {
            if (cleaned[i] == '{') {
                ++depth;
            } else if (cleaned[i] == '}') {
                --depth;
                if (depth == 0) {
                    bodyEnd = i;
                    break;
                }
            }
        }
        if (bodyEnd == std::string::npos) {
            parsed.errors.push_back(std::string(sourceName) + ": rule '" + rule.name + "' has unbalanced braces");
            break;
        }

        const std::string body = cleaned.substr(bodyStart + 1, bodyEnd - bodyStart - 1);
        position = bodyEnd + 1;

        // Split the body into sections.
        const std::size_t metaPos = body.find("meta:");
        const std::size_t stringsPos = body.find("strings:");
        const std::size_t conditionPos = body.find("condition:");

        if (conditionPos == std::string::npos) {
            rule.supported = false;
            rule.unsupportedReason = "rule has no condition section";
            parsed.errors.push_back(std::string(sourceName) + ": rule '" + rule.name +
                                    "' has no condition section and was skipped");
            parsed.rules.push_back(std::move(rule));
            continue;
        }

        if (metaPos != std::string::npos && metaPos < conditionPos) {
            const std::size_t metaEnd = (stringsPos != std::string::npos && stringsPos < conditionPos) ? stringsPos
                                                                                                      : conditionPos;
            std::size_t cursorMeta = metaPos + 5;
            while (cursorMeta < metaEnd) {
                while (cursorMeta < metaEnd && (std::isspace(static_cast<unsigned char>(body[cursorMeta])) != 0)) {
                    ++cursorMeta;
                }
                const std::size_t keyStart = cursorMeta;
                while (cursorMeta < metaEnd && isIdentifierChar(body[cursorMeta])) {
                    ++cursorMeta;
                }
                if (keyStart == cursorMeta) {
                    ++cursorMeta;
                    continue;
                }
                const std::string key = toLower(body.substr(keyStart, cursorMeta - keyStart));
                while (cursorMeta < metaEnd && (std::isspace(static_cast<unsigned char>(body[cursorMeta])) != 0)) {
                    ++cursorMeta;
                }
                if (cursorMeta < metaEnd && body[cursorMeta] == '=') {
                    ++cursorMeta;
                    std::string value;
                    parseMetaValue(body, cursorMeta, value);
                    if (key == "author") rule.meta.author = value;
                    else if (key == "description") rule.meta.description = value;
                    else if (key == "reference") rule.meta.reference = value;
                    else if (key == "severity") rule.meta.severity = value;
                }
            }
        }

        if (stringsPos != std::string::npos && stringsPos < conditionPos) {
            const std::size_t stringsEnd = conditionPos;
            std::size_t cursorStrings = stringsPos + 8;
            while (cursorStrings < stringsEnd) {
                while (cursorStrings < stringsEnd && std::isspace(static_cast<unsigned char>(body[cursorStrings])) != 0) {
                    ++cursorStrings;
                }
                if (cursorStrings >= stringsEnd) {
                    break;
                }
                if (body[cursorStrings] != '$') {
                    ++cursorStrings;
                    continue;
                }
                StringPattern pattern;
                ++cursorStrings;
                const std::size_t idStart = cursorStrings;
                while (cursorStrings < stringsEnd && isIdentifierChar(body[cursorStrings])) {
                    ++cursorStrings;
                }
                pattern.identifier = "$" + body.substr(idStart, cursorStrings - idStart);
                while (cursorStrings < stringsEnd && std::isspace(static_cast<unsigned char>(body[cursorStrings])) != 0) {
                    ++cursorStrings;
                }
                if (cursorStrings >= stringsEnd || body[cursorStrings] != '=') {
                    rule.supported = false;
                    rule.unsupportedReason = "malformed string definition for " + pattern.identifier;
                    continue;
                }
                ++cursorStrings;
                while (cursorStrings < stringsEnd && std::isspace(static_cast<unsigned char>(body[cursorStrings])) != 0) {
                    ++cursorStrings;
                }
                if (cursorStrings < stringsEnd && body[cursorStrings] == '"') {
                    const auto value = parseQuotedString(body, cursorStrings);
                    if (!value) {
                        rule.supported = false;
                        rule.unsupportedReason = "unterminated string for " + pattern.identifier;
                        continue;
                    }
                    pattern.text = *value;
                } else if (cursorStrings < stringsEnd && body[cursorStrings] == '{') {
                    if (!parseHexPattern(body, cursorStrings, pattern)) {
                        rule.supported = false;
                        rule.unsupportedReason = "invalid hex pattern for " + pattern.identifier;
                        continue;
                    }
                } else if (cursorStrings < stringsEnd && body[cursorStrings] == '/') {
                    rule.supported = false;
                    rule.unsupportedReason = "regular expressions are not supported by the built-in engine "
                                            "(" + pattern.identifier + ")";
                    const std::size_t regexEnd = body.find('/', cursorStrings + 1);
                    cursorStrings = regexEnd == std::string::npos ? stringsEnd : regexEnd + 1;
                    continue;
                } else {
                    rule.supported = false;
                    rule.unsupportedReason = "unsupported string type for " + pattern.identifier;
                    continue;
                }

                const std::size_t modifierStart = cursorStrings;
                while (cursorStrings < stringsEnd) {
                    const char c = body[cursorStrings];
                    if (c == '\n' || c == '$' || c == '}') {
                        break;
                    }
                    ++cursorStrings;
                }
                applyModifiers(body.substr(modifierStart, cursorStrings - modifierStart), pattern);
                pattern.modifiers.ascii = pattern.modifiers.ascii || !pattern.modifiers.wide;
                rule.strings.push_back(std::move(pattern));
            }
        }

        const std::size_t conditionStart = conditionPos + 10;
        rule.conditionExpression = body.substr(conditionStart);
        while (!rule.conditionExpression.empty() &&
               std::isspace(static_cast<unsigned char>(rule.conditionExpression.back())) != 0) {
            rule.conditionExpression.pop_back();
        }

        if (rule.strings.empty() && stringsPos != std::string::npos && stringsPos < conditionPos) {
            rule.supported = false;
            // A more precise reason (for example "regular expressions are not
            // supported") is kept if there is one.
            if (rule.unsupportedReason.empty()) {
                rule.unsupportedReason = "rule defines no supported strings";
            }
        }

        std::string conditionError;
        ConditionParser parser(rule.conditionExpression);
        if (!parser.parse(conditionError)) {
            rule.supported = false;
            rule.unsupportedReason = "condition is not supported by the built-in engine: " + conditionError;
        }
        if (!rule.supported) {
            parsed.errors.push_back(std::string(sourceName) + ": rule '" + rule.name + "' was skipped: " +
                                    rule.unsupportedReason);
        }
        parsed.rules.push_back(std::move(rule));
    }

    return parsed;
}

ParsedRules parseRuleFile(const std::filesystem::path& file) {
    ParsedRules parsed;
    bool ok = false;
    const std::string content = readFile(file, ok);
    if (!ok) {
        parsed.errors.push_back("cannot read rule file: " + text::pathToUtf8(file));
        return parsed;
    }
    return parseRuleText(content, text::pathToUtf8(file.filename()));
}

namespace {

struct StringMatchSet {
    std::vector<std::uint64_t> offsets;
};

bool evaluateExpression(const Expr& expression, const std::map<std::string, StringMatchSet>& stringMatches,
                        std::uint64_t fileSize, const std::string& buffer) {
    switch (expression.kind) {
    case ExprKind::Truth:
        return expression.truth;
    case ExprKind::Not:
        return !evaluateExpression(*expression.children.at(0), stringMatches, fileSize, buffer);
    case ExprKind::And:
        return evaluateExpression(*expression.children.at(0), stringMatches, fileSize, buffer) &&
               evaluateExpression(*expression.children.at(1), stringMatches, fileSize, buffer);
    case ExprKind::Or:
        return evaluateExpression(*expression.children.at(0), stringMatches, fileSize, buffer) ||
               evaluateExpression(*expression.children.at(1), stringMatches, fileSize, buffer);
    case ExprKind::StringRef: {
        const auto found = stringMatches.find(expression.identifier);
        return found != stringMatches.end() && !found->second.offsets.empty();
    }
    case ExprKind::StringAt: {
        const auto found = stringMatches.find(expression.identifier);
        if (found == stringMatches.end()) {
            return false;
        }
        for (const auto offset : found->second.offsets) {
            if (offset == expression.left) {
                return true;
            }
        }
        return false;
    }
    case ExprKind::CountOf: {
        std::size_t matched = 0;
        for (const auto& entry : stringMatches) {
            if (!entry.second.offsets.empty()) {
                ++matched;
            }
        }
        if (expression.truth) {
            return matched == stringMatches.size();
        }
        return matched >= expression.left;
    }
    case ExprKind::FileSizeCmp: {
        const auto& op = expression.op;
        if (op == "<") return fileSize < expression.right;
        if (op == ">") return fileSize > expression.right;
        if (op == "<=") return fileSize <= expression.right;
        if (op == ">=") return fileSize >= expression.right;
        if (op == "==") return fileSize == expression.right;
        if (op == "!=") return fileSize != expression.right;
        return false;
    }
    case ExprKind::UintCmp: {
        std::uint64_t value = 0;
        if (expression.uintFn == "uint8") {
            if (expression.uintOffset >= buffer.size()) return false;
            value = static_cast<unsigned char>(buffer[expression.uintOffset]);
        } else if (expression.uintFn == "uint16") {
            if (expression.uintOffset + 2 > buffer.size()) return false;
            value = (static_cast<unsigned char>(buffer[expression.uintOffset])) |
                    (static_cast<unsigned char>(buffer[expression.uintOffset + 1]) << 8);
        } else {
            if (expression.uintOffset + 4 > buffer.size()) return false;
            value = (static_cast<std::uint64_t>(static_cast<unsigned char>(buffer[expression.uintOffset]))) |
                    (static_cast<std::uint64_t>(static_cast<unsigned char>(buffer[expression.uintOffset + 1])) << 8) |
                    (static_cast<std::uint64_t>(static_cast<unsigned char>(buffer[expression.uintOffset + 2])) << 16) |
                    (static_cast<std::uint64_t>(static_cast<unsigned char>(buffer[expression.uintOffset + 3])) << 24);
        }
        const auto& op = expression.op;
        if (op == "<") return value < expression.right;
        if (op == ">") return value > expression.right;
        if (op == "<=") return value <= expression.right;
        if (op == ">=") return value >= expression.right;
        if (op == "==") return value == expression.right;
        if (op == "!=") return value != expression.right;
        return false;
    }
    }
    return false;
}

std::vector<std::uint64_t> findHexMatches(const std::string& buffer, const StringPattern& pattern) {
    std::vector<std::uint64_t> offsets;
    if (pattern.hex.empty() || buffer.size() < pattern.hex.size()) {
        return offsets;
    }
    for (std::size_t offset = 0; offset + pattern.hex.size() <= buffer.size(); ++offset) {
        bool matched = true;
        for (std::size_t i = 0; i < pattern.hex.size(); ++i) {
            const std::uint8_t expected = pattern.hex[i];
            const std::uint8_t mask = i < pattern.hexMask.size() ? pattern.hexMask[i] : 0xFF;
            const std::uint8_t actual = static_cast<std::uint8_t>(buffer[offset + i]);
            if ((actual & mask) != (expected & mask)) {
                matched = false;
                break;
            }
        }
        if (matched) {
            offsets.push_back(offset);
        }
    }
    return offsets;
}

} // namespace

std::vector<MatchResult> evaluate(const std::vector<Rule>& rules, const std::string& buffer, std::uint64_t fileSize,
                                  std::string& error) {
    std::vector<MatchResult> matches;
    error.clear();

    for (const auto& rule : rules) {
        if (!rule.supported) {
            continue;
        }

        std::map<std::string, StringMatchSet> stringMatches;
        for (const auto& pattern : rule.strings) {
            StringMatchSet set;
            if (pattern.isHex) {
                set.offsets = findHexMatches(buffer, pattern);
            } else {
                const bool useWide = pattern.modifiers.wide && !pattern.modifiers.ascii;
                const bool useAscii = pattern.modifiers.ascii || !pattern.modifiers.wide;
                if (useAscii) {
                    std::size_t searchFrom = 0;
                    while (searchFrom < buffer.size()) {
                        const auto position = findAscii(buffer.substr(searchFrom), pattern.text,
                                                        pattern.modifiers.nocase);
                        if (!position) {
                            break;
                        }
                        const std::size_t absolute = searchFrom + *position;
                        if (!pattern.modifiers.fullword ||
                            isWordBoundary(buffer, absolute, pattern.text.size(), false)) {
                            set.offsets.push_back(absolute);
                        }
                        searchFrom = absolute + 1;
                    }
                }
                if (useWide) {
                    std::size_t searchFrom = 0;
                    while (searchFrom < buffer.size()) {
                        const auto position = findWide(buffer.substr(searchFrom), pattern.text,
                                                      pattern.modifiers.nocase);
                        if (!position) {
                            break;
                        }
                        const std::size_t absolute = searchFrom + *position;
                        if (!pattern.modifiers.fullword ||
                            isWordBoundary(buffer, absolute, pattern.text.size(), true)) {
                            set.offsets.push_back(absolute);
                        }
                        searchFrom = absolute + 2;
                    }
                }
            }
            stringMatches[pattern.identifier] = std::move(set);
        }

        std::string conditionError;
        ConditionParser parser(rule.conditionExpression);
        auto expression = parser.parse(conditionError);
        if (!expression) {
            error = "rule '" + rule.name + "': " + conditionError;
            continue;
        }
        if (expression == nullptr) {
            error = "rule '" + rule.name + "': " + conditionError;
            continue;
        }
        if (!evaluateExpression(**expression, stringMatches, fileSize, buffer)) {
            continue;
        }

        MatchResult result;
        result.ruleName = rule.name;
        result.meta = rule.meta;
        result.tag = rule.tags.empty() ? std::string() : rule.tags.front();
        for (const auto& entry : stringMatches) {
            if (entry.second.offsets.empty()) {
                continue;
            }
            result.matchedIdentifiers.push_back(entry.first);
            if (result.offsets.empty()) {
                result.offsets = entry.second.offsets;
            }
        }
        matches.push_back(std::move(result));
    }

    return matches;
}

} // namespace meowsec::miniyara
