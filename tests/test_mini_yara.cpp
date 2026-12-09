#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/mini_yara.hpp"

#include <string>

int main() {
    const std::string ruleText = R"(
rule Demo_Text_Marker
{
    meta:
        author = "MeowSec"
        description = "text marker"
        severity = "info"
    strings:
        $marker = "MEOWSEC_TEST_MARKER"
    condition:
        $marker
}

rule Demo_Any_Of
{
    meta:
        author = "MeowSec"
        description = "any of the strings"
    strings:
        $a = "alpha"
        $b = "beta"
    condition:
        any of them
}

rule Demo_And_Condition
{
    strings:
        $one = "needle"
    condition:
        $one and filesize > 5
}

rule Demo_Hex_Signature
{
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule Demo_Uint_Compare
{
    strings:
        $x = "x"
    condition:
        uint16(0) == 0x5A4D
}
)";

    const auto parsed = meowsec::miniyara::parseRuleText(ruleText, "inline");
    CHECK_EQ(parsed.rules.size(), static_cast<std::size_t>(5));
    CHECK_EQ(parsed.errors.size(), static_cast<std::size_t>(0));
    for (const auto& rule : parsed.rules) {
        CHECK(rule.supported);
    }

    std::string error;
    const auto matches = meowsec::miniyara::evaluate(parsed.rules, "xx MEOWSEC_TEST_MARKER nn", 26, error);
    CHECK(error.empty());
    bool foundMarker = false;
    bool foundAny = false;
    for (const auto& match : matches) {
        if (match.ruleName == "Demo_Text_Marker") {
            foundMarker = true;
        }
        if (match.ruleName == "Demo_Any_Of") {
            foundAny = true;
        }
    }
    CHECK(foundMarker);
    CHECK(!foundAny); // "alpha"/"beta" are not present

    // A non matching buffer must not produce matches.
    const auto noMatches = meowsec::miniyara::evaluate(parsed.rules, "nothing to see here", 19, error);
    CHECK_EQ(noMatches.size(), static_cast<std::size_t>(0));

    // Hex signature and uint comparison.
    const auto peMatches = meowsec::miniyara::evaluate(parsed.rules, std::string("MZ\x90\x00", 4), 4, error);
    bool foundHex = false;
    bool foundUint = false;
    for (const auto& match : peMatches) {
        if (match.ruleName == "Demo_Hex_Signature") foundHex = true;
        if (match.ruleName == "Demo_Uint_Compare") foundUint = true;
    }
    CHECK(foundHex);
    CHECK(foundUint);

    // Unsupported syntax must be reported, not silently ignored.
    const auto unsupported = meowsec::miniyara::parseRuleText(R"(
rule Demo_Regex
{
    strings:
        $re = /abc[0-9]+/
    condition:
        $re
}
)", "inline");
    CHECK_EQ(unsupported.rules.size(), static_cast<std::size_t>(1));
    CHECK(!unsupported.rules.front().supported);
    CHECK(!unsupported.errors.empty());

    // The shipped demo rules must parse without errors.
    const std::filesystem::path rulesDirectory =
        std::filesystem::path(MEOWSEC_TEST_RULES_DIR);
    if (std::filesystem::is_directory(rulesDirectory)) {
        std::size_t ruleCount = 0;
        for (const auto& entry : std::filesystem::directory_iterator(rulesDirectory)) {
            if (entry.path().extension() == ".yar") {
                const auto fileRules = meowsec::miniyara::parseRuleFile(entry.path());
                CHECK_EQ(fileRules.errors.size(), static_cast<std::size_t>(0));
                ruleCount += fileRules.rules.size();
            }
        }
        CHECK(ruleCount > 0);
    }

    return meowtest::summary("mini_yara");
}
