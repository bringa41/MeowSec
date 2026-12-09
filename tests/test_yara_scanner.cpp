// Test of the pattern scanner that is used by the threat detector.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/detection.hpp"

#include <string>

int main() {
    const auto directory = meowtest::temporaryDirectory("yara-scanner");

    auto scanner = meowsec::createPatternScanner();
    CHECK(scanner != nullptr);
    if (scanner == nullptr) {
        return meowtest::summary("yara_scanner");
    }

    CHECK(!scanner->name().empty());
    CHECK(!scanner->statusText().empty());

    // A file that contains the demo marker must produce a match.
    const auto markerFile = meowtest::writeFile(directory / "marker.txt", "prefix MEOWSEC_TEST_MARKER suffix");
    const auto markerMatches = scanner->scan(markerFile);
    bool markerFound = false;
    for (const auto& match : markerMatches) {
        if (match.ruleName == "MeowSec_Demo_Text_Marker") {
            markerFound = true;
        }
    }
    CHECK(markerFound);

    // A file without any marker must not produce a match.
    const auto cleanFile = meowtest::writeFile(directory / "clean.txt", "nothing interesting in here");
    CHECK(scanner->scan(cleanFile).empty());

    // A PE header must be detected by the container rules.
    const auto peFile = meowtest::writeFile(directory / "sample.exe", std::string("MZ\x90\x00", 4));
    bool peFound = false;
    for (const auto& match : scanner->scan(peFile)) {
        if (match.ruleName == "MeowSec_Demo_PE_Executable") {
            peFound = true;
        }
    }
    CHECK(peFound);

    // A missing file must be reported through the scanner error, not by crashing.
    scanner->scan(directory / "missing.bin");
    CHECK(!scanner->lastError().empty());

    // The shipped rule set must be free of parse errors, otherwise the demo
    // rules would teach the wrong thing.
    {
        auto shipped = meowsec::createBuiltinPatternScanner();
        CHECK(shipped != nullptr);
        if (shipped != nullptr) {
            const auto warnings = shipped->warnings();
            for (const auto& warning : warnings) {
                std::cerr << "unexpected rule warning: " << warning << "\n";
            }
            CHECK(warnings.empty());
        }
    }

    // A rule that cannot be parsed must be reported, never silently dropped.
    {
        const auto ruleDirectory = directory / "rules";
        meowtest::writeFile(ruleDirectory / "broken.yar",
                            "rule Broken_Rule\n{\n    strings:\n        $re = /abc[0-9]+/\n    condition:\n        $re\n}\n");

        auto broken = meowsec::createBuiltinPatternScanner(ruleDirectory);
        CHECK(broken != nullptr);
        if (broken != nullptr) {
            const auto warnings = broken->warnings();
            CHECK(!warnings.empty());
            bool mentionsRule = false;
            for (const auto& warning : warnings) {
                if (warning.find("Broken_Rule") != std::string::npos) {
                    mentionsRule = true;
                }
            }
            CHECK(mentionsRule);
        }

        // A rule directory that does not exist must also be reported.
        auto missingDirectory = meowsec::createBuiltinPatternScanner(directory / "does-not-exist");
        CHECK(missingDirectory != nullptr);
        if (missingDirectory != nullptr) {
            CHECK(!missingDirectory->warnings().empty());
            CHECK(!missingDirectory->available());
        }
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("yara_scanner");
}
