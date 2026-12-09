#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/batch_scanner.hpp"

#include <string>

int main() {
    const auto directory = meowtest::temporaryDirectory("batch");

    meowtest::writeFile(directory / "a.txt", "content A");
    meowtest::writeFile(directory / "duplicate.txt", "content A");
    meowtest::writeFile(directory / "sub" / "nested.txt", "content B");
    meowtest::writeFile(directory / "sub" / "deeper" / "deep.txt", "content C");

    meowsec::BatchScanner scanner;
    meowsec::BatchOptions options;

    std::size_t progressCalls = 0;
    const auto result = scanner.scan(directory, options, [&](const std::string&) { ++progressCalls; });

    CHECK_EQ(result.files.size(), static_cast<std::size_t>(4));
    CHECK(progressCalls > 0);
    CHECK_EQ(result.directoriesVisited, static_cast<std::size_t>(3));

    // "a.txt" and "duplicate.txt" have the same content -> one duplicate group.
    CHECK_EQ(result.duplicates.groups.size(), static_cast<std::size_t>(1));
    CHECK_EQ(result.duplicates.duplicateFiles, static_cast<std::size_t>(1));
    if (!result.duplicates.groups.empty()) {
        CHECK_EQ(result.duplicates.groups.front().files.size(), static_cast<std::size_t>(2));
    }

    // Non recursive scan only sees the top level.
    meowsec::BatchOptions shallow = options;
    shallow.recursive = false;
    const auto shallowResult = scanner.scan(directory, shallow);
    CHECK_EQ(shallowResult.files.size(), static_cast<std::size_t>(2));

    // The file limit must be honoured and reported honestly.
    meowsec::BatchOptions limited = options;
    limited.maxFiles = 2;
    const auto limitedResult = scanner.scan(directory, limited);
    CHECK_EQ(limitedResult.files.size(), static_cast<std::size_t>(2));
    CHECK(limitedResult.truncated);
    CHECK(limitedResult.incomplete);
    CHECK(!limitedResult.errors.empty());

    // A missing folder must be reported, not silently ignored.
    const auto missingResult = scanner.scan(directory / "nope", options);
    CHECK(missingResult.files.empty());
    CHECK(missingResult.incomplete);
    CHECK(!missingResult.errors.empty());

    // A file name outside of the ASCII range must be scanned without an
    // exception and must be reported unchanged.
    {
        const auto unicodeDirectory = meowtest::temporaryDirectory("batch-unicode");
        // The name is built from a wide string, a narrow string would be
        // converted with the code page of the system.
        const std::filesystem::path unicodeName = std::filesystem::path(L"\u6587\u4ef6 \u00e9.txt");
        meowtest::writeFile(unicodeDirectory / unicodeName, "unicode name\n");
        const auto unicodeResult = scanner.scan(unicodeDirectory, options);
        CHECK_EQ(unicodeResult.files.size(), static_cast<std::size_t>(1));
        CHECK(!unicodeResult.incomplete);
        if (!unicodeResult.files.empty()) {
            const std::string name = unicodeResult.files.front().file.name;
            CHECK(!name.empty());
            CHECK(name.find("\xe6\x96\x87\xe4\xbb\xb6") != std::string::npos);
        }
        std::filesystem::remove_all(unicodeDirectory);
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("batch");
}
