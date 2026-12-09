// Test of the NTFS alternate data stream handling and of the mark-of-the-web
// rule (MS-ADS-001).
//
// The test creates a real "Zone.Identifier" stream, which is the stream the
// Windows browser and the "Mark of the Web" mechanism use.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/file_analyzer.hpp"
#include "meowsec/win_utils.hpp"

#include <windows.h>

#include <string>

namespace {

// Creates the alternate data stream "<path>:Zone.Identifier".
bool createZoneIdentifierStream(const std::filesystem::path& path) {
    const std::wstring target = path.wstring() + L":Zone.Identifier";
    HANDLE handle = CreateFileW(target.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    const char* content = "[ZoneTransfer]\r\nZoneId=3\r\n";
    DWORD written = 0;
    const BOOL ok = WriteFile(handle, content, static_cast<DWORD>(std::char_traits<char>::length(content)),
                              &written, nullptr);
    CloseHandle(handle);
    return ok != FALSE;
}

} // namespace

int main() {
    const auto directory = meowtest::temporaryDirectory("ads");

    meowsec::FileAnalyzer analyzer;
    meowsec::AnalysisOptions options;

    // A file without alternate data streams must report none.
    const auto plainFile = meowtest::writeFile(directory / "plain.txt", "ordinary evidence file\n");
    const auto streams = meowsec::listAlternateDataStreams(plainFile);
    CHECK(streams.empty());

    const auto plainAnalysis = analyzer.analyze(plainFile, options);
    CHECK(plainAnalysis.file.alternateDataStreams.empty());
    for (const auto& finding : plainAnalysis.findings) {
        CHECK(finding.ruleId != "MS-ADS-001");
    }

    // A file with a Zone.Identifier stream must report the stream by its
    // name and must raise the mark-of-the-web finding.
    const auto downloadedFile = meowtest::writeFile(directory / "downloaded.txt", "downloaded evidence\n");
    if (!createZoneIdentifierStream(downloadedFile)) {
        std::cerr << "the Zone.Identifier stream could not be created - the test is skipped\n";
        std::filesystem::remove_all(directory);
        return meowtest::summary("ads");
    }

    const auto downloadedStreams = meowsec::listAlternateDataStreams(downloadedFile);
    CHECK_EQ(downloadedStreams.size(), static_cast<std::size_t>(1));
    if (!downloadedStreams.empty()) {
        // The name must be reported without the NTFS stream type suffix.
        CHECK_EQ(downloadedStreams.front(), std::string("Zone.Identifier"));
    }

    const auto downloadedAnalysis = analyzer.analyze(downloadedFile, options);
    CHECK_EQ(downloadedAnalysis.file.alternateDataStreams.size(), static_cast<std::size_t>(1));

    bool markOfTheWeb = false;
    for (const auto& finding : downloadedAnalysis.findings) {
        if (finding.ruleId == "MS-ADS-001") {
            markOfTheWeb = true;
            CHECK(finding.severity == meowsec::Severity::Info);
            CHECK(!finding.evidence.empty());
            CHECK(!finding.rationale.empty());
        }
    }
    CHECK(markOfTheWeb);

    std::filesystem::remove_all(directory);
    return meowtest::summary("ads");
}
