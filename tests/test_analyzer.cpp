#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/file_analyzer.hpp"

#include <string>

int main() {
    const auto directory = meowtest::temporaryDirectory("analyzer");

    // A PNG file named .jpg must trigger the extension mismatch finding.
    const std::string pngBytes("\x89PNG\r\n\x1a\n", 8);
    const auto fakeImage = meowtest::writeFile(directory / "photo.jpg", pngBytes);

    meowsec::FileAnalyzer analyzer;
    meowsec::AnalysisOptions options;

    const auto analysis = analyzer.analyze(fakeImage, options);
    CHECK(analysis.status != meowsec::AnalysisStatus::Failed);
    CHECK_EQ(analysis.file.name, std::string("photo.jpg"));
    CHECK_EQ(analysis.file.extension, std::string("jpg"));
    CHECK_EQ(analysis.detectedType.typeId, std::string("png"));
    CHECK(analysis.extensionMismatch.mismatched);
    CHECK(analysis.hashes.computed);
    CHECK_EQ(analysis.hashes.sha256.size(), static_cast<std::size_t>(64));
    CHECK_EQ(analysis.hashes.md5.size(), static_cast<std::size_t>(32));

    bool mismatchFinding = false;
    for (const auto& finding : analysis.findings) {
        if (finding.ruleId == "MS-EXT-001") {
            mismatchFinding = true;
            CHECK(!finding.evidence.empty());
            CHECK(!finding.rationale.empty());
            CHECK(finding.severity == meowsec::Severity::High);
        }
    }
    CHECK(mismatchFinding);

    // Every finding must carry an explanation.
    for (const auto& finding : analysis.findings) {
        CHECK(!finding.ruleId.empty());
        CHECK(!finding.description.empty());
        CHECK(!finding.rationale.empty());
    }

    // A missing file must fail honestly.
    const auto missing = analyzer.analyze(directory / "not-here.bin", options);
    CHECK(missing.status == meowsec::AnalysisStatus::Failed);
    CHECK(!missing.statusMessage.empty());

    // An empty file must be reported as such.
    const auto emptyFile = meowtest::writeFile(directory / "empty.dat", "");
    const auto emptyAnalysis = analyzer.analyze(emptyFile, options);
    CHECK(emptyAnalysis.status != meowsec::AnalysisStatus::Failed);
    CHECK_EQ(emptyAnalysis.file.sizeBytes, static_cast<std::uint64_t>(0));
    bool emptyFinding = false;
    for (const auto& finding : emptyAnalysis.findings) {
        if (finding.ruleId == "MS-EMP-001") {
            emptyFinding = true;
        }
    }
    CHECK(emptyFinding);

    // Without hashing the report must not contain digests.
    meowsec::AnalysisOptions noHashes;
    noHashes.computeHashes = false;
    const auto unhashed = analyzer.analyze(fakeImage, noHashes);
    CHECK(!unhashed.hashes.computed);
    CHECK(unhashed.hashes.sha256.empty());

    // A text file must not be reported as an executable.
    const auto textFile = meowtest::writeFile(directory / "notes.txt", "just a note\n");
    const auto textAnalysis = analyzer.analyze(textFile, options);
    CHECK(!textAnalysis.extensionMismatch.mismatched);

    // A file name outside of the ASCII range must be analysed without an
    // exception and must be reported unchanged (UTF-8).
    {
        // The name is built from a wide string, a narrow string would be
        // converted with the code page of the system.
        const std::filesystem::path unicodeName = std::filesystem::path(L"r\u00e9sum\u00e9 \u6587\u4ef6.txt");
        const auto unicodeFile = meowtest::writeFile(directory / unicodeName, "a note with a unicode name\n");
        const auto unicodeAnalysis = analyzer.analyze(unicodeFile, options);
        CHECK(unicodeAnalysis.status != meowsec::AnalysisStatus::Failed);
        // The name is reported as UTF-8.
        CHECK_EQ(unicodeAnalysis.file.name,
                 std::string("r\xc3\xa9sum\xc3\xa9 \xe6\x96\x87\xe4\xbb\xb6.txt"));
        CHECK_EQ(unicodeAnalysis.file.extension, std::string("txt"));
        CHECK(unicodeAnalysis.hashes.computed);
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("analyzer");
}
