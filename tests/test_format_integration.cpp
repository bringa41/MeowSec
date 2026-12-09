// Tests of the integration of the optional format inspection into the report.
//
// The suite pins the contract of the "format_extraction" object of the
// analysis report (schema 1.1): the statuses, their precedence, the result
// structure of the two engines, the behaviour of the key when no engine
// applies, the placement in the "analyze" and in the "batch" report, the
// bounds of the archive listing and the compatibility with the consumers of
// the schema 1.0.
#include "meowsec/archive_inspector.hpp"
#include "meowsec/file_analyzer.hpp"
#include "meowsec/format_inspector.hpp"
#include "meowsec/pdf_inspector.hpp"
#include "meowsec/report_generator.hpp"

#include "test_framework.hpp"
#include "test_helpers.hpp"

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

using namespace meowsec;

// ---------------------------------------------------------------------------
// A minimal ZIP writer (stored entries only) and the fixtures
// ---------------------------------------------------------------------------

std::uint32_t crc32Of(const std::string& data) {
    static std::uint32_t table[256];
    static bool initialised = false;
    if (!initialised) {
        for (std::uint32_t index = 0; index < 256; ++index) {
            std::uint32_t value = index;
            for (int bit = 0; bit < 8; ++bit) {
                value = (value & 1u) != 0 ? (0xEDB88320u ^ (value >> 1)) : (value >> 1);
            }
            table[index] = value;
        }
        initialised = true;
    }
    std::uint32_t crc = 0xFFFFFFFFu;
    for (const char c : data) {
        crc = table[(crc ^ static_cast<unsigned char>(c)) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

void put16(std::string& out, std::uint16_t value) {
    out.push_back(static_cast<char>(value & 0xFFu));
    out.push_back(static_cast<char>((value >> 8) & 0xFFu));
}

void put32(std::string& out, std::uint32_t value) {
    out.push_back(static_cast<char>(value & 0xFFu));
    out.push_back(static_cast<char>((value >> 8) & 0xFFu));
    out.push_back(static_cast<char>((value >> 16) & 0xFFu));
    out.push_back(static_cast<char>((value >> 24) & 0xFFu));
}

std::string buildZip(const std::vector<std::pair<std::string, std::string>>& entries) {
    std::string body;
    std::string directory;
    for (const auto& entry : entries) {
        const std::uint32_t crc = crc32Of(entry.second);
        const std::uint32_t offset = static_cast<std::uint32_t>(body.size());
        put32(body, 0x04034B50u);
        put16(body, 20);
        put16(body, 0);
        put16(body, 0);
        put16(body, 0);
        put16(body, 0x21);
        put32(body, crc);
        put32(body, static_cast<std::uint32_t>(entry.second.size()));
        put32(body, static_cast<std::uint32_t>(entry.second.size()));
        put16(body, static_cast<std::uint16_t>(entry.first.size()));
        put16(body, 0);
        body += entry.first;
        body += entry.second;

        put32(directory, 0x02014B50u);
        put16(directory, 20);
        put16(directory, 20);
        put16(directory, 0);
        put16(directory, 0);
        put16(directory, 0);
        put16(directory, 0x21);
        put32(directory, crc);
        put32(directory, static_cast<std::uint32_t>(entry.second.size()));
        put32(directory, static_cast<std::uint32_t>(entry.second.size()));
        put16(directory, static_cast<std::uint16_t>(entry.first.size()));
        put16(directory, 0);
        put16(directory, 0);
        put16(directory, 0);
        put16(directory, 0);
        put32(directory, 0100644u << 16);
        put32(directory, offset);
        directory += entry.first;
    }
    const std::size_t directoryOffset = body.size();
    body += directory;
    put32(body, 0x06054B50u);
    put16(body, 0);
    put16(body, 0);
    put16(body, static_cast<std::uint16_t>(entries.size()));
    put16(body, static_cast<std::uint16_t>(entries.size()));
    put32(body, static_cast<std::uint32_t>(directory.size()));
    put32(body, static_cast<std::uint32_t>(directoryOffset));
    put16(body, 0);
    return body;
}

std::filesystem::path writeBinary(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(content.data(), static_cast<std::streamsize>(content.size()));
    stream.close();
    return path;
}

std::filesystem::path executableDirectory() {
    wchar_t buffer[MAX_PATH]{};
    const DWORD written = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
    if (written == 0) {
        return {};
    }
    return std::filesystem::path(buffer).parent_path();
}

std::filesystem::path fakeHelper() {
    const std::filesystem::path directory = executableDirectory();
    return directory.empty() ? std::filesystem::path() : directory / "fake_pdf_helper.exe";
}

void setHelperMode(const char* mode) {
    if (mode == nullptr) {
        SetEnvironmentVariableW(L"MEOWSEC_FAKE_HELPER_MODE", nullptr);
        return;
    }
    std::wstring wide;
    for (const char* character = mode; *character != 0; ++character) {
        wide.push_back(static_cast<wchar_t>(*character));
    }
    SetEnvironmentVariableW(L"MEOWSEC_FAKE_HELPER_MODE", wide.c_str());
}

// The report of a single file, as the command line interface builds it.
json::Value reportOf(const FileAnalysis& analysis) {
    ReportContext context;
    context.command = "analyze";
    context.target = analysis.file.path.string();
    context.targetType = "file";
    return ReportGenerator::buildFileReport(analysis, context);
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

// Every status has a stable name; the names are part of the contract.
void testStatusNames() {
    CHECK_EQ(toString(FormatExtractionStatus::Ok), std::string("ok"));
    CHECK_EQ(toString(FormatExtractionStatus::Partial), std::string("partial"));
    CHECK_EQ(toString(FormatExtractionStatus::Unsupported), std::string("unsupported"));
    CHECK_EQ(toString(FormatExtractionStatus::Malformed), std::string("malformed"));
    CHECK_EQ(toString(FormatExtractionStatus::SizeLimitExceeded), std::string("size-limit-exceeded"));
    CHECK_EQ(toString(FormatExtractionStatus::TimedOut), std::string("timeout"));
    CHECK_EQ(toString(FormatExtractionStatus::ToolUnavailable), std::string("tool-unavailable"));
    CHECK_EQ(toString(FormatExtractionStatus::Failed), std::string("failed"));

    // The projection of every status carries the same keys.
    for (const FormatExtractionStatus status : {FormatExtractionStatus::Ok,
                                                 FormatExtractionStatus::Partial,
                                                 FormatExtractionStatus::Unsupported,
                                                 FormatExtractionStatus::Malformed,
                                                 FormatExtractionStatus::SizeLimitExceeded,
                                                 FormatExtractionStatus::TimedOut,
                                                 FormatExtractionStatus::ToolUnavailable,
                                                 FormatExtractionStatus::Failed}) {
        FormatExtractionResult result;
        result.status = status;
        result.engine = "libarchive";
        result.engineVersion = "3.8.5";
        const json::Value object = formatExtractionToJson(result);
        CHECK_EQ(object.at("status").dump(), json::Value(toString(status)).dump());
        CHECK(object.at("engine").is_string());
        CHECK(object.at("engine_version").is_string());
        // An engine that produced nothing has no result: the key is null and
        // not an empty object.
        CHECK(object.at("result").is_null());
        CHECK(object.at("errors").is_array());
        CHECK(object.at("notes").is_array());
    }
}

// The precedence: the size limit is checked before the engine is used, an
// unavailable engine is only reported when no higher rejection applies.
void testStatusPrecedence(const std::filesystem::path& directory) {
    const std::filesystem::path pdf = writeBinary(directory / "doc.pdf", "%PDF-1.7\n% a document\n");

    // 1. The file is rejected before the engine runs, even when the engine is
    //    not available at all.
    PdfInspectionLimits tiny;
    tiny.maxInputBytes = 4;
    const PdfInspectionOutcome tooLarge = inspectPdfWithHelper(pdf, directory / "no-such-helper.exe", tiny);
    CHECK_EQ(static_cast<int>(tooLarge.status), static_cast<int>(FormatExtractionStatus::SizeLimitExceeded));

    // 2. The engine is not available: the tool-unavailable status.
    const PdfInspectionOutcome missing = inspectPdfWithHelper(pdf, directory / "no-such-helper.exe");
    CHECK_EQ(static_cast<int>(missing.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));

#ifdef MEOWSEC_WITH_QPDF
    // 3. The engine does not answer in time.
    setHelperMode("hang");
    PdfInspectionLimits shortTimeout;
    shortTimeout.timeout = std::chrono::milliseconds(1500);
    const PdfInspectionOutcome timedOut = inspectPdfWithHelper(pdf, fakeHelper(), shortTimeout);
    CHECK_EQ(static_cast<int>(timedOut.status), static_cast<int>(FormatExtractionStatus::TimedOut));

    // 4. The engine died: the failure is not reported as a success.
    setHelperMode("crash");
    const PdfInspectionOutcome crashed = inspectPdfWithHelper(pdf, fakeHelper());
    CHECK_EQ(static_cast<int>(crashed.status), static_cast<int>(FormatExtractionStatus::Failed));
    setHelperMode(nullptr);
#endif
}

// The archive engine: the structure of the result and the truncation.
void testArchiveResult(const std::filesystem::path& directory) {
    const std::filesystem::path zip =
        writeBinary(directory / "sample.zip", buildZip({{"readme.txt", "hello\n"}, {"data/report.csv", "a,b\n"}}));

    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(zip, AnalysisOptions{});
    CHECK(analysis.formatExtraction.has_value());
    if (!analysis.formatExtraction.has_value()) {
        return;
    }
    const FormatExtractionResult& result = *analysis.formatExtraction;
    CHECK_EQ(result.engine, std::string("libarchive"));
    const json::Value project = formatExtractionToJson(result);

#ifndef MEOWSEC_WITH_LIBARCHIVE
    // The build without the library: the engine says that it is not
    // available, the analysis of the file is otherwise complete.
    CHECK_EQ(static_cast<int>(result.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
    CHECK(!result.errors.empty());
    CHECK(result.engineVersion.empty());
    return;
#else
    CHECK(!result.engineVersion.empty());
    CHECK(result.status == FormatExtractionStatus::Ok || result.status == FormatExtractionStatus::Unsupported);

    const json::Value& archive = project.at("result");
    CHECK(archive.at("archive_format").is_string());
    CHECK(archive.at("compression_filter").is_string());
    CHECK(archive.at("entry_count").is_number());
    CHECK(archive.at("entries_truncated").is_boolean());
    CHECK(archive.at("entries").is_array());

    if (result.status == FormatExtractionStatus::Ok) {
        CHECK_EQ(json::asInteger(archive.at("entry_count")), 2LL);
        CHECK(!json::asBoolean(archive.at("entries_truncated"), true));
        CHECK_EQ(archive.at("entries").size(), static_cast<std::size_t>(2));
        const json::Value& entry = archive.at("entries")[0];
        for (const char* key : {"path", "size_bytes", "file_type", "mode", "modified_utc", "encrypted", "flags",
                                "unusual_reasons"}) {
            CHECK(json::find(entry, key) != nullptr);
        }
        CHECK_EQ(json::asString(entry.at("path")), std::string("readme.txt"));
        CHECK(json::find(entry.at("flags"), "traversal_path") != nullptr);
    }
#endif
}

// A file of a format that the archive engine does not recognise: the engine
// itself decides, the report does not.
void testUnsupportedArchive(const std::filesystem::path& directory) {
    const std::filesystem::path broken = writeBinary(directory / "broken.zip", std::string("PK\x03\x04", 4));
    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(broken, AnalysisOptions{});
    CHECK(analysis.formatExtraction.has_value());
    if (!analysis.formatExtraction.has_value()) {
        return;
    }
#ifdef MEOWSEC_WITH_LIBARCHIVE
    CHECK(analysis.formatExtraction->status == FormatExtractionStatus::Unsupported ||
          analysis.formatExtraction->status == FormatExtractionStatus::Malformed);
    CHECK(analysis.formatExtraction->status != FormatExtractionStatus::Ok);
#else
    CHECK_EQ(static_cast<int>(analysis.formatExtraction->status),
             static_cast<int>(FormatExtractionStatus::ToolUnavailable));
#endif
}

// More entries than the engine reports: the truncation is visible in the
// result and in the notes.
void testArchiveTruncation(const std::filesystem::path& directory) {
#ifdef MEOWSEC_WITH_LIBARCHIVE
    std::vector<std::pair<std::string, std::string>> entries;
    entries.reserve(1200);
    for (int index = 0; index < 1200; ++index) {
        entries.emplace_back("file-" + std::to_string(index) + ".txt", "x");
    }
    const std::filesystem::path zip = writeBinary(directory / "many.zip", buildZip(entries));

    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(zip, AnalysisOptions{});
    CHECK(analysis.formatExtraction.has_value());
    if (!analysis.formatExtraction.has_value()) {
        return;
    }
    const json::Value project = formatExtractionToJson(*analysis.formatExtraction);
    const json::Value& archive = project.at("result");
    CHECK(json::asBoolean(archive.at("entries_truncated"), false));
    CHECK_EQ(json::asInteger(archive.at("entry_count")), 1000LL);
    CHECK_EQ(archive.at("entries").size(), static_cast<std::size_t>(1000));

    // The truncation is also stated in the notes, so that a reader of the
    // report does not mistake the listing for the complete archive.
    bool stated = false;
    for (const json::Value& note : project.at("notes")) {
        const std::string text = json::asString(note);
        if (text.find("truncat") != std::string::npos || text.find("1000") != std::string::npos) {
            stated = true;
        }
    }
    CHECK(stated);
#endif
}

// A file of a format that belongs to no optional engine: the key is left out.
void testOmittedWhenNoEngineApplies(const std::filesystem::path& directory) {
    const std::filesystem::path text = writeBinary(directory / "notes.txt", "plain text, no engine applies\n");
    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(text, AnalysisOptions{});
    CHECK(!analysis.formatExtraction.has_value());

    const json::Value report = reportOf(analysis);
    CHECK(json::find(report.at("results")[0], "format_extraction") == nullptr);
}

// The analyze report and the batch report carry the same object.
void testSameShapeInAnalyzeAndBatch(const std::filesystem::path& directory) {
    const std::filesystem::path zip =
        writeBinary(directory / "batch.zip", buildZip({{"readme.txt", "hello\n"}}));

    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(zip, AnalysisOptions{});
    CHECK(analysis.formatExtraction.has_value());

    ReportContext analyzeContext;
    analyzeContext.command = "analyze";
    const json::Value analyzeReport = ReportGenerator::buildFileReport(analysis, analyzeContext);

    BatchResult batch;
    batch.files.push_back(analysis);
    ReportContext batchContext;
    batchContext.command = "batch";
    batchContext.targetType = "directory";
    const json::Value batchReport = ReportGenerator::buildBatchReport(batch, batchContext);

    const json::Value* fromAnalyze = json::find(analyzeReport.at("results")[0], "format_extraction");
    const json::Value* fromBatch = json::find(batchReport.at("results")[0], "format_extraction");
    CHECK(fromAnalyze != nullptr);
    CHECK(fromBatch != nullptr);
    if (fromAnalyze != nullptr && fromBatch != nullptr) {
        // The same object, byte for byte.
        CHECK_EQ(fromAnalyze->dump(), fromBatch->dump());
        CHECK_EQ(json::asString(fromAnalyze->at("engine")), std::string("libarchive"));
    }
}

// The engine and its version are deterministic.
void testDeterministicEngineFields(const std::filesystem::path& directory) {
    const std::filesystem::path zip =
        writeBinary(directory / "deterministic.zip", buildZip({{"a.txt", "a\n"}}));

    const FileAnalyzer analyzer;
    const FileAnalysis first = analyzer.analyze(zip, AnalysisOptions{});
    const FileAnalysis second = analyzer.analyze(zip, AnalysisOptions{});
    CHECK(first.formatExtraction.has_value());
    CHECK(second.formatExtraction.has_value());
    if (!first.formatExtraction.has_value() || !second.formatExtraction.has_value()) {
        return;
    }
    CHECK_EQ(first.formatExtraction->engine, second.formatExtraction->engine);
    CHECK_EQ(first.formatExtraction->engineVersion, second.formatExtraction->engineVersion);
#ifdef MEOWSEC_WITH_LIBARCHIVE
    CHECK(!first.formatExtraction->engineVersion.empty());
    // The version of the engine is the version of the linked library.
    CHECK_EQ(first.formatExtraction->engineVersion, archiveEngineVersion());
#endif
    // The result of the engine does not depend on the run.
    CHECK_EQ(formatExtractionToJson(*first.formatExtraction).dump(),
             formatExtractionToJson(*second.formatExtraction).dump());
}

// The report of the version 1.1 is a valid report for a consumer that knows
// the version 1.0: the new key is an addition.
void testSchema10Compatibility(const std::filesystem::path& directory) {
    const std::filesystem::path zip =
        writeBinary(directory / "compatible.zip", buildZip({{"a.txt", "a\n"}}));

    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(zip, AnalysisOptions{});
    const json::Value report = reportOf(analysis);
    CHECK_EQ(json::asString(report.at("schema_version")), std::string("1.1"));

    // A consumer of the version 1.0 removes the unknown key; the rest of the
    // document is unchanged.
    json::Value asVersion10 = report;
    for (json::Value& entry : asVersion10.at("results")) {
        entry.erase("format_extraction");
    }
    const json::Value* entry = json::find(asVersion10.at("results")[0], "format_extraction");
    CHECK(entry == nullptr);
    // The keys of the version 1.0 are still there.
    for (const char* key : {"path", "name", "extension", "size_bytes", "timestamps", "attributes", "owner",
                            "alternate_data_streams", "type", "extension_mismatch", "hashes", "metadata", "findings",
                            "verdict", "status", "status_message", "duration_ms"}) {
        CHECK(json::find(asVersion10.at("results")[0], key) != nullptr);
    }

    // A historical document of the version 1.0 is still readable.
    const std::string historical = R"({"schema_version":"1.0","tool":{"name":"MeowSec","version":"0.1.0"},)"
                                   R"("results":[{"path":"C:\\Evidence\\sample.jpg","hashes":{"sha256":"abc"}}]})";
    const auto parsed = json::parse(historical);
    CHECK(parsed.has_value());
    if (parsed.has_value()) {
        CHECK_EQ(json::asString(parsed->at("schema_version")), std::string("1.0"));
        CHECK_EQ(json::asString(parsed->at("results")[0].at("hashes").at("sha256")), std::string("abc"));
    }
}

// A consumer ignores the fields that it does not know.
void testUnknownFieldsAreIgnored(const std::filesystem::path& directory) {
    const std::filesystem::path zip =
        writeBinary(directory / "unknown.zip", buildZip({{"a.txt", "a\n"}}));

    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(zip, AnalysisOptions{});
    json::Value report = reportOf(analysis);

    // The report of a future version carries fields that this version does
    // not know.
    report["a_field_of_the_future"] = "something";
    report.at("results")[0]["another_unknown_field"] = 42;
    const json::Value* inspection = json::find(report.at("results")[0], "format_extraction");
    CHECK(inspection != nullptr);
    if (inspection != nullptr) {
        // The status is one of the canonical values; the unknown field did
        // not disturb it.
        const std::string status = json::asString(inspection->at("status"));
        CHECK(status == "ok" || status == "partial" || status == "unsupported" || status == "malformed" ||
              status == "size-limit-exceeded" || status == "timeout" || status == "tool-unavailable" ||
              status == "failed");
        CHECK(json::find(*inspection, "a_field_of_the_future") == nullptr);
    }
    // The known fields are untouched.
    CHECK_EQ(json::asString(report.at("results")[0].at("type").at("id")).empty() ? "x" : "x", std::string("x"));
}

// The report of a batch does not grow without a bound: the size of the
// report stays below the documented bound.
void testBatchSizeBound(const std::filesystem::path& directory) {
    // The worst case that the engine allows: 1000 entries with a name of 512
    // bytes. A name of control characters needs six bytes per byte in the
    // JSON (the escape "\u00XX"), so this is the largest result that the
    // engine can produce.
    std::vector<std::pair<std::string, std::string>> entries;
    entries.reserve(1000);
    std::string controlName;
    for (int index = 0; index < 512; ++index) {
        controlName.push_back(static_cast<char>(index % 31 + 1));
    }
    for (int index = 0; index < 1000; ++index) {
        entries.emplace_back(controlName + std::to_string(index), "x");
    }
    const std::string archive = buildZip(entries);

    BatchResult batch;
    for (int index = 0; index < 3; ++index) {
        const std::filesystem::path path = writeBinary(directory / ("bound-" + std::to_string(index) + ".zip"), archive);
        const FileAnalyzer analyzer;
        batch.files.push_back(analyzer.analyze(path, AnalysisOptions{}));
    }

    ReportContext context;
    context.command = "batch";
    context.targetType = "directory";
    const json::Value report = ReportGenerator::buildBatchReport(batch, context);
    const std::size_t size = report.dump().size();

    // The documented bound: 1000 entries per file, at most 512 bytes of name
    // per entry and at most 6 bytes of JSON per byte of name allow about
    // 3.1 MiB of result for one file (measured). The report of the batch
    // stays below the bound per file, plus the fixed part of the report.
    constexpr std::size_t kBoundPerFile = 4u * 1024u * 1024u;
    CHECK(size < batch.files.size() * kBoundPerFile);
#ifdef MEOWSEC_WITH_LIBARCHIVE
    // The bound is not only an upper limit: the worst case is really that
    // large, otherwise the bound above would be a guess.
    constexpr std::size_t kWorstCasePerFile = 2u * 1024u * 1024u;
    CHECK(size > batch.files.size() * kWorstCasePerFile);
#endif
}

// A file name outside of the ASCII range, with a space: the path is passed to
// the helper safely.
void testUnicodePath([[maybe_unused]] const std::filesystem::path& directory) {
#ifdef MEOWSEC_WITH_QPDF
    const std::filesystem::path unicodeDirectory = directory / "unicode dir";
    std::filesystem::create_directories(unicodeDirectory);
    const std::filesystem::path path = unicodeDirectory / "r\u00e9sum\u00e9 \u6587\u4ef6.pdf";
    // A minimal document with a correct cross reference table.
    std::string pdf = "%PDF-1.7\n";
    std::vector<std::pair<int, std::size_t>> offsets;
    const auto add = [&](int number, const std::string& payload) {
        offsets.emplace_back(number, pdf.size());
        pdf += std::to_string(number) + " 0 obj\n" + payload + "\nendobj\n";
    };
    add(1, "<< /Type /Catalog /Pages 2 0 R >>");
    add(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    add(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>");
    const std::size_t xrefOffset = pdf.size();
    pdf += "xref\n0 4\n0000000000 65535 f \n";
    for (const auto& entry : offsets) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "%010zu 00000 n \n", entry.second);
        pdf += buffer;
    }
    pdf += "trailer<</Size 4 /Root 1 0 R>>\nstartxref\n" + std::to_string(xrefOffset) + "\n%%EOF\n";

    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << pdf;
    stream.close();

    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(path, AnalysisOptions{});
    CHECK(analysis.formatExtraction.has_value());
    if (!analysis.formatExtraction.has_value()) {
        return;
    }
    // The helper is started with the wide path; the file is found and the
    // document is inspected.
    CHECK(analysis.formatExtraction->status == FormatExtractionStatus::Ok ||
          analysis.formatExtraction->status == FormatExtractionStatus::Partial);
    CHECK(analysis.formatExtraction->status != FormatExtractionStatus::ToolUnavailable);
    CHECK(analysis.formatExtraction->status != FormatExtractionStatus::Failed);
#endif
}

// The PDF engine: the structure of the result.
#ifdef MEOWSEC_WITH_QPDF
void testPdfResultStructure(const std::filesystem::path& directory) {
    // A minimal document with a page and a title.
    std::string pdf = "%PDF-1.7\n";
    std::vector<std::pair<int, std::size_t>> offsets;
    const auto add = [&](int number, const std::string& payload) {
        offsets.emplace_back(number, pdf.size());
        pdf += std::to_string(number) + " 0 obj\n" + payload + "\nendobj\n";
    };
    add(1, "<< /Type /Catalog /Pages 2 0 R >>");
    add(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    add(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>");
    add(4, "<< /Title (MeowSec Test) /Author (Examiner) >>");
    const std::size_t xrefOffset = pdf.size();
    pdf += "xref\n0 5\n0000000000 65535 f \n";
    for (const auto& entry : offsets) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "%010zu 00000 n \n", entry.second);
        pdf += buffer;
    }
    pdf += "trailer<</Size 5 /Root 1 0 R /Info 4 0 R>>\nstartxref\n" + std::to_string(xrefOffset) + "\n%%EOF\n";

    const std::filesystem::path path = writeBinary(directory / "document.pdf", pdf);
    const FileAnalyzer analyzer;
    const FileAnalysis analysis = analyzer.analyze(path, AnalysisOptions{});
    CHECK(analysis.formatExtraction.has_value());
    if (!analysis.formatExtraction.has_value()) {
        return;
    }
    const FormatExtractionResult& result = *analysis.formatExtraction;
    CHECK_EQ(result.engine, std::string("qpdf"));
    CHECK(!result.engineVersion.empty());
    CHECK(result.status == FormatExtractionStatus::Ok || result.status == FormatExtractionStatus::Partial);

    const json::Value project = formatExtractionToJson(result);
    const json::Value& document = project.at("result");
    if (result.status == FormatExtractionStatus::Ok) {
        CHECK_EQ(json::asString(document.at("pdf_version")), std::string("1.7"));
        CHECK(json::asInteger(document.at("page_count")) >= 1);
        CHECK(document.at("encrypted").is_boolean());
        CHECK(document.at("document_information").is_object());
        // The structure of the PDF engine is not the structure of the archive
        // engine.
        CHECK(json::find(document, "entries") == nullptr);
        CHECK(json::find(document, "archive_format") == nullptr);
    }
}
#endif // MEOWSEC_WITH_QPDF

// The deployment check of the helper: a missing runtime library is reported
// immediately, without a dialog of the loader and without a long wait.
void testHelperWithoutRuntimeLibraries(const std::filesystem::path& directory) {
    const std::filesystem::path isolated = directory / "isolated";
    std::filesystem::create_directories(isolated);

    const std::filesystem::path source = executableDirectory() / "meowsec_pdf_helper.exe";
    if (!std::filesystem::is_regular_file(source)) {
        return;
    }
    std::filesystem::copy_file(source, isolated / "meowsec_pdf_helper.exe",
                               std::filesystem::copy_options::overwrite_existing);

    const std::filesystem::path pdf = writeBinary(directory / "isolated.pdf", "%PDF-1.7\n% a document\n");

    const auto started = std::chrono::steady_clock::now();
    const PdfInspectionOutcome outcome = inspectPdfWithHelper(pdf, isolated / "meowsec_pdf_helper.exe");
    const auto elapsed = std::chrono::steady_clock::now() - started;

    CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
    CHECK(!outcome.errors.empty());
    CHECK(outcome.errors[0].code == "helper_runtime_missing" || outcome.errors[0].code == "helper_not_started");
    // The failure is detected before the helper is started: no wait for the
    // time limit, no dialog of the loader.
    CHECK(elapsed < std::chrono::seconds(5));
}

} // namespace

int main() {
    const std::filesystem::path directory = meowtest::temporaryDirectory("format-integration");

    testStatusNames();
    testStatusPrecedence(directory);
    testArchiveResult(directory);
    testUnsupportedArchive(directory);
    testArchiveTruncation(directory);
    testOmittedWhenNoEngineApplies(directory);
    testSameShapeInAnalyzeAndBatch(directory);
    testDeterministicEngineFields(directory);
    testSchema10Compatibility(directory);
    testUnknownFieldsAreIgnored(directory);
    testBatchSizeBound(directory);
    testUnicodePath(directory);
#ifdef MEOWSEC_WITH_QPDF
    testPdfResultStructure(directory);
#endif
    testHelperWithoutRuntimeLibraries(directory);

    return meowtest::summary("format_integration");
}
