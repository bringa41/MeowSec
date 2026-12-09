// Contract tests for the JSON report.
//
// The Qt front end parses these documents, therefore the schema is pinned
// here: the key sets are asserted explicitly and the complete document is
// compared against a committed golden file. The golden file can be
// regenerated with the environment variable MEOWSEC_UPDATE_GOLDEN=1, but any
// change of it has to be reviewed - it is a contract change.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/json.hpp"
#include "meowsec/report_generator.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>

namespace {

using meowsec::json::Value;

constexpr std::chrono::system_clock::time_point kFixedTime{
    std::chrono::seconds(1'700'000'000)}; // 2023-11-14T22:13:20Z

std::set<std::string> keySet(const Value& object) {
    std::set<std::string> keys;
    for (auto entry = object.begin(); entry != object.end(); ++entry) {
        keys.insert(entry.key());
    }
    return keys;
}

std::string keyList(const std::set<std::string>& keys) {
    std::string out;
    for (const auto& key : keys) {
        if (!out.empty()) {
            out += ",";
        }
        out += key;
    }
    return out;
}

meowsec::FileAnalysis makeFixture() {
    meowsec::FileAnalysis analysis;

    analysis.file.path = "C:\\Evidence\\sample.jpg";
    analysis.file.name = "sample.jpg";
    analysis.file.extension = "jpg";
    analysis.file.parent = "C:\\Evidence";
    analysis.file.sizeBytes = 1234;
    analysis.file.created = kFixedTime;
    analysis.file.modified = kFixedTime;
    analysis.file.accessed = kFixedTime;
    analysis.file.timestampsAvailable = true;
    analysis.file.attributes.hidden = false;
    analysis.file.attributes.readOnly = true;
    analysis.file.attributes.archive = true;
    analysis.file.ownerName = "CONTOSO\\analyst";
    analysis.file.alternateDataStreams = {"Zone.Identifier"};

    analysis.detectedType.typeId = "png";
    analysis.detectedType.description = "PNG image";
    analysis.detectedType.mimeType = "image/png";
    analysis.detectedType.source = "magic";
    analysis.detectedType.confidence = "high";
    analysis.detectedType.magicOffset = 0;
    analysis.detectedType.magicHex = "89504E470D0A1A0A";
    analysis.detectedType.identified = true;

    analysis.extensionMismatch.mismatched = true;
    analysis.extensionMismatch.declaredExtension = "jpg";
    analysis.extensionMismatch.declaredTypeDescription = "extension 'jpg' normally implies jpeg";
    analysis.extensionMismatch.actualTypeId = "png";
    analysis.extensionMismatch.actualTypeDescription = "PNG image";
    analysis.extensionMismatch.explanation = "The file extension declares 'jpg' but the content matches PNG.";

    analysis.hashes.sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    analysis.hashes.md5 = "0123456789abcdef0123456789abcdef";
    analysis.hashes.computed = true;

    analysis.metadata.provider = "builtin";
    analysis.metadata.extracted = true;
    analysis.metadata.fields["Image.Format"] = "PNG";
    analysis.metadata.notes = {"unit test fixture"};

    // The optional format inspection (schema 1.1).
    meowsec::FormatExtractionResult inspection;
    inspection.status = meowsec::FormatExtractionStatus::Ok;
    inspection.engine = "libarchive";
    inspection.engineVersion = "3.8.5";
    inspection.details = meowsec::json::Value::object({{"archive_format", "ZIP 2.0 (deflation)"},
                                                       {"entry_count", 2}});
    inspection.notes = {"the entries were listed, nothing was extracted"};
    analysis.formatExtraction = inspection;

    meowsec::Finding finding;
    finding.ruleId = "MS-EXT-001";
    finding.ruleName = "Extension does not match file content";
    finding.severity = meowsec::Severity::High;
    finding.category = "extension-mismatch";
    finding.description = "The declared file extension does not match the detected file signature.";
    finding.evidence = "extension='jpg', detected='PNG image' (png)";
    finding.rationale = "Renaming a payload to a trusted extension is a known masquerading technique.";
    finding.source = "heuristic";
    analysis.findings.push_back(finding);

    analysis.status = meowsec::AnalysisStatus::Ok;
    analysis.statusMessage = "";
    analysis.durationMs = 0; // normalised for the golden comparison
    return analysis;
}

meowsec::ReportContext makeContext() {
    meowsec::ReportContext context;
    context.command = "analyze";
    context.arguments = {"C:\\Evidence\\sample.jpg"};
    context.target = "C:\\Evidence\\sample.jpg";
    context.targetType = "file";

    meowsec::DependencyStatus dependency;
    dependency.name = "exiftool";
    dependency.available = false;
    dependency.path = "";
    dependency.version = "";
    dependency.purpose = "Metadata extraction";
    dependency.message = "ExifTool was not found in PATH.";
    context.dependencies.push_back(dependency);
    return context;
}

// Removes the fields that legitimately differ between two runs.
void normalise(Value& report) {
    report["generated_at"] = "<normalised>";

    Value results = report.at("results");
    Value updated = Value::array();
    for (const auto& item : results) {
        Value entry = item;
        entry["duration_ms"] = 0;
        updated.push_back(std::move(entry));
    }
    report["results"] = std::move(updated);
}

} // namespace

int main() {
    const Value report = meowsec::ReportGenerator::buildFileReport(makeFixture(), makeContext());

    // --- top level schema -------------------------------------------------
    const auto topLevel = keySet(report);
    const std::set<std::string> expectedTopLevel = {
        "schema_version", "tool",    "generated_at", "command",       "target",
        "dependencies",   "warnings", "errors",      "results",       "summary",
        "disclaimer"};
    CHECK_EQ(keyList(topLevel), keyList(expectedTopLevel));
    CHECK_EQ(meowsec::json::asString(report.at("schema_version")), std::string("1.1"));

    // --- result entry schema ----------------------------------------------
    const Value& results = report.at("results");
    CHECK(results.is_array());
    CHECK_EQ(results.size(), static_cast<std::size_t>(1));
    if (results.size() != 1) {
        return meowtest::summary("report_generator");
    }

    const Value& entry = results[0];
    const std::set<std::string> expectedEntry = {
        "path",        "name",       "extension",            "size_bytes",  "timestamps",
        "attributes",  "owner",      "alternate_data_streams", "type",     "extension_mismatch",
        "hashes",      "metadata",   "format_extraction",    "findings",    "verdict",
        "status",      "status_message", "duration_ms"};
    CHECK_EQ(keyList(keySet(entry)), keyList(expectedEntry));

    // --- the optional format inspection (schema 1.1) ----------------------
    {
        const Value& inspection = entry.at("format_extraction");
        CHECK(inspection.is_object());
        const std::set<std::string> expectedInspection = {"status", "engine", "engine_version",
                                                            "result",   "errors", "notes"};
        CHECK_EQ(keyList(keySet(inspection)), keyList(expectedInspection));
        CHECK_EQ(meowsec::json::asString(inspection.at("status")), std::string("ok"));
        CHECK_EQ(meowsec::json::asString(inspection.at("engine")), std::string("libarchive"));
        CHECK_EQ(meowsec::json::asString(inspection.at("engine_version")), std::string("3.8.5"));
        CHECK(inspection.at("result").is_object());
        CHECK(inspection.at("errors").is_array());
        CHECK(inspection.at("notes").is_array());
    }

    // --- finding schema ----------------------------------------------------
    const Value& findings = entry.at("findings");
    CHECK(findings.is_array());
    CHECK_EQ(findings.size(), static_cast<std::size_t>(1));
    if (findings.size() == 1) {
        const std::set<std::string> expectedFinding = {"rule_id",  "rule_name", "severity",     "category",
                                                        "description", "evidence",  "rationale", "source"};
        CHECK_EQ(keyList(keySet(findings[0])), keyList(expectedFinding));
        // Every finding must carry evidence and an explanation.
        CHECK(!meowsec::json::asString(findings[0].at("evidence")).empty());
        CHECK(!meowsec::json::asString(findings[0].at("rationale")).empty());
    }

    // --- summary schema ----------------------------------------------------
    const std::set<std::string> expectedSummary = {"files_analyzed",      "files_failed",
                                                    "files_partial",      "total_bytes",
                                                    "findings_total",     "findings_by_severity",
                                                    "suspicious_files",   "verdict",
                                                    "duplicates"};
    CHECK_EQ(keyList(keySet(report.at("summary"))), keyList(expectedSummary));

    // The alternate data stream is reported by its name.
    const Value& streams = entry.at("alternate_data_streams");
    CHECK_EQ(streams.size(), static_cast<std::size_t>(1));
    if (streams.size() == 1) {
        CHECK_EQ(meowsec::json::asString(streams[0]), std::string("Zone.Identifier"));
    }

    // --- golden comparison -------------------------------------------------
    Value normalised = report;
    normalise(normalised);

#ifdef MEOWSEC_GOLDEN_DIR
    const std::filesystem::path goldenPath =
        std::filesystem::path(MEOWSEC_GOLDEN_DIR) / "report_golden.json";
#else
    const std::filesystem::path goldenPath = "report_golden.json";
#endif

    const std::string serialized = normalised.dump(2) + "\n";

    if (std::getenv("MEOWSEC_UPDATE_GOLDEN") != nullptr) {
        std::ofstream stream(goldenPath, std::ios::binary | std::ios::trunc);
        stream << serialized;
        stream.close();
        std::cout << "golden file written: " << goldenPath.string() << "\n";
        return meowtest::summary("report_generator");
    }

    CHECK(std::filesystem::is_regular_file(goldenPath));
    if (!std::filesystem::is_regular_file(goldenPath)) {
        std::cerr << "the golden file is missing: " << goldenPath.string() << "\n";
        return meowtest::summary("report_generator");
    }

    std::ifstream goldenStream(goldenPath, std::ios::binary);
    std::ostringstream buffer;
    buffer << goldenStream.rdbuf();

    const auto golden = meowsec::json::parse(buffer.str());
    CHECK(golden.has_value());
    if (golden.has_value()) {
        const std::string expected = golden->dump(2) + "\n";
        if (expected != serialized) {
            std::cerr << "the report differs from the golden file " << goldenPath.string() << "\n";
            std::cerr << "expected:\n" << expected << "\nactual:\n" << serialized << "\n";
        }
        CHECK_EQ(serialized, expected);
    }

    return meowtest::summary("report_generator");
}
