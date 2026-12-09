// Structured JSON report generation.
#pragma once

#include "meowsec/version.hpp"

#include "meowsec/batch_scanner.hpp"
#include "meowsec/carver.hpp"
#include "meowsec/content_inspector.hpp"
#include "meowsec/dependency_registry.hpp"
#include "meowsec/format_inspector.hpp"
#include "meowsec/json.hpp"
#include "meowsec/models.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

struct ReportContext {
    std::string command;                       // "analyze", "batch", ...
    std::vector<std::string> arguments;
    std::filesystem::path target;
    std::string targetType;                    // "file" | "directory"
    std::vector<DependencyStatus> dependencies;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
    std::uint64_t durationMs{0};
    std::string schemaVersion{analysisSchemaVersion()};
};

class ReportGenerator {
public:
    // Builds the report for a single analysed file.
    [[nodiscard]] static json::Value buildFileReport(const FileAnalysis& analysis, const ReportContext& context);

    // Builds the report for a batch scan.
    [[nodiscard]] static json::Value buildBatchReport(const BatchResult& result, const ReportContext& context);

    // Writes a report to disk. Returns false when the file cannot be written.
    [[nodiscard]] static bool write(const json::Value& report, const std::filesystem::path& path,
                                    std::string& errorMessage);

    [[nodiscard]] static std::string serialize(const json::Value& report);

private:
    static json::Value buildBase(const ReportContext& context);
    static json::Value describeFile(const FileAnalysis& analysis);
    static json::Value summarise(const std::vector<FileAnalysis>& analyses, const DuplicateSummary& duplicates);
};

// The context of a document of a content analysis (phase M11). The two
// commands ("strings" and "entropy") build their own document families; the
// analysis report is not touched by them.
struct ContentReportContext {
    std::string command;        // "strings", "entropy", "pe" or "carve"
    std::string documentType;   // "meowsec-strings", "meowsec-entropy", "meowsec-pe" or "meowsec-carving"
    // The version of the document family. Every family has its own version.
    std::string schemaVersion{contentSchemaVersion()};
    std::vector<std::string> arguments;
    std::filesystem::path target;
    std::uint64_t targetSize{0};  // the size of the examined file
    std::string targetSha256;     // the digest of the examined file
    std::string engineName;
    std::string engineVersion;
    std::vector<DependencyStatus> dependencies;
    // The options that were applied, as they are reported.
    json::Value options{json::Value::object()};
};

// The builder of the documents of the content analyses.
class ContentReportGenerator {
public:
    // Builds the document of a content analysis. The envelope is the one of
    // the released reports, the document adds the key "document_type" and
    // the payload of the engine.
    [[nodiscard]] static json::Value build(const ContentInspectionOutcome& outcome,
                                           const ContentReportContext& context);

    // Builds the document of an optional format engine (the PE inspection of
    // the phase M12). The envelope is the same; the status is the one of the
    // format engines ("ok", "partial", "unsupported", "malformed",
    // "size-limit-exceeded", "timeout", "tool-unavailable", "failed").
    [[nodiscard]] static json::Value build(const FormatExtractionResult& result,
                                           const ContentReportContext& context);

    // Builds the document of the bounded file carving (phase M15,
    // "meowsec-carving" schema 1.0).
    [[nodiscard]] static json::Value build(const CarveResult& result, const CarveOptions& options,
                                           const ContentReportContext& context);
};

} // namespace meowsec
