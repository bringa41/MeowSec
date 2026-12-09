#include "meowsec/report_generator.hpp"

#include "meowsec/format_inspector.hpp"
#include "meowsec/text.hpp"
#include "meowsec/version.hpp"

#include <fstream>
#include <map>

namespace meowsec {

namespace {

json::Value severityCounts(const std::vector<FileAnalysis>& analyses) {
    json::Value counts = json::Value::object();
    counts["critical"] = 0;
    counts["high"] = 0;
    counts["medium"] = 0;
    counts["low"] = 0;
    counts["info"] = 0;

    for (const auto& analysis : analyses) {
        for (const auto& finding : analysis.findings) {
            const std::string severity = toString(finding.severity);
            const json::Value* current = json::find(counts, severity);
            counts[severity] = static_cast<long long>(json::asInteger(*current)) + 1;
        }
    }
    return counts;
}

json::Value describeFinding(const Finding& finding) {
    json::Value value = json::Value::object();
    value["rule_id"] = finding.ruleId;
    value["rule_name"] = finding.ruleName;
    value["severity"] = toString(finding.severity);
    value["category"] = finding.category;
    value["description"] = finding.description;
    value["evidence"] = finding.evidence;
    value["rationale"] = finding.rationale;
    value["source"] = finding.source;
    if (finding.offset.has_value()) {
        value["offset"] = static_cast<long long>(*finding.offset);
    }
    return value;
}

} // namespace

json::Value ReportGenerator::buildBase(const ReportContext& context) {
    json::Value report = json::Value::object();
    report["schema_version"] = context.schemaVersion;

    json::Value tool = json::Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = MEOWSEC_VERSION;
    tool["tagline"] = "Investigating suspicious files, one meow at a time.";
    report["tool"] = std::move(tool);

    report["generated_at"] = text::toIso8601Utc(text::now());

    json::Value command = json::Value::object();
    command["name"] = context.command;
    json::Value arguments = json::Value::array();
    for (const auto& argument : context.arguments) {
        arguments.push_back(argument);
    }
    command["arguments"] = std::move(arguments);
    report["command"] = std::move(command);

    json::Value target = json::Value::object();
    target["path"] = text::pathToUtf8(context.target);
    target["type"] = context.targetType;
    report["target"] = std::move(target);

    json::Value dependencies = json::Value::array();
    for (const auto& dependency : context.dependencies) {
        json::Value entry = json::Value::object();
        entry["name"] = dependency.name;
        entry["available"] = dependency.available;
        entry["path"] = dependency.path;
        entry["version"] = dependency.version;
        entry["purpose"] = dependency.purpose;
        entry["message"] = dependency.message;
        dependencies.push_back(std::move(entry));
    }
    report["dependencies"] = std::move(dependencies);

    json::Value warnings = json::Value::array();
    for (const auto& warning : context.warnings) {
        warnings.push_back(warning);
    }
    report["warnings"] = std::move(warnings);

    json::Value errors = json::Value::array();
    for (const auto& error : context.errors) {
        errors.push_back(error);
    }
    report["errors"] = std::move(errors);

    return report;
}

json::Value ReportGenerator::describeFile(const FileAnalysis& analysis) {
    json::Value entry = json::Value::object();
    entry["path"] = text::pathToUtf8(analysis.file.path);
    entry["name"] = analysis.file.name;
    entry["extension"] = analysis.file.extension;
    entry["size_bytes"] = static_cast<long long>(analysis.file.sizeBytes);

    json::Value timestamps = json::Value::object();
    if (analysis.file.timestampsAvailable) {
        timestamps["created_utc"] = text::toIso8601Utc(analysis.file.created);
        timestamps["modified_utc"] = text::toIso8601Utc(analysis.file.modified);
        timestamps["accessed_utc"] = text::toIso8601Utc(analysis.file.accessed);
    } else {
        timestamps["available"] = false;
    }
    entry["timestamps"] = std::move(timestamps);

    json::Value attributes = json::Value::object();
    attributes["hidden"] = analysis.file.attributes.hidden;
    attributes["read_only"] = analysis.file.attributes.readOnly;
    attributes["system"] = analysis.file.attributes.system;
    attributes["archive"] = analysis.file.attributes.archive;
    attributes["encrypted"] = analysis.file.attributes.encrypted;
    attributes["compressed"] = analysis.file.attributes.compressed;
    attributes["reparse_point"] = analysis.file.attributes.reparsePoint;
    attributes["offline"] = analysis.file.attributes.offline;
    attributes["sparse"] = analysis.file.attributes.sparseFile;
    attributes["executable_extension"] = analysis.file.attributes.executable;
    attributes["directory"] = analysis.file.attributes.directory;
    json::Value attributeList = json::Value::array();
    for (const auto& name : analysis.file.attributes.asList()) {
        attributeList.push_back(name);
    }
    attributes["list"] = std::move(attributeList);
    entry["attributes"] = std::move(attributes);

    if (!analysis.file.ownerName.empty()) {
        entry["owner"] = analysis.file.ownerName;
    } else {
        entry["owner"] = "";
    }

    json::Value streams = json::Value::array();
    for (const auto& stream : analysis.file.alternateDataStreams) {
        streams.push_back(stream);
    }
    entry["alternate_data_streams"] = std::move(streams);

    json::Value type = json::Value::object();
    type["id"] = analysis.detectedType.typeId;
    type["description"] = analysis.detectedType.description;
    type["mime"] = analysis.detectedType.mimeType;
    type["source"] = analysis.detectedType.source;
    type["confidence"] = analysis.detectedType.confidence;
    if (analysis.detectedType.magicOffset.has_value()) {
        type["magic_offset"] = static_cast<long long>(*analysis.detectedType.magicOffset);
    }
    if (analysis.detectedType.magicHex.has_value()) {
        type["magic_hex"] = *analysis.detectedType.magicHex;
    }
    entry["type"] = std::move(type);

    json::Value mismatch = json::Value::object();
    mismatch["mismatched"] = analysis.extensionMismatch.mismatched;
    mismatch["declared_extension"] = analysis.extensionMismatch.declaredExtension;
    mismatch["declared_type"] = analysis.extensionMismatch.declaredTypeDescription;
    mismatch["detected_type_id"] = analysis.extensionMismatch.actualTypeId;
    mismatch["detected_type"] = analysis.extensionMismatch.actualTypeDescription;
    mismatch["explanation"] = analysis.extensionMismatch.explanation;
    entry["extension_mismatch"] = std::move(mismatch);

    json::Value hashes = json::Value::object();
    hashes["sha256"] = analysis.hashes.sha256;
    hashes["md5"] = analysis.hashes.md5;
    hashes["computed"] = analysis.hashes.computed;
    entry["hashes"] = std::move(hashes);

    json::Value metadata = json::Value::object();
    metadata["provider"] = analysis.metadata.provider;
    metadata["extracted"] = analysis.metadata.extracted;
    metadata["fields"] = analysis.metadata.fields;
    json::Value notes = json::Value::array();
    for (const auto& note : analysis.metadata.notes) {
        notes.push_back(note);
    }
    metadata["notes"] = std::move(notes);
    entry["metadata"] = std::move(metadata);

    // The optional format inspection. The key is only present when an optional
    // engine applies to the file; the object has the same shape and the same
    // semantics in the "analyze" and in the "batch" report.
    if (analysis.formatExtraction.has_value()) {
        entry["format_extraction"] = formatExtractionToJson(*analysis.formatExtraction);
    }

    json::Value findings = json::Value::array();
    for (const auto& finding : analysis.findings) {
        findings.push_back(describeFinding(finding));
    }
    entry["findings"] = std::move(findings);

    entry["verdict"] = toString(verdictFor(analysis.findings));

    switch (analysis.status) {
    case AnalysisStatus::Ok: entry["status"] = "ok"; break;
    case AnalysisStatus::Partial: entry["status"] = "partial"; break;
    case AnalysisStatus::Failed: entry["status"] = "failed"; break;
    }
    entry["status_message"] = analysis.statusMessage;
    entry["duration_ms"] = static_cast<long long>(analysis.durationMs);

    return entry;
}

json::Value ReportGenerator::summarise(const std::vector<FileAnalysis>& analyses,
                                        const DuplicateSummary& duplicates) {
    json::Value summary = json::Value::object();

    std::uint64_t totalBytes = 0;
    std::size_t failed = 0;
    std::size_t partial = 0;
    std::size_t suspicious = 0;
    std::size_t totalFindings = 0;

    for (const auto& analysis : analyses) {
        totalBytes += analysis.file.sizeBytes;
        totalFindings += analysis.findings.size();
        if (analysis.status == AnalysisStatus::Failed) {
            ++failed;
        } else if (analysis.status == AnalysisStatus::Partial) {
            ++partial;
        }
        if (verdictFor(analysis.findings) >= Verdict::Suspicious) {
            ++suspicious;
        }
    }

    summary["files_analyzed"] = static_cast<long long>(analyses.size());
    summary["files_failed"] = static_cast<long long>(failed);
    summary["files_partial"] = static_cast<long long>(partial);
    summary["total_bytes"] = static_cast<long long>(totalBytes);
    summary["findings_total"] = static_cast<long long>(totalFindings);
    summary["findings_by_severity"] = severityCounts(analyses);
    summary["suspicious_files"] = static_cast<long long>(suspicious);
    summary["verdict"] = toString(suspicious > 0 ? Verdict::Suspicious : Verdict::NotSuspicious);

    json::Value duplicateInfo = json::Value::object();
    duplicateInfo["groups"] = static_cast<long long>(duplicates.groups.size());
    duplicateInfo["duplicate_files"] = static_cast<long long>(duplicates.duplicateFiles);
    duplicateInfo["redundant_bytes"] = static_cast<long long>(duplicates.redundantBytes);
    summary["duplicates"] = std::move(duplicateInfo);

    return summary;
}

json::Value ReportGenerator::buildFileReport(const FileAnalysis& analysis, const ReportContext& context) {
    json::Value report = buildBase(context);

    json::Value results = json::Value::array();
    results.push_back(describeFile(analysis));
    report["results"] = std::move(results);

    report["summary"] = summarise({analysis}, DuplicateSummary{});

    json::Value disclaimer = json::Value::object();
    disclaimer["statement"] =
        "Findings are indicators that require human verification. A finding does not prove that a file is "
        "malicious, and the absence of findings does not prove that a file is safe.";
    report["disclaimer"] = std::move(disclaimer);

    return report;
}

json::Value ReportGenerator::buildBatchReport(const BatchResult& result, const ReportContext& context) {
    json::Value report = buildBase(context);

    json::Value results = json::Value::array();
    for (const auto& analysis : result.files) {
        results.push_back(describeFile(analysis));
    }
    report["results"] = std::move(results);

    report["summary"] = summarise(result.files, result.duplicates);

    json::Value duplicates = json::Value::array();
    for (const auto& group : result.duplicates.groups) {
        json::Value entry = json::Value::object();
        entry["sha256"] = group.sha256;
        entry["size_bytes"] = static_cast<long long>(group.sizeBytes);
        entry["redundant_bytes"] = static_cast<long long>(group.redundantBytes);
        json::Value files = json::Value::array();
        for (const auto& file : group.files) {
            files.push_back(text::pathToUtf8(file));
        }
        entry["files"] = std::move(files);
        duplicates.push_back(std::move(entry));
    }
    report["duplicate_groups"] = std::move(duplicates);

    report["directories_visited"] = static_cast<long long>(result.directoriesVisited);
    report["truncated"] = result.truncated;

    json::Value disclaimer = json::Value::object();
    disclaimer["statement"] =
        "Findings are indicators that require human verification. A finding does not prove that a file is "
        "malicious, and the absence of findings does not prove that a file is safe.";
    report["disclaimer"] = std::move(disclaimer);

    return report;
}

std::string ReportGenerator::serialize(const json::Value& report) {
    return report.dump(2);
}

json::Value ContentReportGenerator::build(const ContentInspectionOutcome& outcome,
                                          const ContentReportContext& context) {
    json::Value report = json::Value::object();
    report["document_type"] = context.documentType;
    report["schema_version"] = context.schemaVersion;

    json::Value tool = json::Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = MEOWSEC_VERSION;
    tool["tagline"] = "Investigating suspicious files, one meow at a time.";
    report["tool"] = std::move(tool);

    report["generated_at"] = text::toIso8601Utc(text::now());

    json::Value command = json::Value::object();
    command["name"] = context.command;
    json::Value arguments = json::Value::array();
    for (const auto& argument : context.arguments) {
        arguments.push_back(argument);
    }
    command["arguments"] = std::move(arguments);
    report["command"] = std::move(command);

    json::Value target = json::Value::object();
    target["path"] = text::pathToUtf8(context.target);
    target["size_bytes"] = static_cast<long long>(context.targetSize);
    target["sha256"] = context.targetSha256;
    report["target"] = std::move(target);

    report["options"] = context.options;

    json::Value engine = json::Value::object();
    engine["name"] = context.engineName;
    engine["version"] = context.engineVersion;
    report["engine"] = std::move(engine);

    report["status"] = toString(outcome.status);

    // The payload of the engine.
    for (auto& item : outcome.payload.items()) {
        report[item.key()] = item.value();
    }

    json::Value dependencies = json::Value::array();
    for (const auto& dependency : context.dependencies) {
        json::Value entry = json::Value::object();
        entry["name"] = dependency.name;
        entry["available"] = dependency.available;
        entry["path"] = dependency.path;
        entry["version"] = dependency.version;
        entry["purpose"] = dependency.purpose;
        entry["message"] = dependency.message;
        dependencies.push_back(std::move(entry));
    }
    report["dependencies"] = std::move(dependencies);

    json::Value warnings = json::Value::array();
    for (const auto& warning : outcome.notes) {
        warnings.push_back(warning);
    }
    report["warnings"] = std::move(warnings);

    json::Value errors = json::Value::array();
    for (const auto& error : outcome.errors) {
        errors.push_back(error);
    }
    report["errors"] = std::move(errors);

    json::Value disclaimer = json::Value::object();
    disclaimer["statement"] =
        "Findings are indicators that require human verification. A finding does not prove that a file is "
        "malicious, and the absence of findings does not prove that a file is safe.";
    report["disclaimer"] = std::move(disclaimer);

    return report;
}

json::Value ContentReportGenerator::build(const FormatExtractionResult& result,
                                          const ContentReportContext& context) {
    json::Value report = json::Value::object();
    report["document_type"] = context.documentType;
    report["schema_version"] = context.schemaVersion;

    json::Value tool = json::Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = MEOWSEC_VERSION;
    tool["tagline"] = "Investigating suspicious files, one meow at a time.";
    report["tool"] = std::move(tool);

    report["generated_at"] = text::toIso8601Utc(text::now());

    json::Value command = json::Value::object();
    command["name"] = context.command;
    json::Value arguments = json::Value::array();
    for (const auto& argument : context.arguments) {
        arguments.push_back(argument);
    }
    command["arguments"] = std::move(arguments);
    report["command"] = std::move(command);

    json::Value target = json::Value::object();
    target["path"] = text::pathToUtf8(context.target);
    target["size_bytes"] = static_cast<long long>(context.targetSize);
    target["sha256"] = context.targetSha256;
    report["target"] = std::move(target);

    report["options"] = context.options;

    json::Value engine = json::Value::object();
    engine["name"] = context.engineName;
    engine["version"] = context.engineVersion.empty() ? json::Value() : json::Value(context.engineVersion);
    report["engine"] = std::move(engine);

    report["status"] = toString(result.status);

    // The payload of the engine.
    if (result.details.is_object()) {
        for (auto& item : result.details.items()) {
            report[item.key()] = item.value();
        }
    }

    json::Value dependencies = json::Value::array();
    for (const auto& dependency : context.dependencies) {
        json::Value entry = json::Value::object();
        entry["name"] = dependency.name;
        entry["available"] = dependency.available;
        entry["path"] = dependency.path;
        entry["version"] = dependency.version;
        entry["purpose"] = dependency.purpose;
        entry["message"] = dependency.message;
        dependencies.push_back(std::move(entry));
    }
    report["dependencies"] = std::move(dependencies);

    json::Value warnings = json::Value::array();
    for (const std::string& note : result.notes) {
        warnings.push_back(note);
    }
    report["warnings"] = std::move(warnings);

    // The errors are plain strings, like the notes of the other reports. The
    // code of the error is the prefix of the string.
    json::Value errors = json::Value::array();
    for (const FormatExtractionError& error : result.errors) {
        if (error.code.empty()) {
            errors.push_back(error.message);
        } else if (error.message.empty()) {
            errors.push_back(error.code);
        } else {
            errors.push_back(error.code + ": " + error.message);
        }
    }
    report["errors"] = std::move(errors);

    json::Value disclaimer = json::Value::object();
    disclaimer["statement"] =
        "Findings are indicators that require human verification. A finding does not prove that a file is "
        "malicious, and the absence of findings does not prove that a file is safe.";
    report["disclaimer"] = std::move(disclaimer);

    return report;
}

json::Value ContentReportGenerator::build(const CarveResult& result, const CarveOptions& options,
                                          const ContentReportContext& context) {
    json::Value report = json::Value::object();
    report["document_type"] = context.documentType;
    report["schema_version"] = context.schemaVersion;

    json::Value tool = json::Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = MEOWSEC_VERSION;
    tool["tagline"] = "Investigating suspicious files, one meow at a time.";
    report["tool"] = std::move(tool);

    report["generated_at"] = text::toIso8601Utc(text::now());

    json::Value command = json::Value::object();
    command["name"] = context.command;
    json::Value arguments = json::Value::array();
    for (const auto& argument : context.arguments) {
        arguments.push_back(argument);
    }
    command["arguments"] = std::move(arguments);
    report["command"] = std::move(command);

    json::Value target = json::Value::object();
    target["path"] = text::pathToUtf8(context.target);
    target["size_bytes"] = static_cast<long long>(context.targetSize);
    target["sha256"] = context.targetSha256;
    report["target"] = std::move(target);

    report["options"] = context.options;

    json::Value engine = json::Value::object();
    engine["name"] = context.engineName;
    engine["version"] = context.engineVersion;
    report["engine"] = std::move(engine);

    report["status"] = toString(result.status);

    const json::Value payload = Carver::toPayloadJson(result, options);
    for (auto& item : payload.items()) {
        report[item.key()] = item.value();
    }

    json::Value dependencies = json::Value::array();
    for (const auto& dependency : context.dependencies) {
        json::Value entry = json::Value::object();
        entry["name"] = dependency.name;
        entry["available"] = dependency.available;
        entry["path"] = dependency.path;
        entry["version"] = dependency.version;
        entry["purpose"] = dependency.purpose;
        entry["message"] = dependency.message;
        dependencies.push_back(std::move(entry));
    }
    report["dependencies"] = std::move(dependencies);

    json::Value warnings = json::Value::array();
    for (const std::string& note : result.notes) {
        warnings.push_back(note);
    }
    report["warnings"] = std::move(warnings);

    json::Value errors = json::Value::array();
    for (const std::string& error : result.errors) {
        errors.push_back(error);
    }
    report["errors"] = std::move(errors);

    json::Value disclaimer = json::Value::object();
    disclaimer["statement"] =
        "File carving detects signatures and validates contiguous boundaries only. Detection of a signature "
        "does not prove completeness, authenticity, or safety; carved files require human verification and "
        "are never executed or extracted by MeowSec.";
    report["disclaimer"] = std::move(disclaimer);

    return report;
}

bool ReportGenerator::write(const json::Value& report, const std::filesystem::path& path, std::string& errorMessage) {
    std::error_code ec;
    if (path.has_parent_path() && !path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            errorMessage = "cannot create the report directory " + text::pathToUtf8(path.parent_path()) + ": " + ec.message();
            return false;
        }
    }

    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream) {
        errorMessage = "cannot open the report file " + text::pathToUtf8(path) + " for writing";
        return false;
    }
    stream << serialize(report) << "\n";
    if (!stream) {
        errorMessage = "writing the report file " + text::pathToUtf8(path) + " failed";
        return false;
    }
    return true;
}

} // namespace meowsec
