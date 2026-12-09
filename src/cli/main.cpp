// MeowSec command line front end.
//
// The CLI layer only parses arguments and prints results; all analysis logic
// lives in the reusable core modules.
#include "meowsec/batch_scanner.hpp"
#include "meowsec/carver.hpp"
#include "meowsec/cli_options.hpp"
#include "meowsec/content_inspector.hpp"
#include "meowsec/custody.hpp"
#include "meowsec/dependency_registry.hpp"
#include "meowsec/entropy.hpp"
#include "meowsec/file_analyzer.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/history_repository.hpp"
#include "meowsec/json.hpp"
#include "meowsec/logging.hpp"
#include "meowsec/manifest.hpp"
#include "meowsec/pe_inspector.hpp"
#include "meowsec/ram_inspector.hpp"
#include "meowsec/report_generator.hpp"
#include "meowsec/sqlite_api.hpp"
#include "meowsec/strings.hpp"
#include "meowsec/text.hpp"
#include "meowsec/timeline.hpp"
#include "meowsec/verifier.hpp"
#include "meowsec/version.hpp"

#include <windows.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using meowsec::json::Value;

std::vector<std::string> toUtf8Arguments(int argc, wchar_t** argv) {
    std::vector<std::string> arguments;
    arguments.reserve(static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    for (int i = 1; i < argc; ++i) {
        arguments.push_back(meowsec::text::widenToUtf8(argv[i]));
    }
    return arguments;
}

void writeStdout(const std::string& text) {
    std::cout << text << "\n";
    std::cout.flush();
}

void writeStderr(const std::string& text) {
    std::cerr << text << "\n";
    std::cerr.flush();
}

bool writeReport(const Value& report, const meowsec::cli::Options& options, std::string& errorMessage) {
    if (!options.outputFile.has_value()) {
        return true;
    }
    return meowsec::ReportGenerator::write(report, *options.outputFile, errorMessage);
}

Value buildDependencyReport() {
    meowsec::DependencyRegistry::instance().refresh();
    const auto& dependencies = meowsec::DependencyRegistry::instance().all();

    // Problems of the rule set (for example rules that cannot be parsed) are
    // part of the dependency status: an examiner must be able to see that the
    // rule set is incomplete.
    Value warnings = Value::array();
    {
        auto scanner = meowsec::createPatternScanner();
        if (scanner != nullptr) {
            for (const auto& warning : scanner->warnings()) {
                warnings.push_back(warning);
            }
        }
    }

    Value report = Value::object();
    report["schema_version"] = meowsec::schemaVersion();

    Value tool = Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = meowsec::version();
    report["tool"] = std::move(tool);

    report["generated_at"] = meowsec::text::toIso8601Utc(meowsec::text::now());

    Value list = Value::array();
    for (const auto& dependency : dependencies) {
        Value entry = Value::object();
        entry["name"] = dependency.name;
        entry["available"] = dependency.available;
        entry["path"] = dependency.path;
        entry["version"] = dependency.version;
        entry["purpose"] = dependency.purpose;
        entry["message"] = dependency.message;
        list.push_back(std::move(entry));
    }
    report["dependencies"] = std::move(list);
    report["warnings"] = std::move(warnings);
    return report;
}

int runVersion() {
    Value report = Value::object();
    report["schema_version"] = meowsec::schemaVersion();

    Value tool = Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = meowsec::version();
    tool["tagline"] = "Investigating suspicious files, one meow at a time.";
    tool["description"] = "Digital Forensics & File Analysis";
    tool["compiler"] = "MSVC " +
#if defined(_MSC_VER)
                        std::to_string(_MSC_VER / 100) + "." + std::to_string((_MSC_VER % 100) / 10) + "." +
                        std::to_string(_MSC_VER % 10) +
#else
                        std::string("unknown") +
#endif
                        " / __cplusplus=" + std::to_string(__cplusplus) + " (/std:c++latest, C++23 features)";
    report["tool"] = std::move(tool);

    report["generated_at"] = meowsec::text::toIso8601Utc(meowsec::text::now());

    Value features = Value::array();
    for (const char* feature : {"file-analysis", "file-type-detection", "extension-mismatch-detection", "sha256-md5-hashing",
                                "streaming-large-files", "duplicate-detection", "metadata-extraction",
                                "yara-pattern-detection", "heuristic-detection", "batch-scanning",
                                "json-reporting", "sqlite-history",
                                "forensic-integrity", "format-inspection", "strings-extraction",
                                "entropy-analysis", "pe-inspection", "exiv2-image-metadata",
                                "mediainfo-media-inspection", "file-carving", "live-ram-analysis"}) {
        features.push_back(feature);
    }
    report["features"] = std::move(features);

    writeStdout(report.dump(2));
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runHistory(const meowsec::cli::Options& options) {
    const std::filesystem::path databasePath =
        options.historyDatabase.value_or(meowsec::HistoryRepository::defaultDatabasePath());

    Value report = Value::object();
    report["schema_version"] = meowsec::schemaVersion();
    report["generated_at"] = meowsec::text::toIso8601Utc(meowsec::text::now());

    Value tool = Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = meowsec::version();
    report["tool"] = std::move(tool);

    std::string errorMessage;
    auto repository = meowsec::HistoryRepository::open(databasePath, errorMessage);

    Value warnings = Value::array();
    Value errors = Value::array();
    bool recovered = false;
    std::string damagedDatabaseBackup;

    // An explicit recovery: the damaged file is moved aside, never deleted.
    if (options.recoverHistory) {
        std::filesystem::path backupPath;
        std::string recoverError;
        if (meowsec::HistoryRepository::recover(databasePath, backupPath, recoverError)) {
            recovered = true;
            damagedDatabaseBackup = meowsec::text::pathToUtf8(backupPath);
            warnings.push_back("the damaged history database was moved to '" + damagedDatabaseBackup +
                          "'; a new database was created");
            repository = meowsec::HistoryRepository::open(databasePath, errorMessage);
        } else if (!recoverError.empty()) {
            warnings.push_back(recoverError);
        }
    }

    if (!repository || !repository->isAvailable()) {
        const std::string message = errorMessage.empty()
                                        ? std::string("the history database is not available")
                                        : errorMessage;
        errors.push_back(message);
        report["database_path"] = meowsec::text::pathToUtf8(databasePath);
        report["available"] = false;
        report["recovered"] = recovered;
        report["damaged_database_backup"] = damagedDatabaseBackup;
        report["entries"] = Value::array();
        report["warnings"] = std::move(warnings);
        report["errors"] = std::move(errors);
        writeStdout(report.dump(options.pretty ? 2 : -1));
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    report["database_path"] = meowsec::text::pathToUtf8(repository->databasePath());
    report["available"] = true;
    report["sqlite_version"] = meowsec::sqlite::libraryVersion();
    report["recovered"] = recovered;
    report["damaged_database_backup"] = damagedDatabaseBackup;

    if (options.clearHistory) {
        if (!repository->clear(errorMessage)) {
            errors.push_back("cannot clear the history: " + errorMessage);
        } else {
            warnings.push_back("the investigation history was cleared");
        }
    }

    const auto records = repository->list(options.historyLimit, errorMessage);
    if (!errorMessage.empty()) {
        errors.push_back(errorMessage);
    }

    Value entries = Value::array();
    for (const auto& record : records) {
        Value entry = Value::object();
        entry["id"] = record.id;
        entry["timestamp_utc"] = record.timestampUtc;
        entry["command"] = record.command;
        entry["target"] = record.target;
        entry["sha256"] = record.sha256;
        entry["files_analyzed"] = record.filesAnalyzed;
        entry["findings"] = record.findings;
        entry["verdict"] = record.verdict;
        entry["report_path"] = record.reportPath;
        entry["summary"] = record.summary;
        entries.push_back(std::move(entry));
    }
    // The count has to be taken before the array is moved into the report.
    const auto entryCount = entries.size();
    report["entries"] = std::move(entries);
    report["entry_count"] = static_cast<long long>(entryCount);
    report["warnings"] = std::move(warnings);
    report["errors"] = std::move(errors);

    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runAnalyze(const meowsec::cli::Options& options, Value& outReport) {
    meowsec::DependencyRegistry::instance().refresh();

    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the file '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    meowsec::FileAnalyzer analyzer;

    meowsec::AnalysisOptions analysisOptions;
    analysisOptions.computeHashes = options.computeHashes;
    analysisOptions.extractMetadata = options.extractMetadata;
    analysisOptions.runDetection = options.runDetection;
    analysisOptions.collectOwner = options.collectOwner;

    meowsec::FileAnalysis analysis = analyzer.analyze(options.target, analysisOptions);

    meowsec::ReportContext context;
    context.command = "analyze";
    context.arguments = options.arguments;
    context.target = options.target;
    context.targetType = "file";
    context.dependencies = meowsec::DependencyRegistry::instance().all();

    for (const auto& warning : analyzer.metadataExtractor().warnings()) {
        context.warnings.push_back(warning);
    }
    for (const auto& note : analysis.metadata.notes) {
        if (std::find(context.warnings.begin(), context.warnings.end(), note) == context.warnings.end()) {
            context.warnings.push_back(note);
        }
    }
    // Problems of the pattern scanner or of the rule set (unparseable rules,
    // unsupported rule syntax, scanner errors) are part of the report.
    for (const auto& warning : analyzer.detector().scannerWarnings()) {
        if (std::find(context.warnings.begin(), context.warnings.end(), warning) == context.warnings.end()) {
            context.warnings.push_back(warning);
        }
    }
    if (!analysis.metadata.extracted && options.extractMetadata) {
        context.warnings.push_back("metadata extraction did not complete for this file");
    }
    if (analysis.status == meowsec::AnalysisStatus::Partial) {
        context.errors.push_back(analysis.statusMessage);
    }

    const Value report = meowsec::ReportGenerator::buildFileReport(analysis, context);
    outReport = report;
    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    if (analysis.status == meowsec::AnalysisStatus::Failed) {
        writeStderr("meowsec: the file could not be analysed: " + analysis.statusMessage);
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }
    if (analysis.status == meowsec::AnalysisStatus::Partial) {
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    }
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runBatch(const meowsec::cli::Options& options, Value& outReport) {
    meowsec::DependencyRegistry::instance().refresh();

    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the folder '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }
    if (!std::filesystem::is_directory(options.target, ec) || ec) {
        writeStderr("meowsec: '" + meowsec::text::pathToUtf8(options.target) + "' is not a directory");
        return static_cast<int>(meowsec::cli::ExitCode::UsageError);
    }

    meowsec::BatchOptions batchOptions;
    batchOptions.recursive = options.recursive;
    batchOptions.maxFiles = options.maxFiles;
    batchOptions.computeHashes = options.computeHashes;
    batchOptions.extractMetadata = options.extractMetadata;
    batchOptions.runDetection = options.runDetection;
    batchOptions.collectOwner = options.collectOwner;
    batchOptions.followSymlinks = options.followSymlinks;
    batchOptions.skipHidden = options.skipHidden;

    meowsec::BatchScanner scanner;
    const meowsec::BatchResult result = scanner.scan(
        options.target, batchOptions,
        [&](const std::string& message) {
            if (!options.quiet) {
                writeStderr("meowsec: " + message);
            }
        });

    meowsec::ReportContext context;
    context.command = "batch";
    context.arguments = options.arguments;
    context.target = options.target;
    context.targetType = "directory";
    context.dependencies = meowsec::DependencyRegistry::instance().all();
    // Failures belong into "errors", scanner or rule set problems into
    // "warnings". The batch report previously put the failures into the
    // warning list, which misrepresented an incomplete scan.
    context.errors = result.errors;
    context.warnings = result.warnings;

    const Value report = meowsec::ReportGenerator::buildBatchReport(result, context);
    outReport = report;
    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    if (result.incomplete) {
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    }
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

// ---------------------------------------------------------------------------
// The content analyses (phase M11)
//
// The commands "strings" and "entropy" examine one file. They build their
// own document: a new document family with its own schema version, so that
// the report of "analyze" and of "batch" stays exactly as it is.
// ---------------------------------------------------------------------------

int runContentInspection(const meowsec::cli::Options& options, const std::string& command,
                         const std::string& documentType, meowsec::IContentInspector& inspector,
                         Value& outReport) {
    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the file '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }
    if (!std::filesystem::is_regular_file(options.target, ec) || ec) {
        writeStderr("meowsec: '" + meowsec::text::pathToUtf8(options.target) + "' is not a regular file");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    meowsec::DependencyRegistry::instance().refresh();

    meowsec::ContentInspectionOptions inspectionOptions;
    inspectionOptions.minLength = options.minLength;
    inspectionOptions.maxResults = options.maxStrings;
    inspectionOptions.maxResultBytes = options.maxStringBytes;
    inspectionOptions.blockSize = options.blockSize;
    inspectionOptions.maxBlocks = options.maxBlocks;
    inspectionOptions.maxInputBytes = options.maxFileBytes;

    const meowsec::ContentInspectionOutcome outcome = inspector.inspect(options.target, inspectionOptions);

    // The identity of the examined file. The digest covers the whole file,
    // the analysis may be limited to the first bytes of it.
    const meowsec::HashComputationResult hash = meowsec::HashCalculator::compute(options.target);

    meowsec::ContentReportContext context;
    context.command = command;
    context.documentType = documentType;
    context.arguments = options.arguments;
    context.target = options.target;
    context.targetSize = hash.bytesProcessed;
    context.targetSha256 = hash.sha256;
    context.engineName = inspector.name();
    context.engineVersion = inspector.version();
    context.dependencies = meowsec::DependencyRegistry::instance().all();

    Value optionValues = Value::object();
    if (command == "strings") {
        optionValues["min_length"] = static_cast<long long>(options.minLength);
        optionValues["max_strings"] = static_cast<long long>(options.maxStrings);
        optionValues["max_string_bytes"] = static_cast<long long>(options.maxStringBytes);
    } else {
        optionValues["block_size"] = static_cast<long long>(options.blockSize);
        optionValues["max_blocks"] = static_cast<long long>(options.maxBlocks);
    }
    optionValues["max_file_bytes"] = static_cast<long long>(options.maxFileBytes);
    context.options = std::move(optionValues);

    Value report = meowsec::ContentReportGenerator::build(outcome, context);
    if (hash.sha256.empty()) {
        report["warnings"].push_back("the digest of the file could not be computed");
    }

    outReport = report;
    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    if (outcome.status == meowsec::ContentInspectionStatus::Failed) {
        writeStderr("meowsec: the file could not be analysed: " +
                    (outcome.errors.empty() ? std::string("read error") : outcome.errors.front()));
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    // The exit code does not say whether the analysis was complete: the
    // status of the document does. A truncated result is a result.
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runStrings(const meowsec::cli::Options& options, Value& outReport) {
    meowsec::StringExtractor extractor;
    return runContentInspection(options, "strings", "meowsec-strings", extractor, outReport);
}

int runEntropy(const meowsec::cli::Options& options, Value& outReport) {
    meowsec::EntropyAnalyzer analyzer;
    return runContentInspection(options, "entropy", "meowsec-entropy", analyzer, outReport);
}

// ---------------------------------------------------------------------------
// The PE inspection (phase M12)
//
// The command "pe" examines the structure of one PE file. It never loads and
// never executes the file, and it builds its own document family
// ("meowsec-pe"); the reports of "analyze" and of "batch" stay exactly as
// they are.
// ---------------------------------------------------------------------------

int runPe(const meowsec::cli::Options& options, Value& outReport) {
    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the file '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }
    if (!std::filesystem::is_regular_file(options.target, ec) || ec) {
        writeStderr("meowsec: '" + meowsec::text::pathToUtf8(options.target) + "' is not a regular file");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    meowsec::DependencyRegistry::instance().refresh();

    meowsec::PeInspectionLimits limits;
    limits.maxImports = options.maxImports;
    limits.maxExports = options.maxExports;
    limits.maxResources = options.maxResources;
    limits.maxInputBytes = options.maxFileBytes;

    meowsec::PeInspector inspector;
    const meowsec::FormatExtractionResult inspection = inspector.inspect(options.target, limits);

    // The identity of the examined file. The digest covers the whole file,
    // the analysis may have been limited to the first bytes of it.
    const meowsec::HashComputationResult hash = meowsec::HashCalculator::compute(options.target);

    meowsec::ContentReportContext context;
    context.command = "pe";
    context.documentType = "meowsec-pe";
    context.schemaVersion = meowsec::peSchemaVersion();
    context.arguments = options.arguments;
    context.target = options.target;
    context.targetSize = hash.bytesProcessed;
    context.targetSha256 = hash.sha256;
    context.engineName = meowsec::PeInspector::parserName();
    context.engineVersion = meowsec::PeInspector::parserVersion();
    context.dependencies = meowsec::DependencyRegistry::instance().all();

    Value optionValues = Value::object();
    optionValues["max_imports"] = static_cast<long long>(options.maxImports);
    optionValues["max_exports"] = static_cast<long long>(options.maxExports);
    optionValues["max_resources"] = static_cast<long long>(options.maxResources);
    optionValues["max_file_bytes"] = static_cast<long long>(options.maxFileBytes);
    context.options = std::move(optionValues);

    Value report = meowsec::ContentReportGenerator::build(inspection, context);
    if (hash.sha256.empty()) {
        report["warnings"].push_back("the digest of the file could not be computed");
    }

    outReport = report;
    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    // The exit code does not say whether the analysis was complete: the
    // status of the document does. A file that is not a PE image and a
    // damaged PE image are results, not failures of the tool.
    if (inspection.status == meowsec::FormatExtractionStatus::Failed) {
        std::string reason = "read error";
        if (!inspection.errors.empty()) {
            reason = inspection.errors.front().message;
            if (reason.empty()) {
                reason = inspection.errors.front().code;
            }
        }
        writeStderr("meowsec: the file could not be analysed: " + reason);
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

// ---------------------------------------------------------------------------
// Bounded file carving (phase M15)
//
// The command "carve" scans one evidence file in bounded streaming windows,
// detects supported signatures (JPEG, PNG, PDF, ZIP, GIF, BMP), validates
// contiguous boundaries, and optionally exports selected candidates into an
// explicitly named output directory without ever overwriting existing files.
// ---------------------------------------------------------------------------

int runCarve(const meowsec::cli::Options& options, Value& outReport) {
    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the file '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }
    if (!std::filesystem::is_regular_file(options.target, ec) || ec) {
        writeStderr("meowsec: '" + meowsec::text::pathToUtf8(options.target) + "' is not a regular file");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    meowsec::DependencyRegistry::instance().refresh();

    meowsec::CarveOptions carveOptions;
    carveOptions.maxCandidates = options.maxCandidates;
    carveOptions.maxCandidateBytes = options.maxCandidateBytes;
    carveOptions.maxExportBytes = options.maxExportBytes;
    carveOptions.maxInputBytes = options.maxFileBytes;
    carveOptions.exportAll = options.exportAll;
    carveOptions.exportCandidateIds = options.exportIds;
    carveOptions.outputDir = options.outputDir;
    for (const std::string& fmtName : options.carveFormats) {
        if (const auto parsed = meowsec::parseCarveFormat(fmtName); parsed.has_value()) {
            carveOptions.formats.push_back(*parsed);
        }
    }

    const meowsec::CarveResult carveResult = meowsec::Carver::carve(options.target, carveOptions);

    // Compute source evidence digest (covers the whole file).
    const meowsec::HashComputationResult hash = meowsec::HashCalculator::compute(options.target);

    meowsec::ContentReportContext context;
    context.command = "carve";
    context.documentType = "meowsec-carving";
    context.schemaVersion = meowsec::carvingSchemaVersion();
    context.arguments = options.arguments;
    context.target = options.target;
    context.targetSize = hash.ok ? hash.bytesProcessed : carveResult.fileSizeBytes;
    context.targetSha256 = hash.sha256;
    context.engineName = meowsec::Carver::engineName();
    context.engineVersion = meowsec::Carver::engineVersion();
    context.dependencies = meowsec::DependencyRegistry::instance().all();

    Value optionValues = Value::object();
    Value formatsArr = Value::array();
    const auto activeFormats =
        carveOptions.formats.empty() ? meowsec::allCarveFormats() : carveOptions.formats;
    for (const auto fmt : activeFormats) {
        formatsArr.push_back(meowsec::toString(fmt));
    }
    optionValues["formats"] = std::move(formatsArr);
    optionValues["max_candidates"] = static_cast<long long>(options.maxCandidates);
    optionValues["max_candidate_bytes"] = static_cast<long long>(options.maxCandidateBytes);
    optionValues["max_export_bytes"] = static_cast<long long>(options.maxExportBytes);
    optionValues["max_file_bytes"] = static_cast<long long>(options.maxFileBytes);
    optionValues["export_requested"] = (options.exportAll || !options.exportIds.empty());
    optionValues["export_all"] = options.exportAll;
    Value exportIdsArr = Value::array();
    for (const std::string& id : options.exportIds) {
        exportIdsArr.push_back(id);
    }
    optionValues["export_ids"] = std::move(exportIdsArr);
    optionValues["output_dir"] =
        options.outputDir.has_value() ? Value(meowsec::text::pathToUtf8(*options.outputDir)) : Value();
    context.options = std::move(optionValues);

    Value report = meowsec::ContentReportGenerator::build(carveResult, carveOptions, context);
    if (hash.sha256.empty()) {
        report["warnings"].push_back("the digest of the file could not be computed");
    }

    outReport = report;
    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    if (carveResult.status == meowsec::CarveStatus::Failed) {
        const std::string reason =
            carveResult.errors.empty() ? std::string("carving failed") : carveResult.errors.front();
        writeStderr("meowsec: " + reason);
        if (carveResult.outputDirError) {
            return static_cast<int>(meowsec::cli::ExitCode::OutputError);
        }
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    if (carveResult.exportsFailed > 0) {
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    }

    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int storeHistory(const meowsec::cli::Options& options, const Value& report, const std::string& command,
                 const std::filesystem::path& target) {
    const std::filesystem::path databasePath =
        options.historyDatabase.value_or(meowsec::HistoryRepository::defaultDatabasePath());

    std::string errorMessage;
    auto repository = meowsec::HistoryRepository::open(databasePath, errorMessage);
    if (!repository || !repository->isAvailable()) {
        writeStderr("meowsec: the investigation history could not be stored: " + errorMessage);
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    }

    meowsec::HistoryRecord record;
    record.timestampUtc = meowsec::text::toIso8601Utc(meowsec::text::now());
    record.command = command;
    record.target = meowsec::text::pathToUtf8(target);
    record.reportPath = options.outputFile.has_value()
                            ? meowsec::text::pathToUtf8(*options.outputFile)
                            : std::string();
    if (const Value* summary = meowsec::json::find(report, "summary")) {
        record.summary = *summary;
        if (const Value* verdict = meowsec::json::find(*summary, "verdict")) {
            record.verdict = meowsec::json::asString(*verdict);
        }
        if (const Value* files = meowsec::json::find(*summary, "files_analyzed")) {
            record.filesAnalyzed = meowsec::json::asInteger(*files);
        }
        if (const Value* findings = meowsec::json::find(*summary, "findings_total")) {
            record.findings = meowsec::json::asInteger(*findings);
        }
    }
    if (const Value* results = meowsec::json::find(report, "results")) {
        if (results->is_array() && !results->empty()) {
            if (const Value* hashes = meowsec::json::find(results->front(), "hashes")) {
                if (const Value* sha = meowsec::json::find(*hashes, "sha256")) {
                    record.sha256 = meowsec::json::asString(*sha);
                }
            }
        }
    }
    if (record.sha256.empty()) {
        // The documents of the content analyses carry the digest of the
        // examined file in their target.
        if (const Value* targetValue = meowsec::json::find(report, "target")) {
            if (const Value* sha = meowsec::json::find(*targetValue, "sha256")) {
                record.sha256 = meowsec::json::asString(*sha);
            }
        }
    }

    if (!repository->append(record, errorMessage)) {
        writeStderr("meowsec: the investigation history could not be stored: " + errorMessage);
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    }
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

// ---------------------------------------------------------------------------
// The forensic integrity commands (phase M7)
// ---------------------------------------------------------------------------

Value makeEnvelope(const std::string& command, const std::vector<std::string>& arguments) {
    Value envelope = Value::object();
    envelope["schema_version"] = "1.0";
    envelope["tool"] = Value::object({{"name", "MeowSec"}, {"version", MEOWSEC_VERSION}});
    envelope["generated_at"] = meowsec::text::toIso8601Utc(meowsec::text::now());
    Value commandValue = Value::object();
    commandValue["name"] = command;
    Value argumentValues = Value::array();
    for (const auto& argument : arguments) {
        argumentValues.push_back(argument);
    }
    commandValue["arguments"] = std::move(argumentValues);
    envelope["command"] = std::move(commandValue);
    return envelope;
}

int runManifest(const meowsec::cli::Options& options) {
    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the file '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    meowsec::ManifestOptions manifestOptions;
    manifestOptions.computeHashes = options.computeHashes;
    manifestOptions.actor = options.actor;
    const meowsec::EvidenceManifest manifest = meowsec::createManifest(options.target, manifestOptions);

    Value document = meowsec::manifestToJson(manifest);
    // The envelope is added to the manifest document; the manifest keeps its
    // own structure.
    Value envelope = makeEnvelope("manifest", options.arguments);
    for (auto it = envelope.begin(); it != envelope.end(); ++it) {
        if (it.key() == "schema_version") {
            continue;
        }
        document[it.key()] = it.value();
    }
    writeStdout(document.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (options.outputFile.has_value() && !meowsec::ReportGenerator::write(document, *options.outputFile, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    // The registration in the history database: the registry keeps the
    // reference, the manifest itself stays in its file.
    const std::filesystem::path databasePath = options.historyDatabase.value_or(
        meowsec::HistoryRepository::defaultDatabasePath());
    std::string databaseError;
    auto repository = meowsec::HistoryRepository::open(databasePath, databaseError);
    if (repository != nullptr && repository->isAvailable()) {
        meowsec::ManifestRegistryEntry entry;
        entry.evidenceId = manifest.evidenceId;
        entry.registeredUtc = manifest.registeredUtc;
        entry.path = manifest.originalPath;
        entry.filename = manifest.filename;
        entry.sizeBytes = manifest.sizeBytes;
        entry.sha256 = manifest.sha256;
        entry.md5 = manifest.md5;
        entry.typeId = manifest.detectedType.typeId;
        entry.typeSource = manifest.detectedType.source;
        entry.manifestPath = options.outputFile.has_value() ? meowsec::text::pathToUtf8(*options.outputFile) : "";
        entry.toolVersion = manifest.toolVersion;
        std::string registerError;
        if (!repository->registerEvidence(entry, registerError)) {
            writeStderr("meowsec: the evidence could not be registered in the history database: " + registerError);
        }
    } else if (!databaseError.empty()) {
        writeStderr("meowsec: the evidence could not be registered in the history database: " + databaseError);
    }

    // The optional registration event in the chain of custody.
    if (options.ledgerFile.has_value()) {
        std::string ledgerError;
        meowsec::CustodyLedger ledger = meowsec::CustodyLedger::openForAppend(*options.ledgerFile, ledgerError);
        if (!ledger.exists()) {
            writeStderr("meowsec: " + ledgerError);
            return static_cast<int>(meowsec::cli::ExitCode::OutputError);
        }
        const meowsec::ChainVerification chain = ledger.verify();
        if (chain.status != meowsec::ChainStatus::Ok && chain.status != meowsec::ChainStatus::Empty) {
            // A broken chain is not extended: the event would not be linked to
            // the history of the case any more.
            writeStderr("meowsec: the chain of custody is broken (" + meowsec::toString(chain.status) +
                        "), the registration was not written: " + chain.message);
            return static_cast<int>(meowsec::cli::ExitCode::VerificationFailed);
        }
        const std::uint64_t sequence = chain.headSequence + 1;
        const std::string previous = chain.headHash.empty() ? meowsec::kCustodyGenesisHash : chain.headHash;
        const meowsec::CustodyEvent event = meowsec::makeCustodyEvent(
            sequence, previous, "registered", {manifest.evidenceId}, options.actor,
            options.operation.empty() ? "create the evidence manifest" : options.operation,
            options.outcome.empty() ? "success" : options.outcome, options.note);
        std::string appendError;
        if (!ledger.append(event, appendError)) {
            writeStderr("meowsec: " + appendError);
            return static_cast<int>(meowsec::cli::ExitCode::OutputError);
        }
    }

    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runCustody(const meowsec::cli::Options& options) {
    std::string ledgerError;
    meowsec::CustodyLedger ledger = meowsec::CustodyLedger::openForAppend(options.target, ledgerError);
    if (!ledger.exists()) {
        writeStderr("meowsec: " + ledgerError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    // A broken chain is not extended: the events would not be linked to the
    // history of the case any more.
    const meowsec::ChainVerification chain = ledger.verify();
    if (chain.status != meowsec::ChainStatus::Ok && chain.status != meowsec::ChainStatus::Empty) {
        writeStderr("meowsec: the chain of custody is broken (" + meowsec::toString(chain.status) +
                    "), the event was not written: " + chain.message);
        return static_cast<int>(meowsec::cli::ExitCode::VerificationFailed);
    }

    const std::uint64_t sequence = chain.headSequence + 1;
    const std::string previous = chain.headHash.empty() ? meowsec::kCustodyGenesisHash : chain.headHash;
    const meowsec::CustodyEvent event =
        meowsec::makeCustodyEvent(sequence, previous, options.custodyEventType, options.evidenceIds, options.actor,
                                  options.operation, options.outcome, options.note);

    std::string appendError;
    if (!ledger.append(event, appendError)) {
        writeStderr("meowsec: " + appendError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    // The checkpoint of the chain: the head that a later verification
    // compares the chain with.
    const std::filesystem::path databasePath = options.historyDatabase.value_or(
        meowsec::HistoryRepository::defaultDatabasePath());
    std::string databaseError;
    auto repository = meowsec::HistoryRepository::open(databasePath, databaseError);
    if (repository != nullptr && repository->isAvailable()) {
        meowsec::ChainHead head;
        head.ledgerPath = meowsec::text::pathToUtf8(options.target);
        head.sequence = event.sequence;
        head.hash = event.eventHash;
        head.updatedUtc = event.eventUtc;
        std::string headError;
        if (!repository->recordChainHead(head, headError)) {
            writeStderr("meowsec: the checkpoint of the chain could not be written: " + headError);
        }
    }

    Value document = makeEnvelope("custody", options.arguments);
    document["event"] = meowsec::custodyEventToJson(event);
    writeStdout(document.dump(options.pretty ? 2 : -1));
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runCustodyVerify(const meowsec::cli::Options& options) {
    std::string ledgerError;
    meowsec::CustodyLedger ledger = meowsec::CustodyLedger::open(options.target, ledgerError);
    if (!ledger.exists()) {
        writeStderr("meowsec: " + ledgerError);
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    meowsec::ChainVerification chain = ledger.verify();
    if (!options.expectedHeadHash.empty() && chain.headHash != options.expectedHeadHash) {
        chain.valid = false;
        chain.message = "the head of the chain (" + chain.headHash + ") differs from the recorded checkpoint (" +
                        options.expectedHeadHash + ")";
    }

    Value document = makeEnvelope("custody-verify", options.arguments);
    Value chainValue = Value::object();
    chainValue["ledger"] = meowsec::text::pathToUtf8(options.target);
    chainValue["valid"] = chain.valid;
    chainValue["status"] = meowsec::toString(chain.status);
    chainValue["message"] = chain.message;
    chainValue["event_count"] = static_cast<long long>(chain.eventCount);
    chainValue["head_sequence"] = static_cast<long long>(chain.headSequence);
    chainValue["head_hash"] = chain.headHash;
    Value problems = Value::array();
    for (const auto& problem : chain.problems) {
        problems.push_back(problem);
    }
    chainValue["problems"] = std::move(problems);
    document["custody_chain"] = std::move(chainValue);

    Value notes = Value::array();
    notes.push_back("The chain detects changes relative to a trustworthy checkpoint. It is not a digital signature "
                    "and it does not prove the authenticity of the log.");
    document["notes"] = std::move(notes);

    writeStdout(document.dump(options.pretty ? 2 : -1));
    // An empty ledger is not a broken chain: there is simply nothing to
    // verify yet.
    const bool broken = !chain.valid && chain.status != meowsec::ChainStatus::Empty;
    return broken ? static_cast<int>(meowsec::cli::ExitCode::VerificationFailed)
                  : static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runVerify(const meowsec::cli::Options& options) {
    meowsec::VerificationOptions verificationOptions;
    if (options.evidenceFile.has_value()) {
        verificationOptions.evidencePath = *options.evidenceFile;
    }
    if (options.ledgerFile.has_value()) {
        verificationOptions.ledgerPath = *options.ledgerFile;
    }
    verificationOptions.expectedHeadHash = options.expectedHeadHash;

    // The checkpoint of the chain, when the database knows one.
    if (verificationOptions.expectedHeadHash.empty() && options.ledgerFile.has_value()) {
        const std::filesystem::path databasePath = options.historyDatabase.value_or(
            meowsec::HistoryRepository::defaultDatabasePath());
        std::string databaseError;
        auto repository = meowsec::HistoryRepository::open(databasePath, databaseError);
        if (repository != nullptr && repository->isAvailable()) {
            const auto head = repository->chainHead(*options.ledgerFile, databaseError);
            if (head.has_value()) {
                verificationOptions.expectedHeadHash = head->hash;
            }
        }
    }

    const meowsec::VerificationResult result = meowsec::verifyEvidence(*options.manifestFile, verificationOptions);
    Value document = meowsec::verificationToJson(result);
    Value envelope = makeEnvelope("verify", options.arguments);
    for (auto it = envelope.begin(); it != envelope.end(); ++it) {
        if (it.key() == "schema_version" || it.key() == "tool") {
            continue;
        }
        document[it.key()] = it.value();
    }
    writeStdout(document.dump(options.pretty ? 2 : -1));

    switch (result.status) {
    case meowsec::VerificationStatus::Verified:
        return static_cast<int>(meowsec::cli::ExitCode::Success);
    case meowsec::VerificationStatus::Missing:
    case meowsec::VerificationStatus::Unreadable:
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    case meowsec::VerificationStatus::Incomplete:
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    case meowsec::VerificationStatus::Changed:
    case meowsec::VerificationStatus::InvalidManifest:
    case meowsec::VerificationStatus::InvalidCustodyChain:
        return static_cast<int>(meowsec::cli::ExitCode::VerificationFailed);
    }
    return static_cast<int>(meowsec::cli::ExitCode::InternalError);
}

int runTimeline(const meowsec::cli::Options& options) {
    std::error_code ec;
    if (!std::filesystem::exists(options.target, ec) || ec) {
        writeStderr("meowsec: the file '" + meowsec::text::pathToUtf8(options.target) + "' does not exist");
        return static_cast<int>(meowsec::cli::ExitCode::TargetError);
    }

    const meowsec::Timeline timeline = meowsec::collectTimeline(options.target);
    Value document = makeEnvelope("timeline", options.arguments);
    document["timeline"] = meowsec::timelineToJson(timeline);

    Value disclaimer = Value::array();
    disclaimer.push_back("The names follow the MACB notation, the meaning follows the operating system.");
    disclaimer.push_back("Windows does not offer a POSIX inode change time; the 'ctime' of the timeline is the change "
                         "time of the file record (the MFT entry on NTFS).");
    disclaimer.push_back("The creation time of a Windows file is the creation on this volume; it is not necessarily "
                         "the creation time of the original data.");
    disclaimer.push_back("The timestamps come from the file system, they are not the collection time of this tool.");
    document["disclaimer"] = std::move(disclaimer);

    writeStdout(document.dump(options.pretty ? 2 : -1));
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runRam(const meowsec::cli::Options& options) {
    meowsec::RamInspectionOptions ramOptions;
    ramOptions.pid = options.ramPid;
    ramOptions.maxProcesses = options.maxProcesses;
    ramOptions.maxModules = options.maxModules;
    ramOptions.maxRegions = options.maxRegions;

    const meowsec::RamInspectionResult inspection = meowsec::RamInspector::inspect(ramOptions);
    const Value report = meowsec::RamInspector::toJson(inspection, options.arguments);

    writeStdout(report.dump(options.pretty ? 2 : -1));

    std::string writeError;
    if (!writeReport(report, options, writeError)) {
        writeStderr("meowsec: " + writeError);
        return static_cast<int>(meowsec::cli::ExitCode::OutputError);
    }

    if (!inspection.ok) {
        const std::string reason = inspection.errors.empty() ? "live RAM inspection failed" : inspection.errors.front();
        writeStderr("meowsec: " + reason);
        return static_cast<int>(meowsec::cli::ExitCode::InternalError);
    }
    if (inspection.status == "partial") {
        return static_cast<int>(meowsec::cli::ExitCode::PartialSuccess);
    }
    return static_cast<int>(meowsec::cli::ExitCode::Success);
}

int runCommandLine(int argc, wchar_t** argv) {
    const auto arguments = toUtf8Arguments(argc, argv);
    const auto parseResult = meowsec::cli::parse(arguments);

    if (!parseResult.valid) {
        writeStderr("meowsec: " + parseResult.errorMessage);
        return static_cast<int>(meowsec::cli::ExitCode::UsageError);
    }

    const auto& options = parseResult.options;

    switch (options.command) {
    case meowsec::cli::Command::Help:
        writeStdout(meowsec::cli::helpText());
        return static_cast<int>(meowsec::cli::ExitCode::Success);
    case meowsec::cli::Command::Version:
        return runVersion();
    case meowsec::cli::Command::Dependencies: {
        const Value report = buildDependencyReport();
        writeStdout(report.dump(options.pretty ? 2 : -1));
        std::string writeError;
        if (!writeReport(report, options, writeError)) {
            writeStderr("meowsec: " + writeError);
            return static_cast<int>(meowsec::cli::ExitCode::OutputError);
        }
        return static_cast<int>(meowsec::cli::ExitCode::Success);
    }
    case meowsec::cli::Command::History:
        return runHistory(options);
    case meowsec::cli::Command::Manifest:
        return runManifest(options);
    case meowsec::cli::Command::Custody:
        return runCustody(options);
    case meowsec::cli::Command::CustodyVerify:
        return runCustodyVerify(options);
    case meowsec::cli::Command::Verify:
        return runVerify(options);
    case meowsec::cli::Command::Timeline:
        return runTimeline(options);
    case meowsec::cli::Command::Strings: {
        Value report;
        const int code = runStrings(options, report);
        if (code == static_cast<int>(meowsec::cli::ExitCode::Success)) {
            const int historyCode = storeHistory(options, report, "strings", options.target);
            if (historyCode != static_cast<int>(meowsec::cli::ExitCode::Success)) {
                return historyCode;
            }
        }
        return code;
    }
    case meowsec::cli::Command::Entropy: {
        Value report;
        const int code = runEntropy(options, report);
        if (code == static_cast<int>(meowsec::cli::ExitCode::Success)) {
            const int historyCode = storeHistory(options, report, "entropy", options.target);
            if (historyCode != static_cast<int>(meowsec::cli::ExitCode::Success)) {
                return historyCode;
            }
        }
        return code;
    }
    case meowsec::cli::Command::Pe: {
        Value report;
        const int code = runPe(options, report);
        if (code == static_cast<int>(meowsec::cli::ExitCode::Success)) {
            const int historyCode = storeHistory(options, report, "pe", options.target);
            if (historyCode != static_cast<int>(meowsec::cli::ExitCode::Success)) {
                return historyCode;
            }
        }
        return code;
    }
    case meowsec::cli::Command::Carve: {
        Value report;
        const int code = runCarve(options, report);
        if (code == static_cast<int>(meowsec::cli::ExitCode::Success) ||
            code == static_cast<int>(meowsec::cli::ExitCode::PartialSuccess)) {
            const int historyCode = storeHistory(options, report, "carve", options.target);
            if (historyCode != static_cast<int>(meowsec::cli::ExitCode::Success) &&
                code == static_cast<int>(meowsec::cli::ExitCode::Success)) {
                return historyCode;
            }
        }
        return code;
    }
    case meowsec::cli::Command::Ram:
        return runRam(options);
    case meowsec::cli::Command::Analyze: {
        Value report;
        const int code = runAnalyze(options, report);
        if (code == static_cast<int>(meowsec::cli::ExitCode::Success) ||
            code == static_cast<int>(meowsec::cli::ExitCode::PartialSuccess)) {
            const int historyCode = storeHistory(options, report, "analyze", options.target);
            if (historyCode != static_cast<int>(meowsec::cli::ExitCode::Success) &&
                code == static_cast<int>(meowsec::cli::ExitCode::Success)) {
                return historyCode;
            }
        }
        return code;
    }
    case meowsec::cli::Command::Batch: {
        Value report;
        const int code = runBatch(options, report);
        // A partial scan is recorded as well: the history must reflect what
        // was actually analysed.
        if (code == static_cast<int>(meowsec::cli::ExitCode::Success) ||
            code == static_cast<int>(meowsec::cli::ExitCode::PartialSuccess)) {
            const int historyCode = storeHistory(options, report, "batch", options.target);
            if (historyCode != static_cast<int>(meowsec::cli::ExitCode::Success) &&
                code == static_cast<int>(meowsec::cli::ExitCode::Success)) {
                return historyCode;
            }
        }
        return code;
    }
    }

    return static_cast<int>(meowsec::cli::ExitCode::Success);
}


} // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);

    // The logger writes to a file next to the executable (and to stderr if
    // it is enabled); it never writes to stdout, the JSON report stays valid.
    meowsec::logging::initialize();
    if (!meowsec::logging::errorMessage().empty()) {
        // The log file is not available. The analysis continues; the problem
        // is reported on stderr, the report on stdout stays untouched.
        const std::string reason = meowsec::logging::errorMessage();
        meowsec::logging::warn("the log file is not available: " + reason);
        writeStderr("meowsec: the log file is not available: " + reason);
    }
    meowsec::logging::info("meowsec started");

    int exitCode = static_cast<int>(meowsec::cli::ExitCode::Success);
    try {
        exitCode = runCommandLine(argc, argv);
    } catch (const std::exception& error) {
        // An unexpected error is logged; the report on stdout is not
        // contaminated.
        meowsec::logging::error(std::string("an unexpected error occurred: ") + error.what());
        writeStderr("meowsec: an unexpected error occurred");
        exitCode = static_cast<int>(meowsec::cli::ExitCode::InternalError);
    } catch (...) {
        meowsec::logging::error("an unexpected error occurred");
        writeStderr("meowsec: an unexpected error occurred");
        exitCode = static_cast<int>(meowsec::cli::ExitCode::InternalError);
    }

    meowsec::logging::info("meowsec finished");
    meowsec::logging::shutdown();
    return exitCode;
}
