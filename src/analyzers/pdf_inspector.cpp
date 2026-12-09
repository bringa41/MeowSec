// The PDF engine: the parent side of the helper process.
//
// The engine checks the size of the document before it starts the helper, runs
// the helper with a hard time limit, accepts the JSON document that the
// helper writes to stdout and turns it into a result. Every failure mode has
// its own status: the helper is missing, it timed out, it crashed, it wrote
// something that is not JSON, the document is too large or the document is
// not a PDF at all.
#include "meowsec/pdf_inspector.hpp"

#include "meowsec/logging.hpp"
#include "meowsec/pe_imports.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <windows.h>

#include <filesystem>
#include <system_error>

namespace meowsec {

namespace {

// The version of the engine is the version of QPDF that the helper was built
// with; the helper itself does not report its own version.
std::string PdfInspectorEngineVersion() {
#ifdef MEOWSEC_QPDF_VERSION
    return MEOWSEC_QPDF_VERSION;
#else
    return {};
#endif
}

// The exit codes of the helper; they are part of the internal protocol.
constexpr int kHelperOk = 0;
constexpr int kHelperInternalError = 1;
constexpr int kHelperUnsupported = 2;
constexpr int kHelperMalformed = 3;
constexpr int kHelperTooLarge = 4;

std::filesystem::path executableDirectory() {
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const DWORD written = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (written == 0) {
            return {};
        }
        if (written < buffer.size()) {
            buffer.resize(written);
            break;
        }
        buffer.resize(buffer.size() * 2);
    }
    return std::filesystem::path(buffer).parent_path();
}

// The error mode of the process for the time of a child process. The child
// inherits it: with SEM_FAILCRITICALERRORS a missing library terminates the
// child instead of showing the modal dialog of the loader.
class ScopedErrorMode {
public:
    ScopedErrorMode()
        : previous_(SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)) {}

    ~ScopedErrorMode() { SetErrorMode(previous_); }

    ScopedErrorMode(const ScopedErrorMode&) = delete;
    ScopedErrorMode& operator=(const ScopedErrorMode&) = delete;

private:
    UINT previous_;
};

} // namespace

std::string pdfEngineVersion() {
    return PdfInspectorEngineVersion();
}

std::filesystem::path pdfHelperPath() {
    const std::filesystem::path directory = executableDirectory();
    if (directory.empty()) {
        return {};
    }
    return directory / "meowsec_pdf_helper.exe";
}

PdfInspectionOutcome inspectPdfWithHelper(const std::filesystem::path& file,
                                           const std::filesystem::path& helper,
                                           const PdfInspectionLimits& limits) {
    PdfInspectionOutcome outcome;
    outcome.engineVersion = PdfInspectorEngineVersion();

    // The size is checked before the helper is started: a document that is
    // too large is not sent to the parser at all.
    std::error_code ec;
    if (!std::filesystem::is_regular_file(file, ec) || ec) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"file_not_found", "the file does not exist or is not a regular file"});
        outcome.notes.emplace_back("the document was not inspected");
        return outcome;
    }
    const auto size = std::filesystem::file_size(file, ec);
    if (ec) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"file_not_readable", "the size of the file could not be determined"});
        return outcome;
    }
    if (static_cast<std::uint64_t>(size) > limits.maxInputBytes) {
        outcome.status = FormatExtractionStatus::SizeLimitExceeded;
        outcome.errors.push_back({"size_limit_exceeded",
                                  "the document is " + std::to_string(size) + " bytes and the limit of the PDF "
                                  "engine is " + std::to_string(limits.maxInputBytes) + " bytes"});
        outcome.notes.emplace_back("the document was not sent to the PDF parser");
        return outcome;
    }

    if (helper.empty() || !std::filesystem::is_regular_file(helper, ec) || ec) {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back({"helper_not_found",
                                  "the PDF helper (meowsec_pdf_helper.exe) was not found next to meowsec.exe"});
        outcome.notes.emplace_back("the document was not inspected; the analysis of this file is otherwise complete");
        logging::warn("the PDF helper was not found next to the executable");
        return outcome;
    }

    // The deployment check: every runtime library that the helper needs has
    // to lie next to the executable. If one of them is missing, the helper
    // is not started at all: the Windows loader would terminate the process
    // and would show a modal dialog, which would block the command line
    // interface and the Qt front end.
    const std::vector<std::string> missingLibraries = pe::requiredRuntimeLibraries(helper);
    if (!missingLibraries.empty()) {
        std::string missing;
        for (const std::string& name : missingLibraries) {
            if (!missing.empty()) {
                missing += ", ";
            }
            missing += name;
        }
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back({"helper_runtime_missing",
                                  "the runtime libraries of the PDF helper are missing next to meowsec.exe: " + missing});
        outcome.notes.emplace_back("the document was not inspected; the analysis of this file is otherwise complete");
        logging::warn("the runtime libraries of the PDF helper are missing: " + missing);
        return outcome;
    }

    ProcessOptions options;
    options.separateErrorStream = true;
    // The error mode is inherited by the child process, so that a missing
    // library terminates the helper instead of showing the modal dialog of
    // the loader, which would block the front end.
    const ScopedErrorMode errorMode;
    const ProcessResult result = runProcess(helper, {text::pathToUtf8(file)}, limits.timeout, options);

    if (!result.started) {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back({"helper_not_started", "the PDF helper could not be started: " + result.errorMessage});
        return outcome;
    }
    if (result.timedOut) {
        outcome.status = FormatExtractionStatus::TimedOut;
        outcome.errors.push_back({"helper_timeout",
                                  "the PDF helper did not finish within " +
                                      std::to_string(limits.timeout.count()) + " ms and was terminated"});
        outcome.notes.emplace_back("the process was killed; the document was not modified");
        logging::warn("the PDF helper was terminated after the time limit");
        return outcome;
    }
    if (result.stdoutText.size() > limits.maxHelperOutputBytes) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"helper_output_too_large",
                                  "the PDF helper wrote " + std::to_string(result.stdoutText.size()) +
                                      " bytes, which is more than the accepted " +
                                      std::to_string(limits.maxHelperOutputBytes) + " bytes"});
        return outcome;
    }

    const auto parsed = json::parse(result.stdoutText);
    if (!parsed.has_value()) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"invalid_helper_output",
                                  "the output of the PDF helper is not a JSON document: " + parsed.error().what()});
        if (result.exitCode != kHelperOk) {
            outcome.errors.push_back({"helper_exit_code",
                                      "the PDF helper exited with the code " + std::to_string(result.exitCode)});
        }
        if (!result.stderrText.empty()) {
            outcome.notes.emplace_back("the helper wrote to stderr: " + text::trim(result.stderrText));
        }
        return outcome;
    }

    const json::Value& document = *parsed;
    const std::string helperStatus = json::asString(document.at("status"));
    const json::Value* helperError = json::find(document, "error");
    const json::Value* helperWarnings = json::find(document, "warnings");

    if (helperStatus == "ok") {
        outcome.status = FormatExtractionStatus::Ok;
    } else if (helperStatus == "partial") {
        outcome.status = FormatExtractionStatus::Partial;
    } else if (helperStatus == "unsupported") {
        outcome.status = FormatExtractionStatus::Unsupported;
    } else if (helperStatus == "malformed") {
        outcome.status = FormatExtractionStatus::Malformed;
    } else if (helperStatus == "too-large") {
        outcome.status = FormatExtractionStatus::SizeLimitExceeded;
    } else {
        outcome.status = FormatExtractionStatus::Failed;
    }

    if (helperError != nullptr && helperError->is_object()) {
        const json::Value* code = json::find(*helperError, "code");
        const json::Value* message = json::find(*helperError, "message");
        outcome.errors.push_back({code != nullptr ? json::asString(*code) : "helper_error",
                                  message != nullptr ? json::asString(*message) : std::string()});
    }

    if (helperWarnings != nullptr && helperWarnings->is_array()) {
        for (const json::Value& warning : *helperWarnings) {
            const json::Value* message = json::find(warning, "message");
            outcome.notes.emplace_back("the PDF parser reported: " +
                                       (message != nullptr ? json::asString(*message) : std::string("a warning")));
        }
    }

    // The details of the result: the version, the number of pages, the
    // encryption state and the document information.
    json::Value details = json::Value::object();
    const json::Value* pdfVersion = json::find(document, "pdf_version");
    if (pdfVersion != nullptr) {
        details["pdf_version"] = *pdfVersion;
    }
    const json::Value* pageCount = json::find(document, "page_count");
    details["page_count"] = pageCount != nullptr ? *pageCount : json::Value();
    const json::Value* encrypted = json::find(document, "encrypted");
    details["encrypted"] = encrypted != nullptr ? *encrypted : json::Value();
    const json::Value* linearized = json::find(document, "linearized");
    details["linearized"] = linearized != nullptr ? *linearized : json::Value();
    const json::Value* information = json::find(document, "document_information");
    details["document_information"] = information != nullptr ? *information : json::Value::object();
    outcome.details = std::move(details);

    if (result.exitCode != kHelperOk) {
        if (outcome.status == FormatExtractionStatus::Ok) {
            outcome.status = FormatExtractionStatus::Failed;
        }
        outcome.errors.push_back({"helper_exit_code",
                                  "the PDF helper exited with the code " + std::to_string(result.exitCode)});
        if (!result.stderrText.empty()) {
            outcome.notes.emplace_back("the helper wrote to stderr: " + text::trim(result.stderrText));
        }
    }

    return outcome;
}

namespace {

class PdfInspector final : public IFormatInspector {
public:
    [[nodiscard]] std::string name() const override { return "qpdf"; }

    [[nodiscard]] bool available() const override {
        return std::filesystem::is_regular_file(helperPath());
    }

    [[nodiscard]] std::string statusText() const override {
        const std::filesystem::path helper = helperPath();
        if (helper.empty() || !available()) {
            return "the PDF helper (meowsec_pdf_helper.exe) was not found next to meowsec.exe; "
                   "PDF documents are not inspected";
        }
        return "the PDF helper (QPDF " + helperEngineVersion() + ") lies next to meowsec.exe; it runs in its "
               "own process with a hard time limit";
    }

    [[nodiscard]] FormatExtractionResult inspect(const std::filesystem::path& file) override {
        FormatExtractionResult result;
        result.engine = name();
        result.engineVersion = helperEngineVersion();

        const PdfInspectionOutcome outcome = inspectPdfWithHelper(file, helperPath());
        result.status = outcome.status;
        result.details = outcome.details;
        result.errors = outcome.errors;
        result.notes = outcome.notes;
        return result;
    }

private:
    [[nodiscard]] static std::filesystem::path helperPath() { return pdfHelperPath(); }
    [[nodiscard]] static std::string helperEngineVersion() {
#ifdef MEOWSEC_QPDF_VERSION
        return MEOWSEC_QPDF_VERSION;
#else
        return {};
#endif
    }
};

} // namespace

std::unique_ptr<IFormatInspector> createPdfInspector() {
    return std::make_unique<PdfInspector>();
}

} // namespace meowsec
