// Parent side of the isolated Exiv2 image metadata helper.
//
// Follows the same helper process model as src/analyzers/pdf_inspector.cpp:
// checks file size and runtime library deployment before starting the child
// process, invokes the helper via CreateProcessW (no shell, safe wide-char
// argument quoting) with a 10-second timeout, bounds stdout at 4 MiB, and
// maps every failure mode to the established FormatExtractionStatus values.
#include "meowsec/exiv2_provider.hpp"

#include "meowsec/logging.hpp"
#include "meowsec/pe_imports.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <windows.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

namespace meowsec {

namespace {

constexpr int kHelperOk = 0;

std::string configuredExiv2Version() {
#ifdef MEOWSEC_EXIV2_VERSION
    return MEOWSEC_EXIV2_VERSION;
#else
    return {};
#endif
}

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

// Inherited by child processes so missing DLLs or parser faults terminate the
// helper immediately instead of blocking on a Windows loader error dialog.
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

std::string joinNames(const std::vector<std::string>& items) {
    std::string out;
    for (const std::string& item : items) {
        if (!out.empty()) {
            out += ", ";
        }
        out += item;
    }
    return out;
}

// Fast read-only header sniff used by Exiv2MetadataProvider to avoid spawning
// a helper process for clearly non-image files (PE, PDF, ZIP, plain text,
// empty files) during analyze and batch runs.
bool looksLikeSupportedImageHeader(const std::filesystem::path& file) {
    std::ifstream stream(file, std::ios::binary);
    if (!stream) {
        return false;
    }
    unsigned char buf[32]{};
    stream.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(sizeof(buf)));
    const std::size_t n = static_cast<std::size_t>(stream.gcount());
    if (n < 2) {
        return false;
    }
    // JPEG (SOI)
    if (buf[0] == 0xFF && buf[1] == 0xD8) {
        return true;
    }
    // BMP
    if (buf[0] == 'B' && buf[1] == 'M') {
        return true;
    }
    // EXV sidecar
    if (n >= 7 && buf[0] == 0xFF && buf[1] == 0x01 && std::memcmp(buf + 2, "Exiv2", 5) == 0) {
        return true;
    }
    if (n < 4) {
        return false;
    }
    // PNG
    if (buf[0] == 0x89 && buf[1] == 'P' && buf[2] == 'N' && buf[3] == 'G') {
        return true;
    }
    // TIFF / DNG / CR2 / NEF / ARW / ORF / RW2
    if ((buf[0] == 'I' && buf[1] == 'I' && (buf[2] == 0x2A || buf[2] == 'R' || buf[2] == 'U')) ||
        (buf[0] == 'M' && buf[1] == 'M' && buf[2] == 0x00 && buf[3] == 0x2A)) {
        return true;
    }
    // GIF
    if (buf[0] == 'G' && buf[1] == 'I' && buf[2] == 'F' && buf[3] == '8') {
        return true;
    }
    // PSD / PSB
    if (buf[0] == '8' && buf[1] == 'B' && buf[2] == 'P' && buf[3] == 'S') {
        return true;
    }
    // PGF / MRW
    if ((buf[0] == 'P' && buf[1] == 'G' && buf[2] == 'F') ||
        (buf[0] == 0x00 && buf[1] == 'M' && buf[2] == 'R' && buf[3] == 'M')) {
        return true;
    }
    // EPS
    if (std::memcmp(buf, "%!PS", 4) == 0 ||
        (buf[0] == 0xC5 && buf[1] == 0xD0 && buf[2] == 0xD3 && buf[3] == 0xC6)) {
        return true;
    }
    // WebP (RIFF....WEBP)
    if (n >= 12 && std::memcmp(buf, "RIFF", 4) == 0 && std::memcmp(buf + 8, "WEBP", 4) == 0) {
        return true;
    }
    // JPEG 2000
    if (n >= 12 && buf[0] == 0x00 && buf[1] == 0x00 && buf[2] == 0x00 && buf[3] == 0x0C &&
        buf[4] == 0x6A && buf[5] == 0x50 && buf[6] == 0x20 && buf[7] == 0x20) {
        return true;
    }
    // Fujifilm RAF
    if (n >= 15 && std::memcmp(buf, "FUJIFILMCCD-RAW", 15) == 0) {
        return true;
    }
    // XMP sidecar
    if (n >= 9 && (std::memcmp(buf, "<?xpacket", 9) == 0 || std::memcmp(buf, "<x:xmpmet", 9) == 0)) {
        return true;
    }
    return false;
}

class Exiv2MetadataProvider final : public IMetadataProvider {
public:
    Exiv2MetadataProvider(std::filesystem::path helperPath, Exiv2InspectionLimits limits)
        : helperPath_(std::move(helperPath)), limits_(limits) {}

    [[nodiscard]] std::string name() const override { return "exiv2"; }

    [[nodiscard]] bool available() const override {
        std::error_code ec;
        if (helperPath_.empty() || !std::filesystem::is_regular_file(helperPath_, ec) || ec) {
            return false;
        }
        return pe::requiredRuntimeLibraries(helperPath_).empty();
    }

    [[nodiscard]] std::string statusText() const override {
        std::error_code ec;
        if (helperPath_.empty() || !std::filesystem::is_regular_file(helperPath_, ec) || ec) {
            return "the Exiv2 helper (meowsec_exiv2_helper.exe) was not found next to meowsec.exe";
        }
        const std::vector<std::string> missing = pe::requiredRuntimeLibraries(helperPath_);
        if (!missing.empty()) {
            return "the Exiv2 helper is missing required runtime libraries: " + joinNames(missing);
        }
        const std::string version = exiv2EngineVersion();
        return "exiv2 helper" + (version.empty() ? std::string() : " (" + version + ")") +
               " (" + text::pathToUtf8(helperPath_) + ")";
    }

    [[nodiscard]] MetadataBundle extract(const std::filesystem::path& file) override {
        MetadataBundle bundle;
        bundle.provider = "exiv2";

        if (!looksLikeSupportedImageHeader(file)) {
            return bundle;
        }

        Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(file, helperPath_, limits_);

        if (outcome.status == FormatExtractionStatus::Ok || outcome.status == FormatExtractionStatus::Partial) {
            bundle.extracted = true;
            bundle.fields = std::move(outcome.fields);
            bundle.notes = std::move(outcome.notes);
            return bundle;
        }

        if (outcome.status == FormatExtractionStatus::Unsupported) {
            // Not a supported image format: let the next provider in the chain handle it cleanly.
            return bundle;
        }

        const std::string statusTag = std::string("[exiv2:") + toString(outcome.status) + "] ";
        if (!outcome.errors.empty()) {
            for (const auto& err : outcome.errors) {
                bundle.notes.push_back(statusTag + err.message);
            }
        } else {
            bundle.notes.push_back(statusTag + "image metadata extraction did not complete");
        }
        for (const auto& note : outcome.notes) {
            bundle.notes.push_back(note);
        }
        return bundle;
    }

private:
    std::filesystem::path helperPath_;
    Exiv2InspectionLimits limits_;
};

} // namespace

std::string exiv2EngineVersion() {
    return configuredExiv2Version();
}

std::filesystem::path exiv2HelperPath() {
    const std::filesystem::path directory = executableDirectory();
    if (directory.empty()) {
        return {};
    }
    return directory / "meowsec_exiv2_helper.exe";
}

bool exiv2HelperAvailable() {
    std::error_code ec;
    const std::filesystem::path helper = exiv2HelperPath();
    if (helper.empty() || !std::filesystem::is_regular_file(helper, ec) || ec) {
        return false;
    }
    return pe::requiredRuntimeLibraries(helper).empty();
}

Exiv2InspectionOutcome inspectImageWithExiv2Helper(const std::filesystem::path& file,
                                                   const std::filesystem::path& helper,
                                                   const Exiv2InspectionLimits& limits) {
    Exiv2InspectionOutcome outcome;
    outcome.engineVersion = configuredExiv2Version();

    std::error_code ec;
    if (!std::filesystem::is_regular_file(file, ec) || ec) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"file_not_found", "the file does not exist or is not a regular file"});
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
        outcome.errors.push_back(
            {"size_limit_exceeded",
             "the image is " + std::to_string(size) + " bytes and the limit of the Exiv2 helper is " +
                 std::to_string(limits.maxInputBytes) + " bytes"});
        outcome.notes.emplace_back("the file was not sent to the Exiv2 parser");
        return outcome;
    }

    if (helper.empty() || !std::filesystem::is_regular_file(helper, ec) || ec) {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back(
            {"helper_not_found",
             "the Exiv2 helper (meowsec_exiv2_helper.exe) was not found next to meowsec.exe"});
        outcome.notes.emplace_back("image metadata was not extracted by Exiv2; the analysis continues with fallback");
        logging::warn("the Exiv2 helper was not found next to the executable");
        return outcome;
    }

    const std::vector<std::string> missingLibraries = pe::requiredRuntimeLibraries(helper);
    if (!missingLibraries.empty()) {
        const std::string missing = joinNames(missingLibraries);
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back(
            {"helper_runtime_missing",
             "the runtime libraries of the Exiv2 helper are missing next to meowsec.exe: " + missing});
        outcome.notes.emplace_back("image metadata was not extracted by Exiv2; the analysis continues with fallback");
        logging::warn("the runtime libraries of the Exiv2 helper are missing: " + missing);
        return outcome;
    }

    ProcessOptions options;
    options.separateErrorStream = true;
    const ScopedErrorMode errorMode;
    const ProcessResult result = runProcess(helper, {text::pathToUtf8(file)}, limits.timeout, options);

    if (!result.started) {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back({"helper_not_started",
                                  "the Exiv2 helper could not be started: " + result.errorMessage});
        return outcome;
    }

    if (result.timedOut) {
        outcome.status = FormatExtractionStatus::TimedOut;
        outcome.errors.push_back({"helper_timeout",
                                  "the Exiv2 helper did not finish within " +
                                      std::to_string(limits.timeout.count()) + " ms and was terminated"});
        outcome.notes.emplace_back("the helper process was killed; the evidence file was not modified");
        logging::warn("the Exiv2 helper was terminated after the time limit");
        return outcome;
    }

    if (result.stdoutText.size() > limits.maxHelperOutputBytes) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"helper_output_too_large",
                                  "the Exiv2 helper wrote " + std::to_string(result.stdoutText.size()) +
                                      " bytes, which exceeds the accepted " +
                                      std::to_string(limits.maxHelperOutputBytes) + " bytes"});
        return outcome;
    }

    const auto parsed = json::parse(result.stdoutText);
    if (!parsed.has_value() || !parsed->is_object()) {
        outcome.status = FormatExtractionStatus::Failed;
        const std::string reason = parsed.has_value() ? std::string("top-level JSON value is not an object")
                                                      : parsed.error().what();
        outcome.errors.push_back({"invalid_helper_output",
                                  "the output of the Exiv2 helper is not a valid JSON object: " + reason});
        if (result.exitCode != kHelperOk) {
            outcome.errors.push_back({"helper_exit_code",
                                      "the Exiv2 helper exited with code " + std::to_string(result.exitCode)});
        }
        if (!result.stderrText.empty()) {
            outcome.notes.emplace_back("the Exiv2 helper wrote to stderr: " + text::trim(result.stderrText));
        }
        return outcome;
    }

    const json::Value& document = *parsed;
    const json::Value* statusValue = json::find(document, "status");
    if (statusValue == nullptr || !statusValue->is_string()) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"invalid_helper_output", "the Exiv2 helper JSON omitted the 'status' field"});
        return outcome;
    }

    const std::string helperStatus = json::asString(*statusValue);
    if (const json::Value* ver = json::find(document, "engine_version"); ver != nullptr && ver->is_string()) {
        const std::string reportedVer = json::asString(*ver);
        if (!reportedVer.empty()) {
            outcome.engineVersion = reportedVer;
        }
    }

    if (helperStatus == "ok") {
        outcome.status = FormatExtractionStatus::Ok;
    } else if (helperStatus == "partial") {
        outcome.status = FormatExtractionStatus::Partial;
    } else if (helperStatus == "unsupported") {
        outcome.status = FormatExtractionStatus::Unsupported;
    } else if (helperStatus == "malformed") {
        outcome.status = FormatExtractionStatus::Malformed;
    } else if (helperStatus == "size-limit-exceeded" || helperStatus == "too-large") {
        outcome.status = FormatExtractionStatus::SizeLimitExceeded;
    } else if (helperStatus == "timeout") {
        outcome.status = FormatExtractionStatus::TimedOut;
    } else if (helperStatus == "tool-unavailable") {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
    } else {
        outcome.status = FormatExtractionStatus::Failed;
    }

    if (const json::Value* hasMeta = json::find(document, "has_metadata"); hasMeta != nullptr) {
        outcome.hasMetadata = json::asBoolean(*hasMeta);
    }
    if (const json::Value* trunc = json::find(document, "truncated"); trunc != nullptr) {
        outcome.truncated = json::asBoolean(*trunc);
    }

    if (const json::Value* helperError = json::find(document, "error");
        helperError != nullptr && helperError->is_object()) {
        const json::Value* code = json::find(*helperError, "code");
        const json::Value* message = json::find(*helperError, "message");
        outcome.errors.push_back({code != nullptr ? json::asString(*code) : "helper_error",
                                  message != nullptr ? json::asString(*message) : std::string()});
    }

    if (const json::Value* helperWarnings = json::find(document, "warnings");
        helperWarnings != nullptr && helperWarnings->is_array()) {
        for (const json::Value& warning : *helperWarnings) {
            if (warning.is_string()) {
                outcome.notes.emplace_back("Exiv2 parser warning: " + json::asString(warning));
            }
        }
    }

    // Assemble metadata.fields from normalized properties and non-empty raw
    // metadata namespaces. Never fabricate keys that were not present.
    json::Value fields = json::Value::object();
    if (const json::Value* normalized = json::find(document, "normalized");
        normalized != nullptr && normalized->is_object()) {
        for (auto it = normalized->begin(); it != normalized->end(); ++it) {
            fields[it.key()] = it.value();
        }
    }
    if (const json::Value* exif = json::find(document, "exif");
        exif != nullptr && exif->is_object() && !exif->empty()) {
        fields["Exif"] = *exif;
    }
    if (const json::Value* iptc = json::find(document, "iptc");
        iptc != nullptr && iptc->is_object() && !iptc->empty()) {
        fields["Iptc"] = *iptc;
    }
    if (const json::Value* xmp = json::find(document, "xmp");
        xmp != nullptr && xmp->is_object() && !xmp->empty()) {
        fields["Xmp"] = *xmp;
    }
    outcome.fields = std::move(fields);

    if (result.exitCode != kHelperOk &&
        (outcome.status == FormatExtractionStatus::Ok || outcome.status == FormatExtractionStatus::Partial)) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"helper_exit_code",
                                  "the Exiv2 helper exited abnormally with code " + std::to_string(result.exitCode)});
        if (!result.stderrText.empty()) {
            outcome.notes.emplace_back("the Exiv2 helper wrote to stderr: " + text::trim(result.stderrText));
        }
        return outcome;
    }

    if (outcome.status == FormatExtractionStatus::Partial || outcome.truncated) {
        outcome.status = FormatExtractionStatus::Partial;
        outcome.notes.emplace_back(
            "Exiv2 metadata output was truncated at helper tag or value bounds; partial metadata is reported");
    } else if (outcome.status == FormatExtractionStatus::Ok && !outcome.hasMetadata) {
        outcome.notes.emplace_back(
            "Exiv2 inspected the image; no EXIF, IPTC, or XMP metadata tags were present");
    }

    return outcome;
}

std::unique_ptr<IMetadataProvider> createExiv2Provider(std::filesystem::path helperPath,
                                                       Exiv2InspectionLimits limits) {
    return std::make_unique<Exiv2MetadataProvider>(std::move(helperPath), limits);
}

std::unique_ptr<IMetadataProvider> createExiv2Provider() {
    return createExiv2Provider(exiv2HelperPath());
}

} // namespace meowsec
