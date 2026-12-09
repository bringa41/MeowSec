// Parent side of the isolated MediaInfo audio/video format inspector.
//
// Checks helper deployment (executable + required runtime DLLs) before
// spawning, launches meowsec_media_helper.exe via CreateProcessW with a
// controlled working directory (never the evidence folder), enforces the
// 10-second timeout and 4 MiB stdout cap, and projects the helper JSON into
// FormatExtractionResult under the established status vocabulary.
#include "meowsec/media_inspector.hpp"

#include "meowsec/logging.hpp"
#include "meowsec/pe_imports.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <windows.h>

#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

namespace meowsec {

namespace {

constexpr int kHelperOk = 0;
constexpr std::uint64_t kDefaultMaxReadBytes = 16ull * 1024ull * 1024ull;
constexpr std::size_t kDefaultMaxSeeks = 64u;

std::string configuredMediaInfoVersion() {
#ifdef MEOWSEC_MEDIAINFO_VERSION
    return MEOWSEC_MEDIAINFO_VERSION;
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

class MediaInspector final : public IFormatInspector {
public:
    [[nodiscard]] std::string name() const override { return "mediainfo"; }

    [[nodiscard]] bool available() const override { return mediaHelperAvailable(); }

    [[nodiscard]] std::string statusText() const override {
        std::error_code ec;
        const std::filesystem::path helper = mediaHelperPath();
        if (helper.empty() || !std::filesystem::is_regular_file(helper, ec) || ec) {
            return "the MediaInfo helper (meowsec_media_helper.exe) was not found next to meowsec.exe; "
                   "audio and video containers are not inspected";
        }
        const std::vector<std::string> missing = pe::requiredRuntimeLibraries(helper);
        if (!missing.empty()) {
            return "the MediaInfo helper is missing required runtime libraries: " + joinNames(missing);
        }
        return "the MediaInfo helper (MediaInfoLib " + mediaEngineVersion() +
               ") lies next to meowsec.exe; it runs in its own process with bounded streaming and a 10 s timeout";
    }

    [[nodiscard]] FormatExtractionResult inspect(const std::filesystem::path& file) override {
        FormatExtractionResult result;
        result.engine = name();
        result.engineVersion = mediaEngineVersion();

        const MediaInspectionOutcome outcome = inspectMediaWithHelper(file, mediaHelperPath());
        result.status = outcome.status;
        if (!outcome.engineVersion.empty()) {
            result.engineVersion = outcome.engineVersion;
        }
        result.details = outcome.details;
        result.errors = outcome.errors;
        result.notes = outcome.notes;
        return result;
    }
};

} // namespace

std::string mediaEngineVersion() {
    return configuredMediaInfoVersion();
}

std::filesystem::path mediaHelperPath() {
    const std::filesystem::path directory = executableDirectory();
    if (directory.empty()) {
        return {};
    }
    return directory / "meowsec_media_helper.exe";
}

bool mediaHelperAvailable() {
    std::error_code ec;
    const std::filesystem::path helper = mediaHelperPath();
    if (helper.empty() || !std::filesystem::is_regular_file(helper, ec) || ec) {
        return false;
    }
    return pe::requiredRuntimeLibraries(helper).empty();
}

MediaInspectionOutcome inspectMediaWithHelper(const std::filesystem::path& file,
                                              const std::filesystem::path& helper,
                                              const MediaInspectionLimits& limits) {
    MediaInspectionOutcome outcome;
    outcome.engineVersion = configuredMediaInfoVersion();

    std::error_code ec;
    if (!std::filesystem::is_regular_file(file, ec) || ec) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"file_not_found", "the file does not exist or is not a regular file"});
        outcome.notes.emplace_back("the media file was not inspected");
        return outcome;
    }

    if (helper.empty() || !std::filesystem::is_regular_file(helper, ec) || ec) {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back({"helper_not_found",
                                  "the MediaInfo helper (meowsec_media_helper.exe) was not found next to meowsec.exe"});
        outcome.notes.emplace_back("the media file was not inspected; the analysis of this file is otherwise complete");
        logging::warn("the MediaInfo helper was not found next to the executable");
        return outcome;
    }

    const std::vector<std::string> missingLibraries = pe::requiredRuntimeLibraries(helper);
    if (!missingLibraries.empty()) {
        const std::string missing = joinNames(missingLibraries);
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back(
            {"helper_runtime_missing",
             "the runtime libraries of the MediaInfo helper are missing next to meowsec.exe: " + missing});
        outcome.notes.emplace_back("the media file was not inspected; the analysis of this file is otherwise complete");
        logging::warn("the runtime libraries of the MediaInfo helper are missing: " + missing);
        return outcome;
    }

    std::vector<std::string> arguments = {text::pathToUtf8(file)};
    if (limits.maxReadBytes != kDefaultMaxReadBytes) {
        arguments.emplace_back("--max-read-bytes");
        arguments.push_back(std::to_string(limits.maxReadBytes));
    }
    if (limits.maxSeeks != kDefaultMaxSeeks) {
        arguments.emplace_back("--max-seeks");
        arguments.push_back(std::to_string(limits.maxSeeks));
    }

    ProcessOptions options;
    options.separateErrorStream = true;
    // Run the helper in its own installation directory rather than the caller's
    // or evidence directory so MediaInfoLib never reads sidecar files from the
    // evidence folder.
    options.workingDirectory = helper.parent_path();

    const ScopedErrorMode errorMode;
    const ProcessResult result = runProcess(helper, arguments, limits.timeout, options);

    if (!result.started) {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
        outcome.errors.push_back({"helper_not_started",
                                  "the MediaInfo helper could not be started: " + result.errorMessage});
        return outcome;
    }

    if (result.timedOut) {
        outcome.status = FormatExtractionStatus::TimedOut;
        outcome.errors.push_back({"helper_timeout",
                                  "the MediaInfo helper did not finish within " +
                                      std::to_string(limits.timeout.count()) + " ms and was terminated"});
        outcome.notes.emplace_back("the helper process was killed; the evidence file was not modified");
        logging::warn("the MediaInfo helper was terminated after the time limit");
        return outcome;
    }

    if (result.stdoutText.size() > limits.maxHelperOutputBytes) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"helper_output_too_large",
                                  "the MediaInfo helper wrote " + std::to_string(result.stdoutText.size()) +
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
                                  "the output of the MediaInfo helper is not a valid JSON object: " + reason});
        if (result.exitCode != kHelperOk) {
            outcome.errors.push_back({"helper_exit_code",
                                      "the MediaInfo helper exited with code " + std::to_string(result.exitCode)});
        }
        if (!result.stderrText.empty()) {
            outcome.notes.emplace_back("the MediaInfo helper wrote to stderr: " + text::trim(result.stderrText));
        }
        return outcome;
    }

    const json::Value& document = *parsed;
    const json::Value* statusValue = json::find(document, "status");
    if (statusValue == nullptr || !statusValue->is_string()) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"invalid_helper_output", "the MediaInfo helper JSON omitted the 'status' field"});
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
    } else if (helperStatus == "size-limit-exceeded") {
        outcome.status = FormatExtractionStatus::SizeLimitExceeded;
    } else if (helperStatus == "timeout") {
        outcome.status = FormatExtractionStatus::TimedOut;
    } else if (helperStatus == "tool-unavailable") {
        outcome.status = FormatExtractionStatus::ToolUnavailable;
    } else {
        outcome.status = FormatExtractionStatus::Failed;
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
                outcome.notes.push_back(json::asString(warning));
            }
        }
    }

    json::Value details = json::Value::object();
    if (const json::Value* general = json::find(document, "general"); general != nullptr) {
        details["general"] = *general;
    }
    if (const json::Value* counts = json::find(document, "stream_counts"); counts != nullptr) {
        details["stream_counts"] = *counts;
    }
    if (const json::Value* videos = json::find(document, "video_streams"); videos != nullptr) {
        details["video_streams"] = *videos;
    }
    if (const json::Value* audios = json::find(document, "audio_streams"); audios != nullptr) {
        details["audio_streams"] = *audios;
    }
    if (const json::Value* texts = json::find(document, "text_streams"); texts != nullptr) {
        details["text_streams"] = *texts;
    }
    if (const json::Value* streaming = json::find(document, "streaming"); streaming != nullptr) {
        details["streaming"] = *streaming;
    }
    if (const json::Value* truncated = json::find(document, "truncated"); truncated != nullptr) {
        details["truncated"] = *truncated;
    }
    outcome.details = std::move(details);

    if (result.exitCode != kHelperOk &&
        (outcome.status == FormatExtractionStatus::Ok || outcome.status == FormatExtractionStatus::Partial)) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"helper_exit_code",
                                  "the MediaInfo helper exited abnormally with code " + std::to_string(result.exitCode)});
        if (!result.stderrText.empty()) {
            outcome.notes.emplace_back("the MediaInfo helper wrote to stderr: " + text::trim(result.stderrText));
        }
        return outcome;
    }

    return outcome;
}

std::unique_ptr<IFormatInspector> createMediaInspector() {
    return std::make_unique<MediaInspector>();
}

} // namespace meowsec
