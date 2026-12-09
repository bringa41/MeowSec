// The MediaInfo format engine: read-only container and stream metadata
// inspection for audio and video files via an isolated helper process
// (`meowsec_media_helper.exe`).
//
// Design (M14 owner decisions):
//   * Integrated through IFormatInspector (reports under `format_extraction`,
//     preserving the ExifTool -> Exiv2 -> built-in metadata chain untouched).
//   * MediaInfoLib 26.1 (BSD-2-Clause) is linked ONLY into
//     `meowsec_media_helper.exe`, never into `meowsec.exe` or `meowsec_core.lib`.
//   * Streams via MediaInfo_Open_Buffer_* in 64 KiB chunks (max 16 MiB fed,
//     max 64 seeks) with no full-file buffering, 10-second timeout, 4 MiB
//     stdout cap, and controlled helper working directory.
//   * Never performs playback, frame extraction, thumbnails, transcoding, or
//     evidence modification.
#pragma once

#include "meowsec/format_inspector.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>

namespace meowsec {

// Resource limits enforced for every MediaInfo helper invocation (M14).
struct MediaInspectionLimits {
    // Hard per-file timeout (10 seconds by default).
    std::chrono::milliseconds timeout{std::chrono::seconds(10)};
    // Maximum serialized JSON stdout accepted from the helper (4 MiB).
    std::size_t maxHelperOutputBytes{4u * 1024u * 1024u};
    // Maximum cumulative bytes streamed into MediaInfo_Open_Buffer_* (16 MiB).
    std::uint64_t maxReadBytes{16ull * 1024ull * 1024ull};
    // Maximum seek operations permitted during bounded streaming (64).
    std::size_t maxSeeks{64u};
};

// Detailed outcome of one MediaInfo helper invocation.
struct MediaInspectionOutcome {
    FormatExtractionStatus status{FormatExtractionStatus::Failed};
    std::string engineVersion;
    json::Value details{json::Value::object()};
    std::vector<FormatExtractionError> errors;
    std::vector<std::string> notes;
};

// Inspects `file` using the helper at `helper`. The helper path is a parameter
// so tests can substitute a fake helper for timeouts, crashes, invalid JSON,
// and oversized outputs.
[[nodiscard]] MediaInspectionOutcome inspectMediaWithHelper(
    const std::filesystem::path& file,
    const std::filesystem::path& helper,
    const MediaInspectionLimits& limits = {});

// Default helper path: meowsec_media_helper.exe next to the running binary.
[[nodiscard]] std::filesystem::path mediaHelperPath();

// MediaInfoLib version compiled into the helper, or empty when not built.
[[nodiscard]] std::string mediaEngineVersion();

// True when meowsec_media_helper.exe exists next to the executable and all of
// its non-system runtime DLLs are present.
[[nodiscard]] bool mediaHelperAvailable();

} // namespace meowsec
