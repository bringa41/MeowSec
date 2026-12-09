// Exiv2 image metadata provider driven through an isolated helper process
// (`meowsec_exiv2_helper.exe`).
//
// Exiv2 is GPL-2.0-or-later and parses untrusted image containers. Isolating
// it in a helper executable keeps meowsec.exe MIT-licensed, enforces a hard
// timeout and output cap, and contains parser faults outside the analysis
// process (M10.1 decisions R-3, R-4, R-5).
#pragma once

#include "meowsec/format_inspector.hpp"
#include "meowsec/json.hpp"
#include "meowsec/metadata_extractor.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace meowsec {

// Resource limits enforced for every Exiv2 helper invocation (M10.1 §0.1.4).
struct Exiv2InspectionLimits {
    // Maximum input image size sent to the helper (64 MiB).
    std::uint64_t maxInputBytes{64ull * 1024ull * 1024ull};
    // Hard per-file timeout (10 seconds by default).
    std::chrono::milliseconds timeout{std::chrono::seconds(10)};
    // Maximum serialized JSON stdout accepted from the helper (4 MiB).
    std::size_t maxHelperOutputBytes{4u * 1024u * 1024u};
};

// Detailed outcome of one Exiv2 helper invocation, using the established
// FormatExtractionStatus vocabulary.
struct Exiv2InspectionOutcome {
    FormatExtractionStatus status{FormatExtractionStatus::Failed};
    std::string engineVersion;
    bool hasMetadata{false};
    bool truncated{false};
    json::Value fields{json::Value::object()};
    std::vector<FormatExtractionError> errors;
    std::vector<std::string> notes;
};

// Runs the Exiv2 helper at `helper` against `file` with the given limits.
// The helper path is a parameter so tests can substitute a fake helper to
// exercise timeouts, crashes, malformed JSON, and oversized outputs.
[[nodiscard]] Exiv2InspectionOutcome inspectImageWithExiv2Helper(
    const std::filesystem::path& file,
    const std::filesystem::path& helper,
    const Exiv2InspectionLimits& limits = {});

// Default helper path: meowsec_exiv2_helper.exe next to the running binary.
[[nodiscard]] std::filesystem::path exiv2HelperPath();

// Exiv2 version compiled into the helper, or empty if Exiv2 was not built.
[[nodiscard]] std::string exiv2EngineVersion();

// True when meowsec_exiv2_helper.exe exists next to the executable and all of
// its non-system runtime DLLs are present.
[[nodiscard]] bool exiv2HelperAvailable();

// Creates an Exiv2 metadata provider using a custom helper path and limits
// (primarily for tests).
[[nodiscard]] std::unique_ptr<IMetadataProvider> createExiv2Provider(
    std::filesystem::path helperPath,
    Exiv2InspectionLimits limits = {});

} // namespace meowsec
