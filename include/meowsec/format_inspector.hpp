// Optional format inspection: the seam for the optional format engines.
//
// The seam follows the pattern of the metadata providers (IMetadataProvider):
// every engine is an independent adapter that reports whether it is available,
// which engine produced a result and what went wrong. An optional engine that
// is missing, broken or unsupported never changes the result of the analysis
// itself: hashing, YARA, the file type identification, the evidence manifest,
// the chain of custody and the verification are not affected by it.
//
// The result carries the engine name and version, so a consumer can always
// tell which engine produced a value. Absent metadata is never presented as
// evidence of anything, and the observations of the engines (for example a
// suspicious path inside an archive) are reported as observations.
#pragma once

#include "meowsec/json.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace meowsec {

// The outcome of an optional format inspection. Every value has a distinct
// meaning; there is no generic "failed".
enum class FormatExtractionStatus {
    Ok,                 // the format was recognised and inspected
    Partial,            // the format was recognised, some information is missing or incomplete
    Unsupported,        // the file is not in a format this engine handles
    Malformed,          // the format was recognised but the file is damaged or truncated
    SizeLimitExceeded,  // the file is larger than the limit of the engine
    TimedOut,           // the engine did not finish in time
    ToolUnavailable,    // the engine or its runtime library is not available
    Failed,             // the engine failed for another reason
};

[[nodiscard]] std::string toString(FormatExtractionStatus status);

struct FormatExtractionError {
    std::string code;
    std::string message;
};

// The result of one optional engine.
struct FormatExtractionResult {
    FormatExtractionStatus status{FormatExtractionStatus::Failed};
    std::string engine{"none"};
    std::string engineVersion;
    // The engine specific result. It is empty when the engine produced nothing.
    json::Value details{json::Value::object()};
    std::vector<FormatExtractionError> errors;
    std::vector<std::string> notes;
};

// The interface of an optional format engine.
class IFormatInspector {
public:
    virtual ~IFormatInspector() = default;

    [[nodiscard]] virtual std::string name() const = 0;

    // True when the engine can be used in this process.
    [[nodiscard]] virtual bool available() const = 0;

    // Human readable status: the version, the reason when it is unavailable.
    [[nodiscard]] virtual std::string statusText() const = 0;

    // Inspects the file. The implementation never modifies the file.
    [[nodiscard]] virtual FormatExtractionResult inspect(const std::filesystem::path& file) = 0;
};

// The JSON projection of a result. This is the shape of the "format_extraction"
// object of the report contract (schema 1.1); it is produced here so that the
// engine results have exactly one serialisation.
[[nodiscard]] json::Value formatExtractionToJson(const FormatExtractionResult& result);

// The archive engine (libarchive). It is only available when the library was
// linked into the build.
[[nodiscard]] std::unique_ptr<IFormatInspector> createArchiveInspector();

// The PDF engine. It drives the helper process that links QPDF.
[[nodiscard]] std::unique_ptr<IFormatInspector> createPdfInspector();

// The audio/video media engine. It drives the helper process that links MediaInfoLib.
[[nodiscard]] std::unique_ptr<IFormatInspector> createMediaInspector();

} // namespace meowsec
