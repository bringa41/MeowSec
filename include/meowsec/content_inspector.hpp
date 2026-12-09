// The seam of the configurable, file agnostic analyses.
//
// The optional format engines use IFormatInspector, the metadata providers
// use IMetadataProvider. Both seams describe an engine that decides on its
// own whether it applies to a file. The analyses of this seam are different:
// the strings extraction and the entropy analysis apply to **every** file and
// are configured by the caller (the minimum length, the block size, the
// limits). A format engine would have to carry options that it does not
// understand, so the configurable analyses get their own small seam.
//
// The rules that hold for every implementation of the seam:
//   - the file is only read, never written and never executed,
//   - the memory and the output are bounded by the options,
//   - a limit that is reached is reported (the status, a note or an error),
//     never silently ignored,
//   - the result carries the name and the version of the engine, so a
//     consumer can always tell which engine produced a value.
#pragma once

#include "meowsec/json.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

// The status of a content inspection. The vocabulary is the one of the
// released reports, so that a consumer reads the same words everywhere.
enum class ContentInspectionStatus {
    Ok,                // the analysis completed, nothing was cut
    Partial,           // the analysis completed, a list or a single string was cut
    SizeLimitExceeded, // the input is larger than the limit of the analysis
    Failed,            // the file could not be read
};

[[nodiscard]] std::string toString(ContentInspectionStatus status);

// The limits of the analyses. Every value is a limit that the analysis obeys;
// the default is the value that the owner approved (see
// docs/M10_IMPLEMENTATION_ROADMAP.md, section 0.1).
struct ContentInspectionOptions {
    // The strings extraction.
    std::size_t minLength{4};             // the minimum number of characters of a string
    std::size_t maxResults{10000};        // the maximum number of reported strings
    std::size_t maxResultBytes{4096};     // the maximum length of the text of one string
    std::size_t maxOutputBytes{10u * 1024u * 1024u}; // the maximum size of the serialised result
    // The entropy analysis.
    std::size_t blockSize{4096};          // the size of a block in bytes
    std::size_t maxBlocks{4096};          // the maximum number of reported blocks
    // The maximum size of the analysed input. 0 means unlimited.
    std::uint64_t maxInputBytes{1ull << 30};
};

// The result of a content inspection.
struct ContentInspectionOutcome {
    ContentInspectionStatus status{ContentInspectionStatus::Ok};
    // The engine specific result.
    json::Value payload{json::Value::object()};
    // The notes explain a truncation, a skipped candidate or a sample.
    std::vector<std::string> notes;
    // The errors describe the conditions that prevented the analysis.
    std::vector<std::string> errors;
};

// The interface of a configurable, file agnostic analysis.
class IContentInspector {
public:
    virtual ~IContentInspector() = default;

    // The name of the engine, for example "strings".
    [[nodiscard]] virtual std::string name() const = 0;

    // The version of the engine. The native engines have no version of their
    // own: the version of the tool is the honest answer.
    [[nodiscard]] virtual std::string version() const = 0;

    // Inspects the file. The implementation never modifies the file.
    [[nodiscard]] virtual ContentInspectionOutcome inspect(const std::filesystem::path& file,
                                                           const ContentInspectionOptions& options) const = 0;
};

} // namespace meowsec
