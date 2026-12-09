// Bounded, read-only native file carving (phase M15).
//
// The carver scans an evidence file in bounded streaming windows without
// loading the whole file into memory, detects documented signatures for
// JPEG, PNG, PDF, ZIP, GIF and BMP, validates contiguous structural
// boundaries, and optionally exports selected valid candidates into an
// explicitly named output directory using exclusive file creation.
//
// Forensic invariants:
//   - Source evidence is never modified.
//   - Recovered files are never executed.
//   - Carved ZIP archives are never extracted.
//   - Default mode is scan-only (writes nothing).
//   - Existing output files are never overwritten (CREATE_NEW).
//   - Generated export filenames never incorporate untrusted embedded names.
#pragma once

#include "meowsec/json.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

enum class CarveFormat {
    Jpeg,
    Png,
    Pdf,
    Zip,
    Gif,
    Bmp,
};

[[nodiscard]] std::string toString(CarveFormat format);
[[nodiscard]] std::string fileExtension(CarveFormat format);
[[nodiscard]] std::optional<CarveFormat> parseCarveFormat(const std::string& text);
[[nodiscard]] std::vector<CarveFormat> allCarveFormats();

enum class CarveStatus {
    Ok,
    Partial,
    SizeLimitExceeded,
    Failed,
};

[[nodiscard]] std::string toString(CarveStatus status);

enum class CandidateValidationStatus {
    Valid,
    Incomplete,
    SizeLimitExceeded,
    Malformed,
};

[[nodiscard]] std::string toString(CandidateValidationStatus status);

enum class ExportStatus {
    NotRequested,
    Exported,
    SkippedNotValid,
    SkippedOverlapping,
    SkippedSizeLimit,
    SkippedExportBudget,
    AlreadyExists,
    WriteError,
};

[[nodiscard]] std::string toString(ExportStatus status);

struct CarveOptions {
    static constexpr std::size_t kDefaultMaxCandidates = 1000;
    static constexpr std::uint64_t kDefaultMaxCandidateBytes = 100ull * 1024ull * 1024ull; // 100 MiB
    static constexpr std::uint64_t kDefaultMaxExportBytes = 512ull * 1024ull * 1024ull;    // 512 MiB
    static constexpr std::uint64_t kDefaultMaxInputBytes = 1024ull * 1024ull * 1024ull;    // 1 GiB

    std::size_t maxCandidates{kDefaultMaxCandidates};
    std::uint64_t maxCandidateBytes{kDefaultMaxCandidateBytes};
    std::uint64_t maxExportBytes{kDefaultMaxExportBytes};
    // 0 means unlimited.
    std::uint64_t maxInputBytes{kDefaultMaxInputBytes};
    // Empty means all six supported formats.
    std::vector<CarveFormat> formats;
    // Scan-only by default. Export only runs when exportAll is true or
    // exportCandidateIds is non-empty, AND outputDir is explicitly provided.
    bool exportAll{false};
    std::vector<std::string> exportCandidateIds;
    std::optional<std::filesystem::path> outputDir;
};

struct CarveCandidate {
    std::string id;
    CarveFormat format{CarveFormat::Png};
    std::string formatName;
    std::string extension;
    std::uint64_t offset{0};
    std::uint64_t sizeBytes{0};
    bool endMarkerFound{false};
    std::string endMarker;
    CandidateValidationStatus validationStatus{CandidateValidationStatus::Malformed};
    std::string validationReason;
    bool overlapsEarlier{false};
    std::string overlappingCandidateId;
    std::vector<std::string> limitations;
};

struct CarveExportEntry {
    std::string candidateId;
    std::string format;
    std::uint64_t offset{0};
    std::uint64_t sizeBytes{0};
    ExportStatus status{ExportStatus::NotRequested};
    std::string reason;
    std::string outputPath;
    std::string sha256;
    std::uint64_t bytesWritten{0};
};

struct CarveResult {
    CarveStatus status{CarveStatus::Ok};
    std::uint64_t fileSizeBytes{0};
    std::uint64_t bytesScanned{0};
    bool inputLimitExceeded{false};
    bool candidateLimitReached{false};
    bool exportBudgetExceeded{false};
    bool outputDirError{false};
    std::size_t exportsAttempted{0};
    std::size_t exportsSucceeded{0};
    std::size_t exportsSkipped{0};
    std::size_t exportsFailed{0};
    std::uint64_t exportedBytes{0};
    std::vector<CarveCandidate> candidates;
    std::vector<CarveExportEntry> exports;
    std::vector<std::string> notes;
    std::vector<std::string> errors;
    std::vector<std::string> limitations;
};

class Carver {
public:
    [[nodiscard]] static std::string engineName();
    [[nodiscard]] static std::string engineVersion();

    // Scans the evidence file and optionally exports selected candidates.
    // Never modifies the source evidence file.
    [[nodiscard]] static CarveResult carve(const std::filesystem::path& file,
                                           const CarveOptions& options = CarveOptions{});

    // Serializes the carving result payload fields (summary, candidates,
    // exports, limits, limitations) for report generation.
    [[nodiscard]] static json::Value toPayloadJson(const CarveResult& result,
                                                   const CarveOptions& options);
};

} // namespace meowsec
