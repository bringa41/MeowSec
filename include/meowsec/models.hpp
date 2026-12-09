// Core domain model shared by every MeowSec module.
#pragma once

#include "meowsec/format_inspector.hpp"
#include "meowsec/json.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

enum class Severity { Info, Low, Medium, High, Critical };

[[nodiscard]] std::string toString(Severity severity);
[[nodiscard]] Severity severityFromString(std::string_view text);

struct FileAttributes {
    bool hidden{false};
    bool readOnly{false};
    bool system{false};
    bool archive{false};
    bool encrypted{false};
    bool compressed{false};
    bool reparsePoint{false};
    bool offline{false};
    bool sparseFile{false};
    bool executable{false};
    bool directory{false};

    [[nodiscard]] std::vector<std::string> asList() const;
};

struct FileRecord {
    std::filesystem::path path;
    std::string name;
    std::string extension;      // lower case, without the dot
    std::filesystem::path parent;
    std::uint64_t sizeBytes{0};
    std::chrono::system_clock::time_point created{};
    std::chrono::system_clock::time_point modified{};
    std::chrono::system_clock::time_point accessed{};
    FileAttributes attributes;
    std::optional<std::uint32_t> ownerSid;   // resolved when possible
    std::string ownerName;
    bool timestampsAvailable{false};
    std::vector<std::string> alternateDataStreams;   // e.g. "Zone.Identifier"
};

struct TypeDetection {
    std::string typeId{"unknown"};
    std::string description{"Unknown file type"};
    std::string mimeType{"application/octet-stream"};
    std::string source{"none"};               // magic | text-heuristic | extension | none
    std::optional<std::size_t> magicOffset{};
    std::optional<std::string> magicHex{};
    std::string confidence{"none"};           // high | medium | low | none
    bool identified{false};
};

struct ExtensionMismatch {
    bool mismatched{false};
    std::string declaredExtension;
    std::string declaredTypeDescription;
    std::string actualTypeId;
    std::string actualTypeDescription;
    std::string explanation;
};

struct HashSet {
    std::string sha256;
    std::string md5;
    bool computed{false};
};

struct Finding {
    std::string ruleId;
    std::string ruleName;
    Severity severity{Severity::Info};
    std::string category;                     // e.g. "extension-mismatch", "heuristic", "yara"
    std::string description;
    std::string evidence;                     // concrete observation that triggered the rule
    std::string rationale;                    // why this matters
    std::string source{"heuristic"};          // heuristic | yara | metadata
    std::optional<std::uint64_t> offset{};
};

enum class AnalysisStatus { Ok, Partial, Failed };

struct MetadataBundle {
    bool extracted{false};
    std::string provider{"none"};             // exiftool | builtin | none
    json::Value fields{json::Value::object()};
    std::vector<std::string> notes;
};

struct FileAnalysis {
    FileRecord file;
    TypeDetection detectedType;
    ExtensionMismatch extensionMismatch;
    HashSet hashes;
    MetadataBundle metadata;
    std::vector<Finding> findings;
    // The result of an optional format inspection. It is empty when no
    // optional engine applies to the file (the key is then left out of the
    // report) and it is set when an engine was asked, also when that engine
    // was not available.
    std::optional<FormatExtractionResult> formatExtraction;
    AnalysisStatus status{AnalysisStatus::Ok};
    std::string statusMessage;
    std::uint64_t durationMs{0};
};

struct DependencyStatus {
    std::string name;
    bool available{false};
    std::string path;
    std::string version;
    std::string purpose;
    std::string message;
};

enum class Verdict { None, NotSuspicious, Suspicious, HighlySuspicious };

[[nodiscard]] std::string toString(Verdict verdict);
[[nodiscard]] Verdict verdictFor(const std::vector<Finding>& findings);

} // namespace meowsec
