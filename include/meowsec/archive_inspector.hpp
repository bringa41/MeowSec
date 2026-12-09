// The archive engine: a read-only listing of the entries of an archive.
//
// The engine never extracts, never executes and never modifies the archive.
// It only reads the entry directory of the archive, so an archive with a
// malicious payload costs nothing but its headers.
//
// The observations about the entry paths (traversal components, absolute
// paths, hidden names, other unusual names) are observations about the names
// in the archive. They are not a verdict about the archive and they never
// mean that something in the archive was executed.
#pragma once

#include "meowsec/format_inspector.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace meowsec {

// The resource limits of the archive engine.
struct ArchiveInspectionLimits {
    // The maximum number of reported entries. A larger archive is reported
    // with entriesTruncated = true.
    std::size_t maxEntries{1000};
    // The maximum length of a reported entry name. A longer name is truncated
    // and the entry is flagged.
    std::size_t maxNameLength{512};
    // The maximum number of name bytes that are collected for one archive.
    std::size_t maxTotalNameBytes{1u << 20};
    // The block size that libarchive reads with.
    std::size_t blockSize{65536};
};

// One entry of an archive.
struct ArchiveEntryInfo {
    std::string path;
    // The uncompressed size, if the archive states it.
    std::optional<std::uint64_t> sizeBytes;
    // regular | directory | symlink | hardlink | socket | char | block | fifo | other
    std::string fileType{"other"};
    // The POSIX mode bits, if the archive states them.
    std::optional<std::uint32_t> mode;
    // The modification time of the entry in UTC, if the archive states it.
    std::string modifiedUtc;
    // True when the entry is stored encrypted. The engine never decrypts.
    bool encrypted{false};
    // The observations about the entry name.
    bool traversalPath{false};
    bool absolutePath{false};
    bool hiddenName{false};
    bool unusualPath{false};
    // The reasons for the unusual path observation, empty otherwise.
    std::vector<std::string> unusualReasons;
    // True when the name was not valid UTF-8 and was replaced.
    bool nameSanitized{false};
};

// The outcome of an archive inspection.
struct ArchiveInspectionOutcome {
    FormatExtractionStatus status{FormatExtractionStatus::Failed};
    // The archive format, e.g. "ZIP 2.0 (deflation)".
    std::string format;
    // The name of the outermost compression filter, e.g. "gzip".
    std::string compression;
    // The number of entries in the archive, when the archive states it.
    std::optional<std::uint64_t> reportedEntryCount;
    bool entriesTruncated{false};
    std::vector<ArchiveEntryInfo> entries;
    std::vector<FormatExtractionError> errors;
    std::vector<std::string> notes;
};

// Inspects an archive. The file is only read.
[[nodiscard]] ArchiveInspectionOutcome inspectArchive(const std::filesystem::path& file,
                                                      const ArchiveInspectionLimits& limits = {});

// The end-of-central-directory record of the ZIP format.
//
// The record is the last part of a ZIP file and it names the directory of
// the entries. A ZIP file without the record has no directory: a reader that
// lists the entries falls back to the entry headers and cannot say whether
// the list is complete. The function only looks for the record, it never
// reads the directory itself and it never decompresses anything.
struct ZipDirectoryRecord {
    // True when the file carries the record.
    bool present{false};
    // The number of entries that the record states. It is empty when the
    // file uses the ZIP64 format, where the number is kept in another record.
    std::optional<std::uint64_t> entryCount;
};

[[nodiscard]] ZipDirectoryRecord readZipDirectoryRecord(const std::filesystem::path& file);

// True when the archive engine is linked into this build.
[[nodiscard]] bool archiveEngineAvailable();

// The version of the archive engine, empty when it is not linked in.
[[nodiscard]] std::string archiveEngineVersion();

// Assesses an entry name that was read from an archive. The function is public
// so that the rules are documented and testable on their own.
struct ArchivePathAssessment {
    bool traversal{false};
    bool absolute{false};
    bool hidden{false};
    bool unusual{false};
    std::vector<std::string> reasons;
};

[[nodiscard]] ArchivePathAssessment assessArchivePath(std::string_view entryName);

} // namespace meowsec
