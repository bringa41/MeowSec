// Thin Win32 helpers used by the analyzers.
#pragma once

#include "meowsec/models.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

struct RawFileInfo {
    std::uint64_t sizeBytes{0};
    std::chrono::system_clock::time_point created{};
    std::chrono::system_clock::time_point modified{};
    std::chrono::system_clock::time_point accessed{};
    FileAttributes attributes;
    bool timestampsAvailable{false};
    std::string errorMessage;
};

// Reads metadata for a single file without ever opening it for writing.
[[nodiscard]] RawFileInfo readFileInfo(const std::filesystem::path& path);

// The metadata that the handle based API delivers.
//
// The `changed` timestamp is the change time of the file record (the MFT
// entry on NTFS). It is the closest equivalent to the POSIX ctime that
// Windows offers, but it is **not** an inode change time and it does not
// exist on every file system (see docs/FORENSIC_INTEGRITY.md).
struct RawBasicFileInfo {
    std::uint64_t sizeBytes{0};
    std::uint32_t fileAttributes{0};
    std::uint32_t numberOfLinks{0};
    bool deletePending{false};
    std::chrono::system_clock::time_point created{};
    std::chrono::system_clock::time_point modified{};
    std::chrono::system_clock::time_point accessed{};
    std::chrono::system_clock::time_point changed{};
    bool changeTimeAvailable{false};
    std::string fileSystem;         // e.g. "NTFS", "FAT32", "ReFS"
    bool timestampsAreUtc{false};    // false on the file systems that store local time
    bool available{false};
    std::string errorMessage;
};

// Reads the metadata with CreateFileW and GetFileInformationByHandleEx.
// The file is opened with FILE_READ_ATTRIBUTES only, it is never written.
[[nodiscard]] RawBasicFileInfo readBasicFileInfo(const std::filesystem::path& path);

// Returns the owner account name when it can be resolved, otherwise empty.
[[nodiscard]] std::string resolveOwnerName(const std::filesystem::path& path);

// Lists the NTFS alternate data streams of a file (e.g. "Zone.Identifier").
[[nodiscard]] std::vector<std::string> listAlternateDataStreams(const std::filesystem::path& path);

[[nodiscard]] bool isExecutableExtension(std::string_view extension);

} // namespace meowsec
