// The MACB timeline of a file.
//
// The names follow the MACB notation that examiners are used to, but the
// **semantics are the ones of the platform**. Windows does not have a
// universal POSIX style inode change time; the value that is reported as
// "C" is the change time of the file record (the MFT entry on NTFS), which
// is the closest equivalent that the operating system offers. Every entry
// states its source, its meaning and how reliable it is.
//
// See docs/FORENSIC_INTEGRITY.md for the full description.
#pragma once

#include "meowsec/json.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

enum class TimestampKind { Modified, Accessed, Changed, Created };

// "mtime", "atime", "ctime", "btime"
[[nodiscard]] std::string toString(TimestampKind kind);

struct TimestampEntry {
    TimestampKind kind{TimestampKind::Modified};
    std::string label;         // "Last write time"
    bool available{false};     // the file system delivered a value
    bool utcReliable{false};   // the stored value is UTC and can be used as such
    std::string utc;           // ISO-8601 in UTC, empty when it cannot be stated
    std::string localTime;     // the wall clock as it is stored in the file system
    std::string utcOffset;     // "+00:00", empty when the offset is unknown
    std::string timezone;      // "UTC", "local" or "unknown"
    std::string source;        // the API and the field the value came from
    std::string semantics;     // what the value means on this platform
    std::string confidence;    // "high", "medium", "low" or "none"
    std::string note;          // the caveats of this single value
};

struct Timeline {
    std::string fileSystem;         // "NTFS", "FAT32", ...
    bool timestampsAreUtc{false};   // false when the volume stores local time
    std::vector<TimestampEntry> entries;
    std::vector<std::string> notes;
};

// Collects the timeline of a file. The function never throws: a timestamp
// that cannot be read is reported as unavailable, it is never replaced by
// zero or by an invented value.
[[nodiscard]] Timeline collectTimeline(const std::filesystem::path& path);

// The JSON representation of the Qt front end.
[[nodiscard]] json::Value timelineToJson(const Timeline& timeline);

} // namespace meowsec
