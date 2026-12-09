#include "meowsec/timeline.hpp"

#include "meowsec/text.hpp"
#include "meowsec/win_utils.hpp"

#include <chrono>

namespace meowsec {

namespace {

struct TimestampDefinition {
    TimestampKind kind;
    const char* label;
    const char* source;
    const char* semantics;
    const char* confidence;
    const char* note;
};

const TimestampDefinition kDefinitions[] = {
    {TimestampKind::Modified, "Last write time",
     "GetFileInformationByHandleEx(FileBasicInfo).LastWriteTime",
     "the last time the content of the file was written", "high",
     "the value is updated by every write to the file"},
    {TimestampKind::Accessed, "Last access time",
     "GetFileInformationByHandleEx(FileBasicInfo).LastAccessTime",
     "the last time the file was opened for reading", "medium",
     "the operating system can be configured to update this value only rarely or not at all "
     "(NtfsDisableLastAccessUpdate); on such a system the value can be older than the last read"},
    {TimestampKind::Changed, "Change time of the file record",
     "GetFileInformationByHandleEx(FileBasicInfo).ChangeTime",
     "the last time the file record was modified (on NTFS the MFT entry); a changed attribute or a "
     "changed name updates it as well. Windows does not offer a POSIX inode change time, this value "
     "is the closest equivalent the platform provides",
     "medium",
     "it is a metadata change time and not an inode change time; many file systems do not keep it at all"},
    {TimestampKind::Created, "Creation time",
     "GetFileInformationByHandleEx(FileBasicInfo).CreationTime",
     "the time the file was created on this volume", "medium",
     "copying the file to another volume or restoring it from a backup produces a new creation time, "
     "so it is NOT necessarily the creation time of the original data"},
};

std::string localTimeOf(std::chrono::system_clock::time_point tp) {
    const std::time_t seconds = std::chrono::system_clock::to_time_t(tp);
    std::tm local{};
    if (localtime_s(&local, &seconds) != 0) {
        return {};
    }
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d", local.tm_year + 1900, local.tm_mon + 1,
                  local.tm_mday, local.tm_hour, local.tm_min, local.tm_sec);
    return buffer;
}

} // namespace

std::string toString(TimestampKind kind) {
    switch (kind) {
    case TimestampKind::Modified: return "mtime";
    case TimestampKind::Accessed: return "atime";
    case TimestampKind::Changed: return "ctime";
    case TimestampKind::Created: return "btime";
    }
    return "unknown";
}

Timeline collectTimeline(const std::filesystem::path& path) {
    Timeline timeline;
    const RawBasicFileInfo info = readBasicFileInfo(path);
    timeline.fileSystem = info.fileSystem;
    timeline.timestampsAreUtc = info.timestampsAreUtc;

    if (!info.available) {
        TimestampEntry entry;
        entry.kind = TimestampKind::Modified;
        entry.label = "no timestamps available";
        entry.available = false;
        entry.confidence = "none";
        entry.note = "the file could not be opened for reading its metadata: " + info.errorMessage;
        timeline.entries.push_back(entry);
        timeline.notes.push_back("the timestamps of the file could not be read: " + info.errorMessage);
        return timeline;
    }

    const std::chrono::system_clock::time_point values[] = {
        info.modified, info.accessed, info.changed, info.created};

    for (std::size_t index = 0; index < 4; ++index) {
        const TimestampDefinition& definition = kDefinitions[index];
        TimestampEntry entry;
        entry.kind = definition.kind;
        entry.label = definition.label;
        entry.source = definition.source;
        entry.semantics = definition.semantics;
        entry.confidence = definition.confidence;
        entry.note = definition.note;

        const std::chrono::system_clock::time_point value = values[index];
        const bool changeTimeMissing = definition.kind == TimestampKind::Changed && !info.changeTimeAvailable;

        if (value.time_since_epoch().count() == 0 || changeTimeMissing) {
            entry.available = false;
            entry.utcReliable = false;
            entry.timezone = "unknown";
            entry.localTime = value.time_since_epoch().count() == 0 ? std::string() : localTimeOf(value);
            if (changeTimeMissing) {
                entry.note = "the file system does not keep a change time for this file (the value is zero), "
                             "therefore no statement about a metadata change is possible";
            }
            timeline.entries.push_back(entry);
            continue;
        }

        entry.available = true;
        entry.localTime = localTimeOf(value);
        if (info.timestampsAreUtc) {
            entry.utcReliable = true;
            entry.utc = text::toIso8601UtcMillis(value);
            entry.utcOffset = "+00:00";
            entry.timezone = "UTC";
        } else {
            // The volume stores the timestamps in the local time of the
            // machine. The offset of that moment is not known (daylight
            // saving time), so no UTC time is invented.
            entry.utcReliable = false;
            entry.utcOffset.clear();
            entry.timezone = "local";
            entry.confidence = "low";
            entry.note += ". The volume stores the timestamps in the local time of the machine; the offset of "
                          "that moment is not known, therefore no UTC time is stated";
        }
        timeline.entries.push_back(entry);
    }

    if (!info.timestampsAreUtc) {
        timeline.notes.push_back("the file system '" + info.fileSystem +
                                 "' stores the timestamps in the local time of the machine; the UTC times of this "
                                 "file cannot be stated");
    }
    if (!info.changeTimeAvailable) {
        timeline.notes.push_back("the file system does not deliver a change time of the file record for this file");
    }

    return timeline;
}

json::Value timelineToJson(const Timeline& timeline) {
    json::Value result = json::Value::object();
    result["file_system"] = timeline.fileSystem;
    result["timestamps_are_utc"] = timeline.timestampsAreUtc;

    json::Value entries = json::Value::array();
    for (const TimestampEntry& entry : timeline.entries) {
        json::Value item = json::Value::object();
        item["kind"] = toString(entry.kind);
        item["label"] = entry.label;
        item["available"] = entry.available;
        item["utc"] = entry.utcReliable && !entry.utc.empty() ? json::Value(entry.utc) : json::Value(nullptr);
        item["local_time"] = entry.localTime;
        item["utc_offset"] = entry.utcOffset.empty() ? json::Value(nullptr) : json::Value(entry.utcOffset);
        item["timezone"] = entry.timezone;
        item["source"] = entry.source;
        item["semantics"] = entry.semantics;
        item["confidence"] = entry.confidence;
        item["note"] = entry.note;
        entries.push_back(std::move(item));
    }
    result["entries"] = std::move(entries);

    json::Value notes = json::Value::array();
    for (const auto& note : timeline.notes) {
        notes.push_back(note);
    }
    result["notes"] = std::move(notes);
    return result;
}

} // namespace meowsec
