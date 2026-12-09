// The archive engine: a read-only listing of the entries of an archive.
//
// The engine uses only the read API of libarchive (archive_read_*). The write
// API is never referenced, the entries are never extracted and the archive is
// never modified. Only the entry directory is read, so the memory and the
// time that the engine needs do not depend on the size of the archive.
#include "meowsec/archive_inspector.hpp"

#include "meowsec/logging.hpp"
#include "meowsec/text.hpp"

#ifdef MEOWSEC_WITH_LIBARCHIVE
#include <archive.h>
#include <archive_entry.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <vector>

namespace meowsec {

namespace {

// The names that Windows reserves for devices. An archive entry with such a
// name behaves differently on Windows than the name suggests.
const std::array<std::string_view, 15> kReservedDeviceNames = {"CON",  "PRN",  "AUX",  "NUL",  "COM1",
                                                                "COM2", "COM3", "COM4", "COM5", "COM6",
                                                                "COM7", "COM8", "COM9", "LPT1", "LPT2"};

std::vector<std::string> splitComponents(const std::string& name) {
    std::vector<std::string> components;
    std::string current;
    for (const char c : name) {
        if (c == '/' || c == '\\') {
            components.push_back(current);
            current.clear();
            continue;
        }
        current.push_back(c);
    }
    components.push_back(current);
    return components;
}

bool isReservedDeviceName(const std::string& component) {
    std::string base = component;
    const std::size_t dot = base.find('.');
    if (dot != std::string::npos) {
        base = base.substr(0, dot);
    }
    const std::string upper = text::toLowerAscii(base);
    for (const std::string_view reserved : kReservedDeviceNames) {
        if (upper == text::toLowerAscii(reserved)) {
            return true;
        }
    }
    return false;
}

bool hasControlCharacter(const std::string& value) {
    for (const char c : value) {
        const unsigned char byte = static_cast<unsigned char>(c);
        if (byte < 0x20 || byte == 0x7F) {
            return true;
        }
    }
    return false;
}

} // namespace

ArchivePathAssessment assessArchivePath(std::string_view entryName) {
    ArchivePathAssessment assessment;
    const std::string name(entryName);

    if (name.empty()) {
        assessment.unusual = true;
        assessment.reasons.emplace_back("empty-entry-name");
        return assessment;
    }

    if (name.front() == '/' || name.front() == '\\') {
        assessment.absolute = true;
        assessment.reasons.emplace_back("absolute-path");
    }
    if (name.size() >= 2 && name[1] == ':' &&
        std::isalpha(static_cast<unsigned char>(name[0])) != 0) {
        assessment.absolute = true;
        assessment.reasons.emplace_back("drive-letter-path");
    }
    if (name.size() >= 2 && name[0] == '\\' && name[1] == '\\') {
        assessment.absolute = true;
        assessment.reasons.emplace_back("unc-path");
    }

    for (const std::string& component : splitComponents(name)) {
        if (component == "..") {
            assessment.traversal = true;
            assessment.reasons.emplace_back("parent-directory-component");
            break;
        }
    }

    for (const std::string& component : splitComponents(name)) {
        if (!component.empty() && component.front() == '.') {
            assessment.hidden = true;
            break;
        }
    }

    if (hasControlCharacter(name)) {
        assessment.unusual = true;
        assessment.reasons.emplace_back("control-character-in-name");
    }
    if (name.size() > 260) {
        assessment.unusual = true;
        assessment.reasons.emplace_back("name-longer-than-the-windows-path-limit");
    }
    for (const std::string& component : splitComponents(name)) {
        if (!component.empty() && (component.back() == '.' || component.back() == ' ')) {
            assessment.unusual = true;
            assessment.reasons.emplace_back("component-ends-with-a-dot-or-a-space");
            break;
        }
    }
    for (const std::string& component : splitComponents(name)) {
        if (isReservedDeviceName(component)) {
            assessment.unusual = true;
            assessment.reasons.emplace_back("reserved-windows-device-name");
            break;
        }
    }
    if (!text::isValidUtf8(name)) {
        assessment.unusual = true;
        assessment.reasons.emplace_back("name-is-not-valid-utf8");
    }

    return assessment;
}

#ifdef MEOWSEC_WITH_LIBARCHIVE

namespace {

// The end-of-central-directory record of the ZIP format (the record with the
// signature 0x06054B50). It is the last part of a ZIP file and it names the
// directory of the entries.
constexpr std::uint32_t kEndOfCentralDirectorySignature = 0x06054B50u;
constexpr std::size_t kEndOfCentralDirectorySize = 22;
// The longest comment that the format allows.
constexpr std::size_t kMaxCommentLength = 65535;

std::uint16_t readLittleEndian16(const unsigned char* data) {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[0]) |
                                      static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[1]) << 8));
}

std::uint32_t readLittleEndian32(const unsigned char* data) {
    return static_cast<std::uint32_t>(data[0]) | (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) | (static_cast<std::uint32_t>(data[3]) << 24);
}

// The format name of a ZIP file starts with "ZIP"; the other formats of
// libarchive have their own names ("7-Zip", "RAR", "tar", ...).
bool isZipFormat(const std::string& format) {
    return format.rfind("ZIP", 0) == 0;
}

std::string fileTypeName(__LA_MODE_T filetype) {
    switch (filetype) {
    case AE_IFREG: return "regular";
    case AE_IFDIR: return "directory";
    case AE_IFLNK: return "symlink";
    case AE_IFSOCK: return "socket";
    case AE_IFCHR: return "character-device";
    case AE_IFBLK: return "block-device";
    case AE_IFIFO: return "fifo";
    default: return "other";
    }
}

// The version of the linked library without the name of the library:
// archive_version_string() returns "libarchive 3.8.5", the engine reports the
// version of the engine only.
std::string numericVersion(const std::string& text) {
    const std::size_t first = text.find_first_of("0123456789");
    if (first == std::string::npos) {
        return {};
    }
    std::size_t last = first;
    while (last < text.size() && (std::isdigit(static_cast<unsigned char>(text[last])) || text[last] == '.')) {
        ++last;
    }
    std::string version = text.substr(first, last - first);
    while (!version.empty() && version.back() == '.') {
        version.pop_back();
    }
    return version;
}

class ArchiveInspector final : public IFormatInspector {
public:
    [[nodiscard]] std::string name() const override { return "libarchive"; }

    [[nodiscard]] bool available() const override { return true; }

    [[nodiscard]] std::string statusText() const override {
        return std::string("libarchive (") + archive_version_string() +
               ", linked into the executable; read-only entry listing)";
    }

    [[nodiscard]] FormatExtractionResult inspect(const std::filesystem::path& file) override {
        FormatExtractionResult result;
        result.engine = name();
        result.engineVersion = numericVersion(archive_version_string());

        const ArchiveInspectionOutcome outcome = inspectArchive(file);
        result.status = outcome.status;
        result.errors = outcome.errors;
        result.notes = outcome.notes;

        // Only the failures are logged; a successful inspection of every file
        // of a batch would flood the log.
        if (outcome.status == FormatExtractionStatus::Malformed ||
            outcome.status == FormatExtractionStatus::Failed) {
            const std::string detail = outcome.errors.empty()
                                           ? std::string("unknown error")
                                           : outcome.errors[0].code + ": " + outcome.errors[0].message;
            logging::warn("the archive engine reported a problem: " + detail);
        }

        json::Value details = json::Value::object();
        details["archive_format"] = outcome.format;
        details["compression_filter"] = outcome.compression;
        details["entry_count"] = static_cast<long long>(outcome.entries.size());
        if (outcome.reportedEntryCount.has_value()) {
            details["reported_entry_count"] = static_cast<long long>(*outcome.reportedEntryCount);
        }
        details["entries_truncated"] = outcome.entriesTruncated;

        json::Value entries = json::Value::array();
        for (const ArchiveEntryInfo& entry : outcome.entries) {
            json::Value item = json::Value::object();
            item["path"] = entry.path;
            if (entry.sizeBytes.has_value()) {
                item["size_bytes"] = static_cast<long long>(*entry.sizeBytes);
            } else {
                item["size_bytes"] = nullptr;
            }
            item["file_type"] = entry.fileType;
            if (entry.mode.has_value()) {
                item["mode"] = static_cast<long long>(*entry.mode);
            } else {
                item["mode"] = nullptr;
            }
            item["modified_utc"] = entry.modifiedUtc.empty() ? json::Value() : json::Value(entry.modifiedUtc);
            item["encrypted"] = entry.encrypted;
            json::Value flags = json::Value::object();
            flags["traversal_path"] = entry.traversalPath;
            flags["absolute_path"] = entry.absolutePath;
            flags["hidden_name"] = entry.hiddenName;
            flags["unusual_path"] = entry.unusualPath;
            flags["name_sanitized"] = entry.nameSanitized;
            item["flags"] = std::move(flags);
            json::Value reasons = json::Value::array();
            for (const std::string& reason : entry.unusualReasons) {
                reasons.push_back(reason);
            }
            item["unusual_reasons"] = std::move(reasons);
            entries.push_back(std::move(item));
        }
        details["entries"] = std::move(entries);
        result.details = std::move(details);
        return result;
    }
};

} // namespace

ArchiveInspectionOutcome inspectArchive(const std::filesystem::path& file,
                                         const ArchiveInspectionLimits& limits) {
    ArchiveInspectionOutcome outcome;

    struct archive* handle = archive_read_new();
    if (handle == nullptr) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"archive_alloc_failed", "libarchive could not allocate a reader"});
        return outcome;
    }

    archive_read_support_format_all(handle);
    archive_read_support_filter_all(handle);

    std::error_code fileError;
    if (!std::filesystem::is_regular_file(file, fileError) || fileError) {
        outcome.status = FormatExtractionStatus::Failed;
        outcome.errors.push_back({"file_not_found", "the file does not exist or is not a regular file"});
        archive_read_free(handle);
        return outcome;
    }

    const std::wstring widePath = file.wstring();
    const int openResult = archive_read_open_filename_w(handle, widePath.c_str(),
                                                        limits.blockSize == 0 ? 65536 : limits.blockSize);
    if (openResult != ARCHIVE_OK) {
        const std::string message = archive_error_string(handle) != nullptr ? archive_error_string(handle)
                                                                             : "unknown libarchive error";
        // libarchive reports a file that is not an archive with a stable
        // message. Anything else means that the archive was recognised but
        // could not be read.
        if (message.find("Unrecognized archive format") != std::string::npos) {
            outcome.status = FormatExtractionStatus::Unsupported;
            outcome.notes.emplace_back("the file is not in a format that libarchive recognises");
        } else {
            outcome.status = FormatExtractionStatus::Malformed;
            outcome.errors.push_back({"archive_open_failed", message});
        }
        archive_read_free(handle);
        return outcome;
    }

    struct archive_entry* entry = nullptr;
    int readResult = ARCHIVE_OK;
    std::size_t totalNameBytes = 0;
    // True when the listing stopped because a limit of the engine was
    // reached. That is not a failure of the reader and it says nothing about
    // the file: the archive may be perfectly intact.
    bool limitReached = false;
    while ((readResult = archive_read_next_header(handle, &entry)) == ARCHIVE_OK) {
        if (outcome.entries.size() >= limits.maxEntries) {
            outcome.entriesTruncated = true;
            limitReached = true;
            outcome.notes.emplace_back("the entry list was truncated at the configured limit of " +
                                       std::to_string(limits.maxEntries) + " entries");
            break;
        }

        const char* rawName = archive_entry_pathname(entry);
        const std::string rawPath = rawName != nullptr ? std::string(rawName) : std::string();

        ArchiveEntryInfo info;
        info.path = text::sanitizeUtf8(rawPath);
        info.nameSanitized = info.path.size() != rawPath.size();
        if (info.path.size() > limits.maxNameLength) {
            info.path.resize(limits.maxNameLength);
            info.nameSanitized = true;
            info.unusualPath = true;
            info.unusualReasons.emplace_back("name-truncated-by-the-configured-limit");
        }
        totalNameBytes += info.path.size();
        if (totalNameBytes > limits.maxTotalNameBytes) {
            outcome.entriesTruncated = true;
            limitReached = true;
            outcome.notes.emplace_back("the entry names were truncated at the configured limit of " +
                                       std::to_string(limits.maxTotalNameBytes) + " bytes");
            break;
        }

        if (archive_entry_size_is_set(entry)) {
            const la_int64_t size = archive_entry_size(entry);
            if (size >= 0) {
                info.sizeBytes = static_cast<std::uint64_t>(size);
            }
        }
        if (archive_entry_filetype_is_set(entry)) {
            info.fileType = fileTypeName(archive_entry_filetype(entry));
        }
        if (archive_entry_mode(entry) != 0) {
            info.mode = static_cast<std::uint32_t>(archive_entry_mode(entry));
        }
        if (archive_entry_mtime_is_set(entry)) {
            const std::time_t seconds = archive_entry_mtime(entry);
            info.modifiedUtc = text::toIso8601Utc(std::chrono::system_clock::from_time_t(seconds));
        }
        info.encrypted = archive_entry_is_encrypted(entry) != 0;

        const ArchivePathAssessment assessment = assessArchivePath(rawPath);
        info.traversalPath = assessment.traversal;
        info.absolutePath = assessment.absolute;
        info.hiddenName = assessment.hidden;
        if (assessment.unusual) {
            info.unusualPath = true;
            info.unusualReasons = assessment.reasons;
        }

        outcome.entries.push_back(std::move(info));
    }

    // The format is known once the first block was read, the compression
    // filter is known once the archive was opened.
    const char* formatName = archive_format_name(handle);
    outcome.format = formatName != nullptr ? formatName : "unknown";
    const char* filterName = archive_filter_name(handle, 0);
    outcome.compression = filterName != nullptr ? filterName : "none";

    // For a ZIP file the end-of-central-directory record is read. It names
    // the number of the entries that the archive states and it tells whether
    // the archive has a directory at all.
    const bool zip = isZipFormat(outcome.format);
    ZipDirectoryRecord record;
    if (zip) {
        record = readZipDirectoryRecord(file);
        outcome.reportedEntryCount = record.entryCount;
    }

    if (limitReached) {
        // The listing stopped at a limit of the engine. The reader did not
        // fail and the file was not found to be damaged: the inspection is
        // incomplete, and that is what the status says.
        outcome.status = FormatExtractionStatus::Partial;
        outcome.notes.emplace_back("the inspection stopped at a limit of the engine; the archive itself was "
                                   "not found to be damaged");
    } else if (readResult != ARCHIVE_EOF) {
        // The reader reported a failure: the file is damaged beyond what the
        // reader can repair.
        const std::string message = archive_error_string(handle) != nullptr ? archive_error_string(handle)
                                                                            : "the archive is damaged";
        outcome.status = FormatExtractionStatus::Malformed;
        outcome.errors.push_back({"archive_read_failed", message});
        outcome.notes.emplace_back("the archive could not be read completely; the entry list is incomplete");
    } else if (zip && !record.present) {
        // The reader reached the end of the file. For a ZIP file that is not
        // enough: libarchive lists the entries of a ZIP from the entry
        // headers and tolerates a missing directory. The end-of-central-
        // directory record is checked, so that a truncated file is not
        // reported as a file that was inspected completely.
        outcome.status = FormatExtractionStatus::Partial;
        outcome.notes.emplace_back("the archive has no end-of-central-directory record; the reader fell "
                                   "back to the entry headers and the completeness of the entry list could "
                                   "not be confirmed");
    } else if (zip && record.entryCount.has_value() &&
               *record.entryCount > static_cast<std::uint64_t>(outcome.entries.size())) {
        // The archive states more entries than the reader reported. The
        // listing is incomplete even though the reader did not fail.
        outcome.status = FormatExtractionStatus::Partial;
        outcome.notes.emplace_back("the archive states " + std::to_string(*record.entryCount) +
                                   " entries, the reader reported " + std::to_string(outcome.entries.size()) +
                                   "; the entry list is incomplete");
    } else {
        outcome.status = FormatExtractionStatus::Ok;
    }

    archive_read_free(handle);
    return outcome;
}

ZipDirectoryRecord readZipDirectoryRecord(const std::filesystem::path& file) {
    ZipDirectoryRecord record;

    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(file, ec);
    if (ec || size < kEndOfCentralDirectorySize) {
        return record;
    }

    std::ifstream stream(file, std::ios::binary);
    if (!stream) {
        return record;
    }

    // Only the end of the file is read: the record is at most 22 bytes plus
    // its comment. The memory and the time of the check therefore do not
    // depend on the size of the archive.
    const std::uintmax_t window =
        std::min<std::uintmax_t>(size, kEndOfCentralDirectorySize + kMaxCommentLength);
    stream.seekg(static_cast<std::streamoff>(size - window), std::ios::beg);
    std::vector<unsigned char> buffer(static_cast<std::size_t>(window));
    stream.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    if (static_cast<std::size_t>(stream.gcount()) != buffer.size()) {
        return record;
    }

    // The search goes backwards, so that a signature inside the data of the
    // file does not hide the real record. The record has to reach the end of
    // the file: its comment length says how far it reaches.
    for (std::size_t offset = buffer.size() - kEndOfCentralDirectorySize + 1; offset-- > 0;) {
        if (readLittleEndian32(buffer.data() + offset) != kEndOfCentralDirectorySignature) {
            continue;
        }
        const std::size_t commentLength = readLittleEndian16(buffer.data() + offset + 20);
        if (offset + kEndOfCentralDirectorySize + commentLength != buffer.size()) {
            continue;
        }
        record.present = true;
        const std::uint16_t totalEntries = readLittleEndian16(buffer.data() + offset + 10);
        const std::uint32_t directoryOffset = readLittleEndian32(buffer.data() + offset + 16);
        if (totalEntries == 0xFFFFu || directoryOffset == 0xFFFFFFFFu) {
            // The file uses the ZIP64 format: the numbers are kept in another
            // record that is not read. The directory is there, the number of
            // the entries is unknown.
            break;
        }
        record.entryCount = totalEntries;
        break;
    }
    return record;
}

std::unique_ptr<IFormatInspector> createArchiveInspector() {
    return std::make_unique<ArchiveInspector>();
}

bool archiveEngineAvailable() {
    return true;
}

std::string archiveEngineVersion() {
    return numericVersion(archive_version_string());
}

#else // MEOWSEC_WITH_LIBARCHIVE

ArchiveInspectionOutcome inspectArchive(const std::filesystem::path&, const ArchiveInspectionLimits&) {
    ArchiveInspectionOutcome outcome;
    outcome.status = FormatExtractionStatus::ToolUnavailable;
    outcome.errors.push_back({"library_not_linked",
                              "libarchive is not linked into this build of MeowSec, so archives were not inspected"});
    outcome.notes.emplace_back("the analysis of this file is otherwise complete");
    return outcome;
}

ZipDirectoryRecord readZipDirectoryRecord(const std::filesystem::path&) {
    // The record is only read by the engine that uses libarchive. A build
    // without the library does not inspect archives at all.
    return ZipDirectoryRecord{};
}

namespace {

// The engine of a build without libarchive. It reports that the engine is
// not available, so that the report tells the examiner that the archive was
// not inspected instead of leaving the question open.
class UnavailableArchiveInspector final : public IFormatInspector {
public:
    [[nodiscard]] std::string name() const override { return "libarchive"; }

    [[nodiscard]] bool available() const override { return false; }

    [[nodiscard]] std::string statusText() const override {
        return "libarchive is not linked into this build of MeowSec, archives are not inspected";
    }

    [[nodiscard]] FormatExtractionResult inspect(const std::filesystem::path& file) override {
        const ArchiveInspectionOutcome outcome = inspectArchive(file, ArchiveInspectionLimits{});
        FormatExtractionResult result;
        result.engine = name();
        result.engineVersion = archiveEngineVersion();
        result.status = outcome.status;
        result.errors = outcome.errors;
        result.notes = outcome.notes;
        return result;
    }
};

} // namespace

std::unique_ptr<IFormatInspector> createArchiveInspector() {
    return std::make_unique<UnavailableArchiveInspector>();
}

bool archiveEngineAvailable() {
    return false;
}

std::string archiveEngineVersion() {
    return {};
}

#endif // MEOWSEC_WITH_LIBARCHIVE

} // namespace meowsec
