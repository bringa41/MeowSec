#include "meowsec/win_utils.hpp"

#include "meowsec/text.hpp"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <array>
#include <cstdio>
#include <system_error>

namespace meowsec {

namespace {

std::chrono::system_clock::time_point fromFileTime(const FILETIME& fileTime) {
    ULARGE_INTEGER value{};
    value.LowPart = fileTime.dwLowDateTime;
    value.HighPart = fileTime.dwHighDateTime;
    // FILETIME counts 100 ns intervals since 1601-01-01; the Unix epoch is
    // 11644473600 seconds later.
    constexpr ULONGLONG kEpochDelta = 116444736000000000ULL;
    if (value.QuadPart < kEpochDelta) {
        return std::chrono::system_clock::time_point{};
    }
    const ULONGLONG hundredNanoseconds = value.QuadPart - kEpochDelta;
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<std::chrono::system_clock::duration>(
        std::chrono::duration<ULONGLONG, std::ratio<1, 10000000>>(hundredNanoseconds)));
}

std::chrono::system_clock::time_point fromFileTimeValue(unsigned long long hundredNanosecondsSince1601) {
    // FILETIME counts 100 ns intervals since 1601-01-01; the Unix epoch is
    // 11644473600 seconds later.
    constexpr unsigned long long kEpochDelta = 116444736000000000ULL;
    if (hundredNanosecondsSince1601 < kEpochDelta) {
        return std::chrono::system_clock::time_point{};
    }
    const unsigned long long hundredNanoseconds = hundredNanosecondsSince1601 - kEpochDelta;
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<std::chrono::system_clock::duration>(
        std::chrono::duration<unsigned long long, std::ratio<1, 10000000>>(hundredNanoseconds)));
}

// The file systems that store the timestamps in UTC. The FAT family stores
// them in the local time of the machine, which is why the timeline of a file
// on such a volume cannot state a UTC time.
bool fileSystemStoresUtc(const std::wstring& fileSystem) {
    return fileSystem == L"NTFS" || fileSystem == L"ReFS" || fileSystem == L"exFAT";
}

std::vector<std::string> listAlternateDataStreamsImpl(const std::filesystem::path& path) {
    std::vector<std::string> streams;
    WIN32_FIND_STREAM_DATA data{};
    const std::wstring target = path.wstring();
    HANDLE handle = FindFirstStreamW(target.c_str(), static_cast<STREAM_INFO_LEVELS>(0), &data, 0);
    if (handle == INVALID_HANDLE_VALUE) {
        return streams;
    }
    do {
        // FindFirstStreamW reports a stream as ":<name>:<type>", for example
        // ":Zone.Identifier:$DATA". The unnamed default stream is "::$DATA".
        // Only the stream name is meaningful for the analyst.
        std::wstring reported = data.cStreamName;
        if (!reported.empty() && reported.front() == L':') {
            reported.erase(reported.begin());
        }
        const std::size_t separator = reported.find(L':');
        const std::wstring name = separator == std::wstring::npos ? reported : reported.substr(0, separator);
        // The unnamed default stream is not an alternate data stream.
        if (!name.empty()) {
            streams.push_back(text::widenToUtf8(name));
        }
    } while (FindNextStreamW(handle, &data) != 0);
    FindClose(handle);
    return streams;
}

} // namespace

RawBasicFileInfo readBasicFileInfo(const std::filesystem::path& path) {
    RawBasicFileInfo info;

    HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        info.errorMessage = "CreateFileW failed (" + std::to_string(code) + ")";
        return info;
    }

    FILE_BASIC_INFO basic{};
    if (GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)) == FALSE) {
        const DWORD code = GetLastError();
        info.errorMessage = "GetFileInformationByHandleEx(FileBasicInfo) failed (" + std::to_string(code) + ")";
        CloseHandle(handle);
        return info;
    }

    info.created = fromFileTimeValue(basic.CreationTime.QuadPart);
    info.modified = fromFileTimeValue(basic.LastWriteTime.QuadPart);
    info.accessed = fromFileTimeValue(basic.LastAccessTime.QuadPart);
    // The change time of the file record. It is zero on the file systems that
    // do not keep it.
    info.changed = fromFileTimeValue(basic.ChangeTime.QuadPart);
    info.changeTimeAvailable = basic.ChangeTime.QuadPart != 0;
    info.fileAttributes = basic.FileAttributes;

    FILE_STANDARD_INFO standard{};
    if (GetFileInformationByHandleEx(handle, FileStandardInfo, &standard, sizeof(standard)) == FALSE) {
        const DWORD code = GetLastError();
        info.errorMessage = "GetFileInformationByHandleEx(FileStandardInfo) failed (" + std::to_string(code) + ")";
        CloseHandle(handle);
        return info;
    }
    info.sizeBytes = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
    info.numberOfLinks = standard.NumberOfLinks;
    info.deletePending = standard.DeletePending != FALSE;

    wchar_t fileSystem[MAX_PATH]{};
    if (GetVolumeInformationByHandleW(handle, nullptr, 0, nullptr, nullptr, nullptr, fileSystem, MAX_PATH) != FALSE) {
        info.fileSystem = text::widenToUtf8(fileSystem);
        info.timestampsAreUtc = fileSystemStoresUtc(fileSystem);
    }

    info.available = true;
    CloseHandle(handle);
    return info;
}

std::vector<std::string> listAlternateDataStreams(const std::filesystem::path& path) {
    return listAlternateDataStreamsImpl(path);
}

RawFileInfo readFileInfo(const std::filesystem::path& path) {
    RawFileInfo info;

    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes)) {
        const DWORD code = GetLastError();
        info.errorMessage = "GetFileAttributesExW failed (" + std::to_string(code) + ")";
        return info;
    }

    info.attributes.hidden = (attributes.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
    info.attributes.readOnly = (attributes.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    info.attributes.system = (attributes.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM) != 0;
    info.attributes.archive = (attributes.dwFileAttributes & FILE_ATTRIBUTE_ARCHIVE) != 0;
    info.attributes.encrypted = (attributes.dwFileAttributes & FILE_ATTRIBUTE_ENCRYPTED) != 0;
    info.attributes.compressed = (attributes.dwFileAttributes & FILE_ATTRIBUTE_COMPRESSED) != 0;
    info.attributes.reparsePoint = (attributes.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    info.attributes.offline = (attributes.dwFileAttributes & FILE_ATTRIBUTE_OFFLINE) != 0;
    info.attributes.sparseFile = (attributes.dwFileAttributes & FILE_ATTRIBUTE_SPARSE_FILE) != 0;
    info.attributes.directory = (attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;

    info.sizeBytes = (static_cast<std::uint64_t>(attributes.nFileSizeHigh) << 32) |
                     static_cast<std::uint64_t>(attributes.nFileSizeLow);
    info.created = fromFileTime(attributes.ftCreationTime);
    info.modified = fromFileTime(attributes.ftLastWriteTime);
    info.accessed = fromFileTime(attributes.ftLastAccessTime);
    info.timestampsAvailable = true;

    return info;
}

std::string resolveOwnerName(const std::filesystem::path& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PSID owner = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr,
                              nullptr, &descriptor) != ERROR_SUCCESS) {
        return {};
    }

    std::string result;
    LPWSTR sidText = nullptr;
    if (ConvertSidToStringSidW(owner, &sidText) != FALSE && sidText != nullptr) {
        result = text::widenToUtf8(sidText);
        LocalFree(sidText);
    }

    wchar_t nameBuffer[256]{};
    wchar_t domainBuffer[256]{};
    DWORD nameChars = 256;
    DWORD domainChars = 256;
    SID_NAME_USE use{};
    if (LookupAccountSidW(nullptr, owner, nameBuffer, &nameChars, domainBuffer, &domainChars, &use)) {
        std::string account = text::widenToUtf8(nameBuffer);
        const std::string domain = text::widenToUtf8(domainBuffer);
        result = domain.empty() ? account : domain + "\\" + account;
    }

    LocalFree(descriptor);
    return result;
}

bool isExecutableExtension(std::string_view extension) {
    static const std::vector<std::string> kExecutableExtensions = {
        "exe", "dll", "sys", "scr", "com", "pif", "cpl", "ocx", "drv", "efi", "msi", "msp", "msc",
        "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk",
        "reg", "sh", "app", "gadget", "py", "pyc", "pyw", "pl", "rb", "php", "cgi", "apk", "dylib",
        "so", "elf", "bin", "run", "ko", "msu", "cab", "vb", "vbscript", "sct", "inf", "job"};
    std::string lowered(text::toLowerAscii(extension));
    return std::find(kExecutableExtensions.begin(), kExecutableExtensions.end(), lowered) !=
           kExecutableExtensions.end();
}

} // namespace meowsec
