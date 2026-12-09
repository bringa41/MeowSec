#include "meowsec/magic_engine.hpp"

#include "meowsec/logging.hpp"
#include "meowsec/text.hpp"

#ifdef MEOWSEC_WITH_LIBMAGIC

#include <magic.h>

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace meowsec {

namespace {

// The version of the linked libmagic. The library does not export a version
// function, the macro of the header is used (546 means 5.46).
std::string magicVersion() {
    const int value = MAGIC_VERSION;
    return std::to_string(value / 100) + "." + std::to_string(value % 100);
}

// Reads a file with the wide character API. The path of the installation
// folder may contain characters outside of ASCII, the narrow API of the C
// runtime would not find the file.
bool readFile(const std::filesystem::path& path, std::vector<unsigned char>& content, std::string& error) {
    const std::wstring native = path.wstring();
    HANDLE handle = CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = "the magic database could not be opened: " + text::pathToUtf8(path);
        return false;
    }

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart <= 0) {
        CloseHandle(handle);
        error = "the magic database is empty or its size is unknown: " + text::pathToUtf8(path);
        return false;
    }

    content.resize(static_cast<std::size_t>(size.QuadPart));
    std::size_t total = 0;
    bool ok = true;
    while (total < content.size()) {
        DWORD read = 0;
        const DWORD wanted = static_cast<DWORD>(
            (content.size() - total) > 0x10000000u ? 0x10000000u : (content.size() - total));
        if (!ReadFile(handle, content.data() + total, wanted, &read, nullptr) || read == 0) {
            ok = false;
            break;
        }
        total += read;
    }
    CloseHandle(handle);

    if (!ok) {
        content.clear();
        error = "the magic database could not be read: " + text::pathToUtf8(path);
        return false;
    }
    return true;
}

} // namespace

MagicEngine& MagicEngine::instance() {
    static MagicEngine engine;
    return engine;
}

MagicEngine::MagicEngine() {
    // An installation may keep the database somewhere else. The default is
    // the database that belongs to the executable; a globally installed
    // database is never used.
    const char* overridePath = std::getenv("MEOWSEC_MAGIC_DATABASE");
    if (overridePath != nullptr && *overridePath != '\0') {
        databasePathOverride_ = std::filesystem::path(text::utf8ToWide(overridePath));
    }
}

MagicEngine::MagicEngine(std::filesystem::path databasePath) : databasePathOverride_(std::move(databasePath)) {}

bool MagicEngine::load() {
    if (initialized_) {
        return available_;
    }
    initialized_ = true;

    const std::filesystem::path path =
        databasePathOverride_.empty() ? defaultDatabasePath() : databasePathOverride_;
    databasePath_ = text::pathToUtf8(path);

    std::string readError;
    if (!readFile(path, database_, readError)) {
        error_ = readError;
        logging::warn("the magic database is not available: " + error_);
        return false;
    }

    magic_t magic = magic_open(MAGIC_MIME_TYPE | MAGIC_ERROR);
    if (magic == nullptr) {
        error_ = "the magic engine could not be initialized";
        return false;
    }

    // The database is loaded from memory: the compiled format is the same as
    // the format of the file, but the path of the file does not have to be
    // passed to the C runtime of the library.
    void* buffers[1] = {database_.data()};
    std::size_t sizes[1] = {database_.size()};
    if (magic_load_buffers(magic, buffers, sizes, 1) != 0) {
        const char* message = magic_error(magic);
        error_ = "the magic database could not be loaded: " + std::string(message != nullptr ? message : "unknown error");
        magic_close(magic);
        database_.clear();
        return false;
    }

    magic_ = magic;
    available_ = true;
    logging::info("the native file type engine was initialised with the database '" + databasePath_ + "'");
    return true;
}

bool MagicEngine::available() const {
    return const_cast<MagicEngine*>(this)->load();
}

const std::string& MagicEngine::error() const {
    const_cast<MagicEngine*>(this)->load();
    return error_;
}

const std::string& MagicEngine::databasePath() const {
    const_cast<MagicEngine*>(this)->load();
    return databasePath_;
}

std::string MagicEngine::version() const {
    return magicVersion();
}

MagicResult MagicEngine::identify(const void* data, std::size_t size) {
    MagicResult result;
    if (!load()) {
        result.error = error_;
        return result;
    }
    if (data == nullptr) {
        result.error = "no content to identify";
        return result;
    }

    // The description and the MIME type are two answers of the same
    // identification; the flags of the set decide which one is returned.
    auto* magic = static_cast<magic_t>(magic_);
    magic_setflags(magic, MAGIC_ERROR);
    const char* description = magic_buffer(magic, data, size);
    if (description == nullptr) {
        const char* message = magic_error(magic);
        result.error = std::string(message != nullptr ? message : "the identification failed");
        return result;
    }
    result.description = text::trim(description);

    magic_setflags(magic, MAGIC_MIME_TYPE | MAGIC_ERROR);
    const char* mimeType = magic_buffer(magic, data, size);
    result.mimeType = mimeType != nullptr ? text::trim(mimeType) : std::string();

    result.identified = true;
    return result;
}

std::filesystem::path MagicEngine::defaultDatabasePath() {
    // The database belongs to the executable, not to the current working
    // directory.
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const DWORD written = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (written == 0) {
            break;
        }
        if (written < buffer.size()) {
            buffer.resize(written);
            break;
        }
        buffer.resize(buffer.size() * 2);
    }
    if (buffer.empty()) {
        return std::filesystem::current_path() / "resources" / "magic" / "magic.mgc";
    }
    const std::filesystem::path executable(buffer);
    return executable.parent_path() / "resources" / "magic" / "magic.mgc";
}

} // namespace meowsec

#else // MEOWSEC_WITH_LIBMAGIC

// The build does not contain libmagic: the built-in signature table is the
// only engine. The report says so.
namespace meowsec {

MagicEngine& MagicEngine::instance() {
    static MagicEngine engine;
    return engine;
}

MagicEngine::MagicEngine() {
    // An installation may keep the database somewhere else. The default is
    // the database that belongs to the executable; a globally installed
    // database is never used.
    const char* overridePath = std::getenv("MEOWSEC_MAGIC_DATABASE");
    if (overridePath != nullptr && *overridePath != '\0') {
        databasePathOverride_ = std::filesystem::path(text::utf8ToWide(overridePath));
    }
}

MagicEngine::MagicEngine(std::filesystem::path databasePath) : databasePathOverride_(std::move(databasePath)) {}

bool MagicEngine::available() const { return false; }

const std::string& MagicEngine::error() const {
    static const std::string message = "the native file type engine (libmagic) is not part of this build";
    return message;
}

const std::string& MagicEngine::databasePath() const {
    static const std::string empty;
    return empty;
}

std::string MagicEngine::version() const { return {}; }

MagicResult MagicEngine::identify(const void*, std::size_t) {
    MagicResult result;
    result.error = error();
    return result;
}

std::filesystem::path MagicEngine::defaultDatabasePath() {
    return std::filesystem::current_path() / "resources" / "magic" / "magic.mgc";
}

} // namespace meowsec

#endif // MEOWSEC_WITH_LIBMAGIC
