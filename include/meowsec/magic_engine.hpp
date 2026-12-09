// The native file type engine (libmagic).
//
// libmagic is linked into the executable (the vcpkg port "libmagic" builds a
// shared library, its runtime is deployed next to the executable). The magic
// database (magic.mgc) is read with the wide character API and loaded into
// the library from memory, so that neither a path outside of ASCII nor a
// globally installed database can break the identification.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

// The result of one identification.
struct MagicResult {
    bool identified{false};
    std::string description;  // for example "PNG image data, 1 x 1, 8-bit/color RGB"
    std::string mimeType;     // for example "image/png"
    std::string error;        // the reason of a failed identification
};

class MagicEngine {
public:
    // The engine of the process. The database is loaded once, when it is
    // used for the first time.
    static MagicEngine& instance();

    // An engine with its own database. It is used by the tests and by
    // installations that keep the database somewhere else.
    MagicEngine();
    explicit MagicEngine(std::filesystem::path databasePath);

    // True if the magic database could be loaded.
    [[nodiscard]] bool available() const;

    // The reason why the database could not be loaded (empty if it could).
    [[nodiscard]] const std::string& error() const;

    // The path of the magic database that was loaded.
    [[nodiscard]] const std::string& databasePath() const;

    // The version of the linked libmagic.
    [[nodiscard]] std::string version() const;

    // Identifies the content of a buffer. The buffer holds the beginning of
    // the file; the identification is based on the content only, the file
    // name is not part of it.
    [[nodiscard]] MagicResult identify(const void* data, std::size_t size);

    // The path of the magic database that belongs to the executable
    // (<executable>/resources/magic/magic.mgc).
    [[nodiscard]] static std::filesystem::path defaultDatabasePath();

private:
    bool load();

    std::filesystem::path databasePathOverride_;
    bool initialized_{false};
    bool available_{false};
    std::string error_;
    std::string databasePath_;
    std::vector<unsigned char> database_;
    void* magic_{nullptr}; // magic_t
};

} // namespace meowsec
