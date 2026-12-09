// Minimal SQLite binding.
//
// MeowSec uses the SQLite library of the vcpkg manifest (see vcpkg.json). The
// pinned version is compiled into the tool, so the behaviour does not depend
// on the SQLite version of the operating system any more.
//
// The binding keeps a small, stable surface: it is used by the history
// repository and is not meant to be a general purpose SQLite wrapper.
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

// Forward declarations of the SQLite C API types. The header stays free of
// the SQLite include path, so consumers of MeowSec do not need it.
struct sqlite3;
struct sqlite3_stmt;

namespace meowsec::sqlite {

class Database;
class Statement;

// The values match the SQLITE_* column type constants of the SQLite API.
enum class ColumnType { Integer = 1, Float = 2, Text = 3, Blob = 4, Null = 5 };

struct Row {
    std::vector<ColumnType> types;
    std::vector<std::int64_t> integers;
    std::vector<double> floats;
    std::vector<std::string> texts;

    [[nodiscard]] std::string text(std::size_t index) const;
    [[nodiscard]] std::int64_t integer(std::size_t index) const;
    [[nodiscard]] std::optional<std::string> textOrNull(std::size_t index) const;
    [[nodiscard]] std::size_t size() const { return types.size(); }
};

// The version of the linked SQLite library, for example "3.51.2".
[[nodiscard]] std::string libraryVersion();

// The SQLite library is linked into the tool, so it is always available.
[[nodiscard]] bool libraryAvailable();

// The path of the loaded sqlite3.dll, empty when SQLite is linked statically.
[[nodiscard]] std::string runtimeLibraryPath();

// True when a SQLite error message describes a damaged database file. The
// messages come from SQLite itself ("database disk image is malformed",
// "file is not a database", ...).
[[nodiscard]] bool isDamageMessage(const std::string& message);

class Statement {
public:
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    Statement(Statement&& other) noexcept;
    Statement& operator=(Statement&& other) noexcept;
    ~Statement();

    bool bindText(int index, const std::string& value);
    bool bindInteger(int index, std::int64_t value);
    bool bindNull(int index);

    // Returns true when a row is available.
    bool step();
    [[nodiscard]] const Row& row() const { return row_; }
    [[nodiscard]] bool hasRow() const { return hasRow_; }
    [[nodiscard]] const std::string& errorMessage() const { return errorMessage_; }
    void reset();

private:
    friend class Database;
    sqlite3_stmt* statement_{nullptr};
    Row row_;
    bool hasRow_{false};
    std::string errorMessage_;
};

class Database {
public:
    ~Database();

    // Opens (and creates if necessary) the database. The file is checked with
    // PRAGMA integrity_check before it is used: a corrupt database is
    // reported instead of being used, and it is never modified.
    [[nodiscard]] static std::unique_ptr<Database> open(const std::filesystem::path& path,
                                                        std::string& errorMessage);

    bool execute(const std::string& sql, std::string& errorMessage);
    bool query(const std::string& sql, std::vector<Row>& rows, std::string& errorMessage);

    // Runs a statement with bound parameters.
    bool run(const std::string& sql,
             const std::vector<std::variant<std::int64_t, std::string, std::nullptr_t>>& parameters,
             std::string& errorMessage);

    // Runs PRAGMA integrity_check and returns its result. The result is "ok"
    // for an intact database.
    [[nodiscard]] bool integrityCheck(std::string& result, std::string& errorMessage) const;

    [[nodiscard]] const std::string& path() const { return path_; }
    [[nodiscard]] const std::string& errorMessage() const { return errorMessage_; }

    // The last result of the integrity check of the opened file.
    [[nodiscard]] const std::string& integrityResult() const { return integrityResult_; }

    // Recovery: moves a damaged database aside and creates a new, empty
    // database in its place. The damaged file is never deleted, its new name
    // is reported through backupPath. The function does nothing when the
    // database is intact.
    [[nodiscard]] static bool recover(const std::filesystem::path& path, std::filesystem::path& backupPath,
                                      std::string& errorMessage);

private:
    Database() = default;
    sqlite3* handle_{nullptr};
    std::string path_;
    std::string errorMessage_;
    std::string integrityResult_;
};

} // namespace meowsec::sqlite
