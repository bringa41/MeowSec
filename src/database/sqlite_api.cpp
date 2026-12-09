#include "meowsec/sqlite_api.hpp"

#include "meowsec/logging.hpp"

#include "meowsec/text.hpp"

#include <sqlite3.h>

#include <windows.h>

#include <chrono>
#include <cstdio>
#include <ctime>
#include <utility>

namespace meowsec::sqlite {

namespace {

// The path of the SQLite runtime, resolved from the linked library. It is
// empty when SQLite is linked statically.
std::string resolveRuntimeLibraryPath() {
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&sqlite3_libversion), &module)) {
        return {};
    }
    wchar_t buffer[MAX_PATH]{};
    const DWORD written = GetModuleFileNameW(module, buffer, MAX_PATH);
    if (written == 0 || written >= MAX_PATH) {
        return {};
    }
    return text::pathToUtf8(std::filesystem::path(buffer));
}

// A compact, file name safe timestamp: 20261122T104118Z.
std::string compactTimestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    if (gmtime_s(&utc, &now) != 0) {
        return {};
    }
    char buffer[32]{};
    if (std::strftime(buffer, sizeof(buffer), "%Y%m%dT%H%M%SZ", &utc) == 0) {
        return {};
    }
    return buffer;
}

} // namespace

std::string libraryVersion() {
    const char* version = sqlite3_libversion();
    return version != nullptr ? std::string(version) : std::string();
}

bool libraryAvailable() {
    return true;
}

std::string runtimeLibraryPath() {
    static const std::string path = resolveRuntimeLibraryPath();
    return path;
}

bool isDamageMessage(const std::string& message) {
    static const char* const damageMarkers[] = {
        "malformed", "corrupt", "not a database", "encrypted", "damaged", "out of date"};
    for (const char* marker : damageMarkers) {
        if (message.find(marker) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string Row::text(std::size_t index) const {
    if (index >= types.size() || types[index] != ColumnType::Text) {
        return {};
    }
    return texts[index];
}

std::int64_t Row::integer(std::size_t index) const {
    if (index >= types.size()) {
        return 0;
    }
    switch (types[index]) {
    case ColumnType::Integer: return integers[index];
    case ColumnType::Float: return static_cast<std::int64_t>(floats[index]);
    case ColumnType::Text: {
        try {
            return std::stoll(texts[index]);
        } catch (const std::exception&) {
            return 0;
        }
    }
    default: return 0;
    }
}

std::optional<std::string> Row::textOrNull(std::size_t index) const {
    if (index >= types.size() || types[index] == ColumnType::Null) {
        return std::nullopt;
    }
    return text(index);
}

// ---------------------------------------------------------------------------
// Statement
// ---------------------------------------------------------------------------

Statement::Statement(Statement&& other) noexcept
    : statement_(other.statement_), row_(std::move(other.row_)), hasRow_(other.hasRow_),
      errorMessage_(std::move(other.errorMessage_)) {
    other.statement_ = nullptr;
    other.hasRow_ = false;
}

Statement& Statement::operator=(Statement&& other) noexcept {
    if (this != &other) {
        if (statement_ != nullptr) {
            sqlite3_finalize(statement_);
        }
        statement_ = other.statement_;
        row_ = std::move(other.row_);
        hasRow_ = other.hasRow_;
        errorMessage_ = std::move(other.errorMessage_);
        other.statement_ = nullptr;
        other.hasRow_ = false;
    }
    return *this;
}

Statement::~Statement() {
    if (statement_ != nullptr) {
        sqlite3_finalize(statement_);
    }
}

bool Statement::bindText(int index, const std::string& value) {
    if (statement_ == nullptr) {
        return false;
    }
    return sqlite3_bind_text(statement_, index, value.c_str(), static_cast<int>(value.size()),
                             SQLITE_TRANSIENT) == SQLITE_OK;
}

bool Statement::bindInteger(int index, std::int64_t value) {
    if (statement_ == nullptr) {
        return false;
    }
    return sqlite3_bind_int64(statement_, index, value) == SQLITE_OK;
}

bool Statement::bindNull(int index) {
    if (statement_ == nullptr) {
        return false;
    }
    return sqlite3_bind_null(statement_, index) == SQLITE_OK;
}

bool Statement::step() {
    if (statement_ == nullptr) {
        return false;
    }
    const int result = sqlite3_step(statement_);
    if (result == SQLITE_ROW) {
        hasRow_ = true;
        row_ = Row();
        row_.types.clear();
        row_.integers.clear();
        row_.floats.clear();
        row_.texts.clear();
        const int columnCount = sqlite3_column_count(statement_);
        for (int index = 0; index < columnCount; ++index) {
            const int type = sqlite3_column_type(statement_, index);
            row_.types.push_back(static_cast<ColumnType>(type));
            row_.integers.push_back(sqlite3_column_int64(statement_, index));
            row_.floats.push_back(sqlite3_column_double(statement_, index));
            const unsigned char* text = sqlite3_column_text(statement_, index);
            const std::size_t length = text != nullptr ? sqlite3_column_bytes(statement_, index) : 0;
            row_.texts.emplace_back(text != nullptr ? std::string(reinterpret_cast<const char*>(text), length)
                                                    : std::string());
        }
        return true;
    }
    hasRow_ = false;
    if (result != SQLITE_DONE) {
        errorMessage_ = "sqlite3_step failed with code " + std::to_string(result);
    }
    return false;
}

void Statement::reset() {
    if (statement_ != nullptr) {
        sqlite3_reset(statement_);
    }
    hasRow_ = false;
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

Database::~Database() {
    if (handle_ != nullptr) {
        sqlite3_close_v2(handle_);
    }
}

std::unique_ptr<Database> Database::open(const std::filesystem::path& path, std::string& errorMessage) {
    std::unique_ptr<Database> database(new Database());
    const std::string nativePath = text::pathToUtf8(path);

    sqlite3* handle = nullptr;
    const int result = sqlite3_open_v2(nativePath.c_str(), &handle,
                                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (result != SQLITE_OK) {
        std::string message = "cannot open the database '" + nativePath + "'";
        if (handle != nullptr) {
            const char* detail = sqlite3_errmsg(handle);
            if (detail != nullptr) {
                message += ": ";
                message += detail;
            }
            sqlite3_close_v2(handle);
        }
        errorMessage = message;
        return nullptr;
    }
    database->handle_ = handle;
    database->path_ = nativePath;

    // Only an existing file with content can be damaged. A freshly created
    // database is empty and therefore intact.
    std::error_code ec;
    std::uintmax_t size = 0;
    if (std::filesystem::exists(path, ec) && !ec) {
        size = std::filesystem::file_size(path, ec);
        if (ec) {
            size = 0;
        }
    }

    if (size > 0) {
        std::string integrityResult;
        std::string integrityError;
        if (!database->integrityCheck(integrityResult, integrityError)) {
            if (isDamageMessage(integrityError)) {
                errorMessage = "the database '" + nativePath + "' is damaged: " + integrityError;
            } else {
                errorMessage = "cannot verify the database '" + nativePath + "': " + integrityError;
            }
            return nullptr;
        }
        database->integrityResult_ = integrityResult;
        if (integrityResult != "ok") {
            errorMessage = "the database '" + nativePath + "' is damaged: " + integrityResult;
            return nullptr;
        }
    } else {
        // A new or empty database has nothing that could be damaged.
        database->integrityResult_ = "ok";
    }

    return database;
}

bool Database::execute(const std::string& sql, std::string& errorMessage) {
    if (handle_ == nullptr) {
        errorMessage = "the SQLite database is not open";
        return false;
    }
    char* message = nullptr;
    const int result = sqlite3_exec(handle_, sql.c_str(), nullptr, nullptr, &message);
    if (result != SQLITE_OK) {
        errorMessage = message != nullptr ? message : ("sqlite3_exec failed with code " + std::to_string(result));
        if (message != nullptr) {
            sqlite3_free(message);
        }
        return false;
    }
    if (message != nullptr) {
        sqlite3_free(message);
    }
    return true;
}

bool Database::run(const std::string& sql,
                   const std::vector<std::variant<std::int64_t, std::string, std::nullptr_t>>& parameters,
                   std::string& errorMessage) {
    if (handle_ == nullptr) {
        errorMessage = "the SQLite database is not open";
        return false;
    }

    Statement statement;
    const int prepared = sqlite3_prepare_v2(handle_, sql.c_str(), static_cast<int>(sql.size() + 1),
                                             &statement.statement_, nullptr);
    if (prepared != SQLITE_OK) {
        const char* message = sqlite3_errmsg(handle_);
        errorMessage = message != nullptr ? message : ("sqlite3_prepare_v2 failed with code " + std::to_string(prepared));
        return false;
    }

    int index = 1;
    for (const auto& parameter : parameters) {
        bool bound = false;
        if (std::holds_alternative<std::int64_t>(parameter)) {
            bound = statement.bindInteger(index, std::get<std::int64_t>(parameter));
        } else if (std::holds_alternative<std::string>(parameter)) {
            bound = statement.bindText(index, std::get<std::string>(parameter));
        } else {
            bound = statement.bindNull(index);
        }
        if (!bound) {
            errorMessage = "cannot bind parameter " + std::to_string(index);
            return false;
        }
        ++index;
    }

    const int result = sqlite3_step(statement.statement_);
    if (result != SQLITE_DONE && result != SQLITE_ROW) {
        const char* message = sqlite3_errmsg(handle_);
        errorMessage = message != nullptr ? message : ("sqlite3_step failed with code " + std::to_string(result));
        return false;
    }
    return true;
}

bool Database::query(const std::string& sql, std::vector<Row>& rows, std::string& errorMessage) {
    rows.clear();
    if (handle_ == nullptr) {
        errorMessage = "the SQLite database is not open";
        return false;
    }

    Statement statement;
    const int prepared = sqlite3_prepare_v2(handle_, sql.c_str(), static_cast<int>(sql.size() + 1),
                                             &statement.statement_, nullptr);
    if (prepared != SQLITE_OK) {
        const char* message = sqlite3_errmsg(handle_);
        errorMessage = message != nullptr ? message : ("sqlite3_prepare_v2 failed with code " + std::to_string(prepared));
        return false;
    }

    while (statement.step()) {
        rows.push_back(statement.row());
    }
    if (!statement.errorMessage().empty()) {
        errorMessage = statement.errorMessage();
        rows.clear();
        return false;
    }
    return true;
}

bool Database::integrityCheck(std::string& result, std::string& errorMessage) const {
    result.clear();
    if (handle_ == nullptr) {
        errorMessage = "the SQLite database is not open";
        return false;
    }

    sqlite3_stmt* statement = nullptr;
    const int prepared = sqlite3_prepare_v2(handle_, "PRAGMA integrity_check;", -1, &statement, nullptr);
    if (prepared != SQLITE_OK) {
        const char* message = sqlite3_errmsg(handle_);
        errorMessage = message != nullptr ? message : ("sqlite3_prepare_v2 failed with code " + std::to_string(prepared));
        return false;
    }

    std::string joined;
    int stepResult = SQLITE_OK;
    while ((stepResult = sqlite3_step(statement)) == SQLITE_ROW) {
        const unsigned char* text = sqlite3_column_text(statement, 0);
        if (!joined.empty()) {
            joined += "; ";
        }
        if (text != nullptr) {
            joined += reinterpret_cast<const char*>(text);
        }
    }
    sqlite3_finalize(statement);

    if (stepResult != SQLITE_DONE) {
        const char* message = sqlite3_errmsg(handle_);
        errorMessage = message != nullptr ? message : ("sqlite3_step failed with code " + std::to_string(stepResult));
        return false;
    }

    result = joined.empty() ? "ok" : joined;
    return true;
}

bool Database::recover(const std::filesystem::path& path, std::filesystem::path& backupPath,
                       std::string& errorMessage) {
    backupPath.clear();

    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        errorMessage = "there is no database file at '" + text::pathToUtf8(path) + "'";
        logging::error("the history database cannot be recovered: " + errorMessage);
        return false;
    }

    // The damaged file is opened read only, it must not be modified.
    sqlite3* handle = nullptr;
    const std::string nativePath = text::pathToUtf8(path);
    if (sqlite3_open_v2(nativePath.c_str(), &handle, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (handle != nullptr) {
            sqlite3_close_v2(handle);
        }
        errorMessage = "the damaged database cannot be opened: '" + nativePath + "'";
        return false;
    }

    std::string integrityResult;
    std::string integrityError;
    sqlite3_stmt* statement = nullptr;
    bool intact = false;
    if (sqlite3_prepare_v2(handle, "PRAGMA integrity_check;", -1, &statement, nullptr) == SQLITE_OK) {
        intact = true;
        while (sqlite3_step(statement) == SQLITE_ROW) {
            const unsigned char* text = sqlite3_column_text(statement, 0);
            const std::string value = text != nullptr ? std::string(reinterpret_cast<const char*>(text)) : "";
            if (value != "ok") {
                intact = false;
                break;
            }
        }
        sqlite3_finalize(statement);
    } else {
        intact = false;
        integrityError = sqlite3_errmsg(handle) != nullptr ? sqlite3_errmsg(handle) : "the statement failed";
    }
    if (!intact && integrityError.empty() && !isDamageMessage(integrityError)) {
        // The check itself failed, that is a reason to recover as well.
        integrityError = "the integrity check failed";
    }
    sqlite3_close_v2(handle);

    if (intact) {
        errorMessage = "the database is intact, there is nothing to recover";
        logging::info("the history database is intact, no recovery is needed");
        return false;
    }

    // Move the damaged file aside, it is never deleted.
    const std::string stamp = compactTimestamp();
    std::filesystem::path backup = path;
    backup += ".damaged";
    if (!stamp.empty()) {
        backup += "-" + stamp;
    }
    if (std::filesystem::exists(backup, ec)) {
        backup += "-" + std::to_string(
                               std::chrono::duration_cast<std::chrono::seconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count());
    }

    std::filesystem::rename(path, backup, ec);
    if (ec) {
        errorMessage = "cannot move the damaged database aside: " + ec.message();
        return false;
    }
    backupPath = backup;

    // Create a new, empty database in the original place.
    std::string openError;
    auto replacement = Database::open(path, openError);
    if (!replacement) {
        errorMessage = "the damaged database was moved to '" + text::pathToUtf8(backup) +
                       "', but the new database cannot be created: " + openError;
        return false;
    }

    errorMessage = integrityError;
    return true;
}

} // namespace meowsec::sqlite
