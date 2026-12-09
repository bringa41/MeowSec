#include "meowsec/history_repository.hpp"

#include "meowsec/logging.hpp"

#include "meowsec/sqlite_api.hpp"
#include "meowsec/text.hpp"

#include <windows.h>

#include <cstdlib>
#include <variant>

namespace meowsec {

namespace {

constexpr const char* kSchema = R"(
CREATE TABLE IF NOT EXISTS analyses (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc  TEXT    NOT NULL,
    command        TEXT    NOT NULL,
    target         TEXT    NOT NULL,
    sha256         TEXT,
    files_analyzed INTEGER NOT NULL DEFAULT 0,
    findings       INTEGER NOT NULL DEFAULT 0,
    verdict        TEXT,
    report_path    TEXT,
    summary_json   TEXT
);
CREATE INDEX IF NOT EXISTS idx_analyses_timestamp ON analyses(timestamp_utc);
)";

// The schema version 2 adds the registry of the registered evidence and the
// checkpoints of the chains of custody. The migration is additive: the
// table of the history is not touched, no row is removed.
constexpr const char* kSchemaV2 = R"(
CREATE TABLE IF NOT EXISTS evidence_manifests (
    evidence_id    TEXT PRIMARY KEY,
    registered_utc TEXT    NOT NULL,
    path           TEXT    NOT NULL,
    filename       TEXT    NOT NULL,
    size_bytes     INTEGER NOT NULL DEFAULT 0,
    sha256         TEXT,
    md5            TEXT,
    type_id        TEXT,
    type_source    TEXT,
    manifest_path  TEXT,
    tool_version   TEXT
);
CREATE TABLE IF NOT EXISTS custody_chain_head (
    ledger_path    TEXT PRIMARY KEY,
    head_sequence  INTEGER NOT NULL DEFAULT 0,
    head_hash      TEXT    NOT NULL,
    updated_utc    TEXT    NOT NULL
);
)";

constexpr int kCurrentSchemaVersion = 2;

} // namespace

HistoryRepository::~HistoryRepository() = default;

std::filesystem::path HistoryRepository::defaultDatabasePath() {
    if (const char* overridePath = std::getenv("MEOWSEC_HISTORY_DB")) {
        if (*overridePath != '\0') {
            return std::filesystem::path(text::utf8ToWide(overridePath));
        }
    }

    wchar_t localAppData[MAX_PATH]{};
    const DWORD written = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
    if (written > 0 && written < MAX_PATH) {
        return std::filesystem::path(localAppData) / "MeowSec" / "history.db";
    }
    return std::filesystem::current_path() / "meowsec-history.db";
}

std::unique_ptr<HistoryRepository> HistoryRepository::open(const std::filesystem::path& databasePath,
                                                            std::string& errorMessage) {
    std::unique_ptr<HistoryRepository> repository(new HistoryRepository());
    repository->databasePath_ = databasePath;

    std::error_code ec;
    if (databasePath.has_parent_path() && !databasePath.parent_path().empty()) {
        std::filesystem::create_directories(databasePath.parent_path(), ec);
        if (ec) {
            errorMessage = "cannot create the history directory " + text::pathToUtf8(databasePath.parent_path()) + ": " +
                           ec.message();
            repository->errorMessage_ = errorMessage;
            return repository;
        }
    }

    std::string openError;
    repository->database_ = sqlite::Database::open(databasePath, openError);
    if (!repository->database_) {
        errorMessage = openError;
        logging::error("the history database could not be opened: " + openError);
        repository->errorMessage_ = errorMessage;
        repository->damaged_ = openError.find("is damaged") != std::string::npos ||
                              sqlite::isDamageMessage(openError);
        return repository;
    }

    if (!repository->initialize(errorMessage)) {
        repository->errorMessage_ = errorMessage;
        // The database is closed: a database with an unknown or too new
        // schema must not be used.
        repository->database_.reset();
        return repository;
    }

    return repository;
}

bool HistoryRepository::recover(const std::filesystem::path& databasePath, std::filesystem::path& backupPath,
                                std::string& errorMessage) {
    backupPath.clear();

    std::string recoverError;
    if (!sqlite::Database::recover(databasePath, backupPath, recoverError)) {
        errorMessage = recoverError;
        logging::error("the history database could not be recovered: " + recoverError);
        return false;
    }
    logging::warn("the damaged history database was moved aside and replaced by a new one");

    // The new database needs the current schema.
    std::string openError;
    auto repository = HistoryRepository::open(databasePath, openError);
    if (!repository || !repository->isAvailable()) {
        errorMessage = "the new database could not be opened: " + openError;
        return false;
    }
    return true;
}

bool HistoryRepository::initialize(std::string& errorMessage) {
    if (!database_) {
        errorMessage = "the history database is not available";
        return false;
    }

    // The schema version is kept in the user version of the database. A
    // database of an older version is migrated, never replaced.
    std::vector<sqlite::Row> rows;
    if (!database_->query("PRAGMA user_version;", rows, errorMessage)) {
        return false;
    }
    int version = 0;
    if (!rows.empty()) {
        version = static_cast<int>(rows.front().integer(0));
    }

    // A database of phase M0 has no user version (0) but the table of the
    // history. A new database has neither. Both need the tables of the
    // version 2.
    bool needsVersion2 = false;
    if (version == 0) {
        std::vector<sqlite::Row> tables;
        if (!database_->query("SELECT name FROM sqlite_master WHERE type='table' AND name='analyses';", tables,
                              errorMessage)) {
            return false;
        }
        version = tables.empty() ? 1 : 1;
        needsVersion2 = true;
    }

    if (version > kCurrentSchemaVersion) {
        errorMessage = "the history database was created by a newer version of MeowSec (schema version " +
                       std::to_string(version) + ")";
        return false;
    }

    if (!database_->execute(kSchema, errorMessage)) {
        return false;
    }

    if (version < kCurrentSchemaVersion || needsVersion2) {
        // The migration only adds tables; the existing rows stay untouched.
        if (!database_->execute(kSchemaV2, errorMessage)) {
            errorMessage = "the migration of the history database failed: " + errorMessage;
            return false;
        }
        logging::info("the history database was migrated from the schema version " + std::to_string(version) +
                       " to " + std::to_string(kCurrentSchemaVersion));
    }

    const std::string pragma = "PRAGMA user_version=" + std::to_string(kCurrentSchemaVersion) + ";";
    if (!database_->execute(pragma, errorMessage)) {
        return false;
    }
    schemaVersion_ = kCurrentSchemaVersion;
    return true;
}

bool HistoryRepository::append(const HistoryRecord& record, std::string& errorMessage) {
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return false;
    }

    const std::string summaryJson = record.summary.dump();
    std::vector<std::variant<std::int64_t, std::string, std::nullptr_t>> parameters;
    parameters.reserve(9);
    parameters.emplace_back(record.timestampUtc);
    parameters.emplace_back(record.command);
    parameters.emplace_back(record.target);
    if (record.sha256.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(record.sha256);
    }
    parameters.emplace_back(record.filesAnalyzed);
    parameters.emplace_back(record.findings);
    parameters.emplace_back(record.verdict);
    if (record.reportPath.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(record.reportPath);
    }
    parameters.emplace_back(summaryJson);

    const std::string sql =
        "INSERT INTO analyses (timestamp_utc, command, target, sha256, files_analyzed, findings, verdict, "
        "report_path, summary_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    return database_->run(sql, parameters, errorMessage);
}

bool HistoryRepository::registerEvidence(const ManifestRegistryEntry& entry, std::string& errorMessage) {
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return false;
    }
    const std::string sql =
        "INSERT OR REPLACE INTO evidence_manifests (evidence_id, registered_utc, path, filename, size_bytes, sha256, "
        "md5, type_id, type_source, manifest_path, tool_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    std::vector<std::variant<std::int64_t, std::string, std::nullptr_t>> parameters;
    parameters.emplace_back(entry.evidenceId);
    parameters.emplace_back(entry.registeredUtc);
    parameters.emplace_back(entry.path);
    parameters.emplace_back(entry.filename);
    parameters.emplace_back(static_cast<std::int64_t>(entry.sizeBytes));
    if (entry.sha256.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(entry.sha256);
    }
    if (entry.md5.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(entry.md5);
    }
    if (entry.typeId.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(entry.typeId);
    }
    if (entry.typeSource.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(entry.typeSource);
    }
    if (entry.manifestPath.empty()) {
        parameters.emplace_back(nullptr);
    } else {
        parameters.emplace_back(entry.manifestPath);
    }
    parameters.emplace_back(entry.toolVersion);
    return database_->run(sql, parameters, errorMessage);
}

std::optional<ManifestRegistryEntry> HistoryRepository::findEvidence(const std::string& evidenceId,
                                                                      std::string& errorMessage) const {
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return std::nullopt;
    }
    const std::string sql =
        "SELECT evidence_id, registered_utc, path, filename, size_bytes, COALESCE(sha256, ''), COALESCE(md5, ''), "
        "COALESCE(type_id, ''), COALESCE(type_source, ''), COALESCE(manifest_path, ''), COALESCE(tool_version, '') "
        "FROM evidence_manifests WHERE evidence_id = '" + evidenceId + "'";
    std::vector<sqlite::Row> rows;
    if (!database_->query(sql, rows, errorMessage)) {
        return std::nullopt;
    }
    if (rows.empty()) {
        return std::nullopt;
    }
    const sqlite::Row& row = rows.front();
    ManifestRegistryEntry entry;
    entry.evidenceId = row.text(0);
    entry.registeredUtc = row.text(1);
    entry.path = row.text(2);
    entry.filename = row.text(3);
    entry.sizeBytes = static_cast<std::uint64_t>(row.integer(4));
    entry.sha256 = row.text(5);
    entry.md5 = row.text(6);
    entry.typeId = row.text(7);
    entry.typeSource = row.text(8);
    entry.manifestPath = row.text(9);
    entry.toolVersion = row.text(10);
    return entry;
}

bool HistoryRepository::recordChainHead(const ChainHead& head, std::string& errorMessage) {
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return false;
    }
    const std::string sql =
        "INSERT OR REPLACE INTO custody_chain_head (ledger_path, head_sequence, head_hash, updated_utc) "
        "VALUES (?, ?, ?, ?)";
    std::vector<std::variant<std::int64_t, std::string, std::nullptr_t>> parameters;
    parameters.emplace_back(head.ledgerPath);
    parameters.emplace_back(static_cast<std::int64_t>(head.sequence));
    parameters.emplace_back(head.hash);
    parameters.emplace_back(head.updatedUtc);
    return database_->run(sql, parameters, errorMessage);
}

std::optional<ChainHead> HistoryRepository::chainHead(const std::filesystem::path& ledgerPath,
                                                       std::string& errorMessage) const {
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return std::nullopt;
    }
    const std::string sql =
        "SELECT ledger_path, head_sequence, head_hash, updated_utc FROM custody_chain_head WHERE ledger_path = '" +
        text::pathToUtf8(ledgerPath) + "'";
    std::vector<sqlite::Row> rows;
    if (!database_->query(sql, rows, errorMessage)) {
        return std::nullopt;
    }
    if (rows.empty()) {
        return std::nullopt;
    }
    const sqlite::Row& row = rows.front();
    ChainHead head;
    head.ledgerPath = row.text(0);
    head.sequence = static_cast<std::uint64_t>(row.integer(1));
    head.hash = row.text(2);
    head.updatedUtc = row.text(3);
    return head;
}

std::vector<HistoryRecord> HistoryRepository::list(std::size_t limit, std::string& errorMessage) const {
    std::vector<HistoryRecord> records;
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return records;
    }

    const std::string sql =
        "SELECT id, timestamp_utc, command, target, COALESCE(sha256, ''), files_analyzed, findings, "
        "COALESCE(verdict, ''), COALESCE(report_path, ''), COALESCE(summary_json, '{}') FROM analyses "
        "ORDER BY id DESC LIMIT " +
        std::to_string(limit == 0 ? 1000 : limit);

    std::vector<sqlite::Row> rows;
    if (!database_->query(sql, rows, errorMessage)) {
        return records;
    }

    for (const auto& row : rows) {
        HistoryRecord record;
        record.id = row.integer(0);
        record.timestampUtc = row.text(1);
        record.command = row.text(2);
        record.target = row.text(3);
        record.sha256 = row.text(4);
        record.filesAnalyzed = row.integer(5);
        record.findings = row.integer(6);
        record.verdict = row.text(7);
        record.reportPath = row.text(8);
        const std::string summaryJson = row.text(9);
        if (!summaryJson.empty()) {
            auto parsed = json::parse(summaryJson);
            if (parsed.has_value() && parsed->is_object()) {
                record.summary = *parsed;
            }
        }
        records.push_back(std::move(record));
    }

    // The limit is applied by SQLite; the vector is already ordered newest first.
    (void)limit;
    return records;
}

bool HistoryRepository::clear(std::string& errorMessage) {
    if (!database_) {
        errorMessage = errorMessage_.empty() ? "the history database is not available" : errorMessage_;
        return false;
    }
    return database_->execute("DELETE FROM analyses;", errorMessage);
}

} // namespace meowsec
