// Tests of the database schema and of the migration.
//
// The tests cover: a fresh database, the migration of a database of phase M0
// (schema version 1) to the current version, the preservation of the
// existing history, the refusal of a database of a newer schema, the
// registration of the evidence, the checkpoints of the chains of custody and
// the recovery of a damaged database.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/history_repository.hpp"
#include "meowsec/sqlite_api.hpp"
#include "meowsec/text.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace {

using namespace meowsec;

// The schema of phase M0: the table of the history without the tables of the
// forensic integrity and without a schema version.
constexpr const char* kLegacySchema = R"(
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

int userVersion(const std::filesystem::path& path) {
    std::string errorMessage;
    auto database = sqlite::Database::open(path, errorMessage);
    if (database == nullptr) {
        return -1;
    }
    std::vector<sqlite::Row> rows;
    if (!database->query("PRAGMA user_version;", rows, errorMessage)) {
        return -1;
    }
    if (rows.empty()) {
        return -1;
    }
    return static_cast<int>(rows.front().integer(0));
}

bool tableExists(const std::filesystem::path& path, const std::string& table) {
    std::string errorMessage;
    auto database = sqlite::Database::open(path, errorMessage);
    if (database == nullptr) {
        return false;
    }
    std::vector<sqlite::Row> rows;
    const std::string sql = "SELECT name FROM sqlite_master WHERE type='table' AND name='" + table + "';";
    if (!database->query(sql, rows, errorMessage)) {
        return false;
    }
    return !rows.empty();
}

} // namespace

int main() {
    const auto directory = meowtest::temporaryDirectory("schema_migration");

    // ------------------------------------------------------------------
    // A fresh database
    // ------------------------------------------------------------------
    {
        const auto path = directory / "fresh.db";
        std::string errorMessage;
        auto repository = HistoryRepository::open(path, errorMessage);
        CHECK(repository != nullptr);
        CHECK(repository->isAvailable());
        CHECK(errorMessage.empty());
        CHECK_EQ(repository->schemaVersion(), 2);
        CHECK_EQ(userVersion(path), 2);
        CHECK(tableExists(path, "analyses"));
        CHECK(tableExists(path, "evidence_manifests"));
        CHECK(tableExists(path, "custody_chain_head"));
    }

    // ------------------------------------------------------------------
    // The migration of a database of phase M0
    // ------------------------------------------------------------------
    {
        const auto path = directory / "legacy.db";
        // The database of phase M0 is created without a schema version.
        {
            std::string errorMessage;
            auto database = sqlite::Database::open(path, errorMessage);
            CHECK(database != nullptr);
            CHECK(database->execute(kLegacySchema, errorMessage));
            // A row of the history of phase M0.
            CHECK(database->execute(
                "INSERT INTO analyses (timestamp_utc, command, target, sha256, files_analyzed, findings, verdict, "
                "report_path, summary_json) VALUES ('2026-01-01T00:00:00Z', 'analyze', 'C:\\Evidence\\a.txt', "
                "'abc', 1, 2, 'not-suspicious', 'C:\\Reports\\a.json', '{}');",
                errorMessage));
        }
        CHECK_EQ(userVersion(path), 0);
        CHECK(!tableExists(path, "evidence_manifests"));

        // The database is opened and migrated.
        std::string errorMessage;
        auto repository = HistoryRepository::open(path, errorMessage);
        CHECK(repository != nullptr);
        CHECK(repository->isAvailable());
        CHECK(errorMessage.empty());
        CHECK_EQ(repository->schemaVersion(), 2);
        CHECK_EQ(userVersion(path), 2);

        // The history of phase M0 is preserved.
        const auto records = repository->list(10, errorMessage);
        CHECK_EQ(records.size(), static_cast<std::size_t>(1));
        if (!records.empty()) {
            CHECK_EQ(records.front().command, std::string("analyze"));
            CHECK_EQ(records.front().target, std::string("C:\\Evidence\\a.txt"));
            CHECK_EQ(records.front().filesAnalyzed, static_cast<std::int64_t>(1));
            CHECK_EQ(records.front().findings, static_cast<std::int64_t>(2));
        }

        // The new tables exist and work.
        CHECK(tableExists(path, "evidence_manifests"));
        CHECK(tableExists(path, "custody_chain_head"));

        // Opening the migrated database a second time does not change it.
        auto reopened = HistoryRepository::open(path, errorMessage);
        CHECK(reopened != nullptr);
        CHECK(reopened->isAvailable());
        CHECK_EQ(reopened->schemaVersion(), 2);
        CHECK_EQ(reopened->list(10, errorMessage).size(), static_cast<std::size_t>(1));
    }

    // ------------------------------------------------------------------
    // The registry of the evidence and the checkpoints of the chains
    // ------------------------------------------------------------------
    {
        const auto path = directory / "registry.db";
        std::string errorMessage;
        auto repository = HistoryRepository::open(path, errorMessage);
        CHECK(repository != nullptr);

        ManifestRegistryEntry entry;
        entry.evidenceId = "EV-20261122T100000Z-abcdef0123456789";
        entry.registeredUtc = "2026-11-22T10:00:00.000Z";
        entry.path = "C:\\Evidence\\a.txt";
        entry.filename = "a.txt";
        entry.sizeBytes = 42;
        entry.sha256 = "cb4cd1c9988242488e65d65779973b074f1d0947cce95eab2f6e4084dc081b59";
        entry.md5 = "3b6cdbe08565b55af704e8d251d8af8e";
        entry.typeId = "text";
        entry.typeSource = "libmagic";
        entry.manifestPath = "C:\\Cases\\a.json";
        entry.toolVersion = "0.1.0";
        CHECK(repository->registerEvidence(entry, errorMessage));

        const auto found = repository->findEvidence(entry.evidenceId, errorMessage);
        CHECK(found.has_value());
        if (found.has_value()) {
            CHECK_EQ(found->filename, std::string("a.txt"));
            CHECK_EQ(found->sizeBytes, static_cast<std::uint64_t>(42));
            CHECK_EQ(found->sha256, entry.sha256);
            CHECK_EQ(found->typeSource, std::string("libmagic"));
        }
        // An unknown identifier is not an error, it is simply not found.
        const auto unknown = repository->findEvidence("EV-does-not-exist", errorMessage);
        CHECK(!unknown.has_value());

        ChainHead head;
        head.ledgerPath = "C:\\Cases\\custody.jsonl";
        head.sequence = 7;
        head.hash = std::string(64, 'a');
        head.updatedUtc = "2026-11-22T10:05:00.000Z";
        CHECK(repository->recordChainHead(head, errorMessage));

        const auto checkpoint = repository->chainHead(std::filesystem::path(text::utf8ToWide(head.ledgerPath)),
                                                      errorMessage);
        CHECK(checkpoint.has_value());
        if (checkpoint.has_value()) {
            CHECK_EQ(checkpoint->sequence, static_cast<std::uint64_t>(7));
            CHECK_EQ(checkpoint->hash, head.hash);
        }
        // A ledger without a checkpoint.
        const auto noCheckpoint = repository->chainHead(std::filesystem::path(text::utf8ToWide("C:\\Cases\\other.jsonl")),
                                                        errorMessage);
        CHECK(!noCheckpoint.has_value());
    }

    // ------------------------------------------------------------------
    // A database of a newer schema is refused, it is not modified
    // ------------------------------------------------------------------
    {
        const auto path = directory / "newer.db";
        {
            std::string errorMessage;
            auto database = sqlite::Database::open(path, errorMessage);
            CHECK(database != nullptr);
            CHECK(database->execute("PRAGMA user_version=99;", errorMessage));
        }
        std::string errorMessage;
        auto repository = HistoryRepository::open(path, errorMessage);
        // The repository exists, but the database is not used.
        CHECK(repository != nullptr);
        CHECK(!repository->isAvailable());
        CHECK(errorMessage.find("newer version") != std::string::npos);
        // The file was not changed.
        CHECK_EQ(userVersion(path), 99);
    }

    // ------------------------------------------------------------------
    // The recovery of a damaged database
    // ------------------------------------------------------------------
    {
        const auto path = directory / "damaged.db";
        {
            std::string errorMessage;
            auto repository = HistoryRepository::open(path, errorMessage);
            CHECK(repository != nullptr);
        }
        // The database is damaged.
        {
            std::ofstream stream(path, std::ios::binary | std::ios::trunc);
            stream << "SQLite format 3 -- this is not a database at all";
        }
        std::string errorMessage;
        auto repository = HistoryRepository::open(path, errorMessage);
        CHECK(repository != nullptr);
        CHECK(!repository->isAvailable());
        CHECK(repository->isDamaged());
        CHECK(!errorMessage.empty());

        // The recovery creates a new database with the current schema.
        std::filesystem::path backupPath;
        std::string recoverError;
        CHECK(HistoryRepository::recover(path, backupPath, recoverError));
        CHECK(!backupPath.empty());
        CHECK(std::filesystem::exists(backupPath));

        auto recovered = HistoryRepository::open(path, recoverError);
        CHECK(recovered != nullptr);
        CHECK(recovered->isAvailable());
        CHECK_EQ(recovered->schemaVersion(), 2);
        CHECK_EQ(userVersion(path), 2);
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("schema_migration");
}
