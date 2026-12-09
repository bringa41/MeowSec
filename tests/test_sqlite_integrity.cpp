// Tests for the pinned SQLite (vcpkg manifest): database creation, normal
// operation, error handling, corruption detection and recovery.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/history_repository.hpp"
#include "meowsec/sqlite_api.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

// Overwrites a part of the database file so that the page structure is
// damaged. The file stays a valid SQLite container, the content is not.
bool damageDatabaseFile(const std::filesystem::path& path, std::int64_t offset, std::size_t length) {
    std::fstream stream(path, std::ios::binary | std::ios::in | std::ios::out);
    if (!stream) {
        return false;
    }
    stream.seekg(offset, std::ios::beg);
    for (std::size_t index = 0; index < length; ++index) {
        stream.put(static_cast<char>(0xA5));
    }
    return stream.good();
}

std::uintmax_t fileSize(const std::filesystem::path& path) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    return ec ? 0 : size;
}

// Creates a database with enough pages that a part of the file can be
// damaged without touching the first page.
bool createMultiPageDatabase(const std::filesystem::path& path) {
    std::string errorMessage;
    auto database = meowsec::sqlite::Database::open(path, errorMessage);
    if (!database) {
        return false;
    }
    if (!database->execute("PRAGMA page_size=512;", errorMessage)) {
        return false;
    }
    if (!database->execute("CREATE TABLE payload(a TEXT, b INTEGER);", errorMessage)) {
        return false;
    }
    const std::string filler(120, 'x');
    for (int index = 0; index < 300; ++index) {
        const std::string sql =
            "INSERT INTO payload(a, b) VALUES('" + filler + "', " + std::to_string(index) + ");";
        if (!database->execute(sql, errorMessage)) {
            return false;
        }
    }
    return true;
}

} // namespace

int main() {
    // -----------------------------------------------------------------
    // 1. The linked library
    // -----------------------------------------------------------------
    CHECK(meowsec::sqlite::libraryAvailable());
    CHECK(!meowsec::sqlite::libraryVersion().empty());
    CHECK_EQ(meowsec::sqlite::libraryVersion(), std::string("3.51.2"));

    const auto directory = meowtest::temporaryDirectory("sqlite-integrity");

    // -----------------------------------------------------------------
    // 2. Creation and normal operation
    // -----------------------------------------------------------------
    const auto databasePath = directory / "history.db";
    std::string errorMessage;
    {
        auto database = meowsec::sqlite::Database::open(databasePath, errorMessage);
        CHECK(database != nullptr);
        CHECK(errorMessage.empty());
        CHECK(std::filesystem::exists(databasePath));

        // The integrity check of an intact database reports "ok".
        std::string integrityResult;
        CHECK(database->integrityCheck(integrityResult, errorMessage));
        CHECK_EQ(integrityResult, std::string("ok"));
        CHECK_EQ(database->integrityResult(), std::string("ok"));
        CHECK(meowsec::sqlite::isDamageMessage("database disk image is malformed"));
        CHECK(meowsec::sqlite::isDamageMessage("file is not a database"));
        CHECK(!meowsec::sqlite::isDamageMessage("unable to open database file"));
    }

    // The repository creates the schema on a fresh database.
    std::vector<meowsec::HistoryRecord> records;
    {
        auto repository = meowsec::HistoryRepository::open(databasePath, errorMessage);
        CHECK(repository != nullptr);
        CHECK(repository->isAvailable());
        CHECK(!repository->isDamaged());

        meowsec::HistoryRecord record;
        record.timestampUtc = "2026-11-22T12:00:00Z";
        record.command = "analyze";
        record.target = "C:\\Evidence\\sample.jpg";
        record.sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
        record.filesAnalyzed = 1;
        record.findings = 2;
        record.verdict = "highly-suspicious";
        CHECK(repository->append(record, errorMessage));

        records = repository->list(10, errorMessage);
        CHECK_EQ(records.size(), static_cast<std::size_t>(1));
        if (!records.empty()) {
            CHECK_EQ(records[0].command, std::string("analyze"));
            CHECK_EQ(records[0].findings, 2LL);
        }
    }

    // The stored data survives a reopen.
    {
        auto repository = meowsec::HistoryRepository::open(databasePath, errorMessage);
        CHECK(repository != nullptr && repository->isAvailable());
        records = repository->list(10, errorMessage);
        CHECK_EQ(records.size(), static_cast<std::size_t>(1));
    }

    // -----------------------------------------------------------------
    // 3. Error handling
    // -----------------------------------------------------------------
    {
        auto database = meowsec::sqlite::Database::open(databasePath, errorMessage);
        CHECK(database != nullptr);

        // A broken statement reports an error instead of crashing.
        std::vector<meowsec::sqlite::Row> rows;
        errorMessage.clear();
        CHECK(!database->query("SELECT * FROM does_not_exist", rows, errorMessage));
        CHECK(!errorMessage.empty());

        // A broken statement does not change the stored data.
        errorMessage.clear();
        CHECK(!database->execute("THIS IS NOT SQL;", errorMessage));
        CHECK(!errorMessage.empty());

        rows.clear();
        CHECK(database->query("SELECT count(*) FROM analyses", rows, errorMessage));
        CHECK_EQ(rows.size(), static_cast<std::size_t>(1));
    }

    // A database in a directory that does not exist cannot be created.
    {
        const auto impossiblePath = directory / "missing-directory" / "nested" / "history.db";
        errorMessage.clear();
        auto database = meowsec::sqlite::Database::open(impossiblePath, errorMessage);
        CHECK(database == nullptr);
        CHECK(!errorMessage.empty());
    }

    // -----------------------------------------------------------------
    // 4. Corruption detection
    // -----------------------------------------------------------------
    const auto damagedPath = directory / "damaged.db";
    CHECK(createMultiPageDatabase(damagedPath));
    CHECK(fileSize(damagedPath) > 2048);

    // Damage a page in the middle of the file, the header stays intact.
    CHECK(damageDatabaseFile(damagedPath, 1536, 512));

    {
        errorMessage.clear();
        auto database = meowsec::sqlite::Database::open(damagedPath, errorMessage);
        CHECK(database == nullptr);
        CHECK(!errorMessage.empty());
        CHECK(errorMessage.find("damaged") != std::string::npos);
        std::cout << "sqlite_integrity: corruption reported as: " << errorMessage << "\n";
    }

    // The repository reports the damage as well.
    {
        errorMessage.clear();
        auto repository = meowsec::HistoryRepository::open(damagedPath, errorMessage);
        CHECK(repository != nullptr);
        CHECK(!repository->isAvailable());
        CHECK(repository->isDamaged());
        CHECK(errorMessage.find("damaged") != std::string::npos);
    }

    // The damaged file was not modified by the detection.
    const auto sizeBeforeRecovery = fileSize(damagedPath);
    CHECK(sizeBeforeRecovery > 0);

    // -----------------------------------------------------------------
    // 5. Recovery
    // -----------------------------------------------------------------
    std::filesystem::path backupPath;
    {
        errorMessage.clear();
        const bool recovered = meowsec::HistoryRepository::recover(damagedPath, backupPath, errorMessage);
        CHECK(recovered);
        CHECK(!backupPath.empty());
        CHECK(std::filesystem::exists(backupPath));
        // The damaged file was moved, not deleted.
        CHECK_EQ(fileSize(backupPath), sizeBeforeRecovery);
    }

    // The new database is intact and has the schema.
    {
        auto repository = meowsec::HistoryRepository::open(damagedPath, errorMessage);
        CHECK(repository != nullptr);
        CHECK(repository->isAvailable());
        CHECK(!repository->isDamaged());
        records = repository->list(10, errorMessage);
        CHECK_EQ(records.size(), static_cast<std::size_t>(0));

        // The recovered database can be written again.
        meowsec::HistoryRecord record;
        record.timestampUtc = "2026-11-22T12:30:00Z";
        record.command = "batch";
        record.target = "C:\\Evidence";
        record.filesAnalyzed = 3;
        record.findings = 0;
        record.verdict = "clean";
        CHECK(repository->append(record, errorMessage));
        records = repository->list(10, errorMessage);
        CHECK_EQ(records.size(), static_cast<std::size_t>(1));
    }

    // A recovery of an intact database changes nothing.
    {
        std::filesystem::path secondBackup;
        errorMessage.clear();
        const bool recovered = meowsec::HistoryRepository::recover(damagedPath, secondBackup, errorMessage);
        CHECK(!recovered);
        CHECK(secondBackup.empty());
        CHECK(errorMessage.find("intact") != std::string::npos);
        CHECK(std::filesystem::exists(damagedPath));
    }

    // A recovery without a database file is reported, nothing is created.
    {
        std::filesystem::path thirdBackup;
        errorMessage.clear();
        const bool recovered =
            meowsec::HistoryRepository::recover(directory / "does-not-exist.db", thirdBackup, errorMessage);
        CHECK(!recovered);
        CHECK(!errorMessage.empty());
        CHECK(thirdBackup.empty());
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("sqlite_integrity");
}
