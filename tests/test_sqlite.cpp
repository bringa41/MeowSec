#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/history_repository.hpp"
#include "meowsec/sqlite_api.hpp"

#include <string>

int main() {
    // The SQLite library is linked into the tool and must be available.
    CHECK(meowsec::sqlite::libraryAvailable());
    if (!meowsec::sqlite::libraryAvailable()) {
        std::cerr << "the SQLite library is not available - the history feature cannot be tested\n";
        return meowtest::summary("sqlite");
    }
    CHECK(!meowsec::sqlite::libraryVersion().empty());

    const auto directory = meowtest::temporaryDirectory("sqlite");
    const auto databasePath = directory / "history.db";

    std::string errorMessage;
    {
        auto repository = meowsec::HistoryRepository::open(databasePath, errorMessage);
        CHECK(repository != nullptr);
        CHECK(repository->isAvailable());
        CHECK(errorMessage.empty());

        meowsec::HistoryRecord record;
        record.timestampUtc = "2026-09-28T09:43:11Z";
        record.command = "analyze";
        record.target = "C:\\Evidence\\sample.exe";
        record.sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        record.filesAnalyzed = 1;
        record.findings = 2;
        record.verdict = "suspicious";
        record.summary["files_analyzed"] = 1;

        CHECK(repository->append(record, errorMessage));
        CHECK(errorMessage.empty());
    }

    {
        // The entry must survive a reopen (persistence).
        auto reopened = meowsec::HistoryRepository::open(databasePath, errorMessage);
        CHECK(reopened->isAvailable());

        const auto entries = reopened->list(10, errorMessage);
        CHECK_EQ(entries.size(), static_cast<std::size_t>(1));
        if (!entries.empty()) {
            CHECK_EQ(entries.front().command, std::string("analyze"));
            CHECK_EQ(entries.front().target, std::string("C:\\Evidence\\sample.exe"));
            CHECK_EQ(entries.front().findings, 2LL);
            CHECK_EQ(entries.front().verdict, std::string("suspicious"));
            CHECK_EQ(entries.front().sha256.size(), static_cast<std::size_t>(64));
        }

        // Clearing the history removes the entries.
        CHECK(reopened->clear(errorMessage));
        CHECK_EQ(reopened->list(10, errorMessage).size(), static_cast<std::size_t>(0));
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("sqlite");
}
