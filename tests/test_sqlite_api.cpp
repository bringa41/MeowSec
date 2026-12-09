// Low level test of the pinned SQLite binding (vcpkg manifest).
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/sqlite_api.hpp"

#include <string>
#include <variant>

int main() {
    if (!meowsec::sqlite::libraryAvailable()) {
        std::cerr << "the SQLite library is not available - the SQLite binding cannot be tested\n";
        return meowtest::summary("sqlite_api");
    }

    const auto directory = meowtest::temporaryDirectory("sqlite-api");
    const auto databasePath = directory / "api.db";

    std::string errorMessage;
    {
        auto database = meowsec::sqlite::Database::open(databasePath, errorMessage);
        CHECK(database != nullptr);
        CHECK(errorMessage.empty());

        CHECK(database->execute("CREATE TABLE t(a TEXT, b INTEGER, c TEXT);", errorMessage));

        std::vector<std::variant<std::int64_t, std::string, std::nullptr_t>> parameters;
        parameters.emplace_back(std::string("hello"));
        parameters.emplace_back(static_cast<std::int64_t>(42));
        parameters.emplace_back(nullptr);
        CHECK(database->run("INSERT INTO t(a,b,c) VALUES(?,?,?)", parameters, errorMessage));

        parameters.clear();
        parameters.emplace_back(std::string("second"));
        parameters.emplace_back(static_cast<std::int64_t>(7));
        parameters.emplace_back(std::string("text"));
        CHECK(database->run("INSERT INTO t(a,b,c) VALUES(?,?,?)", parameters, errorMessage));

        std::vector<meowsec::sqlite::Row> rows;
        CHECK(database->query("SELECT a, b, COALESCE(c,'<null>') FROM t ORDER BY rowid", rows, errorMessage));
        CHECK_EQ(rows.size(), static_cast<std::size_t>(2));
        if (rows.size() == 2) {
            CHECK_EQ(rows[0].text(0), std::string("hello"));
            CHECK_EQ(rows[0].integer(1), 42LL);
            CHECK_EQ(rows[0].text(2), std::string("<null>"));
            CHECK_EQ(rows[1].text(0), std::string("second"));
            CHECK_EQ(rows[1].integer(1), 7LL);
            CHECK_EQ(rows[1].text(2), std::string("text"));
        }

        // A broken statement must report an error instead of crashing.
        std::vector<meowsec::sqlite::Row> broken;
        errorMessage.clear();
        CHECK(!database->query("SELECT * FROM does_not_exist", broken, errorMessage));
        CHECK(!errorMessage.empty());
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("sqlite_api");
}
