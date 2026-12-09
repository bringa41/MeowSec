// SQLite backed investigation history.
#pragma once

#include "meowsec/json.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

namespace sqlite {
class Database;
}

struct HistoryRecord {
    std::int64_t id{0};
    std::string timestampUtc;
    std::string command;
    std::string target;
    std::string sha256;
    std::int64_t filesAnalyzed{0};
    std::int64_t findings{0};
    std::string verdict;
    std::string reportPath;
    json::Value summary{json::Value::object()};
};

// The registry of the registered evidence. The database keeps the small
// fields of a manifest (the identifier, the path, the size, the digests and
// the path of the manifest file); the manifest itself stays in its own file,
// so that the large data is not duplicated.
struct ManifestRegistryEntry {
    std::string evidenceId;
    std::string registeredUtc;
    std::string path;
    std::string filename;
    std::uint64_t sizeBytes{0};
    std::string sha256;
    std::string md5;
    std::string typeId;
    std::string typeSource;
    std::string manifestPath;
    std::string toolVersion;
};

// The checkpoint of a chain of custody: the hash of the last event that was
// written. The chain itself detects changes relative to a trustworthy
// checkpoint, the checkpoint is what makes the comparison possible.
struct ChainHead {
    std::string ledgerPath;
    std::uint64_t sequence{0};
    std::string hash;
    std::string updatedUtc;
};

class HistoryRepository {
public:
    ~HistoryRepository();

    // Opens (and creates when needed) the history database. A damaged
    // database is reported through errorMessage, it is never modified.
    [[nodiscard]] static std::unique_ptr<HistoryRepository> open(const std::filesystem::path& databasePath,
                                                                  std::string& errorMessage);

    // Recovers a damaged history database: the damaged file is moved aside
    // (its new name is reported through backupPath) and a new, empty database
    // with the current schema is created. The function does nothing when the
    // database is intact.
    [[nodiscard]] static bool recover(const std::filesystem::path& databasePath,
                                      std::filesystem::path& backupPath, std::string& errorMessage);

    // Default location: %LOCALAPPDATA%\MeowSec\history.db
    [[nodiscard]] static std::filesystem::path defaultDatabasePath();

    [[nodiscard]] bool isAvailable() const { return static_cast<bool>(database_); }
    [[nodiscard]] bool isDamaged() const { return damaged_; }
    [[nodiscard]] const std::string& errorMessage() const { return errorMessage_; }
    [[nodiscard]] const std::filesystem::path& databasePath() const { return databasePath_; }

    bool append(const HistoryRecord& record, std::string& errorMessage);
    [[nodiscard]] std::vector<HistoryRecord> list(std::size_t limit, std::string& errorMessage) const;
    bool clear(std::string& errorMessage);

    // Registers an evidence file. The manifest itself stays in its file, the
    // database keeps the reference and the identifying fields.
    bool registerEvidence(const ManifestRegistryEntry& entry, std::string& errorMessage);

    // Looks up a registered evidence file.
    [[nodiscard]] std::optional<ManifestRegistryEntry> findEvidence(const std::string& evidenceId,
                                                                   std::string& errorMessage) const;

    // Stores the checkpoint of a chain of custody.
    bool recordChainHead(const ChainHead& head, std::string& errorMessage);

    // Reads the checkpoint of a chain of custody. The optional is empty when
    // no checkpoint was recorded for that ledger.
    [[nodiscard]] std::optional<ChainHead> chainHead(const std::filesystem::path& ledgerPath,
                                                      std::string& errorMessage) const;

    // The version of the schema of the database (1 = the history of phase M0,
    // 2 = with the tables of the forensic integrity).
    [[nodiscard]] int schemaVersion() const { return schemaVersion_; }

private:
    HistoryRepository() = default;
    bool initialize(std::string& errorMessage);

    std::unique_ptr<sqlite::Database> database_;
    std::filesystem::path databasePath_;
    std::string errorMessage_;
    bool damaged_{false};
    int schemaVersion_{0};
};

} // namespace meowsec
