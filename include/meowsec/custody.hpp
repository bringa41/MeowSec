// The chain of custody.
//
// The custody ledger is an append only journal: every event is a line in a
// text file, and every line carries the hash of the event and the hash of
// the previous event. The hash is the SHA-256 digest of a canonical
// serialisation of the event fields, the canonical form is documented in
// docs/FORENSIC_INTEGRITY.md and in ADR-0017.
//
// The chain detects alteration **relative to a trustworthy checkpoint**. An
// attacker who is able to rewrite the whole ledger and to recompute every
// hash produces a consistent chain again. The chain is therefore not a
// signature and not a proof of authenticity.
#pragma once

#include "meowsec/json.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

// The hash of the event before the first event of a chain: the documented
// genesis representation.
inline constexpr const char* kCustodyGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

struct CustodyEvent {
    std::uint64_t sequence{0};      // 1 for the first event of a chain
    std::string eventId;             // unique, for example "EVT-1a2b3c4d5e6f7081"
    std::string eventUtc;            // ISO-8601 in UTC
    std::string eventType;           // "registered", "collected", "analysed", ...
    std::vector<std::string> evidenceIds;
    std::string actor;               // the operator or the tool, empty when unknown
    std::string operation;           // what was done
    std::string outcome;             // "success", "failed", "partial", ...
    std::string note;                // free text
    std::string previousHash;        // the hash of the previous event
    std::string eventHash;           // the hash of this event
};

// The canonical serialisation of an event. The bytes are the input of the
// SHA-256 digest; they are deterministic and independent of the JSON
// formatting of the ledger.
[[nodiscard]] std::string canonicalEventBytes(const CustodyEvent& event);

// The SHA-256 digest (lower case hexadecimal) of the canonical serialisation
// of the event. The previous hash is part of the input, so the chain is
// bound together.
[[nodiscard]] std::string computeEventHash(const CustodyEvent& event);

// A new event with the correct sequence and the correct previous hash.
[[nodiscard]] CustodyEvent makeCustodyEvent(std::uint64_t sequence, const std::string& previousHash,
                                             const std::string& eventType, const std::vector<std::string>& evidenceIds,
                                             const std::string& actor, const std::string& operation,
                                             const std::string& outcome, const std::string& note);

[[nodiscard]] json::Value custodyEventToJson(const CustodyEvent& event);
[[nodiscard]] bool custodyEventFromJson(const json::Value& value, CustodyEvent& event, std::string& errorMessage);

enum class ChainStatus {
    Ok,                 // the chain is intact
    Empty,              // the ledger does not contain an event
    Missing,            // the ledger file does not exist
    Unreadable,         // the ledger file cannot be read
    Malformed,          // a line is not a valid event
    PartialWrite,       // the last line is incomplete (an interrupted write)
    SequenceGap,        // the sequence numbers are not consecutive
    DuplicateSequence,  // two events use the same sequence number
    DuplicateEventId,   // two events use the same event id
    BrokenLink,         // the previous hash does not match the hash of the previous event
    HashMismatch,       // the stored hash does not match the content of the event
    InvalidGenesis      // the first event does not use the genesis hash
};

[[nodiscard]] std::string toString(ChainStatus status);

struct ChainVerification {
    ChainStatus status{ChainStatus::Ok};
    std::string message;
    std::uint64_t eventCount{0};
    std::uint64_t headSequence{0};
    std::string headHash;
    std::vector<std::string> problems;    // one line per problem
    bool valid{false};
};

// The append only, hash chained custody ledger.
//
// The file is opened in append mode, an event is written with a single
// write call and flushed to the disk. A write that is interrupted leaves an
// incomplete last line; the verification reports it as a partial write and
// the ledger is **not** repaired automatically.
class CustodyLedger {
public:
    // Opens a ledger for reading. The file is not created.
    [[nodiscard]] static CustodyLedger open(const std::filesystem::path& path, std::string& errorMessage);

    // Opens (and creates when needed) a ledger for appending.
    [[nodiscard]] static CustodyLedger openForAppend(const std::filesystem::path& path, std::string& errorMessage);

    // Appends an event. The event is written with one write call and flushed.
    // Returns false when the event could not be written; the ledger then
    // either has the complete event or an incomplete last line, which the
    // verification reports.
    bool append(const CustodyEvent& event, std::string& errorMessage);

    // Reads all events of the ledger. A malformed or incomplete line is
    // reported through the problems of the verification.
    [[nodiscard]] std::vector<CustodyEvent> events(std::vector<std::string>& problems) const;

    // Verifies the sequence continuity and the hash linkage of the chain.
    [[nodiscard]] ChainVerification verify() const;

    [[nodiscard]] const std::filesystem::path& path() const { return path_; }
    [[nodiscard]] bool exists() const { return exists_; }

private:
    CustodyLedger() = default;

    std::filesystem::path path_;
    bool exists_{false};
    mutable bool appendable_{false};
};

// Creates the identifier of a custody event ("EVT-" and 16 hexadecimal
// characters of the cryptographic random number generator of the operating
// system).
[[nodiscard]] std::string generateCustodyEventId();

} // namespace meowsec
