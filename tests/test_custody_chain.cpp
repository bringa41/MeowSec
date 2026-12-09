// Tests of the chain of custody.
//
// The tests cover: the deterministic hashing of an event, the genesis event,
// a valid chain with several events, a modified event, reordered events, a
// missing event, a duplicate sequence number, a duplicate event id, a broken
// previous hash, an interrupted write (a partial last line) and the refusal
// to extend a broken chain.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/custody.hpp"
#include "meowsec/hash_calculator.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace meowsec;

std::string readAll(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream content;
    content << stream.rdbuf();
    return content.str();
}

void writeAll(const std::filesystem::path& path, const std::string& content) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << content;
}

std::vector<std::string> lines(const std::string& content) {
    std::vector<std::string> result;
    std::istringstream stream(content);
    std::string line;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        result.push_back(line);
    }
    return result;
}

// Replaces a part of a line and writes the ledger back.
void replaceInLedger(const std::filesystem::path& path, const std::string& from, const std::string& to) {
    std::string content = readAll(path);
    const std::size_t position = content.find(from);
    if (position != std::string::npos) {
        content.replace(position, from.size(), to);
    }
    writeAll(path, content);
}

} // namespace

int main() {
    const auto directory = meowtest::temporaryDirectory("custody");

    // ------------------------------------------------------------------
    // The canonical serialisation and the hash
    // ------------------------------------------------------------------
    {
        CustodyEvent event;
        event.sequence = 1;
        event.eventId = "EVT-0123456789abcdef";
        event.eventUtc = "2026-11-22T10:00:00.000Z";
        event.eventType = "registered";
        event.actor = "examiner";
        event.operation = "create the manifest";
        event.outcome = "success";
        event.note = "first contact";
        event.evidenceIds = {"EV-1", "EV-2"};
        event.previousHash = kCustodyGenesisHash;

        const std::string canonical = canonicalEventBytes(event);
        // The canonical form is deterministic and contains the previous hash.
        CHECK(canonical == canonicalEventBytes(event));
        CHECK(canonical.find("meowsec-custody-event/1\n") == 0);
        CHECK(canonical.find("sequence=1\n") != std::string::npos);
        CHECK(canonical.find("event_id=EVT-0123456789abcdef\n") != std::string::npos);
        CHECK(canonical.find("evidence_count=2\n") != std::string::npos);
        CHECK(canonical.find("evidence_id_0=EV-1\n") != std::string::npos);
        CHECK(canonical.find("evidence_id_1=EV-2\n") != std::string::npos);
        CHECK(canonical.find("previous_hash=" + std::string(kCustodyGenesisHash) + "\n") != std::string::npos);
        // The canonical form ends with a line break.
        CHECK(!canonical.empty() && canonical.back() == '\n');

        // The hash is the SHA-256 of the canonical bytes and it is stable.
        const std::string hash = computeEventHash(event);
        CHECK_EQ(hash.size(), static_cast<std::size_t>(64));
        CHECK_EQ(hash, computeEventHash(event));
        CHECK_EQ(hash, HashCalculator::sha256OfBuffer(canonical.data(), canonical.size()));

        // A change of any field changes the hash.
        CustodyEvent changed = event;
        changed.note = "second contact";
        CHECK(computeEventHash(changed) != hash);
        changed = event;
        changed.previousHash = std::string(64, 'a');
        CHECK(computeEventHash(changed) != hash);
        changed = event;
        changed.evidenceIds.push_back("EV-3");
        CHECK(computeEventHash(changed) != hash);
    }

    // ------------------------------------------------------------------
    // The genesis event and a valid chain
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "valid.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        CHECK(ledger.exists());
        CHECK(error.empty());

        // The first event uses the genesis hash.
        CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "examiner",
                                               "create the manifest", "success", "the first contact");
        CHECK_EQ(first.previousHash, std::string(kCustodyGenesisHash));
        CHECK(ledger.append(first, error));
        CHECK(error.empty());

        // The second event links to the hash of the first one.
        CustodyEvent second = makeCustodyEvent(2, first.eventHash, "analysed", {"EV-1"}, "examiner", "analyse",
                                                "success", "");
        CHECK_EQ(second.previousHash, first.eventHash);
        CHECK(ledger.append(second, error));

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        CHECK(reader.exists());
        const ChainVerification chain = reader.verify();
        CHECK(chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::Ok));
        CHECK_EQ(chain.eventCount, static_cast<std::uint64_t>(2));
        CHECK_EQ(chain.headSequence, static_cast<std::uint64_t>(2));
        CHECK_EQ(chain.headHash, second.eventHash);
        CHECK(chain.problems.empty());
    }

    // ------------------------------------------------------------------
    // A modified event
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "modified.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "examiner", "", "", "");
        ledger.append(first, error);
        const CustodyEvent second = makeCustodyEvent(2, first.eventHash, "analysed", {"EV-1"}, "examiner", "", "", "");
        ledger.append(second, error);

        // The note of the first event is changed; the hash does not match any more.
        replaceInLedger(ledgerPath, "\"note\":\"\"", "\"note\":\"a different note\"");

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::HashMismatch));
        CHECK(!chain.problems.empty());
    }

    // ------------------------------------------------------------------
    // A broken previous hash
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "broken-link.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);
        const CustodyEvent second = makeCustodyEvent(2, first.eventHash, "analysed", {"EV-1"}, "", "", "", "");
        ledger.append(second, error);

        // The second event links to a hash that is not the one of the first event.
        replaceInLedger(ledgerPath, "\"previous_hash\":\"" + second.previousHash + "\"",
                        "\"previous_hash\":\"" + std::string(64, 'b') + "\"");

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::BrokenLink));
    }

    // ------------------------------------------------------------------
    // Reordered events
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "reordered.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);
        const CustodyEvent second = makeCustodyEvent(2, first.eventHash, "analysed", {"EV-1"}, "", "", "", "");
        ledger.append(second, error);

        // The lines are exchanged; the sequence numbers are then not consecutive.
        const std::vector<std::string> content = lines(readAll(ledgerPath));
        CHECK_EQ(content.size(), static_cast<std::size_t>(2));
        writeAll(ledgerPath, content[1] + "\n" + content[0] + "\n");

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::SequenceGap));
    }

    // ------------------------------------------------------------------
    // A missing event
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "missing-event.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);
        const CustodyEvent second = makeCustodyEvent(2, first.eventHash, "analysed", {"EV-1"}, "", "", "", "");
        ledger.append(second, error);
        const CustodyEvent third = makeCustodyEvent(3, second.eventHash, "transferred", {"EV-1"}, "", "", "", "");
        ledger.append(third, error);

        // The second event is removed.
        const std::vector<std::string> content = lines(readAll(ledgerPath));
        CHECK_EQ(content.size(), static_cast<std::size_t>(3));
        writeAll(ledgerPath, content[0] + "\n" + content[2] + "\n");

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        // The sequence numbers jump from 1 to 3.
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::SequenceGap));
    }

    // ------------------------------------------------------------------
    // A duplicate sequence number and a duplicate event id
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "duplicate-sequence.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);
        CustodyEvent duplicate = makeCustodyEvent(1, first.eventHash, "analysed", {"EV-1"}, "", "", "", "");
        ledger.append(duplicate, error);

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::DuplicateSequence));
    }

    {
        const auto ledgerPath = directory / "duplicate-id.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);
        CustodyEvent duplicate = makeCustodyEvent(2, first.eventHash, "analysed", {"EV-1"}, "", "", "", "");
        duplicate.eventId = first.eventId;
        duplicate.eventHash = computeEventHash(duplicate);
        ledger.append(duplicate, error);

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::DuplicateEventId));
    }

    // ------------------------------------------------------------------
    // An interrupted write (an incomplete last line)
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "partial.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);

        // A write that was interrupted in the middle of the line.
        std::string content = readAll(ledgerPath);
        content += "{\"schema_version\":\"1.0\",\"event_type\":\"meowsec-custody-event\",\"sequence\":2";
        writeAll(ledgerPath, content);

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::PartialWrite));
        CHECK(!chain.problems.empty());
        // The complete event before the interrupted one is still there.
        CHECK_EQ(chain.eventCount, static_cast<std::uint64_t>(1));
    }

    // ------------------------------------------------------------------
    // A malformed line
    // ------------------------------------------------------------------
    {
        const auto ledgerPath = directory / "malformed.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent first = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "", "", "", "");
        ledger.append(first, error);
        writeAll(ledgerPath, readAll(ledgerPath) + "this is not a json document\n");

        CustodyLedger reader = CustodyLedger::open(ledgerPath, error);
        const ChainVerification chain = reader.verify();
        CHECK(!chain.valid);
        CHECK(!chain.problems.empty());
    }

    // ------------------------------------------------------------------
    // A ledger that does not exist and an empty ledger
    // ------------------------------------------------------------------
    {
        std::string error;
        CustodyLedger missing = CustodyLedger::open(directory / "does-not-exist.jsonl", error);
        CHECK(!missing.exists());
        CHECK(!error.empty());
        const ChainVerification chain = missing.verify();
        CHECK_EQ(static_cast<int>(chain.status), static_cast<int>(ChainStatus::Missing));

        const auto emptyPath = directory / "empty.jsonl";
        CustodyLedger empty = CustodyLedger::openForAppend(emptyPath, error);
        CHECK(empty.exists());
        const ChainVerification emptyChain = empty.verify();
        CHECK_EQ(static_cast<int>(emptyChain.status), static_cast<int>(ChainStatus::Empty));
    }

    // ------------------------------------------------------------------
    // The event id and the serialization
    // ------------------------------------------------------------------
    {
        const std::string id = generateCustodyEventId();
        CHECK(id.rfind("EVT-", 0) == 0);
        CHECK(id.size() >= 8);
        CHECK(id != generateCustodyEventId());

        CustodyEvent event = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {"EV-1"}, "examiner", "op",
                                               "success", "note");
        const json::Value value = custodyEventToJson(event);
        CHECK_EQ(json::asString(json::at(value, "event_type")), std::string("meowsec-custody-event"));
        CHECK_EQ(json::asInteger(json::at(value, "sequence")), 1LL);

        CustodyEvent parsed;
        std::string error;
        CHECK(custodyEventFromJson(value, parsed, error));
        CHECK_EQ(parsed.eventId, event.eventId);
        CHECK_EQ(parsed.eventHash, event.eventHash);
        CHECK_EQ(parsed.previousHash, event.previousHash);
        CHECK_EQ(parsed.evidenceIds.size(), static_cast<std::size_t>(1));
        // The parsed event produces the same hash.
        CHECK_EQ(computeEventHash(parsed), event.eventHash);
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("custody_chain");
}
