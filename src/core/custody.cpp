#include "meowsec/custody.hpp"

#include "meowsec/hash_calculator.hpp"
#include "meowsec/text.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace meowsec {

namespace {

// The escaping of the canonical serialisation: the backslash and the line
// break are escaped, every other character is written literally. The
// escaping makes the field boundaries unambiguous.
std::string escapeCanonical(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size());
    for (const char character : value) {
        if (character == '\\') {
            escaped += "\\\\";
        } else if (character == '\n') {
            escaped += "\\n";
        } else if (character == '\r') {
            escaped += "\\r";
        } else {
            escaped.push_back(character);
        }
    }
    return escaped;
}

void appendField(std::string& target, const char* key, const std::string& value) {
    target += key;
    target += '=';
    target += escapeCanonical(value);
    target += '\n';
}

std::string randomHex(std::size_t byteCount) {
    std::array<unsigned char, 16> bytes{};
    if (byteCount > bytes.size()) {
        byteCount = bytes.size();
    }
    const NTSTATUS status = BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(byteCount),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(byteCount * 2);
    for (std::size_t index = 0; index < byteCount; ++index) {
        hex.push_back(kHex[(bytes[index] >> 4) & 0x0F]);
        hex.push_back(kHex[bytes[index] & 0x0F]);
    }
    return hex;
}

bool isHexDigest(const std::string& value) {
    if (value.size() != 64) {
        return false;
    }
    for (const char character : value) {
        const bool hex = (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
        if (!hex) {
            return false;
        }
    }
    return true;
}

} // namespace

std::string toString(ChainStatus status) {
    switch (status) {
    case ChainStatus::Ok: return "ok";
    case ChainStatus::Empty: return "empty";
    case ChainStatus::Missing: return "missing";
    case ChainStatus::Unreadable: return "unreadable";
    case ChainStatus::Malformed: return "malformed";
    case ChainStatus::PartialWrite: return "partial-write";
    case ChainStatus::SequenceGap: return "sequence-gap";
    case ChainStatus::DuplicateSequence: return "duplicate-sequence";
    case ChainStatus::DuplicateEventId: return "duplicate-event-id";
    case ChainStatus::BrokenLink: return "broken-link";
    case ChainStatus::HashMismatch: return "hash-mismatch";
    case ChainStatus::InvalidGenesis: return "invalid-genesis";
    }
    return "unknown";
}

std::string generateCustodyEventId() {
    const std::string random = randomHex(8);
    if (random.empty()) {
        return "EVT-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(GetTickCount64());
    }
    return "EVT-" + random;
}

std::string canonicalEventBytes(const CustodyEvent& event) {
    std::string canonical;
    canonical.reserve(512);
    canonical += "meowsec-custody-event/1\n";
    appendField(canonical, "sequence", std::to_string(event.sequence));
    appendField(canonical, "event_id", event.eventId);
    appendField(canonical, "event_utc", event.eventUtc);
    appendField(canonical, "event_type", event.eventType);
    appendField(canonical, "actor", event.actor);
    appendField(canonical, "operation", event.operation);
    appendField(canonical, "outcome", event.outcome);
    appendField(canonical, "note", event.note);
    appendField(canonical, "evidence_count", std::to_string(event.evidenceIds.size()));
    for (std::size_t index = 0; index < event.evidenceIds.size(); ++index) {
        appendField(canonical, ("evidence_id_" + std::to_string(index)).c_str(), event.evidenceIds[index]);
    }
    appendField(canonical, "previous_hash", event.previousHash);
    return canonical;
}

std::string computeEventHash(const CustodyEvent& event) {
    const std::string canonical = canonicalEventBytes(event);
    return HashCalculator::sha256OfBuffer(canonical.data(), canonical.size());
}

CustodyEvent makeCustodyEvent(std::uint64_t sequence, const std::string& previousHash, const std::string& eventType,
                               const std::vector<std::string>& evidenceIds, const std::string& actor,
                               const std::string& operation, const std::string& outcome, const std::string& note) {
    CustodyEvent event;
    event.sequence = sequence;
    event.eventId = generateCustodyEventId();
    event.eventUtc = text::toIso8601UtcMillis(text::now());
    event.eventType = eventType;
    event.evidenceIds = evidenceIds;
    event.actor = actor;
    event.operation = operation;
    event.outcome = outcome;
    event.note = note;
    event.previousHash = previousHash;
    event.eventHash = computeEventHash(event);
    return event;
}

json::Value custodyEventToJson(const CustodyEvent& event) {
    json::Value value = json::Value::object();
    value["schema_version"] = "1.0";
    value["event_type"] = "meowsec-custody-event";
    value["sequence"] = static_cast<long long>(event.sequence);
    value["event_id"] = event.eventId;
    value["event_utc"] = event.eventUtc;
    value["event_category"] = event.eventType;
    value["actor"] = event.actor;
    value["operation"] = event.operation;
    value["outcome"] = event.outcome;
    value["note"] = event.note;
    value["previous_hash"] = event.previousHash;
    value["event_hash"] = event.eventHash;

    json::Value evidenceIds = json::Value::array();
    for (const auto& id : event.evidenceIds) {
        evidenceIds.push_back(id);
    }
    value["evidence_ids"] = std::move(evidenceIds);
    return value;
}

bool custodyEventFromJson(const json::Value& value, CustodyEvent& event, std::string& errorMessage) {
    if (!value.is_object()) {
        errorMessage = "the event is not a JSON object";
        return false;
    }
    const json::Value* type = json::find(value, "event_type");
    if (type == nullptr || json::asString(*type) != "meowsec-custody-event") {
        errorMessage = "the line is not a custody event (event_type is missing or unknown)";
        return false;
    }
    const json::Value* sequence = json::find(value, "sequence");
    if (sequence == nullptr) {
        errorMessage = "the event has no sequence number";
        return false;
    }
    const std::string eventId = json::asString(json::at(value, "event_id"));
    if (eventId.empty()) {
        errorMessage = "the event has no event id";
        return false;
    }
    const std::string eventHash = json::asString(json::at(value, "event_hash"));
    if (!isHexDigest(eventHash)) {
        errorMessage = "the event has no valid event hash";
        return false;
    }
    const std::string previousHash = json::asString(json::at(value, "previous_hash"));
    if (!isHexDigest(previousHash)) {
        errorMessage = "the event has no valid previous hash";
        return false;
    }

    event = CustodyEvent{};
    event.sequence = static_cast<std::uint64_t>(json::asInteger(*sequence));
    event.eventId = eventId;
    event.eventUtc = json::asString(json::at(value, "event_utc"));
    event.eventType = json::asString(json::at(value, "event_category"));
    event.actor = json::asString(json::at(value, "actor"));
    event.operation = json::asString(json::at(value, "operation"));
    event.outcome = json::asString(json::at(value, "outcome"));
    event.note = json::asString(json::at(value, "note"));
    event.previousHash = previousHash;
    event.eventHash = eventHash;

    if (const json::Value* evidenceIds = json::find(value, "evidence_ids"); evidenceIds != nullptr &&
        evidenceIds->is_array()) {
        for (const auto& item : *evidenceIds) {
            event.evidenceIds.push_back(json::asString(item));
        }
    }
    return true;
}

CustodyLedger CustodyLedger::open(const std::filesystem::path& path, std::string& errorMessage) {
    CustodyLedger ledger;
    ledger.path_ = path;

    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        errorMessage = "the custody ledger '" + text::pathToUtf8(path) + "' does not exist";
        return ledger;
    }
    std::FILE* probe = nullptr;
    if (_wfopen_s(&probe, path.c_str(), L"rb") != 0 || probe == nullptr) {
        errorMessage = "the custody ledger '" + text::pathToUtf8(path) + "' cannot be opened for reading";
        return ledger;
    }
    std::fclose(probe);

    ledger.exists_ = true;
    errorMessage.clear();
    return ledger;
}

CustodyLedger CustodyLedger::openForAppend(const std::filesystem::path& path, std::string& errorMessage) {
    CustodyLedger ledger;
    ledger.path_ = path;

    std::error_code ec;
    if (path.has_parent_path() && !path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            errorMessage = "the directory of the custody ledger cannot be created: " + ec.message();
            return ledger;
        }
    }

    std::FILE* probe = nullptr;
    if (_wfopen_s(&probe, path.c_str(), L"ab") != 0 || probe == nullptr) {
        errorMessage = "the custody ledger '" + text::pathToUtf8(path) + "' cannot be opened for appending";
        return ledger;
    }
    std::fclose(probe);

    ledger.exists_ = true;
    ledger.appendable_ = true;
    errorMessage.clear();
    return ledger;
}

bool CustodyLedger::append(const CustodyEvent& event, std::string& errorMessage) {
    if (!appendable_) {
        errorMessage = "the custody ledger was not opened for appending";
        return false;
    }

    // The hash is computed from the content of the event. An event whose
    // stored hash does not match its content is rejected, it is never
    // rewritten silently.
    const std::string computed = computeEventHash(event);
    if (!event.eventHash.empty() && computed != event.eventHash) {
        errorMessage = "the event hash does not match the content of the event";
        return false;
    }
    CustodyEvent toWrite = event;
    toWrite.eventHash = computed;

    const json::Value value = custodyEventToJson(toWrite);
    std::string line = value.dump();
    line += '\n';

    std::FILE* file = nullptr;
    if (_wfopen_s(&file, path_.c_str(), L"ab") != 0 || file == nullptr) {
        errorMessage = "the custody ledger '" + text::pathToUtf8(path_) + "' cannot be opened for appending";
        return false;
    }
    // One write call for the complete line, then a flush to the disk. A
    // write that is interrupted leaves an incomplete line, which the
    // verification reports as a partial write.
    const std::size_t written = std::fwrite(line.data(), 1, line.size(), file);
    const bool flushed = std::fflush(file) == 0;
    std::fclose(file);

    if (written != line.size()) {
        errorMessage = "the custody event could not be written completely; the last line of the ledger may be "
                       "incomplete";
        return false;
    }
    if (!flushed) {
        errorMessage = "the custody event could not be flushed to the disk";
        return false;
    }
    return true;
}

std::vector<CustodyEvent> CustodyLedger::events(std::vector<std::string>& problems) const {
    std::vector<CustodyEvent> result;
    problems.clear();

    if (!exists_) {
        problems.push_back("the custody ledger '" + text::pathToUtf8(path_) + "' does not exist");
        return result;
    }

    std::ifstream stream(path_, std::ios::binary);
    if (!stream) {
        problems.push_back("the custody ledger '" + text::pathToUtf8(path_) + "' cannot be opened for reading");
        return result;
    }

    std::string line;
    std::uint64_t lineNumber = 0;
    while (std::getline(stream, line)) {
        ++lineNumber;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        const auto parsed = json::parse(line);
        if (!parsed.has_value()) {
            problems.push_back("line " + std::to_string(lineNumber) + " is not valid JSON: " + parsed.error().message);
            continue;
        }
        CustodyEvent event;
        std::string errorMessage;
        if (!custodyEventFromJson(parsed.value(), event, errorMessage)) {
            problems.push_back("line " + std::to_string(lineNumber) + ": " + errorMessage);
            continue;
        }
        result.push_back(std::move(event));
    }

    return result;
}

ChainVerification CustodyLedger::verify() const {
    ChainVerification result;

    std::error_code ec;
    if (!std::filesystem::exists(path_, ec) || ec) {
        result.status = ChainStatus::Missing;
        result.message = "the custody ledger '" + text::pathToUtf8(path_) + "' does not exist";
        result.problems.push_back(result.message);
        return result;
    }

    // The raw lines are needed to detect an interrupted write at the end of
    // the file.
    std::ifstream stream(path_, std::ios::binary);
    if (!stream) {
        result.status = ChainStatus::Unreadable;
        result.message = "the custody ledger '" + text::pathToUtf8(path_) + "' cannot be opened for reading";
        result.problems.push_back(result.message);
        return result;
    }
    std::string content((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    stream.close();

    const bool endsWithNewline = !content.empty() && content.back() == '\n';
    const bool hasPartialLastLine = !content.empty() && !endsWithNewline;

    std::vector<std::string> problems;
    const std::vector<CustodyEvent> events = this->events(problems);
    result.problems = problems;
    result.eventCount = events.size();

    if (events.empty()) {
        if (hasPartialLastLine) {
            result.status = ChainStatus::PartialWrite;
            result.message = "the custody ledger ends with an incomplete line (an interrupted write)";
            result.problems.push_back(result.message);
            return result;
        }
        result.status = ChainStatus::Empty;
        result.message = "the custody ledger does not contain an event";
        return result;
    }

    std::string expectedPrevious = kCustodyGenesisHash;
    std::uint64_t expectedSequence = 1;
    std::vector<std::string> seenEventIds;
    std::vector<std::uint64_t> seenSequences;
    ChainStatus worstStatus = ChainStatus::Ok;

    for (std::size_t index = 0; index < events.size(); ++index) {
        const CustodyEvent& event = events[index];

        for (const auto seen : seenSequences) {
            if (seen == event.sequence) {
                const std::string problem = "the sequence number " + std::to_string(event.sequence) +
                                            " is used more than once";
                result.problems.push_back(problem);
                if (worstStatus == ChainStatus::Ok) {
                    worstStatus = ChainStatus::DuplicateSequence;
                }
            }
        }
        seenSequences.push_back(event.sequence);

        if (event.sequence != expectedSequence) {
            const std::string problem = "the event " + std::to_string(index + 1) + " has the sequence number " +
                                        std::to_string(event.sequence) + ", expected " + std::to_string(expectedSequence);
            result.problems.push_back(problem);
            if (worstStatus == ChainStatus::Ok) {
                worstStatus = ChainStatus::SequenceGap;
            }
            expectedSequence = event.sequence;
        }
        ++expectedSequence;

        for (const auto& seen : seenEventIds) {
            if (seen == event.eventId) {
                const std::string problem = "the event id '" + event.eventId + "' is used more than once";
                result.problems.push_back(problem);
                if (worstStatus == ChainStatus::Ok) {
                    worstStatus = ChainStatus::DuplicateEventId;
                }
            }
        }
        seenEventIds.push_back(event.eventId);

        if (event.previousHash != expectedPrevious) {
            const std::string problem = "the event " + std::to_string(event.sequence) +
                                        " does not link to the hash of the previous event (it uses '" +
                                        event.previousHash + "', expected '" + expectedPrevious + "')";
            result.problems.push_back(problem);
            if (worstStatus == ChainStatus::Ok) {
                worstStatus = ChainStatus::BrokenLink;
            }
        }

        const std::string computed = computeEventHash(event);
        if (computed != event.eventHash) {
            const std::string problem = "the hash of the event " + std::to_string(event.sequence) +
                                        " does not match its content (stored '" + event.eventHash + "', computed '" +
                                        computed + "')";
            result.problems.push_back(problem);
            if (worstStatus == ChainStatus::Ok) {
                worstStatus = ChainStatus::HashMismatch;
            }
        }

        expectedPrevious = event.eventHash;
        result.headHash = event.eventHash;
        result.headSequence = event.sequence;
    }

    if (!events.empty() && events.front().previousHash != kCustodyGenesisHash) {
        result.problems.push_back("the first event does not use the genesis hash");
        if (worstStatus == ChainStatus::Ok) {
            worstStatus = ChainStatus::InvalidGenesis;
        }
    }

    if (!result.problems.empty() && worstStatus == ChainStatus::Ok) {
        worstStatus = ChainStatus::Malformed;
    }

    if (hasPartialLastLine) {
        result.status = ChainStatus::PartialWrite;
        result.message = "the custody ledger ends with an incomplete line (an interrupted write)";
        result.problems.push_back(result.message);
        return result;
    }

    result.status = worstStatus;
    if (worstStatus == ChainStatus::Ok) {
        result.valid = true;
        result.message = "the chain of " + std::to_string(events.size()) + " events is intact";
    } else {
        result.message = "the chain of custody is broken: " + toString(worstStatus);
    }
    return result;
}

} // namespace meowsec
