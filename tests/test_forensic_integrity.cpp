// Tests of the forensic integrity: the evidence manifest, the verification
// and the MACB timeline.
//
// The tests cover: the creation and the serialization of a manifest, an
// invalid manifest, the verification of an unchanged file, a changed file, a
// file that was changed without a change of its size, a missing file, a file
// that cannot be read, a manifest without a SHA-256 digest, a manifest
// without an MD5 digest, the timeline with its sources and its reliability,
// the UTC conversion and the fact that the verification never modifies the
// evidence.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/custody.hpp"
#include "meowsec/manifest.hpp"
#include "meowsec/text.hpp"
#include "meowsec/timeline.hpp"
#include "meowsec/verifier.hpp"

#include <windows.h>

#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace meowsec;

std::chrono::system_clock::time_point parseUtc(const std::string& text) {
    // "YYYY-MM-DDTHH:MM:SS.mmmZ"
    std::tm utc{};
    int milliseconds = 0;
    if (std::sscanf(text.c_str(), "%d-%d-%dT%d:%d:%d.%dZ", &utc.tm_year, &utc.tm_mon, &utc.tm_mday, &utc.tm_hour,
                    &utc.tm_min, &utc.tm_sec, &milliseconds) != 7) {
        return {};
    }
    utc.tm_year -= 1900;
    utc.tm_mon -= 1;
    const std::time_t seconds = _mkgmtime(&utc);
    return std::chrono::system_clock::time_point(std::chrono::seconds(seconds)) +
           std::chrono::milliseconds(milliseconds);
}

const TimestampEntry* findEntry(const Timeline& timeline, TimestampKind kind) {
    for (const TimestampEntry& entry : timeline.entries) {
        if (entry.kind == kind) {
            return &entry;
        }
    }
    return nullptr;
}

void writeFileWithSize(const std::filesystem::path& path, const std::string& content) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << content;
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream content;
    content << stream.rdbuf();
    return content.str();
}

} // namespace

int main() {
    const auto directory = meowtest::temporaryDirectory("forensic");

    // ------------------------------------------------------------------
    // The creation of a manifest
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "evidence.txt", "the content of the evidence\n");
        ManifestOptions options;
        options.actor = "examiner";
        const EvidenceManifest manifest = createManifest(evidence, options);

        CHECK(!manifest.evidenceId.empty());
        CHECK(manifest.evidenceId.rfind("EV-", 0) == 0);
        CHECK(!manifest.registeredUtc.empty());
        CHECK(manifest.registeredUtc.back() == 'Z');
        CHECK_EQ(manifest.actor, std::string("examiner"));
        CHECK(!manifest.toolVersion.empty());
        CHECK_EQ(manifest.originalPath, text::pathToUtf8(evidence));
        CHECK_EQ(manifest.filename, std::string("evidence.txt"));
        CHECK(manifest.sizeBytes > 0);
        CHECK_EQ(manifest.sha256.size(), static_cast<std::size_t>(64));
        CHECK_EQ(manifest.md5.size(), static_cast<std::size_t>(32));
        CHECK(manifest.hashesComputed);
        CHECK(!manifest.detectedType.typeId.empty());
        CHECK(!manifest.detectedType.source.empty());
        CHECK_EQ(manifest.timeline.entries.size(), static_cast<std::size_t>(4));
        CHECK(manifest.errors.empty());

        // The evidence is not modified by the creation of the manifest.
        CHECK_EQ(readFile(evidence), std::string("the content of the evidence\n"));

        // The serialization and the round trip.
        const json::Value document = manifestToJson(manifest);
        CHECK_EQ(json::asString(json::at(document, "manifest_type")), std::string("meowsec-evidence-manifest"));
        CHECK_EQ(json::asString(json::at(document, "manifest_version")), std::string("1.0"));
        CHECK_EQ(json::asString(json::at(json::at(document, "registration"), "evidence_id")), manifest.evidenceId);

        EvidenceManifest parsed;
        std::string error;
        CHECK(manifestFromJson(document, parsed, error));
        CHECK(error.empty());
        CHECK_EQ(parsed.evidenceId, manifest.evidenceId);
        CHECK_EQ(parsed.originalPath, manifest.originalPath);
        CHECK_EQ(parsed.sizeBytes, manifest.sizeBytes);
        CHECK_EQ(parsed.sha256, manifest.sha256);
        CHECK_EQ(parsed.md5, manifest.md5);
        CHECK_EQ(parsed.detectedType.typeId, manifest.detectedType.typeId);
        CHECK_EQ(parsed.actor, manifest.actor);
    }

    // ------------------------------------------------------------------
    // The MACB timeline
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "timeline.txt", "content");
        const Timeline timeline = collectTimeline(evidence);
        CHECK_EQ(timeline.entries.size(), static_cast<std::size_t>(4));
        CHECK(!timeline.fileSystem.empty());

        const TimestampEntry* modified = findEntry(timeline, TimestampKind::Modified);
        const TimestampEntry* accessed = findEntry(timeline, TimestampKind::Accessed);
        const TimestampEntry* changed = findEntry(timeline, TimestampKind::Changed);
        const TimestampEntry* created = findEntry(timeline, TimestampKind::Created);
        CHECK(modified != nullptr);
        CHECK(accessed != nullptr);
        CHECK(changed != nullptr);
        CHECK(created != nullptr);
        if (modified != nullptr && accessed != nullptr && changed != nullptr && created != nullptr) {
            CHECK(modified->available);
            CHECK(modified->utcReliable);
            // The UTC time is explicit and ends with the time zone notation.
            CHECK(!modified->utc.empty());
            CHECK(modified->utc.back() == 'Z');
            CHECK_EQ(modified->utcOffset, std::string("+00:00"));
            CHECK_EQ(modified->timezone, std::string("UTC"));
            CHECK_EQ(modified->confidence, std::string("high"));

            // The UTC value describes the same instant as the local time.
            const auto utc = parseUtc(modified->utc);
            CHECK(utc.time_since_epoch().count() != 0);
            const std::time_t seconds = std::chrono::system_clock::to_time_t(utc);
            std::tm local{};
            localtime_s(&local, &seconds);
            char buffer[32]{};
            std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d", local.tm_year + 1900,
                          local.tm_mon + 1, local.tm_mday, local.tm_hour, local.tm_min, local.tm_sec);
            CHECK_EQ(modified->localTime, std::string(buffer));

            // The access time is only as good as the system configuration.
            CHECK(accessed->confidence == std::string("medium"));
            CHECK(accessed->note.find("NtfsDisableLastAccessUpdate") != std::string::npos);

            // The change time is the change time of the file record, not an
            // inode change time.
            CHECK(changed->source.find("ChangeTime") != std::string::npos);
            CHECK(changed->semantics.find("MFT entry") != std::string::npos);
            CHECK(changed->note.find("not an inode change time") != std::string::npos);
            CHECK(changed->confidence == std::string("medium"));

            // The creation time is the creation on the volume.
            CHECK(created->source.find("CreationTime") != std::string::npos);
            CHECK(created->note.find("the creation time of the original data") != std::string::npos);
        }

        // The JSON representation of the timeline.
        const json::Value value = timelineToJson(timeline);
        CHECK_EQ(json::asString(json::at(value, "file_system")), timeline.fileSystem);
        CHECK(json::at(value, "entries").is_array());
        CHECK_EQ(json::at(value, "entries").size(), static_cast<std::size_t>(4));
    }

    // ------------------------------------------------------------------
    // An unavailable timestamp is not a zero and not an invented value
    // ------------------------------------------------------------------
    {
        Timeline timeline;
        timeline.fileSystem = "FAT32";
        timeline.timestampsAreUtc = false;
        TimestampEntry entry;
        entry.kind = TimestampKind::Changed;
        entry.label = "Change time of the file record";
        entry.available = false;
        entry.utcReliable = false;
        entry.timezone = "unknown";
        entry.confidence = "none";
        entry.note = "the file system does not keep a change time";
        timeline.entries.push_back(entry);

        const json::Value value = timelineToJson(timeline);
        const json::Value& first = json::at(value, "entries")[0];
        CHECK(json::asBoolean(json::at(first, "available")) == false);
        CHECK(json::at(first, "utc").is_null());
        CHECK(json::at(first, "utc_offset").is_null());
        CHECK_EQ(json::asString(json::at(first, "confidence")), std::string("none"));
        CHECK(!timeline.timestampsAreUtc);
    }

    // ------------------------------------------------------------------
    // The verification of an unchanged file
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "verify.txt", "the content of the evidence\n");
        ManifestOptions options;
        const EvidenceManifest manifest = createManifest(evidence, options);
        const auto manifestPath = directory / "verify-manifest.json";
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }

        VerificationOptions verificationOptions;
        const VerificationResult result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::Verified));
        CHECK(result.manifestValid);
        CHECK_EQ(result.evidenceId, manifest.evidenceId);
        CHECK(!result.checks.empty());
        for (const VerificationCheck& check : result.checks) {
            CHECK(check.id != "size" || check.status == "passed");
        }
        // The evidence was not modified by the verification.
        CHECK_EQ(readFile(evidence), std::string("the content of the evidence\n"));

        const json::Value value = verificationToJson(result);
        CHECK_EQ(json::asString(json::at(value, "status")), std::string("verified"));
        CHECK(json::at(value, "checks").is_array());
    }

    // ------------------------------------------------------------------
    // A changed file
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "changed.txt", "the content of the evidence\n");
        ManifestOptions options;
        const EvidenceManifest manifest = createManifest(evidence, options);
        const auto manifestPath = directory / "changed-manifest.json";
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }

        // The file is changed and it grows.
        writeFileWithSize(evidence, "the content of the evidence and more\n");
        VerificationOptions verificationOptions;
        const VerificationResult result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::Changed));

        // The file is changed, but it keeps its size.
        writeFileWithSize(evidence, "the content of the evidencx\n");
        const VerificationResult sameSize = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(sameSize.status), static_cast<int>(VerificationStatus::Changed));
        // The size matches, the digest does not.
        bool sizePassed = false;
        bool digestFailed = false;
        for (const VerificationCheck& check : sameSize.checks) {
            if (check.id == "size") {
                sizePassed = check.status == "passed";
            }
            if (check.id == "sha256") {
                digestFailed = check.status == "failed";
            }
        }
        CHECK(sizePassed);
        CHECK(digestFailed);
    }

    // ------------------------------------------------------------------
    // A missing file
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "missing.txt", "content\n");
        ManifestOptions options;
        const EvidenceManifest manifest = createManifest(evidence, options);
        const auto manifestPath = directory / "missing-manifest.json";
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }
        std::filesystem::remove(evidence);

        VerificationOptions verificationOptions;
        const VerificationResult result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::Missing));
        CHECK(!result.manifestValid == false);
    }

    // ------------------------------------------------------------------
    // A file that cannot be read
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "locked.txt", "content\n");
        ManifestOptions options;
        const EvidenceManifest manifest = createManifest(evidence, options);
        const auto manifestPath = directory / "locked-manifest.json";
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }

        // The file is locked exclusively by this process.
        HANDLE lock = CreateFileW(evidence.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(lock != INVALID_HANDLE_VALUE);
        VerificationOptions verificationOptions;
        const VerificationResult result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::Unreadable));
        if (lock != INVALID_HANDLE_VALUE) {
            CloseHandle(lock);
        }
    }

    // ------------------------------------------------------------------
    // A manifest without a SHA-256 digest and one without an MD5 digest
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "partial.txt", "content\n");
        ManifestOptions options;
        EvidenceManifest manifest = createManifest(evidence, options);
        manifest.sha256.clear();
        const auto withoutSha = directory / "without-sha.json";
        {
            std::ofstream stream(withoutSha, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }
        VerificationOptions verificationOptions;
        VerificationResult result = verifyEvidence(withoutSha, verificationOptions);
        // The MD5 and the size match, but there is no secure digest.
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::Incomplete));
        bool shaSkipped = false;
        bool md5Passed = false;
        for (const VerificationCheck& check : result.checks) {
            if (check.id == "sha256") {
                shaSkipped = check.status == "skipped";
            }
            if (check.id == "md5") {
                md5Passed = check.status == "passed";
            }
        }
        CHECK(shaSkipped);
        CHECK(md5Passed);

        // Without an MD5 digest the verification is complete again.
        manifest.md5.clear();
        manifest.sha256 = "cb4cd1c9988242488e65d65779973b074f1d0947cce95eab2f6e4084dc081b59";
        const auto withoutMd5 = directory / "without-md5.json";
        {
            std::ofstream stream(withoutMd5, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }
        const VerificationResult md5Result = verifyEvidence(withoutMd5, verificationOptions);
        // The recorded digest does not belong to the file, so the file counts
        // as changed; the MD5 itself is skipped.
        bool md5Skipped = false;
        for (const VerificationCheck& check : md5Result.checks) {
            if (check.id == "md5") {
                md5Skipped = check.status == "skipped";
            }
        }
        CHECK(md5Skipped);
    }

    // ------------------------------------------------------------------
    // An invalid manifest
    // ------------------------------------------------------------------
    {
        const auto manifestPath = directory / "invalid.json";
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << "this is not json";
        }
        VerificationOptions verificationOptions;
        VerificationResult result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::InvalidManifest));
        CHECK(!result.manifestValid);
        CHECK(!result.manifestError.empty());

        // A JSON document that is not a manifest.
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << "{\"schema_version\":\"1.0\"}";
        }
        result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::InvalidManifest));

        // A manifest with an unknown version.
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << "{\"manifest_type\":\"meowsec-evidence-manifest\",\"manifest_version\":\"9.9\"}";
        }
        result = verifyEvidence(manifestPath, verificationOptions);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::InvalidManifest));
        CHECK(result.manifestError.find("9.9") != std::string::npos);
    }

    // ------------------------------------------------------------------
    // The verification with a chain of custody
    // ------------------------------------------------------------------
    {
        const auto evidence = meowtest::writeFile(directory / "chain.txt", "content\n");
        ManifestOptions options;
        const EvidenceManifest manifest = createManifest(evidence, options);
        const auto manifestPath = directory / "chain-manifest.json";
        {
            std::ofstream stream(manifestPath, std::ios::binary | std::ios::trunc);
            stream << manifestToJson(manifest).dump(2);
        }

        const auto ledgerPath = directory / "chain.jsonl";
        std::string error;
        CustodyLedger ledger = CustodyLedger::openForAppend(ledgerPath, error);
        const CustodyEvent event = makeCustodyEvent(1, kCustodyGenesisHash, "registered", {manifest.evidenceId},
                                                     "examiner", "", "success", "");
        CHECK(ledger.append(event, error));

        VerificationOptions verificationOptions;
        verificationOptions.ledgerPath = ledgerPath;
        VerificationResult result = verifyEvidence(manifestPath, verificationOptions);
        CHECK(result.chainChecked);
        CHECK(result.chain.valid);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::Verified));

        // The checkpoint does not match: the chain is reported as broken.
        verificationOptions.expectedHeadHash = std::string(64, 'c');
        result = verifyEvidence(manifestPath, verificationOptions);
        CHECK(!result.chain.valid);
        CHECK_EQ(static_cast<int>(result.status), static_cast<int>(VerificationStatus::InvalidCustodyChain));
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("forensic_integrity");
}
