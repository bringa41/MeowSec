#include "meowsec/verifier.hpp"

#include "meowsec/hash_calculator.hpp"
#include "meowsec/logging.hpp"
#include "meowsec/text.hpp"

#include <algorithm>
#include <filesystem>
#include <system_error>

namespace meowsec {

namespace {

VerificationCheck makeCheck(const std::string& id, const std::string& status, const std::string& detail) {
    VerificationCheck check;
    check.id = id;
    check.status = status;
    check.detail = detail;
    return check;
}

} // namespace

std::string toString(VerificationStatus status) {
    switch (status) {
    case VerificationStatus::Verified: return "verified";
    case VerificationStatus::Changed: return "changed";
    case VerificationStatus::Missing: return "missing";
    case VerificationStatus::Unreadable: return "unreadable";
    case VerificationStatus::InvalidManifest: return "invalid-manifest";
    case VerificationStatus::InvalidCustodyChain: return "invalid-custody-chain";
    case VerificationStatus::Incomplete: return "incomplete";
    }
    return "unknown";
}

VerificationResult verifyEvidence(const std::filesystem::path& manifestPath, const VerificationOptions& options) {
    VerificationResult result;
    result.manifestPath = text::pathToUtf8(manifestPath);

    EvidenceManifest manifest;
    std::string manifestError;
    if (!readManifestFile(manifestPath, manifest, manifestError)) {
        result.status = VerificationStatus::InvalidManifest;
        result.manifestError = manifestError;
        result.checks.push_back(makeCheck("manifest", "failed", manifestError));
        logging::warn("the manifest could not be used: " + manifestError);
        return result;
    }
    result.manifestValid = true;
    result.evidenceId = manifest.evidenceId;
    result.recordedPath = manifest.originalPath;
    result.checks.push_back(makeCheck("manifest", "passed",
                                      "the manifest is valid (version " + manifest.manifestVersion + ")"));

    // The evidence file: the path of the manifest is used unless the caller
    // named a different file.
    const std::filesystem::path evidencePath =
        options.evidencePath.empty() ? std::filesystem::path(text::utf8ToWide(manifest.originalPath))
                                      : options.evidencePath;
    result.evidencePath = text::pathToUtf8(evidencePath);

    std::error_code ec;
    if (!std::filesystem::exists(evidencePath, ec) || ec) {
        result.status = VerificationStatus::Missing;
        result.checks.push_back(makeCheck("existence", "failed",
                                          "the evidence file '" + result.evidencePath + "' does not exist"));
        if (!options.evidencePath.empty() &&
            options.evidencePath != std::filesystem::path(text::utf8ToWide(manifest.originalPath))) {
            result.notes.push_back("the file was not looked up at the recorded path because a different file was "
                                   "named on the command line");
        }
        return result;
    }
    result.checks.push_back(makeCheck("existence", "passed", "the evidence file exists"));

    if (!std::filesystem::is_regular_file(evidencePath, ec) || ec) {
        result.status = VerificationStatus::Unreadable;
        result.checks.push_back(makeCheck("readability", "failed",
                                          "the evidence is not a regular file and cannot be read"));
        return result;
    }

    std::uintmax_t currentSize = 0;
    currentSize = std::filesystem::file_size(evidencePath, ec);
    if (ec) {
        result.status = VerificationStatus::Unreadable;
        result.checks.push_back(makeCheck("readability", "failed",
                                          "the size of the evidence file cannot be read: " + ec.message()));
        return result;
    }

    const bool sizeMatches = static_cast<std::uint64_t>(currentSize) == manifest.sizeBytes;
    result.checks.push_back(makeCheck(
        "size", sizeMatches ? "passed" : "failed",
        sizeMatches ? "the size matches the manifest (" + std::to_string(currentSize) + " bytes)"
                    : "the size differs from the manifest (recorded " + std::to_string(manifest.sizeBytes) +
                          " bytes, now " + std::to_string(currentSize) + " bytes)"));

    // The digests. Without them the verification can only compare the size.
    bool sha256Available = !manifest.sha256.empty();
    bool md5Available = !manifest.md5.empty();

    if (!sha256Available && !md5Available) {
        result.checks.push_back(makeCheck("sha256", "skipped", "the manifest does not contain a SHA-256 digest"));
        result.checks.push_back(makeCheck("md5", "skipped", "the manifest does not contain an MD5 digest"));
        result.notes.push_back("the manifest contains no digest; the verification can only compare the size of the "
                               "file");
        if (sizeMatches) {
            result.status = VerificationStatus::Incomplete;
        } else {
            result.status = VerificationStatus::Changed;
        }
    } else {
        const HashComputationResult hashes = HashCalculator::compute(evidencePath);
        if (!hashes.ok) {
            result.status = VerificationStatus::Unreadable;
            result.checks.push_back(makeCheck("readability", "failed",
                                              "the evidence file cannot be read: " + hashes.errorMessage));
            return result;
        }

        if (sha256Available) {
            const bool matches = hashes.sha256 == manifest.sha256;
            result.checks.push_back(makeCheck(
                "sha256", matches ? "passed" : "failed",
                matches ? "the SHA-256 digest matches the manifest"
                        : "the SHA-256 digest differs from the manifest (recorded " + manifest.sha256 + ", now " +
                              hashes.sha256 + ")"));
        } else {
            result.checks.push_back(makeCheck("sha256", "skipped", "the manifest does not contain a SHA-256 digest"));
        }

        if (md5Available) {
            const bool matches = hashes.md5 == manifest.md5;
            result.checks.push_back(makeCheck(
                "md5", matches ? "passed" : "failed",
                matches ? "the MD5 digest matches the manifest"
                        : "the MD5 digest differs from the manifest (recorded " + manifest.md5 + ", now " +
                              hashes.md5 + ")"));
            result.notes.push_back("MD5 is not a secure integrity proof; it is only compared because the examiner "
                                   "expects it next to the SHA-256 digest");
        } else {
            result.checks.push_back(makeCheck("md5", "skipped", "the manifest does not contain an MD5 digest"));
        }

        const bool contentMatches = (!sha256Available || hashes.sha256 == manifest.sha256) &&
                                    (!md5Available || hashes.md5 == manifest.md5);
        if (!contentMatches) {
            result.status = VerificationStatus::Changed;
        } else if (!sizeMatches) {
            result.status = VerificationStatus::Changed;
        } else if (!sha256Available) {
            // Only the MD5 (which is not a secure proof) and the size match.
            result.status = VerificationStatus::Incomplete;
            result.notes.push_back("the verification rests on the MD5 digest and the size only; the manifest has no "
                                   "SHA-256 digest");
        } else {
            result.status = VerificationStatus::Verified;
        }
    }

    // The chain of custody, when a ledger was named.
    if (!options.ledgerPath.empty()) {
        result.chainChecked = true;
        std::string ledgerError;
        const CustodyLedger ledger = CustodyLedger::open(options.ledgerPath, ledgerError);
        if (!ledger.exists()) {
            result.chain = ChainVerification{};
            result.chain.status = ChainStatus::Missing;
            result.chain.message = ledgerError;
            result.checks.push_back(makeCheck("custody-chain", "failed", ledgerError));
            if (result.status == VerificationStatus::Verified) {
                result.status = VerificationStatus::InvalidCustodyChain;
            }
        } else {
            result.chain = ledger.verify();
            if (result.chain.status == ChainStatus::Empty) {
                // An empty ledger has nothing to verify; it is not a broken
                // chain.
                result.checks.push_back(makeCheck("custody-chain", "skipped",
                                                  "the custody ledger does not contain an event"));
                return result;
            }
            bool ok = result.chain.valid;
            std::string detail = result.chain.message;
            if (ok && !options.expectedHeadHash.empty() &&
                result.chain.headHash != options.expectedHeadHash) {
                ok = false;
                result.chain.valid = false;
                result.chain.problems.push_back("the head of the chain does not match the recorded checkpoint");
                detail = "the head of the chain (" + result.chain.headHash +
                         ") differs from the recorded checkpoint (" + options.expectedHeadHash + ")";
                result.chain.message = detail;
            }
            result.checks.push_back(makeCheck("custody-chain", ok ? "passed" : "failed", detail));
            if (!ok && result.status == VerificationStatus::Verified) {
                result.status = VerificationStatus::InvalidCustodyChain;
            }
        }
    }

    return result;
}

json::Value verificationToJson(const VerificationResult& result) {
    json::Value root = json::Value::object();
    root["schema_version"] = "1.0";
    root["document_type"] = "meowsec-verification";

    json::Value manifest = json::Value::object();
    manifest["path"] = result.manifestPath;
    manifest["valid"] = result.manifestValid;
    manifest["error"] = result.manifestError;
    root["manifest"] = std::move(manifest);

    json::Value evidence = json::Value::object();
    evidence["evidence_id"] = result.evidenceId;
    evidence["recorded_path"] = result.recordedPath;
    evidence["checked_path"] = result.evidencePath;
    root["evidence"] = std::move(evidence);

    json::Value checks = json::Value::array();
    for (const VerificationCheck& check : result.checks) {
        json::Value item = json::Value::object();
        item["id"] = check.id;
        item["status"] = check.status;
        item["detail"] = check.detail;
        checks.push_back(std::move(item));
    }
    root["checks"] = std::move(checks);

    if (result.chainChecked) {
        json::Value chain = json::Value::object();
        chain["checked"] = true;
        chain["valid"] = result.chain.valid;
        chain["status"] = toString(result.chain.status);
        chain["message"] = result.chain.message;
        chain["event_count"] = static_cast<long long>(result.chain.eventCount);
        chain["head_sequence"] = static_cast<long long>(result.chain.headSequence);
        chain["head_hash"] = result.chain.headHash;
        json::Value problems = json::Value::array();
        for (const auto& problem : result.chain.problems) {
            problems.push_back(problem);
        }
        chain["problems"] = std::move(problems);
        root["custody_chain"] = std::move(chain);
    } else {
        root["custody_chain"] = json::Value(nullptr);
    }

    json::Value notes = json::Value::array();
    for (const auto& note : result.notes) {
        notes.push_back(note);
    }
    root["notes"] = std::move(notes);

    root["status"] = toString(result.status);

    json::Value disclaimer = json::Value::array();
    disclaimer.push_back("The verification compares the current state of the file with the state that was recorded in "
                         "the manifest.");
    disclaimer.push_back("A successful verification proves that the file has not changed since the registration; it "
                         "does not prove anything about the time before the registration.");
    disclaimer.push_back("The verification never modifies the evidence file.");
    root["disclaimer"] = std::move(disclaimer);

    return root;
}

} // namespace meowsec
