// The verification of an evidence file against its manifest.
//
// The verification is strictly read only: neither the evidence file nor the
// manifest are opened for writing. The result distinguishes the different
// kinds of findings instead of collecting them in one generic failure.
#pragma once

#include "meowsec/custody.hpp"
#include "meowsec/json.hpp"
#include "meowsec/manifest.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

enum class VerificationStatus {
    Verified,             // every check that could be made was successful
    Changed,              // the content of the file does not match the manifest
    Missing,              // the evidence file does not exist
    Unreadable,           // the evidence file exists but cannot be read
    InvalidManifest,      // the manifest is malformed or has an unknown version
    InvalidCustodyChain,  // the chain of custody is broken
    Incomplete            // some checks could not be made (e.g. no digest in the manifest)
};

[[nodiscard]] std::string toString(VerificationStatus status);

struct VerificationCheck {
    std::string id;      // "existence", "size", "sha256", "md5", "custody-chain"
    std::string status;  // "passed", "failed", "skipped", "warning"
    std::string detail;
};

struct VerificationResult {
    VerificationStatus status{VerificationStatus::Incomplete};
    std::vector<VerificationCheck> checks;
    std::string manifestPath;
    bool manifestValid{false};
    std::string manifestError;
    std::string evidenceId;
    std::string evidencePath;      // the path that was checked
    std::string recordedPath;      // the path as it is recorded in the manifest
    ChainVerification chain;       // the state of the chain of custody
    bool chainChecked{false};
    std::vector<std::string> notes;
};

struct VerificationOptions {
    // The evidence file to check. When it is empty, the path of the manifest
    // is used.
    std::filesystem::path evidencePath;
    // The chain of custody that belongs to the evidence. Optional.
    std::filesystem::path ledgerPath;
    // The hash of the last event that a trustworthy checkpoint recorded. When
    // it is set, the head of the chain must match it.
    std::string expectedHeadHash;
};

[[nodiscard]] VerificationResult verifyEvidence(const std::filesystem::path& manifestPath,
                                                 const VerificationOptions& options);

[[nodiscard]] json::Value verificationToJson(const VerificationResult& result);

} // namespace meowsec
