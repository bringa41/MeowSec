// The evidence manifest.
//
// The manifest records what is known about an evidence file at the moment of
// its registration: the path as it was recorded, the size, the digests, the
// identified content type, the MACB timeline with the source and the
// reliability of every single value, the file system attributes and the
// version of the tool that created it.
//
// The manifest is a statement about the evidence at one point in time. It is
// **not** a signature and it does not prove that the evidence was not
// manipulated before the registration.
#pragma once

#include "meowsec/json.hpp"
#include "meowsec/models.hpp"
#include "meowsec/timeline.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

struct EvidenceManifest {
    std::string manifestVersion{"1.0"};
    std::string evidenceId;
    std::string registeredUtc;
    std::string toolName{"MeowSec"};
    std::string toolVersion;
    std::string actor;            // the operator, empty when it is unknown

    std::string originalPath;     // the path as it was recorded at the registration
    std::string filename;
    std::uint64_t sizeBytes{0};
    std::string sha256;
    std::string md5;
    bool hashesComputed{false};
    TypeDetection detectedType;
    std::string fileSystem;
    Timeline timeline;
    std::vector<std::string> fileAttributes;
    std::vector<std::string> alternateDataStreams;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

struct ManifestOptions {
    bool computeHashes{true};
    std::string actor;
};

// A unique identifier for an evidence file, for example
// "EV-20261122T160000Z-3f9a1c2b4d5e6f70". The random part comes from the
// cryptographic random number generator of the operating system.
[[nodiscard]] std::string generateEvidenceId();

// Collects the manifest of a file. The file is only read, never modified.
[[nodiscard]] EvidenceManifest createManifest(const std::filesystem::path& path, const ManifestOptions& options);

[[nodiscard]] json::Value manifestToJson(const EvidenceManifest& manifest);

// Parses a manifest. The structure and the version are checked; a document
// that does not match the format is rejected with a description of the
// problem (the caller reports it as an invalid manifest).
[[nodiscard]] bool manifestFromJson(const json::Value& value, EvidenceManifest& manifest,
                                    std::string& errorMessage);

// Reads and parses a manifest file.
[[nodiscard]] bool readManifestFile(const std::filesystem::path& path, EvidenceManifest& manifest,
                                    std::string& errorMessage);

} // namespace meowsec
