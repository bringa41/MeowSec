// Cryptographic hashing.
//
// Both digests are computed with the Windows CNG (bcrypt.dll): SHA-256 with
// BCRYPT_SHA256_ALGORITHM and MD5 with BCRYPT_MD5_ALGORITHM. The file is
// read once, both hash objects are fed with the same chunks.
//
// MD5 is not a cryptographically secure hash, it is part of the report
// because the examiner expects it next to the SHA-256 digest (see
// docs/TECHNICAL_DECISIONS.md, ADR-0002).
#pragma once

#include "meowsec/models.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

namespace meowsec {

struct HashComputationResult {
    bool ok{false};
    std::string sha256;
    std::string md5;
    std::uint64_t bytesProcessed{0};
    std::string errorMessage;
};

class HashCalculator {
public:
    // Computes both digests in a single streaming pass over the file.
    [[nodiscard]] static HashComputationResult compute(const std::filesystem::path& path);

    // Standalone helpers (used by the unit tests).
    [[nodiscard]] static std::string sha256OfBuffer(const void* data, std::size_t size);
    [[nodiscard]] static std::string md5OfBuffer(const void* data, std::size_t size);
};

} // namespace meowsec
