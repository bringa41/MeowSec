#include "meowsec/hash_calculator.hpp"

#include "meowsec/text.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace meowsec {

namespace {

constexpr std::size_t kChunkSize = 1u << 20; // 1 MiB streaming buffer

std::string bytesToHexLower(const std::vector<unsigned char>& bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        hex += kDigits[byte >> 4];
        hex += kDigits[byte & 0x0F];
    }
    return hex;
}

// A hash object of the Windows CNG: the algorithm provider and the state of
// the hash. The handles are released when the object goes out of scope.
class CngHash {
public:
    CngHash(PCWSTR algorithm, const char* providerLabel) : providerLabel_(providerLabel) {
        if (BCryptOpenAlgorithmProvider(&algorithm_, algorithm, nullptr, 0) != 0) {
            errorMessage_ = std::string("BCryptOpenAlgorithmProvider(") + providerLabel_ + ") failed";
            return;
        }

        DWORD objectSize = 0;
        DWORD written = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize),
                              sizeof(objectSize), &written, 0) != 0) {
            errorMessage_ = "BCryptGetProperty(BCRYPT_OBJECT_LENGTH) failed";
            return;
        }

        object_.resize(objectSize);
        if (BCryptCreateHash(algorithm_, &hash_, object_.data(), objectSize, nullptr, 0, 0) != 0) {
            errorMessage_ = "BCryptCreateHash failed";
        }
    }

    ~CngHash() {
        if (hash_ != nullptr) {
            BCryptDestroyHash(hash_);
        }
        if (algorithm_ != nullptr) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
        }
    }

    CngHash(const CngHash&) = delete;
    CngHash& operator=(const CngHash&) = delete;

    [[nodiscard]] bool valid() const { return hash_ != nullptr; }
    [[nodiscard]] const std::string& errorMessage() const { return errorMessage_; }

    bool update(const void* data, std::size_t size) {
        return BCryptHashData(hash_, const_cast<PUCHAR>(static_cast<const unsigned char*>(data)),
                               static_cast<ULONG>(size), 0) == 0;
    }

    bool finish(std::vector<unsigned char>& digest) {
        DWORD digestSize = 0;
        DWORD written = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&digestSize),
                              sizeof(digestSize), &written, 0) == 0) {
            digest.resize(digestSize);
        }
        return BCryptFinishHash(hash_, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0;
    }

private:
    BCRYPT_ALG_HANDLE algorithm_{nullptr};
    BCRYPT_HASH_HANDLE hash_{nullptr};
    std::vector<unsigned char> object_;
    const char* providerLabel_{""};
    std::string errorMessage_;
};

std::string cngDigest(PCWSTR algorithm, const char* providerLabel, const void* data, std::size_t size) {
    CngHash hash(algorithm, providerLabel);
    if (!hash.valid()) {
        return {};
    }
    if (!hash.update(data, size)) {
        return {};
    }
    std::vector<unsigned char> digest;
    if (!hash.finish(digest)) {
        return {};
    }
    return bytesToHexLower(digest);
}

} // namespace

HashComputationResult HashCalculator::compute(const std::filesystem::path& path) {
    HashComputationResult result;

    // Both digests are computed by the Windows CNG, in a single pass over the
    // file.
    CngHash sha256Hash(BCRYPT_SHA256_ALGORITHM, "BCRYPT_SHA256_ALGORITHM");
    if (!sha256Hash.valid()) {
        result.errorMessage = sha256Hash.errorMessage();
        return result;
    }

    CngHash md5Hash(BCRYPT_MD5_ALGORITHM, "BCRYPT_MD5_ALGORITHM");
    if (!md5Hash.valid()) {
        result.errorMessage = md5Hash.errorMessage();
        return result;
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        result.errorMessage = "cannot open file for reading";
        return result;
    }

    std::vector<char> buffer(kChunkSize);
    std::uint64_t total = 0;

    while (stream) {
        stream.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize read = stream.gcount();
        if (read <= 0) {
            break;
        }
        const auto chunkSize = static_cast<std::size_t>(read);
        if (!sha256Hash.update(buffer.data(), chunkSize)) {
            result.errorMessage = "BCryptHashData failed";
            return result;
        }
        if (!md5Hash.update(buffer.data(), chunkSize)) {
            result.errorMessage = "BCryptHashData failed";
            return result;
        }
        total += chunkSize;
    }

    if (stream.bad()) {
        result.errorMessage = "read error while streaming the file";
        return result;
    }

    std::vector<unsigned char> sha256Digest;
    if (!sha256Hash.finish(sha256Digest)) {
        result.errorMessage = "BCryptFinishHash failed";
        return result;
    }

    std::vector<unsigned char> md5Digest;
    if (!md5Hash.finish(md5Digest)) {
        result.errorMessage = "BCryptFinishHash failed";
        return result;
    }

    result.sha256 = bytesToHexLower(sha256Digest);
    result.md5 = bytesToHexLower(md5Digest);
    result.bytesProcessed = total;
    result.ok = !result.sha256.empty() && !result.md5.empty();
    if (!result.ok) {
        result.errorMessage = "hash computation produced no digest";
    }
    return result;
}

std::string HashCalculator::sha256OfBuffer(const void* data, std::size_t size) {
    return cngDigest(BCRYPT_SHA256_ALGORITHM, "BCRYPT_SHA256_ALGORITHM", data, size);
}

std::string HashCalculator::md5OfBuffer(const void* data, std::size_t size) {
    return cngDigest(BCRYPT_MD5_ALGORITHM, "BCRYPT_MD5_ALGORITHM", data, size);
}

} // namespace meowsec
