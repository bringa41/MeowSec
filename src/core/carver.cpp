// Bounded, read-only native file carving implementation (phase M15).
//
// Design notes:
//   - Evidence is read strictly read-only in bounded streaming windows (1 MiB
//     scan buffer with a 32-byte overlap window across boundaries).
//   - Structural validators use bounded 64 KiB read windows and never load an
//     entire evidence file or an entire large candidate into RAM.
//   - ZIP carving uses an offset-aware End of Central Directory (EOCD) reader
//     rather than archive_inspector.cpp's whole-file readZipDirectoryRecord(),
//     because embedded ZIP candidates can start at arbitrary offsets and have
//     trailing carrier bytes after the EOCD.
//   - Exports use Win32 CreateFileW with CREATE_NEW so existing files are
//     never overwritten, with streaming 64 KiB copy + Windows CNG SHA-256.
#include "meowsec/carver.hpp"

#include "meowsec/text.hpp"
#include "meowsec/version.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <system_error>
#include <unordered_set>

#pragma comment(lib, "bcrypt.lib")

namespace meowsec {

namespace {

constexpr std::size_t kScanChunkSize = 1u << 20;     // 1 MiB streaming scan chunk
constexpr std::size_t kSignatureOverlap = 32;        // overlap across chunk boundaries
constexpr std::size_t kValidationWindow = 64u << 10; // 64 KiB validation/export buffer

std::uint16_t readLe16(const unsigned char* p) {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) |
                                      static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8));
}

std::uint32_t readLe32(const unsigned char* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

std::int32_t readLe32Signed(const unsigned char* p) {
    return static_cast<std::int32_t>(readLe32(p));
}

std::uint16_t readBe16(const unsigned char* p) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                      static_cast<std::uint16_t>(p[1]));
}

std::uint32_t readBe32(const unsigned char* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

std::string formatCandidateId(std::size_t oneBasedIndex) {
    std::ostringstream oss;
    oss << "CARVE-" << std::setw(4) << std::setfill('0') << oneBasedIndex;
    return oss.str();
}

std::string formatWin32Error(DWORD code) {
    std::ostringstream oss;
    oss << "Win32 error " << code;
    return oss.str();
}

std::string bytesToHexLower(const std::vector<unsigned char>& bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(bytes.size() * 2);
    for (const unsigned char b : bytes) {
        hex.push_back(kDigits[b >> 4]);
        hex.push_back(kDigits[b & 0x0F]);
    }
    return hex;
}

// IEEE 802.3 CRC-32 table for streaming PNG chunk verification.
const std::array<std::uint32_t, 256>& crc32Table() {
    static const std::array<std::uint32_t, 256> table = [] {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                if ((c & 1u) != 0u) {
                    c = 0xEDB88320u ^ (c >> 1);
                } else {
                    c >>= 1;
                }
            }
            t[i] = c;
        }
        return t;
    }();
    return table;
}

std::uint32_t crc32Update(std::uint32_t crc, const unsigned char* data, std::size_t size) {
    const auto& table = crc32Table();
    std::uint32_t c = crc;
    for (std::size_t i = 0; i < size; ++i) {
        c = table[(c ^ data[i]) & 0xFFu] ^ (c >> 8);
    }
    return c;
}

// Streaming Windows CNG SHA-256 helper used during candidate export.
class StreamingSha256 {
public:
    StreamingSha256() {
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
            return;
        }
        DWORD objectSize = 0;
        DWORD written = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize),
                              sizeof(objectSize), &written, 0) != 0) {
            return;
        }
        object_.resize(objectSize);
        if (BCryptCreateHash(algorithm_, &hash_, object_.data(), objectSize, nullptr, 0, 0) != 0) {
            hash_ = nullptr;
        }
    }

    ~StreamingSha256() {
        if (hash_ != nullptr) {
            BCryptDestroyHash(hash_);
        }
        if (algorithm_ != nullptr) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
        }
    }

    StreamingSha256(const StreamingSha256&) = delete;
    StreamingSha256& operator=(const StreamingSha256&) = delete;

    [[nodiscard]] bool valid() const { return hash_ != nullptr; }

    bool update(const unsigned char* data, std::size_t size) {
        if (size == 0) {
            return true;
        }
        return BCryptHashData(hash_, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) == 0;
    }

    bool finish(std::string& outHex) {
        DWORD digestSize = 0;
        DWORD written = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&digestSize),
                              sizeof(digestSize), &written, 0) != 0) {
            return false;
        }
        std::vector<unsigned char> digest(digestSize);
        if (BCryptFinishHash(hash_, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
            return false;
        }
        outHex = bytesToHexLower(digest);
        return true;
    }

private:
    BCRYPT_ALG_HANDLE algorithm_{nullptr};
    BCRYPT_HASH_HANDLE hash_{nullptr};
    std::vector<unsigned char> object_;
};

// Read-only random-access wrapper over Win32 HANDLE supporting > 4 GiB files
// and Unicode paths without ever writing to or locking the source evidence.
class EvidenceReader {
public:
    explicit EvidenceReader(const std::filesystem::path& path) {
        handle_ = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            errorMessage_ = "cannot open evidence file for reading (" + formatWin32Error(GetLastError()) + ")";
            return;
        }
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(handle_, &size) || size.QuadPart < 0) {
            errorMessage_ = "cannot query evidence file size (" + formatWin32Error(GetLastError()) + ")";
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            return;
        }
        fileSize_ = static_cast<std::uint64_t>(size.QuadPart);
    }

    ~EvidenceReader() {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    EvidenceReader(const EvidenceReader&) = delete;
    EvidenceReader& operator=(const EvidenceReader&) = delete;

    [[nodiscard]] bool open() const { return handle_ != INVALID_HANDLE_VALUE; }
    [[nodiscard]] std::uint64_t fileSize() const { return fileSize_; }
    [[nodiscard]] const std::string& errorMessage() const { return errorMessage_; }

    // Reads up to `count` bytes starting at `offset`, clamped to `limit`.
    // Returns bytes read, or std::nullopt on an I/O error.
    [[nodiscard]] std::optional<std::size_t> readAt(std::uint64_t offset, std::uint64_t limit,
                                                    unsigned char* buffer, std::size_t count) const {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::nullopt;
        }
        const std::uint64_t effectiveLimit = std::min(limit, fileSize_);
        if (offset >= effectiveLimit || count == 0) {
            return static_cast<std::size_t>(0);
        }
        const std::uint64_t available = effectiveLimit - offset;
        const std::size_t toRead = static_cast<std::size_t>(std::min<std::uint64_t>(count, available));

        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(handle_, pos, nullptr, FILE_BEGIN)) {
            return std::nullopt;
        }

        std::size_t totalRead = 0;
        while (totalRead < toRead) {
            const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(toRead - totalRead, 0x40000000u));
            DWORD got = 0;
            if (!ReadFile(handle_, buffer + totalRead, chunk, &got, nullptr)) {
                return std::nullopt;
            }
            if (got == 0) {
                break;
            }
            totalRead += static_cast<std::size_t>(got);
        }
        return totalRead;
    }

private:
    HANDLE handle_{INVALID_HANDLE_VALUE};
    std::uint64_t fileSize_{0};
    std::string errorMessage_;
};

// Bounded sequential byte cursor over EvidenceReader for fast marker/block parsing.
class BoundedCursor {
public:
    BoundedCursor(const EvidenceReader& reader, std::uint64_t startOffset, std::uint64_t scanLimit,
                  std::uint64_t maxCandidateBytes)
        : reader_(reader),
          startOffset_(startOffset),
          scanLimit_(scanLimit),
          maxCandidateBytes_(maxCandidateBytes),
          buffer_(kValidationWindow) {}

    [[nodiscard]] std::uint64_t relOffset() const { return relOffset_; }
    [[nodiscard]] std::uint64_t absOffset() const { return startOffset_ + relOffset_; }
    [[nodiscard]] bool hitIoError() const { return ioError_; }

    [[nodiscard]] bool wouldExceedCandidateLimit(std::uint64_t additional) const {
        if (additional > maxCandidateBytes_) {
            return true;
        }
        return relOffset_ > maxCandidateBytes_ - additional;
    }

    [[nodiscard]] bool wouldExceedScanLimit(std::uint64_t additional) const {
        if (startOffset_ + relOffset_ > scanLimit_) {
            return true;
        }
        return additional > scanLimit_ - (startOffset_ + relOffset_);
    }

    // Reads next byte, advancing relOffset_. Returns false at EOF/limit/error.
    bool readByte(unsigned char& out) {
        if (relOffset_ >= maxCandidateBytes_ || startOffset_ + relOffset_ >= scanLimit_) {
            return false;
        }
        if (bufPos_ >= bufLen_) {
            if (!refill()) {
                return false;
            }
        }
        out = buffer_[bufPos_++];
        ++relOffset_;
        return true;
    }

    // Reads exactly `count` bytes into `dest`. Returns false if fewer available.
    bool readExact(unsigned char* dest, std::size_t count) {
        if (wouldExceedCandidateLimit(count) || wouldExceedScanLimit(count)) {
            return false;
        }
        std::size_t done = 0;
        while (done < count) {
            if (bufPos_ >= bufLen_) {
                if (!refill()) {
                    return false;
                }
            }
            const std::size_t avail = bufLen_ - bufPos_;
            const std::size_t take = std::min(avail, count - done);
            std::memcpy(dest + done, buffer_.data() + bufPos_, take);
            bufPos_ += take;
            relOffset_ += take;
            done += take;
        }
        return true;
    }

    // Skips `count` bytes without reading them into memory.
    bool skip(std::uint64_t count) {
        if (wouldExceedCandidateLimit(count) || wouldExceedScanLimit(count)) {
            return false;
        }
        const std::uint64_t bufferedRemaining = static_cast<std::uint64_t>(bufLen_ - bufPos_);
        if (count <= bufferedRemaining) {
            bufPos_ += static_cast<std::size_t>(count);
            relOffset_ += count;
            return true;
        }
        relOffset_ += count;
        bufPos_ = 0;
        bufLen_ = 0;
        return true;
    }

    // Feeds `count` bytes into a running CRC-32 without loading them all at once.
    bool updateCrc32(std::uint64_t count, std::uint32_t& crc) {
        if (wouldExceedCandidateLimit(count) || wouldExceedScanLimit(count)) {
            return false;
        }
        std::uint64_t remaining = count;
        while (remaining > 0) {
            if (bufPos_ >= bufLen_) {
                if (!refill()) {
                    return false;
                }
            }
            const std::size_t avail = bufLen_ - bufPos_;
            const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, avail));
            crc = crc32Update(crc, buffer_.data() + bufPos_, take);
            bufPos_ += take;
            relOffset_ += take;
            remaining -= take;
        }
        return true;
    }

private:
    bool refill() {
        bufPos_ = 0;
        bufLen_ = 0;
        const std::uint64_t absPos = startOffset_ + relOffset_;
        if (absPos >= scanLimit_ || relOffset_ >= maxCandidateBytes_) {
            return false;
        }
        const std::uint64_t maxByCandidate = maxCandidateBytes_ - relOffset_;
        const std::uint64_t maxByScan = scanLimit_ - absPos;
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>({static_cast<std::uint64_t>(buffer_.size()), maxByCandidate, maxByScan}));
        const auto got = reader_.readAt(absPos, scanLimit_, buffer_.data(), want);
        if (!got.has_value()) {
            ioError_ = true;
            return false;
        }
        bufLen_ = *got;
        return bufLen_ > 0;
    }

    const EvidenceReader& reader_;
    std::uint64_t startOffset_{0};
    std::uint64_t scanLimit_{0};
    std::uint64_t maxCandidateBytes_{0};
    std::uint64_t relOffset_{0};
    std::vector<unsigned char> buffer_;
    std::size_t bufPos_{0};
    std::size_t bufLen_{0};
    bool ioError_{false};
};

struct ValidationOutcome {
    CarveCandidate candidate;
    bool suppress{false};
};

struct AcceptedRange {
    std::uint64_t start{0};
    std::uint64_t end{0};
    std::string id;
    CarveFormat format{CarveFormat::Png};
};

bool isAsciiLetter(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

// ---------------------------------------------------------------------------
// PNG validator: signature + IHDR + streaming chunk CRC32 + IEND
// ---------------------------------------------------------------------------
ValidationOutcome validatePng(const EvidenceReader& reader, std::uint64_t offset, std::uint64_t scanLimit,
                              std::uint64_t maxCandidateBytes) {
    ValidationOutcome out;
    auto& c = out.candidate;
    c.format = CarveFormat::Png;
    c.formatName = toString(CarveFormat::Png);
    c.extension = fileExtension(CarveFormat::Png);
    c.offset = offset;

    BoundedCursor cursor(reader, offset, scanLimit, maxCandidateBytes);
    unsigned char sig[8]{};
    if (!cursor.readExact(sig, 8)) {
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.validationReason = "PNG header truncated before end of 8-byte signature";
        return out;
    }

    bool sawIhdr = false;
    std::size_t chunkCount = 0;

    while (true) {
        if (cursor.wouldExceedCandidateLimit(12)) {
            if (cursor.wouldExceedScanLimit(12)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = scanLimit - offset;
                c.validationReason = "PNG stream ended before IEND chunk";
                c.limitations.push_back("IEND footer was not found before end of scanned input");
            } else {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = maxCandidateBytes;
                c.validationReason = "PNG candidate exceeds max_candidate_bytes before reaching IEND";
            }
            return out;
        }
        if (cursor.wouldExceedScanLimit(12)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = scanLimit - offset;
            c.validationReason = "PNG stream ended before IEND chunk";
            c.limitations.push_back("IEND footer was not found before end of scanned input");
            return out;
        }

        unsigned char hdr[8]{};
        if (!cursor.readExact(hdr, 8)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = cursor.relOffset();
            c.validationReason = cursor.hitIoError() ? "I/O read error while validating PNG chunks"
                                                     : "PNG chunk header truncated";
            return out;
        }

        const std::uint32_t chunkLen = readBe32(hdr);
        const unsigned char* chunkType = hdr + 4;

        // PNG chunk lengths have bit 31 cleared (<= 2^31 - 1) and 4 ASCII letters.
        if (chunkLen > 0x7FFFFFFFu || !isAsciiLetter(chunkType[0]) || !isAsciiLetter(chunkType[1]) ||
            !isAsciiLetter(chunkType[2]) || !isAsciiLetter(chunkType[3])) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "invalid PNG chunk type or length at chunk index " + std::to_string(chunkCount);
            return out;
        }

        const std::string typeStr(reinterpret_cast<const char*>(chunkType), 4);
        if (chunkCount == 0 && typeStr != "IHDR") {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "first PNG chunk is '" + typeStr + "' instead of required 'IHDR'";
            return out;
        }
        if (typeStr == "IHDR" && chunkLen != 13u) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "PNG IHDR chunk has invalid length " + std::to_string(chunkLen) + " (expected 13)";
            return out;
        }

        const std::uint64_t dataPlusCrc = static_cast<std::uint64_t>(chunkLen) + 4ull;
        if (cursor.wouldExceedCandidateLimit(dataPlusCrc)) {
            if (cursor.wouldExceedScanLimit(dataPlusCrc)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = scanLimit - offset;
                c.validationReason = "PNG chunk '" + typeStr + "' truncated before end of scanned input";
                c.limitations.push_back("IEND footer was not found before end of scanned input");
            } else {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = cursor.relOffset() + dataPlusCrc;
                c.validationReason = "PNG candidate exceeds max_candidate_bytes at chunk '" + typeStr + "'";
            }
            return out;
        }
        if (cursor.wouldExceedScanLimit(dataPlusCrc)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = scanLimit - offset;
            c.validationReason = "PNG chunk '" + typeStr + "' extends beyond scanned input";
            c.limitations.push_back("IEND footer was not found before end of scanned input");
            return out;
        }

        std::uint32_t crc = crc32Update(0xFFFFFFFFu, chunkType, 4);

        if (typeStr == "IHDR") {
            unsigned char ihdr[13]{};
            if (!cursor.readExact(ihdr, 13)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = cursor.relOffset();
                c.validationReason = "PNG IHDR payload could not be read";
                return out;
            }
            const std::uint32_t width = readBe32(ihdr);
            const std::uint32_t height = readBe32(ihdr + 4);
            if (width == 0 || height == 0 || width > 0x7FFFFFFFu || height > 0x7FFFFFFFu) {
                c.validationStatus = CandidateValidationStatus::Malformed;
                c.sizeBytes = 0;
                c.validationReason = "PNG IHDR declares invalid dimensions";
                return out;
            }
            crc = crc32Update(crc, ihdr, 13);
            sawIhdr = true;
        } else {
            if (!cursor.updateCrc32(chunkLen, crc)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = cursor.relOffset();
                c.validationReason = "PNG chunk payload truncated";
                return out;
            }
        }

        unsigned char crcBytes[4]{};
        if (!cursor.readExact(crcBytes, 4)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = cursor.relOffset();
            c.validationReason = "PNG chunk CRC32 truncated";
            return out;
        }

        const std::uint32_t expectedCrc = readBe32(crcBytes);
        const std::uint32_t computedCrc = crc ^ 0xFFFFFFFFu;
        if (computedCrc != expectedCrc) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "PNG chunk '" + typeStr + "' CRC32 mismatch";
            return out;
        }

        ++chunkCount;
        if (typeStr == "IEND") {
            if (chunkLen != 0u || !sawIhdr) {
                c.validationStatus = CandidateValidationStatus::Malformed;
                c.sizeBytes = 0;
                c.validationReason = "PNG IEND chunk has non-zero length or missing IHDR";
                return out;
            }
            c.validationStatus = CandidateValidationStatus::Valid;
            c.sizeBytes = cursor.relOffset();
            c.endMarkerFound = true;
            c.endMarker = "IEND";
            c.validationReason = "PNG signature, IHDR, all chunk CRC32 checksums, and IEND footer validated";
            return out;
        }
    }
}

// ---------------------------------------------------------------------------
// JPEG validator: SOI (FF D8) + marker segment walk + entropy scan + EOI (FF D9)
// ---------------------------------------------------------------------------
bool isJpegSecondMarkerValid(unsigned char marker) {
    return (marker >= 0xE0u && marker <= 0xEFu) || marker == 0xDBu ||
           (marker >= 0xC0u && marker <= 0xC4u) || marker == 0xFEu || marker == 0xDDu;
}

ValidationOutcome validateJpeg(const EvidenceReader& reader, std::uint64_t offset, std::uint64_t scanLimit,
                               std::uint64_t maxCandidateBytes) {
    ValidationOutcome out;
    auto& c = out.candidate;
    c.format = CarveFormat::Jpeg;
    c.formatName = toString(CarveFormat::Jpeg);
    c.extension = fileExtension(CarveFormat::Jpeg);
    c.offset = offset;

    BoundedCursor cursor(reader, offset, scanLimit, maxCandidateBytes);
    unsigned char soi[2]{};
    if (!cursor.readExact(soi, 2) || soi[0] != 0xFFu || soi[1] != 0xD8u) {
        c.validationStatus = CandidateValidationStatus::Malformed;
        c.validationReason = "missing JPEG SOI marker";
        return out;
    }

    bool sawSos = false;
    bool sawSegment = false;
    unsigned char pendingMarker = 0;
    bool hasPendingMarker = false;

    while (true) {
        unsigned char marker = 0;
        if (hasPendingMarker) {
            marker = pendingMarker;
            hasPendingMarker = false;
        } else {
            unsigned char b = 0;
            if (!cursor.readByte(b)) {
                if (cursor.relOffset() >= maxCandidateBytes && offset + maxCandidateBytes < scanLimit) {
                    c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                    c.sizeBytes = maxCandidateBytes;
                    c.validationReason = "JPEG candidate exceeds max_candidate_bytes before EOI";
                } else {
                    c.validationStatus = CandidateValidationStatus::Incomplete;
                    c.sizeBytes = cursor.relOffset();
                    c.validationReason = "JPEG stream ended before EOI marker (FF D9)";
                    c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
                }
                return out;
            }
            if (b != 0xFFu) {
                c.validationStatus = CandidateValidationStatus::Malformed;
                c.sizeBytes = 0;
                c.validationReason = "expected JPEG marker prefix 0xFF between segments";
                return out;
            }
            // Skip fill 0xFF bytes per JPEG specification.
            do {
                if (!cursor.readByte(b)) {
                    if (cursor.relOffset() >= maxCandidateBytes && offset + maxCandidateBytes < scanLimit) {
                        c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                        c.sizeBytes = maxCandidateBytes;
                        c.validationReason = "JPEG candidate exceeds max_candidate_bytes before EOI";
                    } else {
                        c.validationStatus = CandidateValidationStatus::Incomplete;
                        c.sizeBytes = cursor.relOffset();
                        c.validationReason = "JPEG stream truncated inside marker header";
                        c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
                    }
                    return out;
                }
            } while (b == 0xFFu);
            marker = b;
        }

        if (marker == 0x00u || marker == 0xD8u) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "unexpected JPEG marker byte in segment stream";
            return out;
        }

        if (marker == 0xD9u) { // EOI
            if (!sawSegment) {
                c.validationStatus = CandidateValidationStatus::Malformed;
                c.sizeBytes = 0;
                c.validationReason = "JPEG EOI reached with no valid segments";
                return out;
            }
            c.validationStatus = CandidateValidationStatus::Valid;
            c.sizeBytes = cursor.relOffset();
            c.endMarkerFound = true;
            c.endMarker = "EOI (FF D9)";
            c.validationReason = sawSos
                                     ? "JPEG SOI, marker segments, entropy scan, and EOI footer validated"
                                     : "JPEG SOI, marker segments, and EOI footer validated";
            if (!sawSos) {
                c.limitations.push_back("JPEG reached EOI without a Start-of-Scan (SOS) marker");
            }
            return out;
        }

        // Standalone markers without length field (TEM, RST0..RST7).
        if (marker == 0x01u || (marker >= 0xD0u && marker <= 0xD7u)) {
            continue;
        }

        // Marker with 2-byte big-endian length (includes the 2 length bytes).
        if (cursor.wouldExceedCandidateLimit(2)) {
            if (cursor.wouldExceedScanLimit(2)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = scanLimit - offset;
                c.validationReason = "JPEG segment length truncated before EOI";
                c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
            } else {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = maxCandidateBytes;
                c.validationReason = "JPEG candidate exceeds max_candidate_bytes before EOI";
            }
            return out;
        }

        unsigned char lenBytes[2]{};
        if (!cursor.readExact(lenBytes, 2)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = cursor.relOffset();
            c.validationReason = "JPEG segment length truncated before EOI";
            c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
            return out;
        }

        const std::uint16_t segLen = readBe16(lenBytes);
        if (segLen < 2u) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "JPEG segment length is smaller than 2 bytes";
            return out;
        }

        const std::uint64_t payloadLen = static_cast<std::uint64_t>(segLen - 2u);
        if (cursor.wouldExceedCandidateLimit(payloadLen)) {
            if (cursor.wouldExceedScanLimit(payloadLen)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = scanLimit - offset;
                c.validationReason = "JPEG segment payload extends beyond scanned input";
                c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
            } else {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = cursor.relOffset() + payloadLen;
                c.validationReason = "JPEG candidate exceeds max_candidate_bytes";
            }
            return out;
        }
        if (!cursor.skip(payloadLen)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = scanLimit - offset;
            c.validationReason = "JPEG segment payload truncated before EOI";
            c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
            return out;
        }
        sawSegment = true;

        if (marker == 0xDAu) { // SOS: scan entropy-coded data until next non-stuffed/non-RST marker
            sawSos = true;
            while (true) {
                unsigned char eb = 0;
                if (!cursor.readByte(eb)) {
                    if (cursor.relOffset() >= maxCandidateBytes && offset + maxCandidateBytes < scanLimit) {
                        c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                        c.sizeBytes = maxCandidateBytes;
                        c.validationReason = "JPEG entropy-coded stream exceeds max_candidate_bytes before EOI";
                    } else {
                        c.validationStatus = CandidateValidationStatus::Incomplete;
                        c.sizeBytes = cursor.relOffset();
                        c.validationReason = "JPEG entropy-coded stream truncated before EOI";
                        c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
                    }
                    return out;
                }
                if (eb != 0xFFu) {
                    continue;
                }
                unsigned char next = 0;
                do {
                    if (!cursor.readByte(next)) {
                        if (cursor.relOffset() >= maxCandidateBytes && offset + maxCandidateBytes < scanLimit) {
                            c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                            c.sizeBytes = maxCandidateBytes;
                            c.validationReason = "JPEG entropy-coded stream exceeds max_candidate_bytes before EOI";
                        } else {
                            c.validationStatus = CandidateValidationStatus::Incomplete;
                            c.sizeBytes = cursor.relOffset();
                            c.validationReason = "JPEG entropy-coded stream truncated before EOI";
                            c.limitations.push_back("EOI marker (FF D9) was not found before end of scanned input");
                        }
                        return out;
                    }
                } while (next == 0xFFu);

                if (next == 0x00u) {
                    // Byte-stuffed 0xFF literal inside entropy-coded data.
                    continue;
                }
                if (next >= 0xD0u && next <= 0xD7u) {
                    // Restart marker RST0..RST7 inside entropy-coded data.
                    continue;
                }
                // Found a real marker ending this entropy scan (e.g. EOI 0xD9 or next SOS/DHT).
                pendingMarker = next;
                hasPendingMarker = true;
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// GIF validator: GIF87a/GIF89a + LSD + block/sub-block walk + 0x3B trailer
// ---------------------------------------------------------------------------
ValidationOutcome validateGif(const EvidenceReader& reader, std::uint64_t offset, std::uint64_t scanLimit,
                              std::uint64_t maxCandidateBytes) {
    ValidationOutcome out;
    auto& c = out.candidate;
    c.format = CarveFormat::Gif;
    c.formatName = toString(CarveFormat::Gif);
    c.extension = fileExtension(CarveFormat::Gif);
    c.offset = offset;

    BoundedCursor cursor(reader, offset, scanLimit, maxCandidateBytes);
    unsigned char header[13]{}; // 6-byte signature + 7-byte Logical Screen Descriptor
    if (!cursor.readExact(header, 13)) {
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.validationReason = "GIF header or Logical Screen Descriptor truncated";
        return out;
    }

    const std::uint16_t width = readLe16(header + 6);
    const std::uint16_t height = readLe16(header + 8);
    const unsigned char packed = header[10];
    if (width == 0 || height == 0) {
        c.validationStatus = CandidateValidationStatus::Malformed;
        c.sizeBytes = 0;
        c.validationReason = "GIF Logical Screen Descriptor has zero width or height";
        return out;
    }

    if ((packed & 0x80u) != 0u) {
        const std::uint64_t gctBytes = 3ull * (1ull << ((packed & 0x07u) + 1u));
        if (cursor.wouldExceedCandidateLimit(gctBytes)) {
            if (!cursor.wouldExceedScanLimit(gctBytes)) {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = cursor.relOffset() + gctBytes;
                c.validationReason = "GIF candidate exceeds max_candidate_bytes in Global Color Table";
                return out;
            }
        }
        if (!cursor.skip(gctBytes)) {
            c.validationStatus = CandidateValidationStatus::Incomplete;
            c.sizeBytes = scanLimit - offset;
            c.validationReason = "GIF Global Color Table truncated";
            return out;
        }
    }

    auto skipSubBlocks = [&](bool& hitSizeLimit, bool& hitEof) -> bool {
        while (true) {
            unsigned char subLen = 0;
            if (!cursor.readByte(subLen)) {
                if (cursor.relOffset() >= maxCandidateBytes && offset + maxCandidateBytes < scanLimit) {
                    hitSizeLimit = true;
                } else {
                    hitEof = true;
                }
                return false;
            }
            if (subLen == 0) {
                return true;
            }
            if (cursor.wouldExceedCandidateLimit(subLen)) {
                if (cursor.wouldExceedScanLimit(subLen)) {
                    hitEof = true;
                } else {
                    hitSizeLimit = true;
                }
                return false;
            }
            if (!cursor.skip(subLen)) {
                hitEof = true;
                return false;
            }
        }
    };

    while (true) {
        unsigned char introducer = 0;
        if (!cursor.readByte(introducer)) {
            if (cursor.relOffset() >= maxCandidateBytes && offset + maxCandidateBytes < scanLimit) {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = maxCandidateBytes;
                c.validationReason = "GIF candidate exceeds max_candidate_bytes before trailer";
            } else {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = cursor.relOffset();
                c.validationReason = "GIF stream ended before trailer byte (0x3B)";
                c.limitations.push_back("GIF trailer (0x3B) was not found before end of scanned input");
            }
            return out;
        }

        if (introducer == 0x3Bu) {
            c.validationStatus = CandidateValidationStatus::Valid;
            c.sizeBytes = cursor.relOffset();
            c.endMarkerFound = true;
            c.endMarker = "trailer (3B)";
            c.validationReason = "GIF header, block structure, and 0x3B trailer validated";
            return out;
        }

        if (introducer == 0x21u) { // Extension block
            unsigned char extLabel = 0;
            if (!cursor.readByte(extLabel)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = cursor.relOffset();
                c.validationReason = "GIF extension block truncated";
                c.limitations.push_back("GIF trailer (0x3B) was not found before end of scanned input");
                return out;
            }
            bool hitSizeLimit = false;
            bool hitEof = false;
            if (!skipSubBlocks(hitSizeLimit, hitEof)) {
                if (hitSizeLimit) {
                    c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                    c.sizeBytes = maxCandidateBytes;
                    c.validationReason = "GIF candidate exceeds max_candidate_bytes in extension sub-blocks";
                } else {
                    c.validationStatus = CandidateValidationStatus::Incomplete;
                    c.sizeBytes = scanLimit - offset;
                    c.validationReason = "GIF extension sub-blocks truncated before trailer";
                    c.limitations.push_back("GIF trailer (0x3B) was not found before end of scanned input");
                }
                return out;
            }
            continue;
        }

        if (introducer == 0x2Cu) { // Image Descriptor
            unsigned char desc[9]{};
            if (cursor.wouldExceedCandidateLimit(9) && !cursor.wouldExceedScanLimit(9)) {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = maxCandidateBytes;
                c.validationReason = "GIF candidate exceeds max_candidate_bytes at image descriptor";
                return out;
            }
            if (!cursor.readExact(desc, 9)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = scanLimit - offset;
                c.validationReason = "GIF image descriptor truncated";
                c.limitations.push_back("GIF trailer (0x3B) was not found before end of scanned input");
                return out;
            }
            const std::uint16_t imgW = readLe16(desc + 4);
            const std::uint16_t imgH = readLe16(desc + 6);
            const unsigned char imgPacked = desc[8];
            if (imgW == 0 || imgH == 0) {
                c.validationStatus = CandidateValidationStatus::Malformed;
                c.sizeBytes = 0;
                c.validationReason = "GIF image descriptor declares zero width or height";
                return out;
            }
            if ((imgPacked & 0x80u) != 0u) {
                const std::uint64_t lctBytes = 3ull * (1ull << ((imgPacked & 0x07u) + 1u));
                if (cursor.wouldExceedCandidateLimit(lctBytes) && !cursor.wouldExceedScanLimit(lctBytes)) {
                    c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                    c.sizeBytes = cursor.relOffset() + lctBytes;
                    c.validationReason = "GIF candidate exceeds max_candidate_bytes in Local Color Table";
                    return out;
                }
                if (!cursor.skip(lctBytes)) {
                    c.validationStatus = CandidateValidationStatus::Incomplete;
                    c.sizeBytes = scanLimit - offset;
                    c.validationReason = "GIF Local Color Table truncated";
                    return out;
                }
            }
            unsigned char lzwMinCodeSize = 0;
            if (!cursor.readByte(lzwMinCodeSize)) {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = cursor.relOffset();
                c.validationReason = "GIF LZW minimum code size truncated";
                return out;
            }
            if (lzwMinCodeSize < 2u || lzwMinCodeSize > 12u) {
                c.validationStatus = CandidateValidationStatus::Malformed;
                c.sizeBytes = 0;
                c.validationReason = "GIF LZW minimum code size out of valid range (2..12)";
                return out;
            }
            bool hitSizeLimit = false;
            bool hitEof = false;
            if (!skipSubBlocks(hitSizeLimit, hitEof)) {
                if (hitSizeLimit) {
                    c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                    c.sizeBytes = maxCandidateBytes;
                    c.validationReason = "GIF candidate exceeds max_candidate_bytes in image data";
                } else {
                    c.validationStatus = CandidateValidationStatus::Incomplete;
                    c.sizeBytes = scanLimit - offset;
                    c.validationReason = "GIF image data sub-blocks truncated before trailer";
                    c.limitations.push_back("GIF trailer (0x3B) was not found before end of scanned input");
                }
                return out;
            }
            continue;
        }

        c.validationStatus = CandidateValidationStatus::Malformed;
        c.sizeBytes = 0;
        std::ostringstream oss;
        oss << "unexpected GIF block introducer 0x" << std::hex << std::uppercase << std::setw(2)
            << std::setfill('0') << static_cast<unsigned int>(introducer);
        c.validationReason = oss.str();
        return out;
    }
}

// ---------------------------------------------------------------------------
// BMP validator: BM header + DIB header validation + bfSize boundary
// ---------------------------------------------------------------------------
bool isKnownBmpDibSize(std::uint32_t dibSize) {
    return dibSize == 12u || dibSize == 40u || dibSize == 52u || dibSize == 56u ||
           dibSize == 108u || dibSize == 124u;
}

ValidationOutcome validateBmp(const EvidenceReader& reader, std::uint64_t offset, std::uint64_t scanLimit,
                              std::uint64_t maxCandidateBytes) {
    ValidationOutcome out;
    auto& c = out.candidate;
    c.format = CarveFormat::Bmp;
    c.formatName = toString(CarveFormat::Bmp);
    c.extension = fileExtension(CarveFormat::Bmp);
    c.offset = offset;

    unsigned char header[54]{};
    const auto got = reader.readAt(offset, scanLimit, header, sizeof(header));
    if (!got.has_value() || *got < 18u) {
        out.suppress = true;
        return out;
    }

    if (header[0] != 'B' || header[1] != 'M') {
        out.suppress = true;
        return out;
    }
    const std::uint32_t bfSize = readLe32(header + 2);
    const std::uint16_t bfReserved1 = readLe16(header + 6);
    const std::uint16_t bfReserved2 = readLe16(header + 8);
    const std::uint32_t bfOffBits = readLe32(header + 10);
    const std::uint32_t dibSize = readLe32(header + 14);

    // Pre-filter random 2-byte "BM" hits: require zero reserved fields and a
    // recognized DIB header size before treating as a BMP candidate.
    if (bfReserved1 != 0u || bfReserved2 != 0u || !isKnownBmpDibSize(dibSize)) {
        out.suppress = true;
        return out;
    }

    const std::uint64_t minHeaderSize = 14ull + static_cast<std::uint64_t>(dibSize);
    if (bfSize < minHeaderSize || bfOffBits < minHeaderSize || bfOffBits >= bfSize) {
        c.validationStatus = CandidateValidationStatus::Malformed;
        c.sizeBytes = 0;
        c.validationReason = "BMP header declares inconsistent bfSize or bfOffBits";
        return out;
    }

    if (dibSize >= 40u && *got >= 30u) {
        const std::int32_t width = readLe32Signed(header + 18);
        const std::int32_t height = readLe32Signed(header + 22);
        const std::uint16_t planes = readLe16(header + 26);
        const std::uint16_t bpp = readLe16(header + 28);
        const bool validBpp = (bpp == 1u || bpp == 2u || bpp == 4u || bpp == 8u ||
                               bpp == 16u || bpp == 24u || bpp == 32u);
        if (width <= 0 || height == 0 || planes != 1u || !validBpp) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "BMP BITMAPINFOHEADER declares invalid dimensions, planes, or bit depth";
            return out;
        }
    } else if (dibSize == 12u && *got >= 26u) {
        const std::uint16_t width = readLe16(header + 18);
        const std::uint16_t height = readLe16(header + 20);
        const std::uint16_t planes = readLe16(header + 22);
        const std::uint16_t bpp = readLe16(header + 24);
        const bool validBpp = (bpp == 1u || bpp == 4u || bpp == 8u || bpp == 24u);
        if (width == 0u || height == 0u || planes != 1u || !validBpp) {
            c.validationStatus = CandidateValidationStatus::Malformed;
            c.sizeBytes = 0;
            c.validationReason = "BMP BITMAPCOREHEADER declares invalid dimensions, planes, or bit depth";
            return out;
        }
    }

    if (static_cast<std::uint64_t>(bfSize) > maxCandidateBytes) {
        c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
        c.sizeBytes = bfSize;
        c.endMarkerFound = false;
        c.validationReason = "BMP header bfSize (" + std::to_string(bfSize) +
                             " bytes) exceeds max_candidate_bytes";
        return out;
    }

    if (offset + static_cast<std::uint64_t>(bfSize) > scanLimit) {
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.endMarkerFound = false;
        c.validationReason = "BMP declared bfSize (" + std::to_string(bfSize) +
                             " bytes) extends beyond scanned input";
        c.limitations.push_back("source file ended before the BMP header bfSize boundary");
        return out;
    }

    c.validationStatus = CandidateValidationStatus::Valid;
    c.sizeBytes = bfSize;
    c.endMarkerFound = true;
    c.endMarker = "bfSize";
    c.validationReason = "BMP file header, DIB header, and bfSize boundary validated";
    c.limitations.push_back("BMP end boundary is derived from the header bfSize field; pixel data is not decoded");
    return out;
}

// ---------------------------------------------------------------------------
// PDF validator: %PDF-[12].[0-9] header + bounded scan for %%EOF
// ---------------------------------------------------------------------------
ValidationOutcome validatePdf(const EvidenceReader& reader, std::uint64_t offset, std::uint64_t scanLimit,
                              std::uint64_t maxCandidateBytes) {
    ValidationOutcome out;
    auto& c = out.candidate;
    c.format = CarveFormat::Pdf;
    c.formatName = toString(CarveFormat::Pdf);
    c.extension = fileExtension(CarveFormat::Pdf);
    c.offset = offset;

    unsigned char header[10]{};
    const auto headerRead = reader.readAt(offset, scanLimit, header, 9);
    if (!headerRead.has_value() || *headerRead < 8u) {
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.validationReason = "PDF header truncated";
        return out;
    }

    // Require %PDF-1.x or %PDF-2.x followed by CR/LF (or EOF right after).
    if (std::memcmp(header, "%PDF-", 5) != 0 || (header[5] != '1' && header[5] != '2') ||
        header[6] != '.' || header[7] < '0' || header[7] > '9') {
        out.suppress = true;
        return out;
    }
    if (*headerRead >= 9u && header[8] != '\r' && header[8] != '\n') {
        c.validationStatus = CandidateValidationStatus::Malformed;
        c.sizeBytes = 0;
        c.validationReason = "PDF version header is not terminated by a line ending";
        return out;
    }

    const std::uint64_t hardEnd = std::min(scanLimit,
                                           (maxCandidateBytes > scanLimit - offset) ? scanLimit
                                                                                    : offset + maxCandidateBytes);
    std::vector<unsigned char> buf(kValidationWindow + 16);
    std::uint64_t pos = offset + 8;
    std::size_t carry = 0;

    while (pos < hardEnd) {
        const std::size_t toRead = static_cast<std::size_t>(
            std::min<std::uint64_t>(kValidationWindow, hardEnd - pos));
        const auto got = reader.readAt(pos, hardEnd, buf.data() + carry, toRead);
        if (!got.has_value() || *got == 0) {
            break;
        }
        const std::size_t total = carry + *got;
        const std::uint64_t windowStart = pos - carry;

        for (std::size_t i = 0; i + 5 <= total; ++i) {
            const std::uint64_t absPos = windowStart + i;
            if (absPos <= offset) {
                continue;
            }
            // If another %PDF- header begins before %%EOF, this PDF was truncated.
            if (std::memcmp(buf.data() + i, "%PDF-", 5) == 0 && i + 8 <= total &&
                (buf[i + 5] == '1' || buf[i + 5] == '2') && buf[i + 6] == '.' &&
                buf[i + 7] >= '0' && buf[i + 7] <= '9') {
                c.validationStatus = CandidateValidationStatus::Incomplete;
                c.sizeBytes = absPos - offset;
                c.endMarkerFound = false;
                c.validationReason = "another %PDF- header was encountered before %%EOF";
                c.limitations.push_back("%%EOF marker was not found before the next PDF header");
                return out;
            }
            if (std::memcmp(buf.data() + i, "%%EOF", 5) == 0) {
                std::uint64_t endPos = absPos + 5;
                // Consume optional single trailing EOL (\r\n, \n, or \r).
                unsigned char tail[2]{};
                const auto tailGot = reader.readAt(endPos, hardEnd, tail, 2);
                if (tailGot.has_value() && *tailGot >= 1) {
                    if (tail[0] == '\r' && *tailGot >= 2 && tail[1] == '\n') {
                        endPos += 2;
                    } else if (tail[0] == '\r' || tail[0] == '\n') {
                        endPos += 1;
                    }
                }
                c.validationStatus = CandidateValidationStatus::Valid;
                c.sizeBytes = endPos - offset;
                c.endMarkerFound = true;
                c.endMarker = "%%EOF";
                c.validationReason = "PDF header and %%EOF marker detected";
                c.limitations.push_back(
                    "PDF end boundary is heuristic: carving stops at the first %%EOF marker and may truncate "
                    "PDFs with incremental updates or stop early on embedded %%EOF text");
                return out;
            }
        }

        pos += *got;
        const std::size_t keep = std::min<std::size_t>(total, 8);
        if (keep > 0) {
            std::memmove(buf.data(), buf.data() + (total - keep), keep);
        }
        carry = keep;
    }

    if (offset + maxCandidateBytes < scanLimit && hardEnd == offset + maxCandidateBytes) {
        c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
        c.sizeBytes = maxCandidateBytes;
        c.endMarkerFound = false;
        c.validationReason = "PDF %%EOF marker was not found within max_candidate_bytes";
        c.limitations.push_back("PDF candidate exceeded max_candidate_bytes before %%EOF");
    } else {
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.endMarkerFound = false;
        c.validationReason = "PDF %%EOF marker was not found before end of scanned input";
        c.limitations.push_back("%%EOF marker was not found before end of scanned input");
    }
    return out;
}

// ---------------------------------------------------------------------------
// ZIP validator: Local File Header + offset-aware EOCD alignment (never extracts)
// ---------------------------------------------------------------------------
bool isPlausibleZipMethod(std::uint16_t method) {
    switch (method) {
    case 0:  // stored
    case 1:  // shrunk
    case 6:  // imploded
    case 8:  // deflate
    case 9:  // deflate64
    case 10: // PKWARE DCL implode
    case 12: // bzip2
    case 14: // LZMA
    case 19: // LZ77
    case 93: // zstd
    case 95: // xz
    case 96: // jpeg
    case 97: // wavpack
    case 98: // ppmd
    case 99: // AE-x encryption
        return true;
    default:
        return false;
    }
}

ValidationOutcome validateZip(const EvidenceReader& reader, std::uint64_t offset, std::uint64_t scanLimit,
                              std::uint64_t maxCandidateBytes, bool insideAcceptedZip) {
    ValidationOutcome out;
    auto& c = out.candidate;
    c.format = CarveFormat::Zip;
    c.formatName = toString(CarveFormat::Zip);
    c.extension = fileExtension(CarveFormat::Zip);
    c.offset = offset;

    unsigned char lfh[30]{};
    const auto lfhRead = reader.readAt(offset, scanLimit, lfh, sizeof(lfh));
    if (!lfhRead.has_value() || *lfhRead < 30u) {
        if (insideAcceptedZip) {
            out.suppress = true;
            return out;
        }
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.validationReason = "ZIP Local File Header truncated";
        return out;
    }

    const std::uint16_t versionNeeded = readLe16(lfh + 4);
    const std::uint16_t method = readLe16(lfh + 8);
    const std::uint16_t nameLen = readLe16(lfh + 26);
    const std::uint16_t extraLen = readLe16(lfh + 28);
    const unsigned char versionLow = static_cast<unsigned char>(versionNeeded & 0xFFu);

    if (versionLow < 10u || versionLow > 63u || !isPlausibleZipMethod(method) ||
        nameLen == 0u || nameLen > 4096u) {
        if (insideAcceptedZip) {
            out.suppress = true;
            return out;
        }
        c.validationStatus = CandidateValidationStatus::Malformed;
        c.sizeBytes = 0;
        c.validationReason = "ZIP Local File Header contains invalid version, compression method, or filename length";
        return out;
    }

    const std::uint64_t headerTotal = 30ull + static_cast<std::uint64_t>(nameLen) +
                                      static_cast<std::uint64_t>(extraLen);
    if (offset + headerTotal > scanLimit) {
        if (insideAcceptedZip) {
            out.suppress = true;
            return out;
        }
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.validationReason = "ZIP Local File Header filename/extra field extends beyond scanned input";
        return out;
    }

    // Scan forward in bounded chunks for an EOCD record (PK\x05\x06) whose
    // central directory offset + size aligns with this candidate's start offset.
    const std::uint64_t searchLimit =
        std::min(scanLimit, (maxCandidateBytes > scanLimit - offset) ? scanLimit : offset + maxCandidateBytes);
    std::vector<unsigned char> buf(kValidationWindow + 32);
    std::uint64_t pos = offset + 30;
    std::size_t carry = 0;

    while (pos < searchLimit) {
        const std::size_t toRead = static_cast<std::size_t>(
            std::min<std::uint64_t>(kValidationWindow, searchLimit - pos));
        const auto got = reader.readAt(pos, searchLimit, buf.data() + carry, toRead);
        if (!got.has_value() || *got == 0) {
            break;
        }
        const std::size_t total = carry + *got;
        const std::uint64_t windowStart = pos - carry;

        for (std::size_t i = 0; i + 4 <= total; ++i) {
            if (buf[i] != 0x50u || buf[i + 1] != 0x4Bu || buf[i + 2] != 0x05u || buf[i + 3] != 0x06u) {
                continue;
            }
            const std::uint64_t eocdAbs = windowStart + i;
            if (eocdAbs + 22 > scanLimit) {
                continue;
            }
            unsigned char eocd[22]{};
            const auto eocdGot = reader.readAt(eocdAbs, scanLimit, eocd, sizeof(eocd));
            if (!eocdGot.has_value() || *eocdGot < 22u) {
                continue;
            }
            const std::uint16_t diskNum = readLe16(eocd + 4);
            const std::uint16_t cdDisk = readLe16(eocd + 6);
            const std::uint16_t totalEntries = readLe16(eocd + 10);
            const std::uint32_t cdSize = readLe32(eocd + 12);
            const std::uint32_t cdOffset = readLe32(eocd + 16);
            const std::uint16_t commentLen = readLe16(eocd + 20);

            if (diskNum != 0u || cdDisk != 0u) {
                continue;
            }
            const std::uint64_t relEocd = eocdAbs - offset;
            // ZIP64 sentinel values are not decoded by the bounded carver.
            if (totalEntries == 0xFFFFu || cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu) {
                continue;
            }
            if (static_cast<std::uint64_t>(cdOffset) + static_cast<std::uint64_t>(cdSize) != relEocd) {
                continue;
            }
            if (eocdAbs + 22ull + commentLen > scanLimit) {
                continue;
            }
            if (totalEntries > 0u) {
                if (cdSize < 46u) {
                    continue;
                }
                unsigned char cdSig[4]{};
                const auto cdGot = reader.readAt(offset + cdOffset, scanLimit, cdSig, 4);
                if (!cdGot.has_value() || *cdGot < 4u ||
                    cdSig[0] != 0x50u || cdSig[1] != 0x4Bu || cdSig[2] != 0x01u || cdSig[3] != 0x02u) {
                    continue;
                }
            }

            const std::uint64_t totalZipSize = relEocd + 22ull + static_cast<std::uint64_t>(commentLen);
            if (totalZipSize > maxCandidateBytes) {
                c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
                c.sizeBytes = totalZipSize;
                c.endMarkerFound = true;
                c.endMarker = "EOCD (50 4B 05 06)";
                c.validationReason = "ZIP archive size (" + std::to_string(totalZipSize) +
                                     " bytes) exceeds max_candidate_bytes";
                return out;
            }

            c.validationStatus = CandidateValidationStatus::Valid;
            c.sizeBytes = totalZipSize;
            c.endMarkerFound = true;
            c.endMarker = "EOCD (50 4B 05 06)";
            c.validationReason = "ZIP Local File Header, Central Directory offset, and EOCD record validated";
            c.limitations.push_back(
                "ZIP archive was not extracted and member payloads were not decompressed or verified");
            return out;
        }

        pos += *got;
        const std::size_t keep = std::min<std::size_t>(total, 4);
        if (keep > 0) {
            std::memmove(buf.data(), buf.data() + (total - keep), keep);
        }
        carry = keep;
    }

    // Internal PK\x03\x04 member headers inside an already-validated ZIP archive
    // do not have their own EOCD aligned to their member offset; suppress them
    // rather than misreporting multi-file ZIP members as broken ZIPs.
    if (insideAcceptedZip) {
        out.suppress = true;
        return out;
    }

    if (offset + maxCandidateBytes < scanLimit && searchLimit == offset + maxCandidateBytes) {
        c.validationStatus = CandidateValidationStatus::SizeLimitExceeded;
        c.sizeBytes = maxCandidateBytes;
        c.endMarkerFound = false;
        c.validationReason = "ZIP EOCD record was not found within max_candidate_bytes";
        c.limitations.push_back("ZIP candidate exceeded max_candidate_bytes before EOCD");
    } else {
        c.validationStatus = CandidateValidationStatus::Incomplete;
        c.sizeBytes = scanLimit - offset;
        c.endMarkerFound = false;
        c.validationReason = "ZIP End of Central Directory record (50 4B 05 06) was not found before end of input";
        c.limitations.push_back("ZIP EOCD record was not found before end of scanned input");
    }
    return out;
}

// Builds a strictly safe, deterministic ASCII filename with zero input from
// the evidence file itself.
std::string buildSafeExportFilename(const CarveCandidate& candidate) {
    std::ostringstream oss;
    oss << "carved_" << candidate.id << "_off_" << candidate.offset << "_" << candidate.formatName << "."
        << candidate.extension;
    return oss.str();
}

bool isPathStrictlyInsideDir(const std::filesystem::path& filePath,
                             const std::filesystem::path& canonicalDir) {
    std::error_code ec;
    const std::filesystem::path canonicalFile = std::filesystem::weakly_canonical(filePath, ec);
    if (ec) {
        return false;
    }
    return canonicalFile.parent_path() == canonicalDir;
}

// Exports one candidate byte range using Win32 CREATE_NEW (never overwrites)
// and computes SHA-256 of exported bytes in the same streaming pass.
CarveExportEntry exportSingleCandidate(const EvidenceReader& reader, std::uint64_t scanLimit,
                                       const CarveCandidate& candidate,
                                       const std::filesystem::path& canonicalOutputDir) {
    CarveExportEntry entry;
    entry.candidateId = candidate.id;
    entry.format = candidate.formatName;
    entry.offset = candidate.offset;
    entry.sizeBytes = candidate.sizeBytes;

    const std::string safeName = buildSafeExportFilename(candidate);
    const std::filesystem::path destPath = canonicalOutputDir / std::filesystem::path(text::utf8ToWide(safeName));
    entry.outputPath = text::pathToUtf8(destPath);

    if (!isPathStrictlyInsideDir(destPath, canonicalOutputDir)) {
        entry.status = ExportStatus::WriteError;
        entry.reason = "resolved export path is outside the designated output directory";
        return entry;
    }

    // Exclusive file creation: never overwrite an existing file.
    HANDLE outHandle = CreateFileW(destPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
    if (outHandle == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
            entry.status = ExportStatus::AlreadyExists;
            entry.reason = "destination file already exists; MeowSec never overwrites existing files";
        } else {
            entry.status = ExportStatus::WriteError;
            entry.reason = "cannot create export file (" + formatWin32Error(err) + ")";
        }
        return entry;
    }

    StreamingSha256 hasher;
    if (!hasher.valid()) {
        CloseHandle(outHandle);
        DeleteFileW(destPath.c_str());
        entry.status = ExportStatus::WriteError;
        entry.reason = "cannot initialize SHA-256 hasher for export verification";
        return entry;
    }

    std::vector<unsigned char> buf(kValidationWindow);
    std::uint64_t remaining = candidate.sizeBytes;
    std::uint64_t readOffset = candidate.offset;
    std::uint64_t totalWritten = 0;

    while (remaining > 0) {
        const std::size_t chunk = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, buf.size()));
        const auto got = reader.readAt(readOffset, scanLimit, buf.data(), chunk);
        if (!got.has_value() || *got == 0) {
            CloseHandle(outHandle);
            DeleteFileW(destPath.c_str());
            entry.status = ExportStatus::WriteError;
            entry.reason = "failed reading evidence bytes during candidate export";
            return entry;
        }
        if (!hasher.update(buf.data(), *got)) {
            CloseHandle(outHandle);
            DeleteFileW(destPath.c_str());
            entry.status = ExportStatus::WriteError;
            entry.reason = "SHA-256 update failed during candidate export";
            return entry;
        }

        std::size_t writtenInChunk = 0;
        while (writtenInChunk < *got) {
            DWORD written = 0;
            if (!WriteFile(outHandle, buf.data() + writtenInChunk,
                           static_cast<DWORD>(*got - writtenInChunk), &written, nullptr) ||
                written == 0) {
                const DWORD err = GetLastError();
                CloseHandle(outHandle);
                DeleteFileW(destPath.c_str());
                entry.status = ExportStatus::WriteError;
                entry.reason = "write failed during candidate export (" + formatWin32Error(err) + ")";
                return entry;
            }
            writtenInChunk += static_cast<std::size_t>(written);
        }

        readOffset += *got;
        remaining -= *got;
        totalWritten += *got;
    }

    CloseHandle(outHandle);

    std::string digestHex;
    if (!hasher.finish(digestHex)) {
        entry.status = ExportStatus::WriteError;
        entry.reason = "SHA-256 finalization failed after candidate export";
        return entry;
    }

    entry.status = ExportStatus::Exported;
    entry.reason = "exported verified byte range exclusively to output directory";
    entry.sha256 = std::move(digestHex);
    entry.bytesWritten = totalWritten;
    return entry;
}

} // namespace

std::string toString(CarveFormat format) {
    switch (format) {
    case CarveFormat::Jpeg: return "jpeg";
    case CarveFormat::Png: return "png";
    case CarveFormat::Pdf: return "pdf";
    case CarveFormat::Zip: return "zip";
    case CarveFormat::Gif: return "gif";
    case CarveFormat::Bmp: return "bmp";
    }
    return "unknown";
}

std::string fileExtension(CarveFormat format) {
    switch (format) {
    case CarveFormat::Jpeg: return "jpg";
    case CarveFormat::Png: return "png";
    case CarveFormat::Pdf: return "pdf";
    case CarveFormat::Zip: return "zip";
    case CarveFormat::Gif: return "gif";
    case CarveFormat::Bmp: return "bmp";
    }
    return "bin";
}

std::optional<CarveFormat> parseCarveFormat(const std::string& raw) {
    const std::string lower = text::toLowerAscii(raw);
    if (lower == "jpeg" || lower == "jpg") {
        return CarveFormat::Jpeg;
    }
    if (lower == "png") {
        return CarveFormat::Png;
    }
    if (lower == "pdf") {
        return CarveFormat::Pdf;
    }
    if (lower == "zip") {
        return CarveFormat::Zip;
    }
    if (lower == "gif") {
        return CarveFormat::Gif;
    }
    if (lower == "bmp") {
        return CarveFormat::Bmp;
    }
    return std::nullopt;
}

std::vector<CarveFormat> allCarveFormats() {
    return {CarveFormat::Jpeg, CarveFormat::Png, CarveFormat::Pdf,
            CarveFormat::Zip,  CarveFormat::Gif, CarveFormat::Bmp};
}

std::string toString(CarveStatus status) {
    switch (status) {
    case CarveStatus::Ok: return "ok";
    case CarveStatus::Partial: return "partial";
    case CarveStatus::SizeLimitExceeded: return "size-limit-exceeded";
    case CarveStatus::Failed: return "failed";
    }
    return "failed";
}

std::string toString(CandidateValidationStatus status) {
    switch (status) {
    case CandidateValidationStatus::Valid: return "valid";
    case CandidateValidationStatus::Incomplete: return "incomplete";
    case CandidateValidationStatus::SizeLimitExceeded: return "size-limit-exceeded";
    case CandidateValidationStatus::Malformed: return "malformed";
    }
    return "malformed";
}

std::string toString(ExportStatus status) {
    switch (status) {
    case ExportStatus::NotRequested: return "not-requested";
    case ExportStatus::Exported: return "exported";
    case ExportStatus::SkippedNotValid: return "skipped-not-valid";
    case ExportStatus::SkippedOverlapping: return "skipped-overlapping";
    case ExportStatus::SkippedSizeLimit: return "skipped-size-limit";
    case ExportStatus::SkippedExportBudget: return "skipped-export-budget";
    case ExportStatus::AlreadyExists: return "already-exists";
    case ExportStatus::WriteError: return "write-error";
    }
    return "write-error";
}

std::string Carver::engineName() {
    return "carver";
}

std::string Carver::engineVersion() {
    return version();
}

CarveResult Carver::carve(const std::filesystem::path& file, const CarveOptions& options) {
    CarveResult result;
    result.limitations = {
        "File carving detects documented file signatures and validates contiguous boundaries only; "
        "fragmented files cannot be reliably recovered.",
        "Signature detection does not prove completeness, authenticity, or safety of any candidate.",
        "Carved files are never executed and carved ZIP archives are never extracted."
    };

    const bool exportRequested = options.exportAll || !options.exportCandidateIds.empty();
    if (exportRequested && (!options.outputDir.has_value() || options.outputDir->empty())) {
        result.status = CarveStatus::Failed;
        result.outputDirError = true;
        result.errors.push_back("export requires an explicit output directory (--output-dir)");
        return result;
    }

    std::error_code fsEc;
    if (!std::filesystem::exists(file, fsEc) || fsEc) {
        result.status = CarveStatus::Failed;
        result.errors.push_back("the evidence file does not exist");
        return result;
    }
    if (!std::filesystem::is_regular_file(file, fsEc) || fsEc) {
        result.status = CarveStatus::Failed;
        result.errors.push_back("the evidence target is not a regular file");
        return result;
    }

    EvidenceReader reader(file);
    if (!reader.open()) {
        result.status = CarveStatus::Failed;
        result.errors.push_back(reader.errorMessage());
        return result;
    }

    result.fileSizeBytes = reader.fileSize();
    std::uint64_t scanLimit = result.fileSizeBytes;
    if (options.maxInputBytes > 0 && result.fileSizeBytes > options.maxInputBytes) {
        scanLimit = options.maxInputBytes;
        result.inputLimitExceeded = true;
        result.notes.push_back("the maximum input size (--max-file-bytes) was reached: the file was scanned partially");
    }

    // Active format mask.
    std::array<bool, 6> enabled{};
    const std::vector<CarveFormat> activeFormats = options.formats.empty() ? allCarveFormats() : options.formats;
    for (const CarveFormat fmt : activeFormats) {
        enabled[static_cast<std::size_t>(fmt)] = true;
    }
    auto isEnabled = [&](CarveFormat fmt) -> bool {
        return enabled[static_cast<std::size_t>(fmt)];
    };

    std::vector<AcceptedRange> acceptedRanges;
    auto findOverlap = [&](std::uint64_t start, std::uint64_t end) -> std::string {
        for (const auto& range : acceptedRanges) {
            if (start < range.end && end > range.start) {
                return range.id;
            }
        }
        return {};
    };
    auto isInsideAcceptedZip = [&](std::uint64_t offset) -> bool {
        for (const auto& range : acceptedRanges) {
            if (range.format == CarveFormat::Zip && offset > range.start && offset < range.end) {
                return true;
            }
        }
        return false;
    };

    // Streaming chunked scan across [0, scanLimit).
    std::vector<unsigned char> scanBuffer(kScanChunkSize + kSignatureOverlap);
    std::uint64_t nextReadOffset = 0;
    std::uint64_t nextEmitOffset = 0;
    std::size_t carry = 0;
    bool ioFailed = false;

    while (nextReadOffset < scanLimit && !result.candidateLimitReached) {
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>(kScanChunkSize, scanLimit - nextReadOffset));
        const auto got = reader.readAt(nextReadOffset, scanLimit, scanBuffer.data() + carry, want);
        if (!got.has_value()) {
            ioFailed = true;
            result.errors.push_back("read error while scanning evidence file");
            break;
        }
        if (*got == 0) {
            break;
        }

        const std::size_t total = carry + *got;
        const std::uint64_t windowStart = nextReadOffset - carry;
        const bool isLastChunk = (nextReadOffset + *got >= scanLimit);
        const std::size_t scanEndIndex = isLastChunk
                                             ? total
                                             : (total > kSignatureOverlap ? total - kSignatureOverlap : 0);

        for (std::size_t i = 0; i < scanEndIndex; ++i) {
            const std::uint64_t absOffset = windowStart + i;
            if (absOffset < nextEmitOffset) {
                continue;
            }

            const std::size_t avail = total - i;
            const unsigned char b0 = scanBuffer[i];
            std::optional<CarveFormat> matched;

            if (b0 == 0x89u && isEnabled(CarveFormat::Png) && avail >= 8 &&
                scanBuffer[i + 1] == 0x50u && scanBuffer[i + 2] == 0x4Eu && scanBuffer[i + 3] == 0x47u &&
                scanBuffer[i + 4] == 0x0Du && scanBuffer[i + 5] == 0x0Au && scanBuffer[i + 6] == 0x1Au &&
                scanBuffer[i + 7] == 0x0Au) {
                matched = CarveFormat::Png;
            } else if (b0 == 0xFFu && isEnabled(CarveFormat::Jpeg) && avail >= 4 &&
                       scanBuffer[i + 1] == 0xD8u && scanBuffer[i + 2] == 0xFFu &&
                       isJpegSecondMarkerValid(scanBuffer[i + 3])) {
                matched = CarveFormat::Jpeg;
            } else if (b0 == 0x47u && isEnabled(CarveFormat::Gif) && avail >= 6 &&
                       scanBuffer[i + 1] == 0x49u && scanBuffer[i + 2] == 0x46u && scanBuffer[i + 3] == 0x38u &&
                       (scanBuffer[i + 4] == 0x37u || scanBuffer[i + 4] == 0x39u) && scanBuffer[i + 5] == 0x61u) {
                matched = CarveFormat::Gif;
            } else if (b0 == 0x25u && isEnabled(CarveFormat::Pdf) && avail >= 8 &&
                       scanBuffer[i + 1] == 0x50u && scanBuffer[i + 2] == 0x44u && scanBuffer[i + 3] == 0x46u &&
                       scanBuffer[i + 4] == 0x2Du &&
                       (scanBuffer[i + 5] == '1' || scanBuffer[i + 5] == '2') &&
                       scanBuffer[i + 6] == '.' && scanBuffer[i + 7] >= '0' && scanBuffer[i + 7] <= '9') {
                matched = CarveFormat::Pdf;
            } else if (b0 == 0x50u && isEnabled(CarveFormat::Zip) && avail >= 4 &&
                       scanBuffer[i + 1] == 0x4Bu && scanBuffer[i + 2] == 0x03u && scanBuffer[i + 3] == 0x04u) {
                matched = CarveFormat::Zip;
            } else if (b0 == 0x42u && isEnabled(CarveFormat::Bmp) && avail >= 18 &&
                       scanBuffer[i + 1] == 0x4Du &&
                       scanBuffer[i + 6] == 0x00u && scanBuffer[i + 7] == 0x00u &&
                       scanBuffer[i + 8] == 0x00u && scanBuffer[i + 9] == 0x00u &&
                       isKnownBmpDibSize(readLe32(scanBuffer.data() + i + 14))) {
                matched = CarveFormat::Bmp;
            }

            if (!matched.has_value()) {
                continue;
            }

            ValidationOutcome validated;
            switch (*matched) {
            case CarveFormat::Png:
                validated = validatePng(reader, absOffset, scanLimit, options.maxCandidateBytes);
                break;
            case CarveFormat::Jpeg:
                validated = validateJpeg(reader, absOffset, scanLimit, options.maxCandidateBytes);
                break;
            case CarveFormat::Gif:
                validated = validateGif(reader, absOffset, scanLimit, options.maxCandidateBytes);
                break;
            case CarveFormat::Pdf:
                validated = validatePdf(reader, absOffset, scanLimit, options.maxCandidateBytes);
                break;
            case CarveFormat::Zip:
                validated = validateZip(reader, absOffset, scanLimit, options.maxCandidateBytes,
                                        isInsideAcceptedZip(absOffset));
                break;
            case CarveFormat::Bmp:
                validated = validateBmp(reader, absOffset, scanLimit, options.maxCandidateBytes);
                break;
            }

            if (validated.suppress) {
                continue;
            }

            if (result.candidates.size() >= options.maxCandidates) {
                result.candidateLimitReached = true;
                result.bytesScanned = absOffset;
                result.notes.push_back(
                    "the maximum number of candidates (--max-candidates) was reached: scanning stopped early");
                break;
            }

            auto& candidate = validated.candidate;
            candidate.id = formatCandidateId(result.candidates.size() + 1);

            if (candidate.validationStatus == CandidateValidationStatus::Valid && candidate.sizeBytes > 0) {
                const std::string overlapId = findOverlap(candidate.offset, candidate.offset + candidate.sizeBytes);
                if (!overlapId.empty()) {
                    candidate.overlapsEarlier = true;
                    candidate.overlappingCandidateId = overlapId;
                    candidate.limitations.push_back("byte range overlaps earlier accepted candidate " + overlapId);
                } else {
                    acceptedRanges.push_back(
                        {candidate.offset, candidate.offset + candidate.sizeBytes, candidate.id, candidate.format});
                }
            }

            result.candidates.push_back(std::move(candidate));
            nextEmitOffset = absOffset + 1;
        }

        nextReadOffset += *got;
        if (!result.candidateLimitReached) {
            result.bytesScanned = nextReadOffset;
        }
        if (!isLastChunk) {
            const std::size_t keep = std::min<std::size_t>(total, kSignatureOverlap);
            if (keep > 0) {
                std::memmove(scanBuffer.data(), scanBuffer.data() + (total - keep), keep);
            }
            carry = keep;
        }
    }

    if (ioFailed) {
        result.status = CarveStatus::Failed;
        return result;
    }

    // Optional export phase (only when explicitly requested AND outputDir provided).
    if (exportRequested) {
        const std::filesystem::path& outputDir = *options.outputDir;
        std::error_code dirEc;
        if (std::filesystem::exists(outputDir, dirEc)) {
            if (!std::filesystem::is_directory(outputDir, dirEc) || dirEc) {
                result.status = CarveStatus::Failed;
                result.outputDirError = true;
                result.errors.push_back("output directory path exists and is not a directory: " +
                                        text::pathToUtf8(outputDir));
                return result;
            }
        } else {
            if (!std::filesystem::create_directories(outputDir, dirEc) && dirEc) {
                result.status = CarveStatus::Failed;
                result.outputDirError = true;
                result.errors.push_back("cannot create output directory '" + text::pathToUtf8(outputDir) +
                                        "': " + dirEc.message());
                return result;
            }
        }

        const std::filesystem::path canonicalOutputDir = std::filesystem::weakly_canonical(outputDir, dirEc);
        if (dirEc || canonicalOutputDir.empty()) {
            result.status = CarveStatus::Failed;
            result.outputDirError = true;
            result.errors.push_back("cannot canonicalize output directory '" + text::pathToUtf8(outputDir) + "'");
            return result;
        }

        // Build deterministic list of candidates to consider for export.
        // Deduplicate explicit IDs while preserving deterministic order.
        std::unordered_set<std::string> explicitIds;
        std::vector<std::string> orderedExplicitIds;
        for (const std::string& rawId : options.exportCandidateIds) {
            std::string normalized = rawId;
            std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
            if (explicitIds.insert(normalized).second) {
                orderedExplicitIds.push_back(normalized);
            }
        }

        auto processExport = [&](const CarveCandidate& candidate, bool explicitlyNamed) {
            ++result.exportsAttempted;

            if (candidate.validationStatus == CandidateValidationStatus::SizeLimitExceeded ||
                candidate.sizeBytes > options.maxCandidateBytes) {
                CarveExportEntry entry;
                entry.candidateId = candidate.id;
                entry.format = candidate.formatName;
                entry.offset = candidate.offset;
                entry.sizeBytes = candidate.sizeBytes;
                entry.status = ExportStatus::SkippedSizeLimit;
                entry.reason = "candidate exceeds max_candidate_bytes and was not exported";
                result.exports.push_back(std::move(entry));
                ++result.exportsSkipped;
                return;
            }

            if (candidate.validationStatus != CandidateValidationStatus::Valid || candidate.sizeBytes == 0) {
                CarveExportEntry entry;
                entry.candidateId = candidate.id;
                entry.format = candidate.formatName;
                entry.offset = candidate.offset;
                entry.sizeBytes = candidate.sizeBytes;
                entry.status = ExportStatus::SkippedNotValid;
                entry.reason = "candidate validation status is '" + toString(candidate.validationStatus) +
                               "'; only validated candidates are exported";
                result.exports.push_back(std::move(entry));
                ++result.exportsSkipped;
                return;
            }

            if (candidate.overlapsEarlier && !explicitlyNamed) {
                CarveExportEntry entry;
                entry.candidateId = candidate.id;
                entry.format = candidate.formatName;
                entry.offset = candidate.offset;
                entry.sizeBytes = candidate.sizeBytes;
                entry.status = ExportStatus::SkippedOverlapping;
                entry.reason = "byte range overlaps earlier accepted candidate " + candidate.overlappingCandidateId +
                               "; skipped during --export-all (use --export " + candidate.id +
                               " to export explicitly)";
                result.exports.push_back(std::move(entry));
                ++result.exportsSkipped;
                return;
            }

            if (candidate.sizeBytes > options.maxExportBytes ||
                result.exportedBytes > options.maxExportBytes - candidate.sizeBytes) {
                result.exportBudgetExceeded = true;
                CarveExportEntry entry;
                entry.candidateId = candidate.id;
                entry.format = candidate.formatName;
                entry.offset = candidate.offset;
                entry.sizeBytes = candidate.sizeBytes;
                entry.status = ExportStatus::SkippedExportBudget;
                entry.reason = "exporting candidate would exceed total --max-export-bytes budget";
                result.exports.push_back(std::move(entry));
                ++result.exportsSkipped;
                return;
            }

            CarveExportEntry exported = exportSingleCandidate(reader, scanLimit, candidate, canonicalOutputDir);
            if (exported.status == ExportStatus::Exported) {
                ++result.exportsSucceeded;
                result.exportedBytes += exported.bytesWritten;
                if (candidate.overlapsEarlier && explicitlyNamed) {
                    result.notes.push_back("explicitly exported overlapping candidate " + candidate.id +
                                           " (overlaps " + candidate.overlappingCandidateId + ")");
                }
            } else {
                ++result.exportsFailed;
                result.errors.push_back(candidate.id + ": " + exported.reason);
            }
            result.exports.push_back(std::move(exported));
        };

        if (options.exportAll) {
            for (const auto& candidate : result.candidates) {
                const bool explicitlyNamed = explicitIds.contains(candidate.id);
                processExport(candidate, explicitlyNamed);
            }
            for (const std::string& requestedId : orderedExplicitIds) {
                const bool found = std::any_of(result.candidates.begin(), result.candidates.end(),
                                               [&](const CarveCandidate& c) { return c.id == requestedId; });
                if (!found) {
                    ++result.exportsAttempted;
                    ++result.exportsFailed;
                    CarveExportEntry missing;
                    missing.candidateId = requestedId;
                    missing.status = ExportStatus::WriteError;
                    missing.reason = "requested candidate ID was not found in scan results";
                    result.errors.push_back(requestedId + ": " + missing.reason);
                    result.exports.push_back(std::move(missing));
                }
            }
        } else {
            for (const std::string& requestedId : orderedExplicitIds) {
                const auto it = std::find_if(result.candidates.begin(), result.candidates.end(),
                                             [&](const CarveCandidate& c) { return c.id == requestedId; });
                if (it == result.candidates.end()) {
                    ++result.exportsAttempted;
                    ++result.exportsFailed;
                    CarveExportEntry missing;
                    missing.candidateId = requestedId;
                    missing.status = ExportStatus::WriteError;
                    missing.reason = "requested candidate ID was not found in scan results";
                    result.errors.push_back(requestedId + ": " + missing.reason);
                    result.exports.push_back(std::move(missing));
                    continue;
                }
                processExport(*it, true);
            }
        }

        if (result.exportBudgetExceeded) {
            result.notes.push_back(
                "the total export byte budget (--max-export-bytes) was reached: remaining candidates were skipped");
        }
    }

    // Determine overall status using MeowSec's standard status vocabulary.
    bool anyCandidateSizeExceeded = false;
    for (const auto& c : result.candidates) {
        if (c.validationStatus == CandidateValidationStatus::SizeLimitExceeded) {
            anyCandidateSizeExceeded = true;
            break;
        }
    }

    if (result.inputLimitExceeded) {
        result.status = CarveStatus::SizeLimitExceeded;
    } else if (result.candidateLimitReached || result.exportBudgetExceeded || result.exportsFailed > 0 ||
               anyCandidateSizeExceeded) {
        result.status = CarveStatus::Partial;
    } else {
        result.status = CarveStatus::Ok;
    }

    return result;
}

json::Value Carver::toPayloadJson(const CarveResult& result, const CarveOptions& options) {
    json::Value payload = json::Value::object();

    std::size_t validCount = 0;
    std::size_t incompleteCount = 0;
    std::size_t malformedCount = 0;
    std::size_t sizeExceededCount = 0;
    std::size_t overlappingCount = 0;
    std::array<std::size_t, 6> formatCounts{};

    json::Value candidatesJson = json::Value::array();
    for (const auto& c : result.candidates) {
        ++formatCounts[static_cast<std::size_t>(c.format)];
        switch (c.validationStatus) {
        case CandidateValidationStatus::Valid: ++validCount; break;
        case CandidateValidationStatus::Incomplete: ++incompleteCount; break;
        case CandidateValidationStatus::Malformed: ++malformedCount; break;
        case CandidateValidationStatus::SizeLimitExceeded: ++sizeExceededCount; break;
        }
        if (c.overlapsEarlier) {
            ++overlappingCount;
        }

        json::Value item = json::Value::object();
        item["id"] = c.id;
        item["format"] = c.formatName;
        item["extension"] = c.extension;
        item["offset"] = static_cast<long long>(c.offset);
        item["size_bytes"] = static_cast<long long>(c.sizeBytes);
        item["end_marker_found"] = c.endMarkerFound;
        item["end_marker"] = c.endMarker.empty() ? json::Value() : json::Value(c.endMarker);
        item["validation_status"] = toString(c.validationStatus);
        item["validation_reason"] = c.validationReason;
        item["overlaps_earlier"] = c.overlapsEarlier;
        item["overlapping_candidate_id"] =
            c.overlappingCandidateId.empty() ? json::Value() : json::Value(c.overlappingCandidateId);
        json::Value lims = json::Value::array();
        for (const auto& lim : c.limitations) {
            lims.push_back(lim);
        }
        item["limitations"] = std::move(lims);
        candidatesJson.push_back(std::move(item));
    }

    json::Value exportsJson = json::Value::array();
    for (const auto& e : result.exports) {
        json::Value item = json::Value::object();
        item["candidate_id"] = e.candidateId;
        item["format"] = e.format;
        item["offset"] = static_cast<long long>(e.offset);
        item["size_bytes"] = static_cast<long long>(e.sizeBytes);
        item["status"] = toString(e.status);
        item["reason"] = e.reason;
        item["output_path"] = e.outputPath.empty() ? json::Value() : json::Value(e.outputPath);
        item["sha256"] = e.sha256.empty() ? json::Value() : json::Value(e.sha256);
        item["bytes_written"] = static_cast<long long>(e.bytesWritten);
        exportsJson.push_back(std::move(item));
    }

    json::Value byFormat = json::Value::object();
    byFormat["jpeg"] = static_cast<long long>(formatCounts[static_cast<std::size_t>(CarveFormat::Jpeg)]);
    byFormat["png"] = static_cast<long long>(formatCounts[static_cast<std::size_t>(CarveFormat::Png)]);
    byFormat["pdf"] = static_cast<long long>(formatCounts[static_cast<std::size_t>(CarveFormat::Pdf)]);
    byFormat["zip"] = static_cast<long long>(formatCounts[static_cast<std::size_t>(CarveFormat::Zip)]);
    byFormat["gif"] = static_cast<long long>(formatCounts[static_cast<std::size_t>(CarveFormat::Gif)]);
    byFormat["bmp"] = static_cast<long long>(formatCounts[static_cast<std::size_t>(CarveFormat::Bmp)]);

    json::Value summary = json::Value::object();
    summary["bytes_scanned"] = static_cast<long long>(result.bytesScanned);
    summary["candidates_total"] = static_cast<long long>(result.candidates.size());
    summary["candidates_valid"] = static_cast<long long>(validCount);
    summary["candidates_incomplete"] = static_cast<long long>(incompleteCount);
    summary["candidates_malformed"] = static_cast<long long>(malformedCount);
    summary["candidates_size_limit_exceeded"] = static_cast<long long>(sizeExceededCount);
    summary["candidates_overlapping"] = static_cast<long long>(overlappingCount);
    summary["by_format"] = std::move(byFormat);
    summary["exports_attempted"] = static_cast<long long>(result.exportsAttempted);
    summary["exports_succeeded"] = static_cast<long long>(result.exportsSucceeded);
    summary["exports_skipped"] = static_cast<long long>(result.exportsSkipped);
    summary["exports_failed"] = static_cast<long long>(result.exportsFailed);
    summary["exported_bytes"] = static_cast<long long>(result.exportedBytes);
    summary["candidate_limit_reached"] = result.candidateLimitReached;
    summary["input_limit_exceeded"] = result.inputLimitExceeded;
    summary["export_budget_exceeded"] = result.exportBudgetExceeded;

    json::Value limits = json::Value::object();
    limits["max_candidates"] = static_cast<long long>(options.maxCandidates);
    limits["max_candidate_bytes"] = static_cast<long long>(options.maxCandidateBytes);
    limits["max_export_bytes"] = static_cast<long long>(options.maxExportBytes);
    limits["max_file_bytes"] = static_cast<long long>(options.maxInputBytes);

    json::Value limitations = json::Value::array();
    for (const auto& lim : result.limitations) {
        limitations.push_back(lim);
    }

    payload["summary"] = std::move(summary);
    payload["candidates"] = std::move(candidatesJson);
    payload["exports"] = std::move(exportsJson);
    payload["limits"] = std::move(limits);
    payload["limitations"] = std::move(limitations);
    return payload;
}

} // namespace meowsec
