// The native strings extraction (phase M11).
//
// The extractor reads the evidence without modifying it, never executes it and
// never extracts anything. It streams the file: only a bounded window is kept
// in memory, so a file of any size can be examined and a long run of text
// never needs more than the limit of one string.
//
// The encoding of a region is decided with the structural markers of the
// encodings: a valid multi byte UTF-8 sequence marks UTF-8, the pattern of
// an ASCII code point followed by a zero byte marks UTF-16, and everything
// else is ASCII. Every region therefore belongs to exactly one encoding and
// no region is reported twice.

#include "meowsec/strings.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <system_error>
#include <vector>

#include "meowsec/version.hpp"

namespace meowsec {
namespace {

// The size of the read window.
constexpr std::size_t kWindowSize = 1u << 20;
// The size of the buffer of the scanner.
constexpr std::size_t kBufferSize = kWindowSize * 2;
// The window of the decision of the encoding. The decision needs a
// representative part of the region, not the whole region.
constexpr std::size_t kDecisionWindow = 64u * 1024u;

// The bytes of the evidence.
class ByteSource {
public:
    virtual ~ByteSource() = default;
    // Reads at most "size" bytes. The function returns 0 at the end of the
    // source.
    virtual std::size_t read(char* buffer, std::size_t size) = 0;
    // The size of the source, if it is known.
    virtual std::uint64_t totalSize() const = 0;
};

class FileByteSource final : public ByteSource {
public:
    explicit FileByteSource(const std::filesystem::path& path) : stream_(path, std::ios::binary) {
        if (stream_) {
            stream_.seekg(0, std::ios::end);
            if (stream_) {
                size_ = static_cast<std::uint64_t>(stream_.tellg());
                stream_.seekg(0, std::ios::beg);
            }
        }
    }

    bool good() const { return static_cast<bool>(stream_); }

    std::size_t read(char* buffer, std::size_t size) override {
        if (!stream_) {
            return 0;
        }
        stream_.read(buffer, static_cast<std::streamsize>(size));
        return static_cast<std::size_t>(stream_.gcount());
    }

    std::uint64_t totalSize() const override { return size_; }

private:
    std::ifstream stream_;
    std::uint64_t size_ = 0;
};

class MemoryByteSource final : public ByteSource {
public:
    explicit MemoryByteSource(const std::vector<char>& bytes) : bytes_(bytes) {}

    std::size_t read(char* buffer, std::size_t size) override {
        const std::size_t available = bytes_.size() - offset_;
        const std::size_t count = std::min(size, available);
        if (count > 0) {
            std::memcpy(buffer, bytes_.data() + offset_, count);
            offset_ += count;
        }
        return count;
    }

    std::uint64_t totalSize() const override { return bytes_.size(); }

private:
    const std::vector<char>& bytes_;
    std::size_t offset_ = 0;
};

// The result of the decoding of one code point.
enum class DecodeStatus {
    Ok,          // a code point was decoded
    Invalid,     // the bytes are not valid in the encoding
    Incomplete,  // the buffer ends in the middle of a code point
    EndsRegion,  // the code point is valid, but it does not belong to the region
};

struct DecodedScalar {
    char32_t codePoint = 0;
    std::size_t bytes = 0;
    bool ascii = false;                 // a printable ASCII code point
    bool asciiWithNullPartner = false;  // UTF-16: an ASCII code point with a zero byte
    bool continuesRegion = true;        // the code point belongs to the region
};

// The rule of the text: the printable characters and the tabulator. The
// control characters end a run of text in every encoding, so a zero byte
// never becomes part of a reported string.
bool isTextCodePoint(char32_t codePoint) {
    if (codePoint == 0x09u) {
        return true;
    }
    if (codePoint >= 0x20u && codePoint <= 0x7Eu) {
        return true;
    }
    if (codePoint >= 0xA0u && codePoint <= 0xD7FFu) {
        return true;  // the characters above the Latin-1 and the CJK characters
    }
    if (codePoint >= 0xE000u && codePoint <= 0xFFFDu) {
        return true;  // the private use areas and the special characters
    }
    if (codePoint >= 0x10000u && codePoint <= 0x10FFFFu) {
        return true;  // the characters outside of the basic plane
    }
    return false;
}

DecodeStatus decodeAscii(const unsigned char* data, std::size_t size, DecodedScalar& out) {
    if (size == 0) {
        return DecodeStatus::Incomplete;
    }
    const unsigned char byte = data[0];
    if (byte != 0x09u && (byte < 0x20u || byte > 0x7Eu)) {
        return DecodeStatus::Invalid;
    }
    out.codePoint = byte;
    out.bytes = 1;
    out.ascii = true;
    return DecodeStatus::Ok;
}

DecodeStatus decodeUtf8(const unsigned char* data, std::size_t size, DecodedScalar& out) {
    if (size == 0) {
        return DecodeStatus::Incomplete;
    }
    const unsigned char lead = data[0];
    std::size_t length = 0;
    char32_t codePoint = 0;
    if (lead < 0x80) {
        length = 1;
        codePoint = lead;
    } else if (lead >= 0xC2 && lead <= 0xDF) {
        length = 2;
        codePoint = lead & 0x1Fu;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
        length = 3;
        codePoint = lead & 0x0Fu;
    } else if (lead >= 0xF0 && lead <= 0xF4) {
        length = 4;
        codePoint = lead & 0x07u;
    } else {
        return DecodeStatus::Invalid;  // a continuation byte or an invalid leader byte
    }
    if (size < length) {
        return DecodeStatus::Incomplete;
    }
    for (std::size_t index = 1; index < length; ++index) {
        const unsigned char continuation = data[index];
        if ((continuation & 0xC0u) != 0x80u) {
            return DecodeStatus::Invalid;
        }
        codePoint = (codePoint << 6) | (continuation & 0x3Fu);
    }
    // The overlong forms, the surrogates and the values outside of Unicode
    // are rejected: a valid UTF-8 sequence never encodes them.
    if (length == 2 && codePoint < 0x80u) {
        return DecodeStatus::Invalid;
    }
    if (length == 3 && codePoint < 0x800u) {
        return DecodeStatus::Invalid;
    }
    if (length == 4 && codePoint < 0x10000u) {
        return DecodeStatus::Invalid;
    }
    if (codePoint > 0x10FFFFu) {
        return DecodeStatus::Invalid;
    }
    if (codePoint >= 0xD800u && codePoint <= 0xDFFFu) {
        return DecodeStatus::Invalid;
    }
    if (!isTextCodePoint(codePoint)) {
        return DecodeStatus::Invalid;
    }
    out.codePoint = codePoint;
    out.bytes = length;
    out.ascii = codePoint >= 0x20u && codePoint <= 0x7Eu;
    return DecodeStatus::Ok;
}

DecodeStatus decodeUtf16(const unsigned char* data, std::size_t size, DecodedScalar& out,
                         bool bigEndian) {
    if (size < 2) {
        return DecodeStatus::Incomplete;
    }
    const unsigned char first = bigEndian ? data[0] : data[1];
    const unsigned char second = bigEndian ? data[1] : data[0];
    char32_t codePoint = static_cast<char32_t>((static_cast<char32_t>(first) << 8) | second);
    std::size_t length = 2;
    if (codePoint >= 0xD800u && codePoint <= 0xDBFFu) {
        // A high surrogate must be followed by a low surrogate.
        if (size < 4) {
            return DecodeStatus::Incomplete;
        }
        const unsigned char third = bigEndian ? data[2] : data[3];
        const unsigned char fourth = bigEndian ? data[3] : data[2];
        const char32_t low = static_cast<char32_t>((static_cast<char32_t>(third) << 8) | fourth);
        if (low < 0xDC00u || low > 0xDFFFu) {
            return DecodeStatus::Invalid;
        }
        codePoint = 0x10000u + ((codePoint - 0xD800u) << 10) + (low - 0xDC00u);
        length = 4;
    } else if (codePoint >= 0xDC00u && codePoint <= 0xDFFFu) {
        return DecodeStatus::Invalid;  // a low surrogate without a high surrogate
    }
    out.codePoint = codePoint;
    out.bytes = length;
    out.ascii = codePoint >= 0x20u && codePoint <= 0x7Eu;
    // The marker of UTF-16: an ASCII code point whose other byte is zero.
    out.asciiWithNullPartner = out.ascii && (first == 0x00u || second == 0x00u);
    // A code unit belongs to the region when it shows the marker (an ASCII
    // code point with a zero byte) or when both of its bytes are outside of
    // the ASCII range (a genuine character of a non-Latin script). The other
    // units are the ASCII text that follows a UTF-16 region: they end it.
    bool bothHigh = true;
    for (std::size_t index = 0; index < length; ++index) {
        if (data[index] < 0x80u) {
            bothHigh = false;
        }
    }
    out.continuesRegion = out.asciiWithNullPartner || bothHigh;
    if (!isTextCodePoint(codePoint)) {
        return DecodeStatus::Invalid;
    }
    if (!out.continuesRegion) {
        return DecodeStatus::EndsRegion;
    }
    return DecodeStatus::Ok;
}

DecodeStatus decodeUtf16Le(const unsigned char* data, std::size_t size, DecodedScalar& out) {
    return decodeUtf16(data, size, out, false);
}

DecodeStatus decodeUtf16Be(const unsigned char* data, std::size_t size, DecodedScalar& out) {
    return decodeUtf16(data, size, out, true);
}

DecodeStatus decode(StringEncoding encoding, const unsigned char* data, std::size_t size,
                     DecodedScalar& out) {
    switch (encoding) {
        case StringEncoding::Ascii:
            return decodeAscii(data, size, out);
        case StringEncoding::Utf8:
            return decodeUtf8(data, size, out);
        case StringEncoding::Utf16Le:
            return decodeUtf16Le(data, size, out);
        case StringEncoding::Utf16Be:
            return decodeUtf16Be(data, size, out);
    }
    return DecodeStatus::Invalid;
}

// The measures of a region in one encoding.
struct ProbeResult {
    std::size_t characters = 0;
    std::size_t bytes = 0;
    std::size_t multiByte = 0;    // the number of the valid multi byte sequences (UTF-8)
    std::size_t nullPartners = 0; // the number of the ASCII code points with a zero byte (UTF-16)
    bool startsWithMarker = false;  // the first code point shows the marker of the encoding
};

// The measures of the region that is reported.
struct Measurement {
    std::size_t bytes = 0;
    std::size_t characters = 0;
    std::string text;
    bool textCut = false;        // the text was cut at the limit of one string
    bool regionTruncated = false;  // the region continues after the measured part
};

// The scanner holds a bounded window over the source.
class Scanner {
public:
    Scanner(ByteSource& source, const ContentInspectionOptions& options)
        : source_(source), options_(options) {
        if (options_.maxInputBytes > 0 && source_.totalSize() > options_.maxInputBytes) {
            inputLimitReached_ = true;
        }
    }

    // The scan of the complete source.
    StringsScanResult run() {
        detectByteOrderMark();
        while (true) {
            const bool more = fill();
            scan();
            if (!more) {
                break;
            }
            if (result_.resultLimitExceeded || result_.sizeLimitExceeded || inputLimitReached_) {
                break;
            }
        }
        result_.bytesScanned = consumed_;
        result_.inputLimitExceeded = inputLimitReached_;
        result_.skippedCandidates = skippedCandidates_;
        result_.byteOrderMark = bom_;
        return result_;
    }

private:
    // The detection of the byte order mark. The bytes of the mark are never
    // part of a reported string.
    void detectByteOrderMark() {
        fill();
        const unsigned char* data = reinterpret_cast<const unsigned char*>(buffer_.data());
        const std::size_t available = bufferEnd_;
        if (available >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
            bom_ = "utf-8";
            preferred_ = StringEncoding::Utf8;
            hasPreferred_ = true;
            cursor_ += 3;
            consumed_ += 3;
            bomEnd_ = consumed_;
        } else if (available >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
            bom_ = "utf-16le";
            preferred_ = StringEncoding::Utf16Le;
            hasPreferred_ = true;
            cursor_ += 2;
            consumed_ += 2;
            bomEnd_ = consumed_;
        } else if (available >= 2 && data[0] == 0xFE && data[1] == 0xFF) {
            bom_ = "utf-16be";
            preferred_ = StringEncoding::Utf16Be;
            hasPreferred_ = true;
            cursor_ += 2;
            consumed_ += 2;
            bomEnd_ = consumed_;
        }
    }

    // The name of the byte order mark of the file, empty if there is none.
    [[nodiscard]] const std::string& byteOrderMark() const { return bom_; }

    // Fills the window. The function returns false at the end of the source.
    bool fill() {
        while (pending() < kWindowSize) {
            if (endOfSource_) {
                return false;
            }
            if (inputLimitReached_) {
                return false;
            }
            compact();
            std::size_t room = buffer_.size() - cursor_;
            if (room == 0) {
                buffer_.resize(buffer_.size() * 2);
                room = buffer_.size() - cursor_;
            }
            if (options_.maxInputBytes > 0) {
                const std::uint64_t remaining = options_.maxInputBytes - consumed_;
                if (remaining == 0) {
                    inputLimitReached_ = true;
                    return false;
                }
                if (remaining < room) {
                    room = static_cast<std::size_t>(remaining);
                }
            }
            const std::size_t got = source_.read(buffer_.data() + cursor_, room);
            if (got == 0) {
                endOfSource_ = true;
                return false;
            }
            bufferEnd_ = cursor_ + got;
        }
        return true;
    }

    std::size_t pending() const { return bufferEnd_ - cursor_; }

    void compact() {
        if (cursor_ == 0) {
            return;
        }
        const std::size_t remaining = pending();
        if (remaining > 0) {
            std::memmove(buffer_.data(), buffer_.data() + cursor_, remaining);
        }
        cursor_ = 0;
        bufferEnd_ = remaining;
    }

    // The scan of the buffered bytes.
    void scan() {
        while (cursor_ < bufferEnd_) {
            if (result_.entries.size() >= options_.maxResults) {
                result_.resultLimitExceeded = true;
                result_.truncated = true;
                return;
            }
            if (result_.outputBytes >= options_.maxOutputBytes) {
                result_.sizeLimitExceeded = true;
                result_.truncated = true;
                return;
            }

            const unsigned char* data = reinterpret_cast<const unsigned char*>(buffer_.data()) + cursor_;
            const std::size_t available = bufferEnd_ - cursor_;
            std::size_t candidateCharacters = 0;
            const StringEncoding encoding = chooseEncoding(data, available, candidateCharacters);
            if (candidateCharacters == 0) {
                // No text at this position: one byte is skipped.
                ++cursor_;
                ++consumed_;
                continue;
            }
            if (candidateCharacters < options_.minLength) {
                // The candidate is too short: it is counted and skipped. Only
                // one byte is skipped, so a byte that belongs to another
                // interpretation is never lost.
                ++skippedCandidates_;
                ++cursor_;
                ++consumed_;
                continue;
            }

            const Measurement measurement = measureRegion(encoding);
            ExtractedString entry;
            entry.offset = regionOffset_;
            entry.byteLength = measurement.bytes;
            entry.charLength = measurement.characters;
            entry.encoding = encoding;
            entry.truncated = measurement.textCut || measurement.regionTruncated;
            entry.text = measurement.text;
            // The size of the output is bounded: the entry that would exceed
            // the limit is not reported, and the limit is reported.
            if (result_.outputBytes + estimatedSize(entry) > options_.maxOutputBytes) {
                result_.sizeLimitExceeded = true;
                result_.truncated = true;
                return;
            }
            result_.outputBytes += estimatedSize(entry);
            if (entry.truncated) {
                ++result_.truncatedStrings;
                result_.truncated = true;
            }
            switch (entry.encoding) {
                case StringEncoding::Ascii:
                    ++result_.asciiCount;
                    break;
                case StringEncoding::Utf8:
                    ++result_.utf8Count;
                    break;
                case StringEncoding::Utf16Le:
                    ++result_.utf16LeCount;
                    break;
                case StringEncoding::Utf16Be:
                    ++result_.utf16BeCount;
                    break;
            }
            result_.entries.push_back(std::move(entry));
        }
    }

    // The decision of the encoding of the region that starts at the cursor.
    // The number of the characters of the chosen candidate is reported, so
    // that the caller can skip the candidates that are too short.
    StringEncoding chooseEncoding(const unsigned char* data, std::size_t available,
                                  std::size_t& characters) const {
        // The byte order mark of the file is the strongest marker: the text
        // that follows it is decoded in the encoding of the mark.
        if (hasPreferred_ && consumed_ == bomEnd_) {
            const ProbeResult run = probe(data, std::min(available, kDecisionWindow), preferred_);
            characters = run.characters;
            return preferred_;
        }
        const std::size_t limit = std::min(available, kDecisionWindow);
        const ProbeResult asciiRun = probe(data, limit, StringEncoding::Ascii);
        const ProbeResult utf8Run = probe(data, limit, StringEncoding::Utf8);
        const ProbeResult utf16LeRun = probe(data, limit, StringEncoding::Utf16Le);
        const ProbeResult utf16BeRun = probe(data, limit, StringEncoding::Utf16Be);

        // A valid multi byte sequence is the marker of UTF-8.
        if (utf8Run.multiByte > 0 && utf8Run.characters >= asciiRun.characters) {
            characters = utf8Run.characters;
            return StringEncoding::Utf8;
        }
        // The pattern of an ASCII code point with a zero byte is the marker of
        // UTF-16. The byte order is the one whose first code point shows the
        // marker; without a decision, the one with the most matches wins.
        bool littleEndian = utf16LeRun.nullPartners > utf16BeRun.nullPartners;
        if (utf16LeRun.startsWithMarker != utf16BeRun.startsWithMarker) {
            littleEndian = utf16LeRun.startsWithMarker;
        } else if (utf16LeRun.nullPartners == utf16BeRun.nullPartners) {
            littleEndian = preferred_ != StringEncoding::Utf16Be;
        }
        const ProbeResult& utf16Run = littleEndian ? utf16LeRun : utf16BeRun;
        if (utf16Run.characters > 0 && utf16Run.startsWithMarker &&
            utf16Run.nullPartners * 2 >= utf16Run.characters &&
            utf16Run.characters >= asciiRun.characters) {
            characters = utf16Run.characters;
            return littleEndian ? StringEncoding::Utf16Le : StringEncoding::Utf16Be;
        }
        characters = asciiRun.characters;
        return StringEncoding::Ascii;
    }

    // The measure of the region in one encoding.
    ProbeResult probe(const unsigned char* data, std::size_t size, StringEncoding encoding) const {
        ProbeResult result;
        std::size_t offset = 0;
        while (offset < size) {
            DecodedScalar scalar;
            const DecodeStatus status = decode(encoding, data + offset, size - offset, scalar);
            if (status != DecodeStatus::Ok) {
                break;
            }
            ++result.characters;
            result.bytes += scalar.bytes;
            if (scalar.bytes > 1) {
                ++result.multiByte;
            }
            if (scalar.asciiWithNullPartner) {
                ++result.nullPartners;
            }
            if (result.characters == 1) {
                // The first code point of the region decides whether the
                // region may have the encoding of this interpretation: the
                // marker of the encoding has to be there.
                result.startsWithMarker = scalar.asciiWithNullPartner;
            }
            offset += scalar.bytes;
        }
        return result;
    }

    // The measure of the region that is reported. The region may continue
    // after the window: the window is filled with more bytes and the measure
    // continues.
    Measurement measureRegion(StringEncoding encoding) {
        Measurement measurement;
        regionOffset_ = consumed_;
        bool truncated = false;
        while (true) {
            const unsigned char* data =
                reinterpret_cast<const unsigned char*>(buffer_.data()) + cursor_;
            const std::size_t available = bufferEnd_ - cursor_;
            std::size_t offset = 0;
            bool incomplete = false;
            while (offset < available) {
                DecodedScalar scalar;
                const DecodeStatus status = decode(encoding, data + offset, available - offset, scalar);
                if (status == DecodeStatus::Incomplete) {
                    incomplete = true;
                    break;
                }
                if (status == DecodeStatus::Invalid || status == DecodeStatus::EndsRegion) {
                    break;
                }
                ++measurement.characters;
                measurement.bytes += scalar.bytes;
                if (measurement.bytes <= options_.maxResultBytes) {
                    appendUtf8(measurement.text, scalar.codePoint);
                } else {
                    measurement.textCut = true;
                }
                offset += scalar.bytes;
            }
            cursor_ += offset;
            consumed_ += offset;
            if (incomplete) {
                truncated = true;
            }
            // The region may continue after the window: the window is filled
            // with more bytes and the measure continues.
            const bool more = (offset >= available) || truncated;
            if (!more || endOfSource_ || inputLimitReached_) {
                break;
            }
            // The region continues after the window: the window is filled
            // with more bytes and the measure continues.
            if (!fill()) {
                break;
            }
            truncated = false;
        }
        // The region was measured completely, unless the limit of the input
        // interrupted it.
        measurement.regionTruncated = inputLimitReached_ && !endOfSource_;
        return measurement;
    }

    static void appendUtf8(std::string& out, char32_t codePoint) {
        if (codePoint <= 0x7Fu) {
            out.push_back(static_cast<char>(codePoint));
        } else if (codePoint <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (codePoint >> 6)));
            out.push_back(static_cast<char>(0x80u | (codePoint & 0x3Fu)));
        } else if (codePoint <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (codePoint >> 12)));
            out.push_back(static_cast<char>(0x80u | ((codePoint >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (codePoint & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (codePoint >> 18)));
            out.push_back(static_cast<char>(0x80u | ((codePoint >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((codePoint >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (codePoint & 0x3Fu)));
        }
    }

    // The estimated size of the serialised entry.
    static std::size_t estimatedSize(const ExtractedString& entry) { return entry.text.size() + 128; }

    ByteSource& source_;
    const ContentInspectionOptions& options_;
    std::vector<char> buffer_ = std::vector<char>(kBufferSize);
    std::size_t cursor_ = 0;
    std::size_t bufferEnd_ = 0;
    std::uint64_t consumed_ = 0;
    std::uint64_t regionOffset_ = 0;
    std::uint64_t bomEnd_ = 0;
    bool endOfSource_ = false;
    bool inputLimitReached_ = false;
    std::size_t skippedCandidates_ = 0;
    std::string bom_;
    bool hasPreferred_ = false;
    StringEncoding preferred_{StringEncoding::Utf16Le};
    StringsScanResult result_;
};

}  // namespace

std::string toString(StringEncoding encoding) {
    switch (encoding) {
        case StringEncoding::Ascii:
            return "ascii";
        case StringEncoding::Utf8:
            return "utf-8";
        case StringEncoding::Utf16Le:
            return "utf-16le";
        case StringEncoding::Utf16Be:
            return "utf-16be";
    }
    return "ascii";
}

std::string StringExtractor::version() const { return meowsec::version(); }

StringsScanResult extractStringsFromBuffer(const std::vector<char>& data,
                                           const ContentInspectionOptions& options) {
    MemoryByteSource source(data);
    Scanner scanner(source, options);
    return scanner.run();
}

StringsScanResult StringExtractor::extract(const std::vector<char>& data,
                                           const ContentInspectionOptions& options) const {
    return extractStringsFromBuffer(data, options);
}

ContentInspectionOutcome StringExtractor::inspect(const std::filesystem::path& file,
                                                  const ContentInspectionOptions& options) const {
    ContentInspectionOutcome outcome;

    FileByteSource source(file);
    if (!source.good()) {
        outcome.status = ContentInspectionStatus::Failed;
        outcome.errors.push_back("the file could not be opened for reading");
        return outcome;
    }

    Scanner scanner(source, options);
    StringsScanResult scan = scanner.run();

    json::Value strings = json::Value::array();
    for (const auto& entry : scan.entries) {
        json::Value item = json::Value::object();
        item["offset"] = static_cast<long long>(entry.offset);
        item["byte_length"] = static_cast<long long>(entry.byteLength);
        item["char_length"] = static_cast<long long>(entry.charLength);
        item["encoding"] = toString(entry.encoding);
        item["text"] = entry.text;
        item["truncated"] = entry.truncated;
        strings.push_back(std::move(item));
    }

    json::Value counts = json::Value::object();
    counts["ascii"] = static_cast<long long>(scan.asciiCount);
    counts["utf-8"] = static_cast<long long>(scan.utf8Count);
    counts["utf-16le"] = static_cast<long long>(scan.utf16LeCount);
    counts["utf-16be"] = static_cast<long long>(scan.utf16BeCount);

    json::Value summary = json::Value::object();
    summary["total_strings"] = static_cast<long long>(scan.entries.size());
    summary["truncated_strings"] = static_cast<long long>(scan.truncatedStrings);
    summary["skipped_candidates"] = static_cast<long long>(scan.skippedCandidates);
    summary["bytes_scanned"] = static_cast<long long>(scan.bytesScanned);
    summary["output_bytes"] = static_cast<long long>(scan.outputBytes);

    json::Value limits = json::Value::object();
    limits["min_length"] = static_cast<long long>(options.minLength);
    limits["max_strings"] = static_cast<long long>(options.maxResults);
    limits["max_string_bytes"] = static_cast<long long>(options.maxResultBytes);
    limits["max_output_bytes"] = static_cast<long long>(options.maxOutputBytes);
    limits["max_file_bytes"] = static_cast<long long>(options.maxInputBytes);

    outcome.payload["strings"] = std::move(strings);
    outcome.payload["encoding_counts"] = std::move(counts);
    outcome.payload["truncated"] = scan.truncated;
    outcome.payload["summary"] = std::move(summary);
    outcome.payload["limits"] = std::move(limits);

    if (scan.truncatedStrings > 0) {
        outcome.notes.push_back(
            "some strings are longer than the maximum length of one string: their text is cut");
    }
    if (scan.skippedCandidates > 0) {
        outcome.notes.push_back(
            "the candidates that are shorter than the minimum length are not part of the result");
    }
    if (scan.resultLimitExceeded) {
        outcome.notes.push_back("the maximum number of strings was reached: the result is incomplete");
    }
    if (scan.sizeLimitExceeded) {
        outcome.notes.push_back("the maximum size of the output was reached: the result is incomplete");
    }
    if (scan.inputLimitExceeded) {
        outcome.notes.push_back("the maximum size of the input was reached: the file was read partially");
    }
    if (!scan.errorMessage.empty()) {
        outcome.errors.push_back(scan.errorMessage);
    }

    if (scan.inputLimitExceeded) {
        outcome.status = ContentInspectionStatus::SizeLimitExceeded;
    } else if (scan.sizeLimitExceeded || scan.resultLimitExceeded || scan.truncated) {
        outcome.status = ContentInspectionStatus::Partial;
    } else {
        outcome.status = ContentInspectionStatus::Ok;
    }
    return outcome;
}

}  // namespace meowsec
