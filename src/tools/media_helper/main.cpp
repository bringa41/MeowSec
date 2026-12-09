// The MediaInfo helper: an isolated process that inspects audio and video
// container/stream metadata using MediaInfoLib 26.1 (BSD-2-Clause).
//
// Design properties (M14 approved decisions):
//   * Runs as a separate executable (meowsec_media_helper.exe); MediaInfoLib is
//     never linked into meowsec.exe or meowsec_core.lib.
//   * Opens evidence strictly read-only via _wfopen_s(..., L"rb") and feeds
//     data exclusively through MediaInfo_Open_Buffer_* (MediaInfoLib never
//     receives the evidence filesystem path).
//   * Streams in 64 KiB chunks with no full-file buffering, bounded by:
//       - 16 MiB maximum cumulative bytes fed
//       - 64 maximum seek operations
//       - 32 maximum reported streams per stream kind
//       - 1024 B maximum string value length per field
//       - 4 MiB maximum serialized JSON stdout
//   * Reports explicit "partial" status when any budget or stream cap is hit.
//   * Never modifies evidence, never writes files, never extracts frames,
//     thumbnails, or streams, and never performs playback or transcoding.
//
// Invocation:
//   meowsec_media_helper <media file> [--max-read-bytes <n>] [--max-seeks <n>]
//
// Output contract:
//   stdout: strictly one machine-readable UTF-8 JSON object
//   stderr: usage diagnostics only (never mixed into stdout)
//
// Exit codes (internal protocol between helper and meowsec.exe):
//   0  ok or partial JSON document produced
//   1  internal error (usage, missing/unreadable file, unexpected failure, >4 MiB output)
//   2  unsupported format (no audio/video streams and not a damaged media container)
//   3  malformed or truncated media container

#include <MediaInfoDLL/MediaInfoDLL_Static.h>
#include <nlohmann/json.hpp>

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace {

using json = nlohmann::ordered_json;

// Approved M14 bounded-streaming defaults and hard ceilings.
constexpr std::size_t kChunkBytes = 64u * 1024u;
constexpr std::uint64_t kHardMaxReadBytes = 16ull * 1024ull * 1024ull;
constexpr std::size_t kHardMaxSeeks = 64u;
constexpr std::size_t kMaxStreamsPerKind = 32u;
constexpr std::size_t kMaxFieldBytes = 1024u;
constexpr std::size_t kMaxOutputBytes = 4u * 1024u * 1024u;

constexpr int kExitOk = 0;
constexpr int kExitInternalError = 1;
constexpr int kExitUnsupported = 2;
constexpr int kExitMalformed = 3;

struct StreamingLimits {
    std::uint64_t maxReadBytes{kHardMaxReadBytes};
    std::size_t maxSeeks{kHardMaxSeeks};
};

class MediaInfoHandle {
public:
    MediaInfoHandle() : handle_(MediaInfo_New()) {}
    ~MediaInfoHandle() {
        if (handle_ != nullptr) {
            if (opened_) {
                MediaInfo_Close(handle_);
            }
            MediaInfo_Delete(handle_);
        }
    }

    MediaInfoHandle(const MediaInfoHandle&) = delete;
    MediaInfoHandle& operator=(const MediaInfoHandle&) = delete;

    [[nodiscard]] void* get() const { return handle_; }
    void markOpened() { opened_ = true; }

private:
    void* handle_{nullptr};
    bool opened_{false};
};

std::string configuredVersion() {
#ifdef MEOWSEC_MEDIAINFO_VERSION
    return MEOWSEC_MEDIAINFO_VERSION;
#else
    return "26.01";
#endif
}

std::string sanitizeUtf8(const std::string& input, std::size_t maxBytes, bool& truncated) {
    std::string out;
    out.reserve(input.size() < maxBytes ? input.size() : maxBytes);
    std::size_t i = 0;
    while (i < input.size()) {
        const unsigned char c = static_cast<unsigned char>(input[i]);
        if (c == 0x00) {
            ++i;
            continue;
        }
        std::size_t seqLen = 1;
        bool valid = false;
        if (c < 0x80) {
            if (c >= 0x20 || c == '\t' || c == '\n' || c == '\r') {
                valid = true;
            }
        } else if ((c & 0xE0) == 0xC0 && i + 1 < input.size()) {
            const unsigned char c1 = static_cast<unsigned char>(input[i + 1]);
            if ((c1 & 0xC0) == 0x80 && c >= 0xC2) {
                seqLen = 2;
                valid = true;
            }
        } else if ((c & 0xF0) == 0xE0 && i + 2 < input.size()) {
            const unsigned char c1 = static_cast<unsigned char>(input[i + 1]);
            const unsigned char c2 = static_cast<unsigned char>(input[i + 2]);
            if ((c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80 &&
                !(c == 0xE0 && c1 < 0xA0) && !(c == 0xED && c1 >= 0xA0)) {
                seqLen = 3;
                valid = true;
            }
        } else if ((c & 0xF8) == 0xF0 && i + 3 < input.size()) {
            const unsigned char c1 = static_cast<unsigned char>(input[i + 1]);
            const unsigned char c2 = static_cast<unsigned char>(input[i + 2]);
            const unsigned char c3 = static_cast<unsigned char>(input[i + 3]);
            if ((c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80 && (c3 & 0xC0) == 0x80 &&
                !(c == 0xF0 && c1 < 0x90) && !(c == 0xF4 && c1 >= 0x90) && c <= 0xF4) {
                seqLen = 4;
                valid = true;
            }
        }

        const std::size_t emitLen = valid ? seqLen : 1;
        if (out.size() + emitLen > maxBytes) {
            truncated = true;
            break;
        }
        if (valid) {
            out.append(input, i, seqLen);
            i += seqLen;
        } else {
            out.push_back('?');
            ++i;
        }
    }
    return out;
}

std::string trimAscii(std::string value) {
    std::size_t start = 0;
    while (start < value.size() && (value[start] == ' ' || value[start] == '\t' ||
                                    value[start] == '\r' || value[start] == '\n')) {
        ++start;
    }
    std::size_t end = value.size();
    while (end > start && (value[end - 1] == ' ' || value[end - 1] == '\t' ||
                           value[end - 1] == '\r' || value[end - 1] == '\n')) {
        --end;
    }
    return value.substr(start, end - start);
}

std::string wideToUtf8(const wchar_t* wide, bool& truncated) {
    if (wide == nullptr || *wide == L'\0') {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) {
        return {};
    }
    std::string raw(static_cast<std::size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, raw.data(), needed - 1, nullptr, nullptr);
    return trimAscii(sanitizeUtf8(raw, kMaxFieldBytes, truncated));
}

std::string getField(void* handle, MediaInfo_stream_C kind, std::size_t index, const wchar_t* name,
                     bool& truncated) {
    const wchar_t* value = MediaInfo_Get(handle, kind, index, name, MediaInfo_Info_Text, MediaInfo_Info_Name);
    return wideToUtf8(value, truncated);
}

std::optional<std::int64_t> parseSignedInt(const std::string& text) {
    if (text.empty()) {
        return std::nullopt;
    }
    char* end = nullptr;
    const long long parsed = std::strtoll(text.c_str(), &end, 10);
    if (end == text.c_str() || *end != '\0') {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(parsed);
}

std::optional<double> parseDoubleValue(const std::string& text) {
    if (text.empty()) {
        return std::nullopt;
    }
    char* end = nullptr;
    const double parsed = std::strtod(text.c_str(), &end);
    if (end == text.c_str() || *end != '\0') {
        return std::nullopt;
    }
    return parsed;
}

void putString(json& target, const char* key, const std::string& value) {
    if (!value.empty()) {
        target[key] = value;
    }
}

void putIntOrString(json& target, const char* key, const std::string& value) {
    if (value.empty()) {
        return;
    }
    if (const auto parsed = parseSignedInt(value)) {
        target[key] = *parsed;
    } else if (const auto dbl = parseDoubleValue(value)) {
        target[key] = *dbl;
    } else {
        target[key] = value;
    }
}

bool startsWithKnownMediaMagic(const std::vector<unsigned char>& head) {
    if (head.size() >= 12 && std::memcmp(head.data(), "RIFF", 4) == 0 &&
        (std::memcmp(head.data() + 8, "WAVE", 4) == 0 || std::memcmp(head.data() + 8, "AVI ", 4) == 0)) {
        return true;
    }
    if (head.size() >= 8 && std::memcmp(head.data() + 4, "ftyp", 4) == 0) {
        return true; // MP4 / MOV / M4A / 3GP
    }
    if (head.size() >= 4 && head[0] == 0x1A && head[1] == 0x45 && head[2] == 0xDF && head[3] == 0xA3) {
        return true; // Matroska / WebM
    }
    if (head.size() >= 4 && (std::memcmp(head.data(), "fLaC", 4) == 0 ||
                             std::memcmp(head.data(), "OggS", 4) == 0 ||
                             std::memcmp(head.data(), "FLV\x01", 4) == 0)) {
        return true;
    }
    if (head.size() >= 3 && std::memcmp(head.data(), "ID3", 3) == 0) {
        return true;
    }
    if (head.size() >= 16 && head[0] == 0x30 && head[1] == 0x26 && head[2] == 0xB2 && head[3] == 0x75) {
        return true; // ASF / WMV / WMA
    }
    return false;
}

bool hasUsableStreamCodec(const json& streams) {
    for (const auto& entry : streams) {
        if (!entry.is_object()) {
            continue;
        }
        if (entry.contains("format") && entry["format"].is_string()) {
            const std::string fmt = entry["format"].get<std::string>();
            if (!fmt.empty() && fmt != "0") {
                return true;
            }
        }
        if (entry.contains("duration_ms") || entry.contains("width") || entry.contains("sampling_rate") ||
            entry.contains("channels") || entry.contains("frame_rate")) {
            return true;
        }
    }
    return false;
}

int writeResult(const json& document, int exitCode) {
    const std::string text = document.dump(-1, ' ', false, json::error_handler_t::replace);
    if (text.size() > kMaxOutputBytes) {
        json overflow = json::object();
        overflow["status"] = "failed";
        overflow["engine"] = "mediainfo";
        overflow["engine_version"] = configuredVersion();
        overflow["error"] = json::object({
            {"code", "helper_output_too_large"},
            {"message", "the serialized media metadata document exceeded the 4 MiB helper output limit"}
        });
        const std::string fallback = overflow.dump(-1, ' ', false, json::error_handler_t::replace);
        std::fwrite(fallback.data(), 1, fallback.size(), stdout);
        std::fflush(stdout);
        return kExitInternalError;
    }
    const std::size_t written = std::fwrite(text.data(), 1, text.size(), stdout);
    std::fflush(stdout);
    if (written != text.size()) {
        return kExitInternalError;
    }
    return exitCode;
}

json makeErrorDocument(const std::string& status, const std::string& code, const std::string& message) {
    json doc = json::object();
    doc["status"] = status;
    doc["engine"] = "mediainfo";
    doc["engine_version"] = configuredVersion();
    doc["truncated"] = false;
    doc["warnings"] = json::array();
    doc["error"] = json::object({{"code", code}, {"message", message}});
    return doc;
}

bool parseU64Arg(const wchar_t* text, std::uint64_t& out) {
    if (text == nullptr || *text == L'\0') {
        return false;
    }
    wchar_t* end = nullptr;
    const unsigned long long val = std::wcstoull(text, &end, 10);
    if (end == text || *end != L'\0') {
        return false;
    }
    out = static_cast<std::uint64_t>(val);
    return true;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: meowsec_media_helper <media file> [--max-read-bytes <n>] [--max-seeks <n>]\n");
        return kExitInternalError;
    }

    const std::filesystem::path filePath(argv[1]);
    StreamingLimits limits;

    for (int i = 2; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--max-read-bytes") == 0 && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parseU64Arg(argv[++i], val) || val == 0) {
                std::fprintf(stderr, "invalid --max-read-bytes value\n");
                return kExitInternalError;
            }
            limits.maxReadBytes = std::min<std::uint64_t>(val, kHardMaxReadBytes);
        } else if (std::wcscmp(argv[i], L"--max-seeks") == 0 && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parseU64Arg(argv[++i], val)) {
                std::fprintf(stderr, "invalid --max-seeks value\n");
                return kExitInternalError;
            }
            limits.maxSeeks = static_cast<std::size_t>(std::min<std::uint64_t>(val, kHardMaxSeeks));
        } else {
            std::fprintf(stderr, "unknown argument\n");
            return kExitInternalError;
        }
    }

    std::error_code ec;
    if (!std::filesystem::is_regular_file(filePath, ec) || ec) {
        return writeResult(
            makeErrorDocument("failed", "file_not_found", "the file does not exist or is not a regular file"),
            kExitInternalError);
    }

    const std::uint64_t fileSize = static_cast<std::uint64_t>(std::filesystem::file_size(filePath, ec));
    if (ec) {
        return writeResult(
            makeErrorDocument("failed", "file_not_readable", "the size of the file could not be determined"),
            kExitInternalError);
    }

    if (fileSize == 0) {
        return writeResult(makeErrorDocument("unsupported", "unsupported_format", "the file is empty"),
                           kExitUnsupported);
    }

    std::FILE* fp = nullptr;
    if (_wfopen_s(&fp, filePath.c_str(), L"rb") != 0 || fp == nullptr) {
        return writeResult(
            makeErrorDocument("failed", "file_not_readable", "the file could not be opened for reading"),
            kExitInternalError);
    }

    struct FileCloser {
        std::FILE* f{nullptr};
        ~FileCloser() {
            if (f != nullptr) {
                std::fclose(f);
            }
        }
    } fileCloser{fp};

    MediaInfoHandle media;
    if (media.get() == nullptr) {
        return writeResult(
            makeErrorDocument("failed", "library_init_failed", "MediaInfo_New returned null"),
            kExitInternalError);
    }

    MediaInfo_Option(media.get(), L"Internet", L"No");
    MediaInfo_Option(media.get(), L"Complete", L"0");

    std::uint64_t bytesFed = 0;
    std::size_t seeksUsed = 0;
    bool readBudgetHit = false;
    bool seekBudgetHit = false;
    bool readIoError = false;
    std::vector<unsigned char> headBytes;

    try {
        MediaInfo_Open_Buffer_Init(media.get(), fileSize, 0);
        media.markOpened();

        std::vector<MediaInfo_int8u> chunk(kChunkBytes);
        while (true) {
            if (bytesFed >= limits.maxReadBytes) {
                readBudgetHit = true;
                break;
            }
            const std::size_t toRead = static_cast<std::size_t>(
                std::min<std::uint64_t>(chunk.size(), limits.maxReadBytes - bytesFed));
            const std::size_t got = std::fread(chunk.data(), 1, toRead, fp);
            if (got == 0) {
                if (std::ferror(fp) != 0) {
                    readIoError = true;
                }
                break;
            }
            if (headBytes.empty()) {
                const std::size_t keep = std::min<std::size_t>(got, 32);
                headBytes.assign(chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(keep));
            }
            bytesFed += got;

            const size_t state = MediaInfo_Open_Buffer_Continue(media.get(), chunk.data(), got);
            if ((state & 0x08u) != 0) {
                // Finalized: MediaInfoLib has finished parsing container headers.
                break;
            }

            const MediaInfo_int64u goTo = MediaInfo_Open_Buffer_Continue_GoTo_Get(media.get());
            if (goTo != static_cast<MediaInfo_int64u>(-1)) {
                if (seeksUsed >= limits.maxSeeks) {
                    seekBudgetHit = true;
                    break;
                }
                if (goTo >= fileSize) {
                    break;
                }
                ++seeksUsed;
                if (_fseeki64(fp, static_cast<long long>(goTo), SEEK_SET) != 0) {
                    readIoError = true;
                    break;
                }
                MediaInfo_Open_Buffer_Init(media.get(), fileSize, goTo);
            }
        }

        MediaInfo_Open_Buffer_Finalize(media.get());
    } catch (const std::exception& err) {
        bool dummy = false;
        return writeResult(
            makeErrorDocument("failed", "parser_exception", sanitizeUtf8(err.what(), 512, dummy)),
            kExitInternalError);
    } catch (...) {
        return writeResult(
            makeErrorDocument("failed", "parser_exception", "unexpected exception inside MediaInfoLib"),
            kExitInternalError);
    }

    if (readIoError) {
        return writeResult(
            makeErrorDocument("failed", "file_read_error", "I/O error while streaming the media file"),
            kExitInternalError);
    }

    bool fieldTruncated = false;
    const std::size_t videoCount = MediaInfo_Count_Get(media.get(), MediaInfo_Stream_Video, static_cast<size_t>(-1));
    const std::size_t audioCount = MediaInfo_Count_Get(media.get(), MediaInfo_Stream_Audio, static_cast<size_t>(-1));
    const std::size_t textCount = MediaInfo_Count_Get(media.get(), MediaInfo_Stream_Text, static_cast<size_t>(-1));
    const std::size_t imageCount = MediaInfo_Count_Get(media.get(), MediaInfo_Stream_Image, static_cast<size_t>(-1));

    const std::string generalFormat = getField(media.get(), MediaInfo_Stream_General, 0, L"Format", fieldTruncated);
    const std::string isTruncatedFlag = getField(media.get(), MediaInfo_Stream_General, 0, L"IsTruncated", fieldTruncated);
    const bool containerTruncated = (isTruncatedFlag == "Yes" || isTruncatedFlag == "yes" || isTruncatedFlag == "1");

    json general = json::object();
    putString(general, "format", generalFormat);
    putString(general, "format_profile", getField(media.get(), MediaInfo_Stream_General, 0, L"Format_Profile", fieldTruncated));
    putString(general, "codec_id", getField(media.get(), MediaInfo_Stream_General, 0, L"CodecID", fieldTruncated));
    putIntOrString(general, "duration_ms", getField(media.get(), MediaInfo_Stream_General, 0, L"Duration", fieldTruncated));
    putIntOrString(general, "overall_bit_rate", getField(media.get(), MediaInfo_Stream_General, 0, L"OverallBitRate", fieldTruncated));
    putString(general, "title", getField(media.get(), MediaInfo_Stream_General, 0, L"Title", fieldTruncated));
    putString(general, "encoded_application", getField(media.get(), MediaInfo_Stream_General, 0, L"Encoded_Application", fieldTruncated));
    putString(general, "encoded_date", getField(media.get(), MediaInfo_Stream_General, 0, L"Encoded_Date", fieldTruncated));
    putString(general, "tagged_date", getField(media.get(), MediaInfo_Stream_General, 0, L"Tagged_Date", fieldTruncated));
    if (containerTruncated) {
        general["is_truncated"] = true;
    }

    bool streamsTruncated = false;
    json videoStreams = json::array();
    const std::size_t videoLimit = std::min(videoCount, kMaxStreamsPerKind);
    if (videoCount > kMaxStreamsPerKind) {
        streamsTruncated = true;
    }
    for (std::size_t i = 0; i < videoLimit; ++i) {
        json v = json::object();
        putString(v, "format", getField(media.get(), MediaInfo_Stream_Video, i, L"Format", fieldTruncated));
        putString(v, "format_profile", getField(media.get(), MediaInfo_Stream_Video, i, L"Format_Profile", fieldTruncated));
        putString(v, "codec_id", getField(media.get(), MediaInfo_Stream_Video, i, L"CodecID", fieldTruncated));
        putIntOrString(v, "width", getField(media.get(), MediaInfo_Stream_Video, i, L"Width", fieldTruncated));
        putIntOrString(v, "height", getField(media.get(), MediaInfo_Stream_Video, i, L"Height", fieldTruncated));
        putString(v, "frame_rate", getField(media.get(), MediaInfo_Stream_Video, i, L"FrameRate", fieldTruncated));
        putIntOrString(v, "duration_ms", getField(media.get(), MediaInfo_Stream_Video, i, L"Duration", fieldTruncated));
        putIntOrString(v, "bit_rate", getField(media.get(), MediaInfo_Stream_Video, i, L"BitRate", fieldTruncated));
        putIntOrString(v, "bit_depth", getField(media.get(), MediaInfo_Stream_Video, i, L"BitDepth", fieldTruncated));
        putString(v, "color_space", getField(media.get(), MediaInfo_Stream_Video, i, L"ColorSpace", fieldTruncated));
        putString(v, "chroma_subsampling", getField(media.get(), MediaInfo_Stream_Video, i, L"ChromaSubsampling", fieldTruncated));
        putString(v, "rotation", getField(media.get(), MediaInfo_Stream_Video, i, L"Rotation", fieldTruncated));
        videoStreams.push_back(std::move(v));
    }

    json audioStreams = json::array();
    const std::size_t audioLimit = std::min(audioCount, kMaxStreamsPerKind);
    if (audioCount > kMaxStreamsPerKind) {
        streamsTruncated = true;
    }
    for (std::size_t i = 0; i < audioLimit; ++i) {
        json a = json::object();
        putString(a, "format", getField(media.get(), MediaInfo_Stream_Audio, i, L"Format", fieldTruncated));
        putString(a, "format_profile", getField(media.get(), MediaInfo_Stream_Audio, i, L"Format_Profile", fieldTruncated));
        putString(a, "codec_id", getField(media.get(), MediaInfo_Stream_Audio, i, L"CodecID", fieldTruncated));
        putIntOrString(a, "channels", getField(media.get(), MediaInfo_Stream_Audio, i, L"Channel(s)", fieldTruncated));
        putIntOrString(a, "sampling_rate", getField(media.get(), MediaInfo_Stream_Audio, i, L"SamplingRate", fieldTruncated));
        putIntOrString(a, "bit_depth", getField(media.get(), MediaInfo_Stream_Audio, i, L"BitDepth", fieldTruncated));
        putIntOrString(a, "bit_rate", getField(media.get(), MediaInfo_Stream_Audio, i, L"BitRate", fieldTruncated));
        putIntOrString(a, "duration_ms", getField(media.get(), MediaInfo_Stream_Audio, i, L"Duration", fieldTruncated));
        putString(a, "compression_mode", getField(media.get(), MediaInfo_Stream_Audio, i, L"Compression_Mode", fieldTruncated));
        putString(a, "language", getField(media.get(), MediaInfo_Stream_Audio, i, L"Language", fieldTruncated));
        audioStreams.push_back(std::move(a));
    }

    json textStreams = json::array();
    const std::size_t textLimit = std::min(textCount, kMaxStreamsPerKind);
    if (textCount > kMaxStreamsPerKind) {
        streamsTruncated = true;
    }
    for (std::size_t i = 0; i < textLimit; ++i) {
        json t = json::object();
        putString(t, "format", getField(media.get(), MediaInfo_Stream_Text, i, L"Format", fieldTruncated));
        putString(t, "codec_id", getField(media.get(), MediaInfo_Stream_Text, i, L"CodecID", fieldTruncated));
        putString(t, "language", getField(media.get(), MediaInfo_Stream_Text, i, L"Language", fieldTruncated));
        textStreams.push_back(std::move(t));
    }

    const bool hasUsableMedia = hasUsableStreamCodec(videoStreams) || hasUsableStreamCodec(audioStreams);
    const bool knownMediaHeader = startsWithKnownMediaMagic(headBytes);
    const bool budgetHit = readBudgetHit || seekBudgetHit;
    const bool anyTruncated = budgetHit || streamsTruncated || fieldTruncated;

    json warnings = json::array();
    if (readBudgetHit) {
        warnings.push_back("streaming read budget reached (" + std::to_string(limits.maxReadBytes) +
                           " bytes); partial container inspection reported");
    }
    if (seekBudgetHit) {
        warnings.push_back("streaming seek budget reached (" + std::to_string(limits.maxSeeks) +
                           " seeks); partial container inspection reported");
    }
    if (streamsTruncated) {
        warnings.push_back("stream list was capped at " + std::to_string(kMaxStreamsPerKind) +
                           " entries per stream kind; total stream counts are preserved");
    }
    if (fieldTruncated) {
        warnings.push_back("one or more metadata strings exceeded the 1024-byte field limit and were truncated");
    }
    if (containerTruncated) {
        warnings.push_back("MediaInfoLib reported that the media container appears truncated");
    }

    std::string status;
    int exitCode = kExitOk;
    json errorObj = nullptr;

    if (!hasUsableMedia) {
        if (containerTruncated || knownMediaHeader) {
            status = "malformed";
            exitCode = kExitMalformed;
            errorObj = json::object({
                {"code", "media_malformed"},
                {"message", "the file starts with or declares a media container but is truncated or contains no valid audio/video streams"}
            });
        } else {
            status = "unsupported";
            exitCode = kExitUnsupported;
            errorObj = json::object({
                {"code", "unsupported_format"},
                {"message", "the file does not contain supported audio or video media streams"}
            });
        }
    } else if (anyTruncated || containerTruncated) {
        status = "partial";
        exitCode = kExitOk;
    } else {
        status = "ok";
        exitCode = kExitOk;
    }

    json document = json::object();
    document["status"] = status;
    document["engine"] = "mediainfo";
    document["engine_version"] = configuredVersion();
    document["truncated"] = anyTruncated || containerTruncated;
    document["streaming"] = json::object({
        {"file_size_bytes", fileSize},
        {"bytes_fed", bytesFed},
        {"max_read_bytes", limits.maxReadBytes},
        {"seeks_used", seeksUsed},
        {"max_seeks", limits.maxSeeks},
        {"read_budget_hit", readBudgetHit},
        {"seek_budget_hit", seekBudgetHit}
    });
    document["stream_counts"] = json::object({
        {"video", videoCount},
        {"audio", audioCount},
        {"text", textCount},
        {"image", imageCount}
    });
    document["general"] = std::move(general);
    document["video_streams"] = std::move(videoStreams);
    document["audio_streams"] = std::move(audioStreams);
    document["text_streams"] = std::move(textStreams);
    document["warnings"] = std::move(warnings);
    document["error"] = std::move(errorObj);

    return writeResult(document, exitCode);
}
