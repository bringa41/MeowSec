// The Exiv2 helper: an isolated process that extracts image metadata from one
// file using Exiv2 0.28.9.
//
// The helper exists for two reasons (M10.1 decision R-3):
//   1. Licensing boundary: Exiv2 is GPL-2.0-or-later; isolating it in a
//      dedicated helper keeps the main meowsec.exe binary MIT-licensed.
//   2. Security containment: image metadata parsers handle untrusted,
//      potentially adversarial inputs. Running Exiv2 in its own process with a
//      hard timeout, bounded input size, bounded output size, and
//      EXIV2_ENABLE_FILESYSTEM_ACCESS=OFF / CURL=OFF / WEBREADY=OFF isolates
//      parser crashes and hangs from the main analysis process.
//
// Invocation:
//   meowsec_exiv2_helper <path to image file>
//
// It opens the file read-only, reads at most kMaxInputBytes into memory, and
// passes only the memory buffer to Exiv2::ImageFactory::open. It never writes
// to the evidence, never extracts embedded thumbnails or previews to disk, and
// never executes anything.
//
// Output contract:
//   stdout: strictly one machine-readable JSON document
//   stderr: usage diagnostics only (never mixed into stdout)
//
// Exit codes (internal protocol between meowsec_exiv2_helper and meowsec.exe):
//   0  ok or partial metadata document produced
//   1  internal helper error (usage, missing/unreadable file, unexpected error)
//   2  unsupported format (not an Exiv2-supported image)
//   3  malformed or truncated image
//   4  file exceeds the 64 MiB input limit

#include <exiv2/exiv2.hpp>
#include <nlohmann/json.hpp>

#include <windows.h>

#include <cmath>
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

// Resource limits (M10.1 section 0.1.4 and M13).
constexpr std::uint64_t kMaxInputBytes = 64ull * 1024ull * 1024ull;
constexpr std::size_t kMaxOutputBytes = 4u * 1024u * 1024u;
constexpr std::size_t kMaxExifEntries = 2048u;
constexpr std::size_t kMaxIptcEntries = 1024u;
constexpr std::size_t kMaxXmpEntries = 2048u;
constexpr std::size_t kMaxValueBytes = 4096u;
constexpr std::size_t kMaxWarnings = 64u;

constexpr int kExitOk = 0;
constexpr int kExitInternalError = 1;
constexpr int kExitUnsupported = 2;
constexpr int kExitMalformed = 3;
constexpr int kExitTooLarge = 4;

std::vector<std::string> gCapturedWarnings;
bool gWarningsTruncated = false;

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
            // Printable ASCII plus tab/newline/CR; replace other control chars.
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

void exiv2LogHandler(int level, const char* message) {
    if (level < Exiv2::LogMsg::warn || message == nullptr) {
        return;
    }
    if (gCapturedWarnings.size() >= kMaxWarnings) {
        gWarningsTruncated = true;
        return;
    }
    bool dummyTrunc = false;
    const std::string cleaned = trimAscii(sanitizeUtf8(message, 512, dummyTrunc));
    if (!cleaned.empty()) {
        gCapturedWarnings.push_back(cleaned);
    }
}

std::string engineVersionString() {
#ifdef MEOWSEC_EXIV2_VERSION
    return MEOWSEC_EXIV2_VERSION;
#else
    return Exiv2::versionString();
#endif
}

bool fileSizeOf(const std::filesystem::path& path, std::uint64_t& size) {
    std::error_code ec;
    const auto status = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::is_regular_file(status)) {
        return false;
    }
    const auto bytes = std::filesystem::file_size(path, ec);
    if (ec) {
        return false;
    }
    size = static_cast<std::uint64_t>(bytes);
    return true;
}

bool readFileBounded(const std::filesystem::path& path, std::uint64_t maxBytes,
                     std::vector<Exiv2::byte>& content, bool& tooLarge, std::string& errorMessage) {
    tooLarge = false;
    std::FILE* handle = nullptr;
    if (_wfopen_s(&handle, path.c_str(), L"rb") != 0 || handle == nullptr) {
        errorMessage = "the file could not be opened for reading";
        return false;
    }

    content.clear();
    std::vector<Exiv2::byte> chunk(65536);
    while (true) {
        const std::size_t read = std::fread(chunk.data(), 1, chunk.size(), handle);
        if (read == 0) {
            break;
        }
        if (content.size() + read > maxBytes) {
            tooLarge = true;
            std::fclose(handle);
            return false;
        }
        content.insert(content.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(read));
    }

    const bool failed = std::ferror(handle) != 0;
    std::fclose(handle);
    if (failed) {
        errorMessage = "the file could not be read completely";
        return false;
    }
    return true;
}

// Distinguishes a truncated/damaged image container from an unrelated non-image
// file when Exiv2::ImageFactory::getType returns ImageType::none.
bool startsWithKnownImageMagic(const std::vector<Exiv2::byte>& data) {
    if (data.size() >= 2 && data[0] == 0xFF && data[1] == 0xD8) {
        return true; // JPEG
    }
    if (data.size() >= 4 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G') {
        return true; // PNG
    }
    if (data.size() >= 4 && ((data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00) ||
                             (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A))) {
        return true; // TIFF
    }
    if (data.size() >= 4 && data[0] == 'G' && data[1] == 'I' && data[2] == 'F' && data[3] == '8') {
        return true; // GIF
    }
    if (data.size() >= 12 && data[0] == 'R' && data[1] == 'I' && data[2] == 'F' && data[3] == 'F' &&
        data[8] == 'W' && data[9] == 'E' && data[10] == 'B' && data[11] == 'P') {
        return true; // WebP
    }
    if (data.size() >= 2 && data[0] == 'B' && data[1] == 'M') {
        return true; // BMP
    }
    if (data.size() >= 4 && data[0] == '8' && data[1] == 'B' && data[2] == 'P' && data[3] == 'S') {
        return true; // PSD
    }
    return false;
}

std::string formatNameFromMime(const std::string& mime, Exiv2::ImageType type) {
    if (mime == "image/jpeg" || type == Exiv2::ImageType::jpeg) return "JPEG";
    if (mime == "image/png" || type == Exiv2::ImageType::png) return "PNG";
    if (mime == "image/tiff" || type == Exiv2::ImageType::tiff) return "TIFF";
    if (mime == "image/webp" || type == Exiv2::ImageType::webp) return "WEBP";
    if (mime == "image/gif" || type == Exiv2::ImageType::gif) return "GIF";
    if (mime == "image/bmp" || mime == "image/x-ms-bmp" || type == Exiv2::ImageType::bmp) return "BMP";
    if (mime == "image/jp2" || type == Exiv2::ImageType::jp2) return "JP2";
    if (mime == "image/x-photoshop" || type == Exiv2::ImageType::psd) return "PSD";
    if (mime == "application/rdf+xml" || type == Exiv2::ImageType::xmp) return "XMP";
    return mime;
}

std::optional<double> parseGpsCoordinate(const Exiv2::ExifData& exif, const char* coordKey,
                                         const char* refKey, char negativeRef) {
    const auto coordIt = exif.findKey(Exiv2::ExifKey(coordKey));
    if (coordIt == exif.end() || coordIt->count() < 3) {
        return std::nullopt;
    }
    try {
        const Exiv2::Rational deg = coordIt->toRational(0);
        const Exiv2::Rational min = coordIt->toRational(1);
        const Exiv2::Rational sec = coordIt->toRational(2);
        if (deg.second == 0 || min.second == 0 || sec.second == 0) {
            return std::nullopt;
        }
        double decimal = static_cast<double>(deg.first) / static_cast<double>(deg.second) +
                         (static_cast<double>(min.first) / static_cast<double>(min.second)) / 60.0 +
                         (static_cast<double>(sec.first) / static_cast<double>(sec.second)) / 3600.0;
        if (!std::isfinite(decimal)) {
            return std::nullopt;
        }
        const auto refIt = exif.findKey(Exiv2::ExifKey(refKey));
        if (refIt != exif.end()) {
            const std::string ref = trimAscii(refIt->toString());
            if (!ref.empty() && (ref[0] == negativeRef || ref[0] == static_cast<char>(negativeRef + 32))) {
                decimal = -std::abs(decimal);
            }
        }
        return decimal;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<double> parseGpsAltitude(const Exiv2::ExifData& exif) {
    const auto altIt = exif.findKey(Exiv2::ExifKey("Exif.GPSInfo.GPSAltitude"));
    if (altIt == exif.end() || altIt->count() < 1) {
        return std::nullopt;
    }
    try {
        const Exiv2::Rational alt = altIt->toRational(0);
        if (alt.second == 0) {
            return std::nullopt;
        }
        double meters = static_cast<double>(alt.first) / static_cast<double>(alt.second);
        if (!std::isfinite(meters)) {
            return std::nullopt;
        }
        const auto refIt = exif.findKey(Exiv2::ExifKey("Exif.GPSInfo.GPSAltitudeRef"));
        if (refIt != exif.end() && refIt->count() >= 1 && refIt->toInt64(0) == 1) {
            meters = -std::abs(meters);
        }
        return meters;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::string findExifString(const Exiv2::ExifData& exif, const char* key, bool& valueTruncated) {
    try {
        const auto it = exif.findKey(Exiv2::ExifKey(key));
        if (it == exif.end()) {
            return {};
        }
        return trimAscii(sanitizeUtf8(it->print(&exif), kMaxValueBytes, valueTruncated));
    } catch (const std::exception&) {
        return {};
    }
}

std::string findXmpString(const Exiv2::XmpData& xmp, const char* key, bool& valueTruncated) {
    try {
        const auto it = xmp.findKey(Exiv2::XmpKey(key));
        if (it == xmp.end()) {
            return {};
        }
        return trimAscii(sanitizeUtf8(it->toString(), kMaxValueBytes, valueTruncated));
    } catch (const std::exception&) {
        return {};
    }
}

json makeWarningsArray() {
    json warnings = json::array();
    for (const auto& w : gCapturedWarnings) {
        warnings.push_back(w);
    }
    if (gWarningsTruncated) {
        warnings.push_back("additional Exiv2 parser warnings were truncated at the warning limit");
    }
    return warnings;
}

int writeResult(const json& document, int exitCode) {
    const std::string text = document.dump(-1, ' ', false, json::error_handler_t::replace);
    if (text.size() > kMaxOutputBytes) {
        json overflow = json::object();
        overflow["status"] = "failed";
        overflow["engine"] = "exiv2";
        overflow["engine_version"] = engineVersionString();
        overflow["error"] = json::object({
            {"code", "helper_output_too_large"},
            {"message", "the serialized metadata document exceeded the 4 MiB helper output limit"}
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
    doc["engine"] = "exiv2";
    doc["engine_version"] = engineVersionString();
    doc["has_metadata"] = false;
    doc["truncated"] = false;
    doc["warnings"] = makeWarningsArray();
    doc["error"] = json::object({{"code", code}, {"message", message}});
    return doc;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: meowsec_exiv2_helper <image file>\n");
        return kExitInternalError;
    }

    // Redirect Exiv2 log output into gCapturedWarnings so Exiv2 never writes
    // to stdout or pollutes stderr.
    Exiv2::LogMsg::setLevel(Exiv2::LogMsg::warn);
    Exiv2::LogMsg::setHandler(exiv2LogHandler);

    // Initialize XMP parser once cleanly for this process.
    Exiv2::XmpParser::initialize();
    struct XmpGuard {
        ~XmpGuard() { Exiv2::XmpParser::terminate(); }
    } xmpGuard;

    const std::filesystem::path path(argv[1]);
    std::uint64_t size = 0;
    if (!fileSizeOf(path, size)) {
        return writeResult(
            makeErrorDocument("failed", "file_not_found", "the file does not exist or is not a regular file"),
            kExitInternalError);
    }

    if (size > kMaxInputBytes) {
        json doc = makeErrorDocument("size-limit-exceeded", "size_limit_exceeded",
                                     "the image exceeds the 64 MiB limit of the Exiv2 helper");
        doc["size_bytes"] = size;
        doc["limit_bytes"] = kMaxInputBytes;
        return writeResult(doc, kExitTooLarge);
    }

    std::vector<Exiv2::byte> buffer;
    bool tooLarge = false;
    std::string readError;
    if (!readFileBounded(path, kMaxInputBytes, buffer, tooLarge, readError)) {
        if (tooLarge) {
            json doc = makeErrorDocument("size-limit-exceeded", "size_limit_exceeded",
                                         "the image exceeds the 64 MiB limit of the Exiv2 helper");
            doc["limit_bytes"] = kMaxInputBytes;
            return writeResult(doc, kExitTooLarge);
        }
        return writeResult(makeErrorDocument("failed", "file_not_readable", readError), kExitInternalError);
    }

    if (buffer.empty()) {
        return writeResult(makeErrorDocument("unsupported", "unsupported_format", "the file is empty"),
                           kExitUnsupported);
    }

    Exiv2::ImageType detectedType = Exiv2::ImageType::none;
    try {
        detectedType = Exiv2::ImageFactory::getType(buffer.data(), buffer.size());
    } catch (const Exiv2::Error& err) {
        bool dummy = false;
        const std::string msg = sanitizeUtf8(err.what(), 512, dummy);
        if (startsWithKnownImageMagic(buffer)) {
            return writeResult(makeErrorDocument("malformed", "image_malformed", msg), kExitMalformed);
        }
        return writeResult(makeErrorDocument("unsupported", "unsupported_format", msg), kExitUnsupported);
    }

    if (detectedType == Exiv2::ImageType::none) {
        if (startsWithKnownImageMagic(buffer)) {
            return writeResult(
                makeErrorDocument("malformed", "image_truncated",
                                  "the file starts with an image signature but is truncated or malformed"),
                kExitMalformed);
        }
        return writeResult(
            makeErrorDocument("unsupported", "unsupported_format", "the file is not an Exiv2-supported image format"),
            kExitUnsupported);
    }

    Exiv2::Image::UniquePtr image;
    try {
        image = Exiv2::ImageFactory::open(buffer.data(), buffer.size());
        if (!image) {
            return writeResult(
                makeErrorDocument("malformed", "image_open_failed", "Exiv2 could not open the image buffer"),
                kExitMalformed);
        }
        image->readMetadata();
    } catch (const Exiv2::Error& err) {
        bool dummy = false;
        const std::string msg = sanitizeUtf8(err.what(), 512, dummy);
        if (err.code() == Exiv2::ErrorCode::kerFileContainsUnknownImageType) {
            return writeResult(makeErrorDocument("unsupported", "unsupported_format", msg), kExitUnsupported);
        }
        return writeResult(makeErrorDocument("malformed", "image_malformed", msg), kExitMalformed);
    } catch (const std::exception& err) {
        bool dummy = false;
        return writeResult(
            makeErrorDocument("failed", "parser_exception", sanitizeUtf8(err.what(), 512, dummy)),
            kExitInternalError);
    }

    bool anyTruncated = false;
    const Exiv2::ExifData& exifData = image->exifData();
    const Exiv2::IptcData& iptcData = image->iptcData();
    const Exiv2::XmpData& xmpData = image->xmpData();

    json exifJson = json::object();
    std::size_t exifTotal = 0;
    std::size_t exifReported = 0;
    for (const auto& datum : exifData) {
        ++exifTotal;
        if (exifReported >= kMaxExifEntries) {
            anyTruncated = true;
            continue;
        }
        bool valTrunc = false;
        const std::string key = sanitizeUtf8(datum.key(), 256, valTrunc);
        std::string value;
        try {
            value = trimAscii(sanitizeUtf8(datum.print(&exifData), kMaxValueBytes, valTrunc));
        } catch (const std::exception&) {
            value = trimAscii(sanitizeUtf8(datum.toString(), kMaxValueBytes, valTrunc));
        }
        if (valTrunc) {
            anyTruncated = true;
        }
        exifJson[key] = value;
        ++exifReported;
    }

    json iptcJson = json::object();
    std::size_t iptcTotal = 0;
    std::size_t iptcReported = 0;
    for (const auto& datum : iptcData) {
        ++iptcTotal;
        if (iptcReported >= kMaxIptcEntries) {
            anyTruncated = true;
            continue;
        }
        bool valTrunc = false;
        const std::string key = sanitizeUtf8(datum.key(), 256, valTrunc);
        const std::string value = trimAscii(sanitizeUtf8(datum.toString(), kMaxValueBytes, valTrunc));
        if (valTrunc) {
            anyTruncated = true;
        }
        if (iptcJson.contains(key)) {
            if (!iptcJson[key].is_array()) {
                json arr = json::array();
                arr.push_back(iptcJson[key]);
                iptcJson[key] = std::move(arr);
            }
            iptcJson[key].push_back(value);
        } else {
            iptcJson[key] = value;
        }
        ++iptcReported;
    }

    json xmpJson = json::object();
    std::size_t xmpTotal = 0;
    std::size_t xmpReported = 0;
    for (const auto& datum : xmpData) {
        ++xmpTotal;
        if (xmpReported >= kMaxXmpEntries) {
            anyTruncated = true;
            continue;
        }
        bool valTrunc = false;
        const std::string key = sanitizeUtf8(datum.key(), 256, valTrunc);
        const std::string value = trimAscii(sanitizeUtf8(datum.toString(), kMaxValueBytes, valTrunc));
        if (valTrunc) {
            anyTruncated = true;
        }
        xmpJson[key] = value;
        ++xmpReported;
    }

    bool commentTrunc = false;
    const std::string comment = trimAscii(sanitizeUtf8(image->comment(), kMaxValueBytes, commentTrunc));
    if (commentTrunc) {
        anyTruncated = true;
    }

    const std::string mimeType = image->mimeType();
    const std::string formatName = formatNameFromMime(mimeType, detectedType);
    const std::uint64_t pixelWidth = image->pixelWidth();
    const std::uint64_t pixelHeight = image->pixelHeight();

    // Build normalized fields strictly from values actually present.
    json normalized = json::object();
    if (!formatName.empty()) {
        normalized["Image.Format"] = formatName;
    }
    if (!mimeType.empty()) {
        normalized["Image.MimeType"] = mimeType;
    }
    if (pixelWidth > 0) {
        normalized["Image.Width"] = pixelWidth;
    }
    if (pixelHeight > 0) {
        normalized["Image.Height"] = pixelHeight;
    }

    bool normTrunc = false;
    auto addStringField = [&](const char* fieldName, const std::string& val) {
        if (!val.empty()) {
            normalized[fieldName] = val;
        }
    };

    const std::string make = findExifString(exifData, "Exif.Image.Make", normTrunc);
    const std::string model = findExifString(exifData, "Exif.Image.Model", normTrunc);
    std::string software = findExifString(exifData, "Exif.Image.Software", normTrunc);
    if (software.empty()) {
        software = findXmpString(xmpData, "Xmp.xmp.CreatorTool", normTrunc);
    }
    const std::string dateOriginal = findExifString(exifData, "Exif.Photo.DateTimeOriginal", normTrunc);
    const std::string dateDigitized = findExifString(exifData, "Exif.Photo.DateTimeDigitized", normTrunc);
    std::string dateModified = findExifString(exifData, "Exif.Image.DateTime", normTrunc);
    if (dateModified.empty()) {
        dateModified = findXmpString(xmpData, "Xmp.xmp.ModifyDate", normTrunc);
    }
    const std::string orientation = findExifString(exifData, "Exif.Image.Orientation", normTrunc);
    std::string artist = findExifString(exifData, "Exif.Image.Artist", normTrunc);
    if (artist.empty()) {
        artist = findXmpString(xmpData, "Xmp.dc.creator", normTrunc);
    }
    std::string copyrightText = findExifString(exifData, "Exif.Image.Copyright", normTrunc);
    if (copyrightText.empty()) {
        copyrightText = findXmpString(xmpData, "Xmp.dc.rights", normTrunc);
    }
    std::string description = findExifString(exifData, "Exif.Image.ImageDescription", normTrunc);
    if (description.empty()) {
        description = findXmpString(xmpData, "Xmp.dc.description", normTrunc);
    }
    if (normTrunc) {
        anyTruncated = true;
    }

    addStringField("Camera.Make", make);
    addStringField("Camera.Model", model);
    addStringField("Camera.Software", software);
    addStringField("Date.Original", dateOriginal);
    addStringField("Date.Digitized", dateDigitized);
    addStringField("Date.Modified", dateModified);
    addStringField("Image.Orientation", orientation);
    addStringField("Image.Artist", artist);
    addStringField("Image.Copyright", copyrightText);
    addStringField("Image.Description", description);
    addStringField("Image.Comment", comment);

    if (const auto lat = parseGpsCoordinate(exifData, "Exif.GPSInfo.GPSLatitude",
                                            "Exif.GPSInfo.GPSLatitudeRef", 'S')) {
        normalized["GPS.Latitude"] = *lat;
    }
    if (const auto lon = parseGpsCoordinate(exifData, "Exif.GPSInfo.GPSLongitude",
                                            "Exif.GPSInfo.GPSLongitudeRef", 'W')) {
        normalized["GPS.Longitude"] = *lon;
    }
    if (const auto alt = parseGpsAltitude(exifData)) {
        normalized["GPS.Altitude"] = *alt;
    }

    const bool hasMetadata = (exifTotal > 0 || iptcTotal > 0 || xmpTotal > 0 || !comment.empty());

    json document = json::object();
    document["status"] = anyTruncated ? "partial" : "ok";
    document["engine"] = "exiv2";
    document["engine_version"] = engineVersionString();
    document["image"] = json::object({
        {"mime_type", mimeType},
        {"pixel_width", pixelWidth},
        {"pixel_height", pixelHeight},
        {"comment", comment}
    });
    document["has_metadata"] = hasMetadata;
    document["truncated"] = anyTruncated;
    document["counts"] = json::object({
        {"exif", exifReported},
        {"exif_total", exifTotal},
        {"iptc", iptcReported},
        {"iptc_total", iptcTotal},
        {"xmp", xmpReported},
        {"xmp_total", xmpTotal}
    });
    document["normalized"] = std::move(normalized);
    document["exif"] = std::move(exifJson);
    document["iptc"] = std::move(iptcJson);
    document["xmp"] = std::move(xmpJson);
    document["warnings"] = makeWarningsArray();
    document["error"] = nullptr;

    return writeResult(document, kExitOk);
}
