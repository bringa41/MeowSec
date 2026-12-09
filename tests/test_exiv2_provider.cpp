// Comprehensive tests for the isolated Exiv2 image metadata helper (phase M13).
//
// Exercises:
//   - JPEG with EXIF + GPS metadata
//   - TIFF with EXIF metadata
//   - PNG with XMP metadata (requires Exiv2 png + xmp features)
//   - Valid image with no metadata
//   - Unsupported non-image file
//   - Malformed and truncated image files
//   - Unicode paths and paths with spaces
//   - Missing helper, missing runtime DLLs, startup failure
//   - Timeout, abnormal termination (crash / exit code), invalid JSON, oversized output
//   - Partial metadata truncation
//   - Input size limit (64 MiB default, configurable limit check)
//   - Evidence SHA-256 unchanged before and after inspection
//   - Deterministic provider precedence (ExifTool -> Exiv2 -> built-in)
//   - Compatibility with M12.1 PE metadata and analyze/batch schema 1.1
//   - Proof that meowsec.exe does not import exiv2.dll directly

#include "meowsec/batch_scanner.hpp"
#include "meowsec/exiv2_provider.hpp"
#include "meowsec/file_analyzer.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/json.hpp"
#include "meowsec/metadata_extractor.hpp"
#include "meowsec/pe_inspector.hpp"
#include "meowsec/report_generator.hpp"
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include <windows.h>

#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace {

using namespace meowsec;
using namespace std::string_literals;

// ---------------------------------------------------------------------------
// Deterministic binary fixture builders (JPEG, TIFF, PNG, PE32)
// ---------------------------------------------------------------------------

void appendU16LE(std::string& out, std::uint16_t v) {
    out.push_back(static_cast<char>(v & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
}

void appendU32LE(std::string& out, std::uint32_t v) {
    out.push_back(static_cast<char>(v & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
}

void appendU16BE(std::string& out, std::uint16_t v) {
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}

void appendU32BE(std::string& out, std::uint32_t v) {
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}

void patchU32LE(std::string& out, std::size_t pos, std::uint32_t v) {
    out[pos] = static_cast<char>(v & 0xFFu);
    out[pos + 1] = static_cast<char>((v >> 8) & 0xFFu);
    out[pos + 2] = static_cast<char>((v >> 16) & 0xFFu);
    out[pos + 3] = static_cast<char>((v >> 24) & 0xFFu);
}

std::uint32_t crc32Png(const unsigned char* data, std::size_t length) {
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < length; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

void appendPngChunk(std::string& png, const char type[4], const std::string& payload) {
    appendU32BE(png, static_cast<std::uint32_t>(payload.size()));
    const std::size_t crcStart = png.size();
    png.append(type, 4);
    png.append(payload);
    const std::uint32_t crc = crc32Png(reinterpret_cast<const unsigned char*>(png.data() + crcStart),
                                       4 + payload.size());
    appendU32BE(png, crc);
}

// Builds a little-endian TIFF block containing IFD0 (Make, Model, Software,
// DateTime, ExifIFD pointer, GPSIFD pointer), ExifIFD (DateTimeOriginal),
// and GPSIFD (48°51'24"N, 2°21'08"E, 35m above sea level).
std::string buildExifTiffPayload() {
    std::string tiff;
    // Header: "II", 42, offset to IFD0 = 8
    tiff.append("II", 2);
    appendU16LE(tiff, 42);
    appendU32LE(tiff, 8);

    // Reserve IFD0: 6 entries (count=2 + 6*12=72 + nextIFD=4 = 78 bytes -> ends at 86)
    const std::string make = "MeowCam\0"s;
    const std::string model = "Forensic-X1\0"s;
    const std::string software = "MeowFirmware 2.0\0"s;
    const std::string dtOrig = "2026:05:10 14:30:00\0"s;

    // Layout:
    //   8..86    IFD0 (6 entries)
    //   86..     IFD0 value strings (make, model, software)
    //   ExifIFD  (1 entry: DateTimeOriginal) + string
    //   GPSIFD   (6 entries: LatRef, Lat, LonRef, Lon, AltRef, Alt) + rationals
    auto padEven = [&] {
        if (tiff.size() % 2 != 0) {
            tiff.push_back('\0');
        }
    };

    const std::size_t ifd0Start = tiff.size();
    appendU16LE(tiff, 6);
    // Entry 0: Make (0x010F), ASCII (2)
    appendU16LE(tiff, 0x010F);
    appendU16LE(tiff, 2);
    appendU32LE(tiff, static_cast<std::uint32_t>(make.size()));
    const std::size_t makeOffPos = tiff.size();
    appendU32LE(tiff, 0);
    // Entry 1: Model (0x0110), ASCII (2)
    appendU16LE(tiff, 0x0110);
    appendU16LE(tiff, 2);
    appendU32LE(tiff, static_cast<std::uint32_t>(model.size()));
    const std::size_t modelOffPos = tiff.size();
    appendU32LE(tiff, 0);
    // Entry 2: Orientation (0x0112), SHORT (3), count=1, value=1
    appendU16LE(tiff, 0x0112);
    appendU16LE(tiff, 3);
    appendU32LE(tiff, 1);
    appendU16LE(tiff, 1);
    appendU16LE(tiff, 0);
    // Entry 3: Software (0x0131), ASCII (2)
    appendU16LE(tiff, 0x0131);
    appendU16LE(tiff, 2);
    appendU32LE(tiff, static_cast<std::uint32_t>(software.size()));
    const std::size_t softOffPos = tiff.size();
    appendU32LE(tiff, 0);
    // Entry 4: ExifIFDPointer (0x8769), LONG (4), count=1
    appendU16LE(tiff, 0x8769);
    appendU16LE(tiff, 4);
    appendU32LE(tiff, 1);
    const std::size_t exifPtrPos = tiff.size();
    appendU32LE(tiff, 0);
    // Entry 5: GPSInfoIFDPointer (0x8825), LONG (4), count=1
    appendU16LE(tiff, 0x8825);
    appendU16LE(tiff, 4);
    appendU32LE(tiff, 1);
    const std::size_t gpsPtrPos = tiff.size();
    appendU32LE(tiff, 0);
    // Next IFD = 0
    appendU32LE(tiff, 0);
    (void)ifd0Start;

    padEven();
    patchU32LE(tiff, makeOffPos, static_cast<std::uint32_t>(tiff.size()));
    tiff.append(make);
    padEven();
    patchU32LE(tiff, modelOffPos, static_cast<std::uint32_t>(tiff.size()));
    tiff.append(model);
    padEven();
    patchU32LE(tiff, softOffPos, static_cast<std::uint32_t>(tiff.size()));
    tiff.append(software);

    // Exif IFD
    padEven();
    patchU32LE(tiff, exifPtrPos, static_cast<std::uint32_t>(tiff.size()));
    appendU16LE(tiff, 1);
    appendU16LE(tiff, 0x9003); // DateTimeOriginal
    appendU16LE(tiff, 2);
    appendU32LE(tiff, static_cast<std::uint32_t>(dtOrig.size()));
    const std::size_t dtOrigOffPos = tiff.size();
    appendU32LE(tiff, 0);
    appendU32LE(tiff, 0);
    padEven();
    patchU32LE(tiff, dtOrigOffPos, static_cast<std::uint32_t>(tiff.size()));
    tiff.append(dtOrig);

    // GPS IFD: 6 entries
    padEven();
    patchU32LE(tiff, gpsPtrPos, static_cast<std::uint32_t>(tiff.size()));
    appendU16LE(tiff, 6);
    // GPSLatitudeRef (0x0001), ASCII, count=2, inline "N\0\0\0"
    appendU16LE(tiff, 0x0001);
    appendU16LE(tiff, 2);
    appendU32LE(tiff, 2);
    tiff.append("N\0\0\0", 4);
    // GPSLatitude (0x0002), RATIONAL (5), count=3
    appendU16LE(tiff, 0x0002);
    appendU16LE(tiff, 5);
    appendU32LE(tiff, 3);
    const std::size_t latOffPos = tiff.size();
    appendU32LE(tiff, 0);
    // GPSLongitudeRef (0x0003), ASCII, count=2, inline "E\0\0\0"
    appendU16LE(tiff, 0x0003);
    appendU16LE(tiff, 2);
    appendU32LE(tiff, 2);
    tiff.append("E\0\0\0", 4);
    // GPSLongitude (0x0004), RATIONAL (5), count=3
    appendU16LE(tiff, 0x0004);
    appendU16LE(tiff, 5);
    appendU32LE(tiff, 3);
    const std::size_t lonOffPos = tiff.size();
    appendU32LE(tiff, 0);
    // GPSAltitudeRef (0x0005), BYTE (1), count=1, value=0 (above sea level)
    appendU16LE(tiff, 0x0005);
    appendU16LE(tiff, 1);
    appendU32LE(tiff, 1);
    appendU32LE(tiff, 0);
    // GPSAltitude (0x0006), RATIONAL (5), count=1
    appendU16LE(tiff, 0x0006);
    appendU16LE(tiff, 5);
    appendU32LE(tiff, 1);
    const std::size_t altOffPos = tiff.size();
    appendU32LE(tiff, 0);
    appendU32LE(tiff, 0);

    padEven();
    patchU32LE(tiff, latOffPos, static_cast<std::uint32_t>(tiff.size()));
    appendU32LE(tiff, 48); appendU32LE(tiff, 1);
    appendU32LE(tiff, 51); appendU32LE(tiff, 1);
    appendU32LE(tiff, 24); appendU32LE(tiff, 1);

    patchU32LE(tiff, lonOffPos, static_cast<std::uint32_t>(tiff.size()));
    appendU32LE(tiff, 2); appendU32LE(tiff, 1);
    appendU32LE(tiff, 21); appendU32LE(tiff, 1);
    appendU32LE(tiff, 8); appendU32LE(tiff, 1);

    patchU32LE(tiff, altOffPos, static_cast<std::uint32_t>(tiff.size()));
    appendU32LE(tiff, 35); appendU32LE(tiff, 1);

    return tiff;
}

// Minimal valid 1x1 baseline JPEG without any metadata.
std::string buildMinimalJpeg(const std::string& app1Exif = {}) {
    std::string jpg;
    // SOI
    jpg.append("\xFF\xD8", 2);
    if (!app1Exif.empty()) {
        std::string app1 = "Exif\0\0"s + app1Exif;
        jpg.append("\xFF\xE1", 2);
        appendU16BE(jpg, static_cast<std::uint16_t>(app1.size() + 2));
        jpg.append(app1);
    }
    // DQT (64 bytes of 1s)
    jpg.append("\xFF\xDB", 2);
    appendU16BE(jpg, 67);
    jpg.push_back(0x00);
    jpg.append(64, '\x01');
    // SOF0 (1x1 grayscale, 8-bit)
    jpg.append("\xFF\xC0", 2);
    appendU16BE(jpg, 11);
    jpg.push_back(8);           // precision
    appendU16BE(jpg, 1);        // height = 1
    appendU16BE(jpg, 1);        // width = 1
    jpg.push_back(1);           // 1 component
    jpg.push_back(1);           // ID
    jpg.push_back(0x11);        // sampling 1x1
    jpg.push_back(0);           // quant table 0
    // DHT (minimal DC table)
    jpg.append("\xFF\xC4", 2);
    appendU16BE(jpg, 20);
    jpg.push_back(0x00);
    jpg.push_back(1);
    jpg.append(15, '\x00');
    jpg.push_back(0x00);
    // SOS + 1 byte entropy data + EOI
    jpg.append("\xFF\xDA", 2);
    appendU16BE(jpg, 8);
    jpg.push_back(1);
    jpg.push_back(1);
    jpg.push_back(0x00);
    jpg.push_back(0x00);
    jpg.push_back(0x3F);
    jpg.push_back(0x00);
    jpg.push_back(0x00);
    jpg.append("\xFF\xD9", 2);
    return jpg;
}

// Minimal valid little-endian 16x16 uncompressed TIFF with EXIF tags.
std::string buildTiffWithExif() {
    std::string tiff;
    tiff.append("II", 2);
    appendU16LE(tiff, 42);
    appendU32LE(tiff, 8);

    const std::string desc = "Evidence scan\0"s;
    const std::string make = "TiffCorp\0"s;
    const std::string model = "Scanner-9\0"s;
    const std::string dt = "2026:03:01 09:00:00\0"s;

    // 11 entries in ascending tag order
    appendU16LE(tiff, 11);
    auto addShort = [&](std::uint16_t tag, std::uint16_t val) {
        appendU16LE(tiff, tag);
        appendU16LE(tiff, 3);
        appendU32LE(tiff, 1);
        appendU16LE(tiff, val);
        appendU16LE(tiff, 0);
    };
    auto addLong = [&](std::uint16_t tag, std::uint32_t val) -> std::size_t {
        appendU16LE(tiff, tag);
        appendU16LE(tiff, 4);
        appendU32LE(tiff, 1);
        const std::size_t pos = tiff.size();
        appendU32LE(tiff, val);
        return pos;
    };
    auto addAscii = [&](std::uint16_t tag, std::size_t len) -> std::size_t {
        appendU16LE(tiff, tag);
        appendU16LE(tiff, 2);
        appendU32LE(tiff, static_cast<std::uint32_t>(len));
        const std::size_t pos = tiff.size();
        appendU32LE(tiff, 0);
        return pos;
    };

    addShort(0x0100, 16); // ImageWidth
    addShort(0x0101, 16); // ImageLength
    addShort(0x0102, 8);  // BitsPerSample
    addShort(0x0103, 1);  // Compression (none)
    addShort(0x0106, 1);  // PhotometricInterpretation (BlackIsZero)
    const std::size_t descPos = addAscii(0x010E, desc.size());
    const std::size_t makePos = addAscii(0x010F, make.size());
    const std::size_t modelPos = addAscii(0x0110, model.size());
    const std::size_t stripPos = addLong(0x0111, 0);   // StripOffsets
    addLong(0x0117, 256);                              // StripByteCounts (16*16)
    const std::size_t dtPos = addAscii(0x0132, dt.size());
    appendU32LE(tiff, 0); // Next IFD

    auto padEven = [&] {
        if (tiff.size() % 2 != 0) tiff.push_back('\0');
    };
    padEven(); patchU32LE(tiff, descPos, static_cast<std::uint32_t>(tiff.size())); tiff.append(desc);
    padEven(); patchU32LE(tiff, makePos, static_cast<std::uint32_t>(tiff.size())); tiff.append(make);
    padEven(); patchU32LE(tiff, modelPos, static_cast<std::uint32_t>(tiff.size())); tiff.append(model);
    padEven(); patchU32LE(tiff, dtPos, static_cast<std::uint32_t>(tiff.size())); tiff.append(dt);
    padEven(); patchU32LE(tiff, stripPos, static_cast<std::uint32_t>(tiff.size()));
    tiff.append(256, '\x7F');
    return tiff;
}

// Minimal valid 1x1 PNG with an iTXt XMP metadata chunk.
std::string buildPngWithXmp() {
    std::string png("\x89PNG\r\n\x1a\n", 8);

    std::string ihdr;
    appendU32BE(ihdr, 1); // width = 1
    appendU32BE(ihdr, 1); // height = 1
    ihdr.push_back(8);    // bit depth
    ihdr.push_back(0);    // grayscale
    ihdr.push_back(0);    // compression
    ihdr.push_back(0);    // filter
    ihdr.push_back(0);    // interlace
    appendPngChunk(png, "IHDR", ihdr);

    const std::string xmpPacket =
        "<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>"
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">"
        "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">"
        "<rdf:Description rdf:about=\"\" "
        "xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" "
        "xmlns:dc=\"http://purl.org/dc/elements/1.1/\" "
        "xmp:CreatorTool=\"MeowEditor 1.0\">"
        "<dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">PNG forensic sample</rdf:li></rdf:Alt></dc:description>"
        "</rdf:Description>"
        "</rdf:RDF>"
        "</x:xmpmeta>"
        "<?xpacket end=\"w\"?>";

    // iTXt chunk: keyword\0 + compression_flag(0) + compression_method(0) + lang\0 + translated\0 + text
    std::string itxt = "XML:com.adobe.xmp"s;
    itxt.push_back('\0');
    itxt.push_back('\0');
    itxt.push_back('\0');
    itxt.push_back('\0');
    itxt.push_back('\0');
    itxt.append(xmpPacket);
    appendPngChunk(png, "iTXt", itxt);

    // Valid zlib stream for 1x1 grayscale scanline [0x00, 0x00]
    const std::string idat("\x78\x9C\x63\x60\x00\x00\x00\x02\x00\x01", 10);
    appendPngChunk(png, "IDAT", idat);
    appendPngChunk(png, "IEND", "");
    return png;
}

// Minimal valid PE32 fixture to confirm M12.1 PE metadata remains unchanged.
std::string buildPe32Fixture() {
    std::string data(0x600, '\0');
    data[0] = 'M';
    data[1] = 'Z';
    patchU32LE(data, 0x3C, 0x80u);
    data[0x80] = 'P';
    data[0x81] = 'E';
    data[0x84] = static_cast<char>(0x4C);
    data[0x85] = static_cast<char>(0x01); // x86
    data[0x86] = 1;                        // 1 section
    data[0x94] = static_cast<char>(224);   // SizeOfOptionalHeader
    data[0x96] = 0x02;
    data[0x97] = 0x01;
    data[0x98] = 0x0B;
    data[0x99] = 0x01; // PE32
    data[0x9A] = 14;
    data[0xDC] = 3; // WINDOWS_CUI
    std::memcpy(data.data() + 0x178, ".text", 5);
    return data;
}

std::filesystem::path fakeHelperPath() {
    std::wstring buf(MAX_PATH, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    return std::filesystem::path(buf).parent_path() / "fake_exiv2_helper.exe";
}

class ScopedEnvVar {
public:
    ScopedEnvVar(const wchar_t* name, const wchar_t* value) : name_(name) {
        wchar_t buf[512]{};
        const DWORD n = GetEnvironmentVariableW(name, buf, 512);
        if (n > 0 && n < 512) {
            hadPrevious_ = true;
            previous_ = buf;
        }
        SetEnvironmentVariableW(name, value);
    }

    ~ScopedEnvVar() {
        SetEnvironmentVariableW(name_.c_str(), hadPrevious_ ? previous_.c_str() : nullptr);
    }

private:
    std::wstring name_;
    bool hadPrevious_{false};
    std::wstring previous_;
};

class MockProvider final : public IMetadataProvider {
public:
    MockProvider(std::string name, bool available, bool succeeds, json::Value fields = json::Value::object(),
                 std::vector<std::string> notes = {})
        : name_(std::move(name)), available_(available), succeeds_(succeeds),
          fields_(std::move(fields)), notes_(std::move(notes)) {}

    [[nodiscard]] std::string name() const override { return name_; }
    [[nodiscard]] bool available() const override { return available_; }
    [[nodiscard]] std::string statusText() const override { return name_; }

    [[nodiscard]] MetadataBundle extract(const std::filesystem::path&) override {
        ++calls;
        MetadataBundle bundle;
        bundle.provider = name_;
        bundle.extracted = succeeds_;
        bundle.fields = fields_;
        bundle.notes = notes_;
        return bundle;
    }

    int calls{0};

private:
    std::string name_;
    bool available_;
    bool succeeds_;
    json::Value fields_;
    std::vector<std::string> notes_;
};

// ---------------------------------------------------------------------------
// Test cases
// ---------------------------------------------------------------------------

void testDefaultsAndHelperAvailability() {
    const Exiv2InspectionLimits defaults;
    CHECK_EQ(defaults.maxInputBytes, 64ull * 1024ull * 1024ull);
    CHECK_EQ(defaults.timeout.count(), 10000LL);
    CHECK_EQ(defaults.maxHelperOutputBytes, 4u * 1024u * 1024u);

#ifdef MEOWSEC_WITH_EXIV2
    CHECK_EQ(exiv2EngineVersion(), std::string("0.28.9"));
    CHECK(exiv2HelperAvailable());
    CHECK(std::filesystem::is_regular_file(exiv2HelperPath()));
#endif
}

void testJpegTiffPngAndNoMetadata() {
#ifdef MEOWSEC_WITH_EXIV2
    const auto dir = meowtest::temporaryDirectory("exiv2-formats");
    const auto helper = exiv2HelperPath();

    // 1. JPEG with EXIF + GPS
    {
        const auto path = meowtest::writeFile(dir / "photo_exif.jpg", buildMinimalJpeg(buildExifTiffPayload()));
        const HashComputationResult before = HashCalculator::compute(path);
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(path, helper);
        const HashComputationResult after = HashCalculator::compute(path);

        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK(outcome.hasMetadata);
        CHECK(!outcome.truncated);
        CHECK_EQ(outcome.engineVersion, std::string("0.28.9"));
        CHECK_EQ(json::asString(outcome.fields.at("Image.Format")), std::string("JPEG"));
        CHECK_EQ(json::asString(outcome.fields.at("Image.MimeType")), std::string("image/jpeg"));
        CHECK_EQ(json::asInteger(outcome.fields.at("Image.Width")), 1LL);
        CHECK_EQ(json::asInteger(outcome.fields.at("Image.Height")), 1LL);
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Make")), std::string("MeowCam"));
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Model")), std::string("Forensic-X1"));
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Software")), std::string("MeowFirmware 2.0"));
        CHECK_EQ(json::asString(outcome.fields.at("Date.Original")), std::string("2026:05:10 14:30:00"));
        CHECK(std::abs(outcome.fields.at("GPS.Latitude").get<double>() - 48.8566667) < 0.001);
        CHECK(std::abs(outcome.fields.at("GPS.Longitude").get<double>() - 2.3522222) < 0.001);
        CHECK(std::abs(outcome.fields.at("GPS.Altitude").get<double>() - 35.0) < 0.001);
        CHECK(outcome.fields.contains("Exif"));
        CHECK(!outcome.fields.contains("Iptc"));
        CHECK(!outcome.fields.contains("Xmp"));
    }

    // 2. TIFF with EXIF
    {
        const auto path = meowtest::writeFile(dir / "scan.tif", buildTiffWithExif());
        const HashComputationResult before = HashCalculator::compute(path);
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(path, helper);
        const HashComputationResult after = HashCalculator::compute(path);

        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK(outcome.hasMetadata);
        CHECK_EQ(json::asString(outcome.fields.at("Image.Format")), std::string("TIFF"));
        CHECK_EQ(json::asInteger(outcome.fields.at("Image.Width")), 16LL);
        CHECK_EQ(json::asInteger(outcome.fields.at("Image.Height")), 16LL);
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Make")), std::string("TiffCorp"));
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Model")), std::string("Scanner-9"));
        CHECK_EQ(json::asString(outcome.fields.at("Date.Modified")), std::string("2026:03:01 09:00:00"));
        CHECK_EQ(json::asString(outcome.fields.at("Image.Description")), std::string("Evidence scan"));
    }

    // 3. PNG with XMP metadata
    {
        const auto path = meowtest::writeFile(dir / "xmp_sample.png", buildPngWithXmp());
        const HashComputationResult before = HashCalculator::compute(path);
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(path, helper);
        const HashComputationResult after = HashCalculator::compute(path);

        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK(outcome.hasMetadata);
        CHECK_EQ(json::asString(outcome.fields.at("Image.Format")), std::string("PNG"));
        CHECK_EQ(json::asInteger(outcome.fields.at("Image.Width")), 1LL);
        CHECK_EQ(json::asInteger(outcome.fields.at("Image.Height")), 1LL);
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Software")), std::string("MeowEditor 1.0"));
        CHECK(outcome.fields.contains("Xmp"));
        CHECK(!outcome.fields.contains("Exif"));
    }

    // 4. Valid JPEG with NO metadata (distinguished cleanly from failure/unsupported)
    {
        const auto path = meowtest::writeFile(dir / "bare.jpg", buildMinimalJpeg());
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(path, helper);

        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK(!outcome.hasMetadata);
        CHECK_EQ(json::asString(outcome.fields.at("Image.Format")), std::string("JPEG"));
        CHECK(!outcome.fields.contains("Camera.Make"));
        CHECK(!outcome.fields.contains("Exif"));
        CHECK(!outcome.notes.empty());
    }

    std::filesystem::remove_all(dir);
#endif
}

void testUnsupportedMalformedUnicodeAndSpaces() {
#ifdef MEOWSEC_WITH_EXIV2
    const auto dir = meowtest::temporaryDirectory("exiv2-edge");
    const auto helper = exiv2HelperPath();

    // Unsupported non-image file
    {
        const auto path = meowtest::writeFile(dir / "notes.txt", "plain text, not an image\n");
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(path, helper);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Unsupported));
        CHECK(!outcome.hasMetadata);
    }

    // Malformed / truncated images
    {
        const auto truncJpg = meowtest::writeFile(dir / "trunc.jpg", std::string("\xFF\xD8\xFF\xE1\x00\x20", 6));
        const Exiv2InspectionOutcome jpgOut = inspectImageWithExiv2Helper(truncJpg, helper);
        CHECK_EQ(static_cast<int>(jpgOut.status), static_cast<int>(FormatExtractionStatus::Malformed));

        const auto truncPng = meowtest::writeFile(dir / "trunc.png", std::string("\x89PNG\r\n\x1a\n", 8));
        const Exiv2InspectionOutcome pngOut = inspectImageWithExiv2Helper(truncPng, helper);
        CHECK_EQ(static_cast<int>(pngOut.status), static_cast<int>(FormatExtractionStatus::Malformed));

        const auto truncTif = meowtest::writeFile(dir / "trunc.tif", std::string("II*\0\x08\x00", 6));
        const Exiv2InspectionOutcome tifOut = inspectImageWithExiv2Helper(truncTif, helper);
        CHECK_EQ(static_cast<int>(tifOut.status), static_cast<int>(FormatExtractionStatus::Malformed));
    }

    // Unicode path + filename
    {
        const auto unicodePath = meowtest::writeFile(
            dir / std::filesystem::path(L"r\u00e9sum\u00e9 \u6587\u4ef6.jpg"),
            buildMinimalJpeg(buildExifTiffPayload()));
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(unicodePath, helper);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Make")), std::string("MeowCam"));
    }

    // Path containing spaces
    {
        const auto spacedPath = meowtest::writeFile(
            dir / "case folder 2026" / "evidence photo 01.jpg",
            buildMinimalJpeg(buildExifTiffPayload()));
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(spacedPath, helper);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(json::asString(outcome.fields.at("Camera.Model")), std::string("Forensic-X1"));
    }

    // Large image / size-limit-exceeded check
    {
        const auto path = meowtest::writeFile(dir / "large.jpg", buildMinimalJpeg(buildExifTiffPayload()));
        Exiv2InspectionLimits tiny;
        tiny.maxInputBytes = 32;
        const Exiv2InspectionOutcome outcome = inspectImageWithExiv2Helper(path, helper, tiny);
        CHECK_EQ(static_cast<int>(outcome.status), static_cast<int>(FormatExtractionStatus::SizeLimitExceeded));
        CHECK(!outcome.errors.empty());
        CHECK_EQ(outcome.errors[0].code, std::string("size_limit_exceeded"));
    }

    std::filesystem::remove_all(dir);
#endif
}

void testHelperFailureModes() {
    const auto dir = meowtest::temporaryDirectory("exiv2-failures");
    const auto sample = meowtest::writeFile(dir / "sample.jpg", buildMinimalJpeg(buildExifTiffPayload()));

    // Missing helper executable
    {
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, dir / "does_not_exist.exe");
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_not_found"));
    }

    // Helper startup failure (invalid non-PE binary as helper)
    {
        const auto badExe = meowtest::writeFile(dir / "not_an_exe.exe", "this is not a valid PE executable");
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, badExe);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_not_started"));
    }

#ifdef MEOWSEC_WITH_EXIV2
    // Isolated copy of real helper WITHOUT exiv2.dll / libexpat.dll -> runtime missing
    {
        const auto isolatedDir = dir / "isolated-helper";
        std::filesystem::create_directories(isolatedDir);
        const auto isolatedHelper = isolatedDir / "meowsec_exiv2_helper.exe";
        std::filesystem::copy_file(exiv2HelperPath(), isolatedHelper,
                                   std::filesystem::copy_options::overwrite_existing);
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, isolatedHelper);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_runtime_missing"));
    }
#endif

    const auto fake = fakeHelperPath();
    if (!std::filesystem::is_regular_file(fake)) {
        std::filesystem::remove_all(dir);
        return;
    }

    // Timeout
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", L"hang");
        Exiv2InspectionLimits limits;
        limits.timeout = std::chrono::milliseconds(400);
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake, limits);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::TimedOut));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_timeout"));
    }

    // Abnormal termination (crash)
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", L"crash");
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
        CHECK(!out.errors.empty());
    }

    // Non-zero exit code
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", L"exit-code");
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
    }

    // Non-zero exit code despite status:ok JSON
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", L"exit-code-with-ok-json");
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
    }

    // Invalid JSON (garbage, empty, non-object, missing status)
    for (const wchar_t* badMode : {L"garbage", L"empty", L"non-object", L"missing-status"}) {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", badMode);
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("invalid_helper_output"));
    }

    // Oversized output (> 4 MiB)
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", L"huge");
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_output_too_large"));
    }

    // Partial metadata
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_EXIV2_MODE", L"partial");
        const Exiv2InspectionOutcome out = inspectImageWithExiv2Helper(sample, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Partial));
        CHECK(out.truncated);
        CHECK_EQ(json::asString(out.fields.at("Camera.Make")), std::string("FakeCam"));
        CHECK(!out.notes.empty());
    }

    std::filesystem::remove_all(dir);
}

void testProviderPrecedenceAndCompatibility() {
    const auto dir = meowtest::temporaryDirectory("exiv2-precedence");
    const auto jpg = meowtest::writeFile(dir / "photo.jpg", buildMinimalJpeg(buildExifTiffPayload()));
    const auto pe = meowtest::writeFile(dir / "prog.exe", buildPe32Fixture());

    // 1. ExifTool available -> ExifTool wins, Exiv2 not invoked.
    {
        auto mockExifTool = std::make_unique<MockProvider>(
            "exiftool", true, true, json::Value::object({{"Make", "ExifToolCam"}}));
        auto mockExiv2 = std::make_unique<MockProvider>(
            "exiv2", true, true, json::Value::object({{"Camera.Make", "Exiv2Cam"}}));
        MockProvider* exifToolRaw = mockExifTool.get();
        MockProvider* exiv2Raw = mockExiv2.get();

        std::vector<std::unique_ptr<IMetadataProvider>> chain;
        chain.push_back(std::move(mockExifTool));
        chain.push_back(std::move(mockExiv2));
        chain.push_back(createBuiltinMetadataProvider());
        MetadataExtractor extractor(std::move(chain));

        const MetadataBundle bundle = extractor.extract(jpg);
        CHECK(bundle.extracted);
        CHECK_EQ(bundle.provider, std::string("exiftool"));
        CHECK_EQ(json::asString(bundle.fields.at("Make")), std::string("ExifToolCam"));
        CHECK_EQ(exifToolRaw->calls, 1);
        CHECK_EQ(exiv2Raw->calls, 0);
    }

    // 2. ExifTool unavailable, Exiv2 available -> Exiv2 wins for JPEG, built-in wins for PE.
    {
        FileAnalyzer analyzer;
        AnalysisOptions options;

        const HashComputationResult jpgBefore = HashCalculator::compute(jpg);
        const FileAnalysis jpgAnalysis = analyzer.analyze(jpg, options);
        const HashComputationResult jpgAfter = HashCalculator::compute(jpg);
        CHECK_EQ(jpgAfter.sha256, jpgBefore.sha256);
        CHECK(jpgAnalysis.status != AnalysisStatus::Failed);
#ifdef MEOWSEC_WITH_EXIV2
        CHECK_EQ(jpgAnalysis.metadata.provider, std::string("exiv2"));
        CHECK_EQ(json::asString(jpgAnalysis.metadata.fields.at("Camera.Make")), std::string("MeowCam"));
#endif

        // Existing M12.1 PE metadata behavior unchanged.
        const HashComputationResult peBefore = HashCalculator::compute(pe);
        const FileAnalysis peAnalysis = analyzer.analyze(pe, options);
        const HashComputationResult peAfter = HashCalculator::compute(pe);
        CHECK_EQ(peAfter.sha256, peBefore.sha256);
        CHECK(peAnalysis.status != AnalysisStatus::Failed);
        CHECK_EQ(peAnalysis.metadata.provider, std::string("builtin"));
        CHECK_EQ(json::asString(peAnalysis.metadata.fields.at("PE.Machine")), std::string("0x014C"));

        // Schema 1.1 contract unchanged for analyze and batch.
        ReportContext ctx;
        ctx.command = "analyze";
        ctx.target = jpgAnalysis.file.path;
        ctx.targetType = "file";
        const json::Value singleReport = ReportGenerator::buildFileReport(jpgAnalysis, ctx);
        CHECK_EQ(json::asString(singleReport.at("schema_version")), std::string("1.1"));

        BatchScanner scanner;
        BatchOptions batchOpts;
        const BatchResult batch = scanner.scan(dir, batchOpts);
        CHECK_EQ(batch.files.size(), static_cast<std::size_t>(2));
        ctx.command = "batch";
        ctx.target = dir;
        ctx.targetType = "directory";
        const json::Value batchReport = ReportGenerator::buildBatchReport(batch, ctx);
        CHECK_EQ(json::asString(batchReport.at("schema_version")), std::string("1.1"));
    }

    // 3. Helper missing -> built-in fallback works cleanly.
    {
        std::vector<std::unique_ptr<IMetadataProvider>> chain;
        chain.push_back(createExiv2Provider(dir / "missing_helper.exe"));
        chain.push_back(createBuiltinMetadataProvider());
        MetadataExtractor extractor(std::move(chain));

        const MetadataBundle bundle = extractor.extract(jpg);
        CHECK(bundle.extracted);
        CHECK_EQ(bundle.provider, std::string("builtin"));
        CHECK_EQ(json::asString(bundle.fields.at("Image.Format")), std::string("JPEG"));
    }

    std::filesystem::remove_all(dir);
}

void testMainExecutableDoesNotLinkExiv2() {
#ifdef MEOWSEC_EXE_PATH
    const std::filesystem::path mainExe(MEOWSEC_EXE_PATH);
    if (!std::filesystem::exists(mainExe)) {
        return;
    }
    PeInspector inspector;
    const FormatExtractionResult mainPe = inspector.inspect(mainExe);
    CHECK(mainPe.details.is_object());
    const json::Value* imports = json::find(mainPe.details, "imports");
    if (imports != nullptr && imports->is_object()) {
        const json::Value* dlls = json::find(*imports, "dlls");
        if (dlls != nullptr && dlls->is_array()) {
            bool linksExiv2 = false;
            bool linksExpat = false;
            for (const json::Value& dll : *dlls) {
                const std::string name = json::asString(dll.at("name"));
                if (name == "EXIV2.DLL") linksExiv2 = true;
                if (name == "LIBEXPAT.DLL") linksExpat = true;
            }
            CHECK(!linksExiv2);
            CHECK(!linksExpat);
        }
    }
#ifdef MEOWSEC_WITH_EXIV2
    const std::filesystem::path helperExe = exiv2HelperPath();
    if (std::filesystem::exists(helperExe)) {
        const FormatExtractionResult helperPe = inspector.inspect(helperExe);
        const json::Value* helperImports = json::find(helperPe.details, "imports");
        bool helperLinksExiv2 = false;
        if (helperImports != nullptr && helperImports->is_object()) {
            const json::Value* dlls = json::find(*helperImports, "dlls");
            if (dlls != nullptr && dlls->is_array()) {
                for (const json::Value& dll : *dlls) {
                    if (json::asString(dll.at("name")) == "EXIV2.DLL") {
                        helperLinksExiv2 = true;
                    }
                }
            }
        }
        CHECK(helperLinksExiv2);
    }
#endif
#endif
}

} // namespace

int main() {
    meowtest::redirectHistoryToTemporaryFile();

    testDefaultsAndHelperAvailability();
    testJpegTiffPngAndNoMetadata();
    testUnsupportedMalformedUnicodeAndSpaces();
    testHelperFailureModes();
    testProviderPrecedenceAndCompatibility();
    testMainExecutableDoesNotLinkExiv2();

    return meowtest::summary("exiv2_provider");
}
