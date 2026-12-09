// Comprehensive tests for M15 bounded native file carving.
//
// Covers:
//   - All 6 supported formats (JPEG, PNG, PDF, ZIP, GIF, BMP) embedded in a
//     carrier blob with exact offset & byte-size validation.
//   - Chunk-boundary-spanning signatures (across the 1 MiB streaming window).
//   - Truncated / incomplete candidates and malformed / false-positive inputs.
//   - Multi-file ZIP (no bogus inner local-header candidates; never extracted;
//     path-traversal member names ignored for export naming).
//   - Overlapping/nested candidates (stored PNG inside ZIP).
//   - Limits: --max-candidates, --max-candidate-bytes, --max-export-bytes,
//     --max-file-bytes.
//   - Export safety: scan-only default, mandatory --output-dir, exclusive
//     CREATE_NEW (never overwrites existing files), invalid output-dir,
//     source SHA-256 and mtime immutability, Unicode paths with spaces.
//   - End-to-end CLI invocation with disposable history DB and strict JSON.
#include "test_framework.hpp"

#include "meowsec/carver.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/json.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

void appendU16Le(Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<unsigned char>(v & 0xFFu));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFFu));
}

void appendU32Le(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<unsigned char>(v & 0xFFu));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<unsigned char>((v >> 24) & 0xFFu));
}

void appendU32Be(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<unsigned char>((v >> 24) & 0xFFu));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<unsigned char>(v & 0xFFu));
}

void appendBytes(Bytes& out, const Bytes& src) {
    out.insert(out.end(), src.begin(), src.end());
}

void appendStr(Bytes& out, const std::string& s) {
    out.insert(out.end(), s.begin(), s.end());
}

std::uint32_t computeCrc32(const unsigned char* data, std::size_t len) {
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            if ((crc & 1u) != 0u) {
                crc = 0xEDB88320u ^ (crc >> 1);
            } else {
                crc >>= 1;
            }
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

void appendPngChunk(Bytes& out, const char type[4], const Bytes& payload) {
    appendU32Be(out, static_cast<std::uint32_t>(payload.size()));
    const std::size_t typeStart = out.size();
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<unsigned char>(type[i]));
    }
    appendBytes(out, payload);
    const std::uint32_t crc = computeCrc32(out.data() + typeStart, 4 + payload.size());
    appendU32Be(out, crc);
}

// Builds a minimal, structurally valid 1x1 PNG with verified CRC32 checksums.
Bytes makeValidPng(std::size_t extraTextBytes = 0) {
    Bytes png = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    Bytes ihdr = {
        0x00, 0x00, 0x00, 0x01, // width = 1
        0x00, 0x00, 0x00, 0x01, // height = 1
        0x08,                   // bit depth = 8
        0x02,                   // color type = RGB
        0x00, 0x00, 0x00        // compression, filter, interlace
    };
    appendPngChunk(png, "IHDR", ihdr);
    if (extraTextBytes > 0) {
        Bytes txt(extraTextBytes, static_cast<unsigned char>('A'));
        appendPngChunk(png, "tEXt", txt);
    }
    Bytes idat = {0x78, 0x9C, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01};
    appendPngChunk(png, "IDAT", idat);
    appendPngChunk(png, "IEND", {});
    return png;
}

// Builds a minimal, structurally valid JPEG with APP0, DQT, SOF0, SOS (with
// byte-stuffed FF 00 and restart marker FF D0), and EOI.
Bytes makeValidJpeg() {
    Bytes jpg = {
        0xFF, 0xD8, // SOI
        0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0xFF, 0xDB, 0x00, 0x04, 0x00, 0x10, // DQT (small synthetic table)
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, // SOF0
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,                   // SOS
        0x12, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD0, 0x78,                               // entropy + stuff + RST0
        0xFF, 0xD9                                                                    // EOI
    };
    return jpg;
}

// Builds a minimal, structurally valid GIF89a with GCT, extension, image block, and 0x3B trailer.
Bytes makeValidGif() {
    Bytes gif = {
        'G', 'I', 'F', '8', '9', 'a',
        0x01, 0x00, 0x01, 0x00, // 1x1
        0x80,                   // GCT flag set, size = 2 entries (6 bytes)
        0x00, 0x00,             // bg, aspect
        0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, // 2-entry GCT
        0x21, 0xF9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // Graphic Control Extension
        0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // Image Descriptor
        0x02,       // LZW min code size = 2
        0x02, 0x4C, 0x01, // 2-byte sub-block
        0x00,       // sub-block terminator
        0x3B        // Trailer
    };
    return gif;
}

// Builds a minimal, structurally valid 1x1 24-bit BMP.
Bytes makeValidBmp(std::uint32_t extraPixelPad = 0) {
    const std::uint32_t bfOffBits = 54;
    const std::uint32_t pixelBytes = 4 + extraPixelPad;
    const std::uint32_t bfSize = bfOffBits + pixelBytes;
    Bytes bmp;
    bmp.push_back('B');
    bmp.push_back('M');
    appendU32Le(bmp, bfSize);
    appendU16Le(bmp, 0); // reserved1
    appendU16Le(bmp, 0); // reserved2
    appendU32Le(bmp, bfOffBits);
    // BITMAPINFOHEADER (40 bytes)
    appendU32Le(bmp, 40);
    appendU32Le(bmp, 1);  // width
    appendU32Le(bmp, 1);  // height
    appendU16Le(bmp, 1);  // planes
    appendU16Le(bmp, 24); // bpp
    appendU32Le(bmp, 0);  // BI_RGB
    appendU32Le(bmp, pixelBytes);
    appendU32Le(bmp, 2835);
    appendU32Le(bmp, 2835);
    appendU32Le(bmp, 0);
    appendU32Le(bmp, 0);
    for (std::uint32_t i = 0; i < pixelBytes; ++i) {
        bmp.push_back(static_cast<unsigned char>(i & 0xFFu));
    }
    return bmp;
}

// Builds a minimal valid PDF with %%EOF.
Bytes makeValidPdf() {
    const std::string text =
        "%PDF-1.4\n"
        "1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        "startxref\n9\n"
        "%%EOF\n";
    return Bytes(text.begin(), text.end());
}

// Builds a valid multi-member stored ZIP archive (including optional hostile
// path-traversal member name to verify safe export naming & zero extraction).
struct ZipMemberSpec {
    std::string name;
    Bytes content;
};

Bytes makeValidZip(const std::vector<ZipMemberSpec>& members, const std::string& comment = "") {
    Bytes zip;
    struct EntryMeta {
        std::string name;
        std::uint32_t crc{0};
        std::uint32_t size{0};
        std::uint32_t localOffset{0};
    };
    std::vector<EntryMeta> metas;

    for (const auto& m : members) {
        EntryMeta meta;
        meta.name = m.name;
        meta.size = static_cast<std::uint32_t>(m.content.size());
        meta.crc = computeCrc32(m.content.data(), m.content.size());
        meta.localOffset = static_cast<std::uint32_t>(zip.size());
        metas.push_back(meta);

        // Local File Header
        appendU32Le(zip, 0x04034B50u);
        appendU16Le(zip, 20); // version needed 2.0
        appendU16Le(zip, 0);  // flags
        appendU16Le(zip, 0);  // method = stored
        appendU16Le(zip, 0);  // mod time
        appendU16Le(zip, 0);  // mod date
        appendU32Le(zip, meta.crc);
        appendU32Le(zip, meta.size);
        appendU32Le(zip, meta.size);
        appendU16Le(zip, static_cast<std::uint16_t>(meta.name.size()));
        appendU16Le(zip, 0); // extra length
        appendStr(zip, meta.name);
        appendBytes(zip, m.content);
    }

    const std::uint32_t cdOffset = static_cast<std::uint32_t>(zip.size());
    for (const auto& meta : metas) {
        appendU32Le(zip, 0x02014B50u); // Central Directory signature
        appendU16Le(zip, 20);          // version made by
        appendU16Le(zip, 20);          // version needed
        appendU16Le(zip, 0);           // flags
        appendU16Le(zip, 0);           // method = stored
        appendU16Le(zip, 0);           // mod time
        appendU16Le(zip, 0);           // mod date
        appendU32Le(zip, meta.crc);
        appendU32Le(zip, meta.size);
        appendU32Le(zip, meta.size);
        appendU16Le(zip, static_cast<std::uint16_t>(meta.name.size()));
        appendU16Le(zip, 0); // extra
        appendU16Le(zip, 0); // comment
        appendU16Le(zip, 0); // disk
        appendU16Le(zip, 0); // internal attr
        appendU32Le(zip, 0); // external attr
        appendU32Le(zip, meta.localOffset);
        appendStr(zip, meta.name);
    }
    const std::uint32_t cdSize = static_cast<std::uint32_t>(zip.size()) - cdOffset;

    // EOCD
    appendU32Le(zip, 0x06054B50u);
    appendU16Le(zip, 0); // disk
    appendU16Le(zip, 0); // cd disk
    appendU16Le(zip, static_cast<std::uint16_t>(metas.size()));
    appendU16Le(zip, static_cast<std::uint16_t>(metas.size()));
    appendU32Le(zip, cdSize);
    appendU32Le(zip, cdOffset);
    appendU16Le(zip, static_cast<std::uint16_t>(comment.size()));
    appendStr(zip, comment);
    return zip;
}

void writeBytes(const std::filesystem::path& path, const Bytes& data) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    stream.close();
}

Bytes readBytes(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
}

meowsec::ProcessResult runMeowsec(const std::vector<std::string>& args) {
    meowsec::ProcessOptions opts;
    opts.separateErrorStream = true;
    return meowsec::runProcess(std::filesystem::path(MEOWSEC_EXE_PATH), args,
                               std::chrono::milliseconds(15000), opts);
}

} // namespace

int main() {
    const std::filesystem::path tempRoot =
        std::filesystem::temp_directory_path() / "meowsec-test-carver";
    std::error_code ec;
    std::filesystem::remove_all(tempRoot, ec);
    std::filesystem::create_directories(tempRoot);

    const std::filesystem::path historyDb = tempRoot / "disposable-history.db";

    // =========================================================================
    // 1. All 6 formats embedded in one carrier blob: exact offsets & sizes
    // =========================================================================
    {
        const Bytes png = makeValidPng();
        const Bytes jpg = makeValidJpeg();
        const Bytes gif = makeValidGif();
        const Bytes bmp = makeValidBmp();
        const Bytes pdf = makeValidPdf();
        const Bytes zip = makeValidZip(
            {{"../../evil_traversal.exe", Bytes{'M', 'Z', 'n', 'o', 't', 'e'}},
             {"subdir/second.txt", Bytes{'h', 'e', 'l', 'l', 'o'}}},
            "meowsec-comment");

        Bytes carrier(64, 0xAA);
        const std::uint64_t offPng = carrier.size();
        appendBytes(carrier, png);
        carrier.insert(carrier.end(), 37, 0x55);

        const std::uint64_t offJpg = carrier.size();
        appendBytes(carrier, jpg);
        carrier.insert(carrier.end(), 41, 0xCC);

        const std::uint64_t offGif = carrier.size();
        appendBytes(carrier, gif);
        carrier.insert(carrier.end(), 29, 0x33);

        const std::uint64_t offBmp = carrier.size();
        appendBytes(carrier, bmp);
        carrier.insert(carrier.end(), 19, 0x77);

        const std::uint64_t offPdf = carrier.size();
        appendBytes(carrier, pdf);
        carrier.insert(carrier.end(), 23, 0x99);

        const std::uint64_t offZip = carrier.size();
        appendBytes(carrier, zip);
        carrier.insert(carrier.end(), 48, 0xEE);

        const std::filesystem::path blobPath = tempRoot / "all_six_formats.bin";
        writeBytes(blobPath, carrier);

        const auto hashBefore = meowsec::HashCalculator::compute(blobPath);
        const auto mtimeBefore = std::filesystem::last_write_time(blobPath, ec);

        // Default scan-only mode: writes nothing.
        meowsec::CarveOptions scanOnly;
        const meowsec::CarveResult res = meowsec::Carver::carve(blobPath, scanOnly);

        CHECK_EQ(meowsec::toString(res.status), std::string("ok"));
        CHECK_EQ(res.fileSizeBytes, static_cast<std::uint64_t>(carrier.size()));
        CHECK_EQ(res.bytesScanned, static_cast<std::uint64_t>(carrier.size()));
        CHECK_EQ(res.candidates.size(), static_cast<std::size_t>(6));
        CHECK(res.exports.empty());
        CHECK(!res.limitations.empty());

        if (res.candidates.size() == 6) {
            CHECK_EQ(res.candidates[0].id, std::string("CARVE-0001"));
            CHECK_EQ(res.candidates[0].formatName, std::string("png"));
            CHECK_EQ(res.candidates[0].offset, offPng);
            CHECK_EQ(res.candidates[0].sizeBytes, static_cast<std::uint64_t>(png.size()));
            CHECK(res.candidates[0].endMarkerFound);
            CHECK_EQ(res.candidates[0].endMarker, std::string("IEND"));
            CHECK_EQ(meowsec::toString(res.candidates[0].validationStatus), std::string("valid"));

            CHECK_EQ(res.candidates[1].id, std::string("CARVE-0002"));
            CHECK_EQ(res.candidates[1].formatName, std::string("jpeg"));
            CHECK_EQ(res.candidates[1].offset, offJpg);
            CHECK_EQ(res.candidates[1].sizeBytes, static_cast<std::uint64_t>(jpg.size()));
            CHECK(res.candidates[1].endMarkerFound);
            CHECK_EQ(meowsec::toString(res.candidates[1].validationStatus), std::string("valid"));

            CHECK_EQ(res.candidates[2].id, std::string("CARVE-0003"));
            CHECK_EQ(res.candidates[2].formatName, std::string("gif"));
            CHECK_EQ(res.candidates[2].offset, offGif);
            CHECK_EQ(res.candidates[2].sizeBytes, static_cast<std::uint64_t>(gif.size()));
            CHECK(res.candidates[2].endMarkerFound);
            CHECK_EQ(meowsec::toString(res.candidates[2].validationStatus), std::string("valid"));

            CHECK_EQ(res.candidates[3].id, std::string("CARVE-0004"));
            CHECK_EQ(res.candidates[3].formatName, std::string("bmp"));
            CHECK_EQ(res.candidates[3].offset, offBmp);
            CHECK_EQ(res.candidates[3].sizeBytes, static_cast<std::uint64_t>(bmp.size()));
            CHECK(res.candidates[3].endMarkerFound);
            CHECK_EQ(res.candidates[3].endMarker, std::string("bfSize"));
            CHECK(!res.candidates[3].limitations.empty());

            CHECK_EQ(res.candidates[4].id, std::string("CARVE-0005"));
            CHECK_EQ(res.candidates[4].formatName, std::string("pdf"));
            CHECK_EQ(res.candidates[4].offset, offPdf);
            CHECK_EQ(res.candidates[4].sizeBytes, static_cast<std::uint64_t>(pdf.size()));
            CHECK(res.candidates[4].endMarkerFound);
            CHECK_EQ(res.candidates[4].endMarker, std::string("%%EOF"));
            CHECK(!res.candidates[4].limitations.empty());

            CHECK_EQ(res.candidates[5].id, std::string("CARVE-0006"));
            CHECK_EQ(res.candidates[5].formatName, std::string("zip"));
            CHECK_EQ(res.candidates[5].offset, offZip);
            CHECK_EQ(res.candidates[5].sizeBytes, static_cast<std::uint64_t>(zip.size()));
            CHECK(res.candidates[5].endMarkerFound);
            CHECK_EQ(res.candidates[5].endMarker, std::string("EOCD (50 4B 05 06)"));
            CHECK(!res.candidates[5].limitations.empty());
        }

        // Format filter: only PNG and BMP.
        meowsec::CarveOptions filterOpts;
        filterOpts.formats = {meowsec::CarveFormat::Png, meowsec::CarveFormat::Bmp};
        const meowsec::CarveResult filtered = meowsec::Carver::carve(blobPath, filterOpts);
        CHECK_EQ(filtered.candidates.size(), static_cast<std::size_t>(2));
        if (filtered.candidates.size() == 2) {
            CHECK_EQ(filtered.candidates[0].formatName, std::string("png"));
            CHECK_EQ(filtered.candidates[1].formatName, std::string("bmp"));
        }

        // Export all 6 valid candidates into an explicit directory.
        const std::filesystem::path exportDir = tempRoot / "exports_all";
        meowsec::CarveOptions exportOpts;
        exportOpts.exportAll = true;
        exportOpts.outputDir = exportDir;
        const meowsec::CarveResult exp = meowsec::Carver::carve(blobPath, exportOpts);

        CHECK_EQ(meowsec::toString(exp.status), std::string("ok"));
        CHECK_EQ(exp.exportsAttempted, static_cast<std::size_t>(6));
        CHECK_EQ(exp.exportsSucceeded, static_cast<std::size_t>(6));
        CHECK_EQ(exp.exportsFailed, static_cast<std::size_t>(0));
        CHECK_EQ(exp.exportsSkipped, static_cast<std::size_t>(0));

        // Verify exact byte-for-byte content and SHA-256 of exported files,
        // safe filename generation (never using "../../evil_traversal.exe"),
        // and that the ZIP was NOT extracted.
        const std::array<const Bytes*, 6> expectedBlobs = {&png, &jpg, &gif, &bmp, &pdf, &zip};
        for (std::size_t i = 0; i < exp.exports.size() && i < expectedBlobs.size(); ++i) {
            CHECK_EQ(meowsec::toString(exp.exports[i].status), std::string("exported"));
            const std::filesystem::path outFile =
                std::filesystem::path(meowsec::text::utf8ToWide(exp.exports[i].outputPath));
            CHECK(std::filesystem::exists(outFile));
            CHECK_EQ(outFile.parent_path(), std::filesystem::weakly_canonical(exportDir));
            const Bytes actual = readBytes(outFile);
            CHECK(actual == *expectedBlobs[i]);
            const auto fileHash = meowsec::HashCalculator::compute(outFile);
            CHECK_EQ(exp.exports[i].sha256, fileHash.sha256);
        }
        // Confirm ZIP members were NEVER extracted!
        CHECK(!std::filesystem::exists(exportDir / "subdir"));
        CHECK(!std::filesystem::exists(tempRoot / "evil_traversal.exe"));
        CHECK(!std::filesystem::exists(exportDir / "evil_traversal.exe"));

        // Never overwrite existing files: re-running export into same dir must
        // report already-exists for all 6 and leave existing file content intact.
        const std::filesystem::path firstOut =
            std::filesystem::path(meowsec::text::utf8ToWide(exp.exports[0].outputPath));
        const Bytes sentinel = {'D', 'O', '_', 'N', 'O', 'T', '_', 'O', 'V', 'E', 'R', 'W', 'R', 'I', 'T', 'E'};
        writeBytes(firstOut, sentinel);

        const meowsec::CarveResult collision = meowsec::Carver::carve(blobPath, exportOpts);
        CHECK_EQ(meowsec::toString(collision.status), std::string("partial"));
        CHECK_EQ(collision.exportsSucceeded, static_cast<std::size_t>(0));
        CHECK_EQ(collision.exportsFailed, static_cast<std::size_t>(6));
        for (const auto& entry : collision.exports) {
            CHECK_EQ(meowsec::toString(entry.status), std::string("already-exists"));
        }
        CHECK(readBytes(firstOut) == sentinel);

        // Source evidence immutability: SHA-256 and mtime untouched!
        const auto hashAfter = meowsec::HashCalculator::compute(blobPath);
        const auto mtimeAfter = std::filesystem::last_write_time(blobPath, ec);
        CHECK_EQ(hashAfter.sha256, hashBefore.sha256);
        CHECK(mtimeAfter == mtimeBefore);
    }

    // =========================================================================
    // 2. Signature spanning the 1 MiB streaming chunk boundary
    // =========================================================================
    {
        const Bytes png = makeValidPng();
        Bytes big(1048576u + 512u, 0x00);
        const std::size_t boundaryOffset = 1048576u - 4u; // 4 bytes before 1 MiB, 4 bytes after
        std::memcpy(big.data() + boundaryOffset, png.data(), png.size());

        const std::filesystem::path boundaryPath = tempRoot / "boundary_1mib.bin";
        writeBytes(boundaryPath, big);

        const meowsec::CarveResult res = meowsec::Carver::carve(boundaryPath);
        CHECK_EQ(meowsec::toString(res.status), std::string("ok"));
        CHECK_EQ(res.candidates.size(), static_cast<std::size_t>(1));
        if (res.candidates.size() == 1) {
            CHECK_EQ(res.candidates[0].formatName, std::string("png"));
            CHECK_EQ(res.candidates[0].offset, static_cast<std::uint64_t>(boundaryOffset));
            CHECK_EQ(res.candidates[0].sizeBytes, static_cast<std::uint64_t>(png.size()));
            CHECK_EQ(meowsec::toString(res.candidates[0].validationStatus), std::string("valid"));
        }
    }

    // =========================================================================
    // 3. Truncated / incomplete candidates & malformed / false-positive inputs
    // =========================================================================
    {
        // Truncated PNG (cut off before IEND)
        Bytes truncPng = makeValidPng();
        truncPng.resize(truncPng.size() - 6);
        const std::filesystem::path p1 = tempRoot / "trunc_png.bin";
        writeBytes(p1, truncPng);
        const auto r1 = meowsec::Carver::carve(p1);
        CHECK_EQ(r1.candidates.size(), static_cast<std::size_t>(1));
        if (r1.candidates.size() == 1) {
            CHECK_EQ(meowsec::toString(r1.candidates[0].validationStatus), std::string("incomplete"));
            CHECK(!r1.candidates[0].endMarkerFound);
            CHECK(!r1.candidates[0].limitations.empty());
        }

        // Truncated JPEG (missing EOI)
        Bytes truncJpg = makeValidJpeg();
        truncJpg.resize(truncJpg.size() - 2);
        const std::filesystem::path p2 = tempRoot / "trunc_jpg.bin";
        writeBytes(p2, truncJpg);
        const auto r2 = meowsec::Carver::carve(p2);
        CHECK_EQ(r2.candidates.size(), static_cast<std::size_t>(1));
        if (r2.candidates.size() == 1) {
            CHECK_EQ(meowsec::toString(r2.candidates[0].validationStatus), std::string("incomplete"));
            CHECK(!r2.candidates[0].endMarkerFound);
        }

        // Truncated BMP (declared bfSize > actual file size)
        Bytes truncBmp = makeValidBmp(64);
        truncBmp.resize(60);
        const std::filesystem::path p3 = tempRoot / "trunc_bmp.bin";
        writeBytes(p3, truncBmp);
        const auto r3 = meowsec::Carver::carve(p3);
        CHECK_EQ(r3.candidates.size(), static_cast<std::size_t>(1));
        if (r3.candidates.size() == 1) {
            CHECK_EQ(meowsec::toString(r3.candidates[0].validationStatus), std::string("incomplete"));
            CHECK(!r3.candidates[0].endMarkerFound);
        }

        // Truncated PDF (missing %%EOF)
        const std::string truncPdfText = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n";
        Bytes truncPdf(truncPdfText.begin(), truncPdfText.end());
        const std::filesystem::path p4 = tempRoot / "trunc_pdf.bin";
        writeBytes(p4, truncPdf);
        const auto r4 = meowsec::Carver::carve(p4);
        CHECK_EQ(r4.candidates.size(), static_cast<std::size_t>(1));
        if (r4.candidates.size() == 1) {
            CHECK_EQ(meowsec::toString(r4.candidates[0].validationStatus), std::string("incomplete"));
            CHECK(!r4.candidates[0].endMarkerFound);
        }

        // Truncated ZIP (missing EOCD)
        Bytes truncZip = makeValidZip({{"only.txt", Bytes{'a', 'b', 'c'}}});
        truncZip.resize(truncZip.size() - 10);
        const std::filesystem::path p5 = tempRoot / "trunc_zip.bin";
        writeBytes(p5, truncZip);
        const auto r5 = meowsec::Carver::carve(p5);
        CHECK_EQ(r5.candidates.size(), static_cast<std::size_t>(1));
        if (r5.candidates.size() == 1) {
            CHECK_EQ(meowsec::toString(r5.candidates[0].validationStatus), std::string("incomplete"));
            CHECK(!r5.candidates[0].endMarkerFound);
        }

        // Malformed PNG (corrupted IHDR CRC32) + malformed JPEG + malformed GIF + malformed ZIP + random BM noise
        Bytes badBlob;
        Bytes badPng = makeValidPng();
        badPng[29] ^= 0xFFu; // flip byte in IHDR CRC32
        appendBytes(badBlob, badPng);
        badBlob.insert(badBlob.end(), 16, 0x00);

        // Malformed JPEG: segment length < 2
        Bytes badJpg = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0x11, 0x22};
        appendBytes(badBlob, badJpg);
        badBlob.insert(badBlob.end(), 16, 0x00);

        // Malformed GIF: zero width
        Bytes badGif = {'G', 'I', 'F', '8', '9', 'a', 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x3B};
        appendBytes(badBlob, badGif);
        badBlob.insert(badBlob.end(), 16, 0x00);

        // Malformed ZIP: bogus compression method 0x1234
        Bytes badZip(36, 0x00);
        badZip[0] = 0x50; badZip[1] = 0x4B; badZip[2] = 0x03; badZip[3] = 0x04;
        badZip[4] = 20;   badZip[8] = 0x34; badZip[9] = 0x12; badZip[26] = 4;
        appendBytes(badBlob, badZip);

        // Random "BM" noise without valid DIB header -> suppressed
        for (int i = 0; i < 20; ++i) {
            badBlob.push_back('B');
            badBlob.push_back('M');
            badBlob.push_back(0xDE);
            badBlob.push_back(0xAD);
        }

        const std::filesystem::path badPath = tempRoot / "malformed_bundle.bin";
        writeBytes(badPath, badBlob);

        meowsec::CarveOptions badExportOpts;
        badExportOpts.exportAll = true;
        badExportOpts.outputDir = tempRoot / "malformed_exports";
        const auto badRes = meowsec::Carver::carve(badPath, badExportOpts);

        CHECK_EQ(badRes.candidates.size(), static_cast<std::size_t>(4));
        for (const auto& cand : badRes.candidates) {
            CHECK_EQ(meowsec::toString(cand.validationStatus), std::string("malformed"));
        }
        CHECK_EQ(badRes.exportsSucceeded, static_cast<std::size_t>(0));
        CHECK_EQ(badRes.exportsSkipped, static_cast<std::size_t>(4));
        for (const auto& expEntry : badRes.exports) {
            CHECK_EQ(meowsec::toString(expEntry.status), std::string("skipped-not-valid"));
        }
    }

    // =========================================================================
    // 4. Overlapping/nested candidates (stored PNG inside a valid ZIP)
    // =========================================================================
    {
        const Bytes innerPng = makeValidPng();
        const Bytes outerZip = makeValidZip({{"nested.png", innerPng}});

        const std::filesystem::path nestedPath = tempRoot / "nested_zip_png.bin";
        writeBytes(nestedPath, outerZip);

        const std::filesystem::path nestedOut = tempRoot / "nested_exports";
        meowsec::CarveOptions opts;
        opts.exportAll = true;
        opts.outputDir = nestedOut;
        const auto res = meowsec::Carver::carve(nestedPath, opts);

        CHECK_EQ(res.candidates.size(), static_cast<std::size_t>(2));
        if (res.candidates.size() == 2) {
            CHECK_EQ(res.candidates[0].formatName, std::string("zip"));
            CHECK(!res.candidates[0].overlapsEarlier);
            CHECK_EQ(res.candidates[1].formatName, std::string("png"));
            CHECK(res.candidates[1].overlapsEarlier);
            CHECK_EQ(res.candidates[1].overlappingCandidateId, std::string("CARVE-0001"));
        }
        // --export-all exports only the outer ZIP and skips the overlapping PNG.
        CHECK_EQ(res.exportsSucceeded, static_cast<std::size_t>(1));
        CHECK_EQ(res.exportsSkipped, static_cast<std::size_t>(1));
        if (res.exports.size() == 2) {
            CHECK_EQ(meowsec::toString(res.exports[0].status), std::string("exported"));
            CHECK_EQ(meowsec::toString(res.exports[1].status), std::string("skipped-overlapping"));
        }

        // Explicit --export CARVE-0002 exports the overlapping PNG intentionally.
        meowsec::CarveOptions explicitOpts;
        explicitOpts.exportCandidateIds = {"CARVE-0002"};
        explicitOpts.outputDir = tempRoot / "nested_explicit_export";
        const auto explicitRes = meowsec::Carver::carve(nestedPath, explicitOpts);
        CHECK_EQ(explicitRes.exportsSucceeded, static_cast<std::size_t>(1));
        if (explicitRes.exports.size() == 1) {
            const auto outFile =
                std::filesystem::path(meowsec::text::utf8ToWide(explicitRes.exports[0].outputPath));
            CHECK(readBytes(outFile) == innerPng);
        }
    }

    // =========================================================================
    // 5. Resource limits: maxCandidates, maxCandidateBytes, maxExportBytes, maxInputBytes
    // =========================================================================
    {
        const Bytes png1 = makeValidPng(64);
        const Bytes png2 = makeValidPng(64);
        const Bytes png3 = makeValidPng(64);
        Bytes blob;
        appendBytes(blob, png1);
        blob.insert(blob.end(), 16, 0x00);
        appendBytes(blob, png2);
        blob.insert(blob.end(), 16, 0x00);
        appendBytes(blob, png3);

        const std::filesystem::path limitBlob = tempRoot / "limits.bin";
        writeBytes(limitBlob, blob);

        // maxCandidates = 2
        meowsec::CarveOptions o1;
        o1.maxCandidates = 2;
        const auto r1 = meowsec::Carver::carve(limitBlob, o1);
        CHECK_EQ(r1.candidates.size(), static_cast<std::size_t>(2));
        CHECK(r1.candidateLimitReached);
        CHECK_EQ(meowsec::toString(r1.status), std::string("partial"));

        // maxCandidateBytes = 60 (smaller than png1 which is ~143 bytes)
        meowsec::CarveOptions o2;
        o2.maxCandidateBytes = 60;
        o2.exportAll = true;
        o2.outputDir = tempRoot / "size_limit_exports";
        const auto r2 = meowsec::Carver::carve(limitBlob, o2);
        CHECK_EQ(meowsec::toString(r2.status), std::string("partial"));
        CHECK_EQ(r2.exportsSucceeded, static_cast<std::size_t>(0));
        CHECK(!r2.candidates.empty());
        if (!r2.candidates.empty()) {
            CHECK_EQ(meowsec::toString(r2.candidates[0].validationStatus), std::string("size-limit-exceeded"));
        }
        if (!r2.exports.empty()) {
            CHECK_EQ(meowsec::toString(r2.exports[0].status), std::string("skipped-size-limit"));
        }

        // maxExportBytes allows only 1 of the 3 PNGs
        meowsec::CarveOptions o3;
        o3.maxExportBytes = png1.size() + 10;
        o3.exportAll = true;
        o3.outputDir = tempRoot / "budget_exports";
        const auto r3 = meowsec::Carver::carve(limitBlob, o3);
        CHECK(r3.exportBudgetExceeded);
        CHECK_EQ(meowsec::toString(r3.status), std::string("partial"));
        CHECK_EQ(r3.exportsSucceeded, static_cast<std::size_t>(1));
        CHECK_EQ(r3.exportsSkipped, static_cast<std::size_t>(2));

        // maxInputBytes cuts off the 3rd PNG
        meowsec::CarveOptions o4;
        o4.maxInputBytes = png1.size() + 16;
        const auto r4 = meowsec::Carver::carve(limitBlob, o4);
        CHECK(r4.inputLimitExceeded);
        CHECK_EQ(meowsec::toString(r4.status), std::string("size-limit-exceeded"));
        CHECK_EQ(r4.candidates.size(), static_cast<std::size_t>(1));
    }

    // =========================================================================
    // 6. Unicode paths with spaces + invalid output-dir + CLI end-to-end
    // =========================================================================
    {
        const std::filesystem::path unicodeDir =
            tempRoot / std::filesystem::path(meowsec::text::utf8ToWide("café folder 日本語"));
        std::filesystem::create_directories(unicodeDir);
        const std::filesystem::path unicodeFile =
            unicodeDir / std::filesystem::path(meowsec::text::utf8ToWide("evidence image 01.bin"));
        const Bytes png = makeValidPng();
        Bytes data(32, 0x11);
        appendBytes(data, png);
        writeBytes(unicodeFile, data);

        const std::filesystem::path unicodeOut =
            unicodeDir / std::filesystem::path(meowsec::text::utf8ToWide("carved output 01"));

        // CLI scan-only (pure JSON stdout, exit 0)
        const auto cliScan = runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--compact",
                                         "--history-db", meowsec::text::pathToUtf8(historyDb)});
        CHECK_EQ(cliScan.exitCode, 0);
        const auto parsedScan = meowsec::json::parse(cliScan.stdoutText);
        CHECK(parsedScan.has_value());
        if (parsedScan.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsedScan->at("document_type")), std::string("meowsec-carving"));
            CHECK_EQ(meowsec::json::asString(parsedScan->at("schema_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(parsedScan->at("status")), std::string("ok"));
            CHECK_EQ(meowsec::json::asInteger(parsedScan->at("summary").at("candidates_valid")), 1LL);
            CHECK(parsedScan->at("exports").empty());
        }
        CHECK(!std::filesystem::exists(unicodeOut));

        // CLI export-all with explicit Unicode --output-dir -> exit 0
        const auto cliExp = runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--export-all",
                                        "--output-dir", meowsec::text::pathToUtf8(unicodeOut), "--compact",
                                        "--history-db", meowsec::text::pathToUtf8(historyDb)});
        CHECK_EQ(cliExp.exitCode, 0);
        const auto parsedExp = meowsec::json::parse(cliExp.stdoutText);
        CHECK(parsedExp.has_value());
        if (parsedExp.has_value()) {
            CHECK_EQ(meowsec::json::asInteger(parsedExp->at("summary").at("exports_succeeded")), 1LL);
        }

        // CLI collision -> exit 4 (PartialSuccess), valid JSON on stdout
        const auto cliCollide = runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--export-all",
                                            "--output-dir", meowsec::text::pathToUtf8(unicodeOut), "--compact",
                                            "--history-db", meowsec::text::pathToUtf8(historyDb)});
        CHECK_EQ(cliCollide.exitCode, 4);
        const auto parsedCollide = meowsec::json::parse(cliCollide.stdoutText);
        CHECK(parsedCollide.has_value());
        if (parsedCollide.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsedCollide->at("status")), std::string("partial"));
            CHECK_EQ(meowsec::json::asString(parsedCollide->at("exports")[0].at("status")),
                     std::string("already-exists"));
        }

        // CLI --output-dir pointing to an existing regular file -> exit 5 (OutputError)
        const std::filesystem::path fileAsDir = tempRoot / "not_a_dir.txt";
        writeBytes(fileAsDir, Bytes{'o', 'c', 'c', 'u', 'p', 'i', 'e', 'd'});
        const auto cliBadDir = runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--export-all",
                                           "--output-dir", meowsec::text::pathToUtf8(fileAsDir), "--compact",
                                           "--history-db", meowsec::text::pathToUtf8(historyDb)});
        CHECK_EQ(cliBadDir.exitCode, 5);
        CHECK(readBytes(fileAsDir) == (Bytes{'o', 'c', 'c', 'u', 'p', 'i', 'e', 'd'}));

        // CLI usage errors (exit 2)
        CHECK_EQ(runMeowsec({"carve"}).exitCode, 2);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--export-all"}).exitCode, 2);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--export", "CARVE-0001"}).exitCode, 2);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--output-dir",
                             meowsec::text::pathToUtf8(unicodeOut)})
                     .exitCode,
                 2);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--formats", "bogus"}).exitCode, 2);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--max-candidates", "0"}).exitCode, 2);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeFile), "--min-length", "4"}).exitCode, 2);
        CHECK_EQ(runMeowsec({"strings", meowsec::text::pathToUtf8(unicodeFile), "--export-all"}).exitCode, 2);

        // CLI target errors (exit 3)
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(tempRoot / "does_not_exist.bin")}).exitCode, 3);
        CHECK_EQ(runMeowsec({"carve", meowsec::text::pathToUtf8(unicodeDir)}).exitCode, 3);
    }

    std::filesystem::remove_all(tempRoot, ec);
    return meowtest::summary("test_carver");
}
