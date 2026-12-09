// Regression tests for the built-in PE metadata reader (phase M12.1).
//
// Covers the four-byte PE\0\0 signature check, PE32 and PE32+ parsing,
// invalid signatures, truncated inputs and boundary checks, Unicode paths,
// read-only evidence preservation, and non-PE metadata stability.

#include "meowsec/file_analyzer.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/json.hpp"
#include "meowsec/metadata_extractor.hpp"
#include "meowsec/pe_metadata.hpp"
#include "meowsec/report_generator.hpp"
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace {

using namespace meowsec;

void putU16(std::string& data, std::size_t offset, std::uint16_t value) {
    data[offset] = static_cast<char>(value & 0xFFu);
    data[offset + 1] = static_cast<char>((value >> 8) & 0xFFu);
}

void putU32(std::string& data, std::size_t offset, std::uint32_t value) {
    data[offset] = static_cast<char>(value & 0xFFu);
    data[offset + 1] = static_cast<char>((value >> 8) & 0xFFu);
    data[offset + 2] = static_cast<char>((value >> 16) & 0xFFu);
    data[offset + 3] = static_cast<char>((value >> 24) & 0xFFu);
}

void putU64(std::string& data, std::size_t offset, std::uint64_t value) {
    putU32(data, offset, static_cast<std::uint32_t>(value & 0xFFFFFFFFu));
    putU32(data, offset + 4, static_cast<std::uint32_t>((value >> 32) & 0xFFFFFFFFu));
}

constexpr std::size_t kPeOffset = 0x80;
constexpr std::size_t kOptionalOffset = kPeOffset + 24;
constexpr std::uint32_t kTimestamp = 0x60000000u; // 2021-01-14T08:25:36Z

std::string buildPe32Fixture() {
    std::string data(0x600, '\0');
    data[0] = 'M';
    data[1] = 'Z';
    putU32(data, 0x3C, static_cast<std::uint32_t>(kPeOffset));

    data[kPeOffset] = 'P';
    data[kPeOffset + 1] = 'E';
    data[kPeOffset + 2] = '\0';
    data[kPeOffset + 3] = '\0';

    const std::size_t coff = kPeOffset + 4;
    putU16(data, coff, 0x014C);           // x86
    putU16(data, coff + 2, 2);            // 2 sections
    putU32(data, coff + 4, kTimestamp);
    putU16(data, coff + 16, 224);         // PE32 optional header size
    putU16(data, coff + 18, 0x0102);      // EXECUTABLE_IMAGE | 32BIT_MACHINE

    const std::size_t opt = kOptionalOffset;
    putU16(data, opt, 0x010B);            // PE32
    data[opt + 2] = 14;                   // linker major
    data[opt + 3] = 0;                    // linker minor
    putU32(data, opt + 16, 0x00001000u);  // entry point
    putU32(data, opt + 28, 0x00400000u);  // image base
    putU16(data, opt + 68, 3);            // WINDOWS_CUI
    putU16(data, opt + 70, 0x4140);       // DYNAMIC_BASE | NX_COMPAT | GUARD_CF

    const std::size_t sec0 = opt + 224;
    std::memcpy(data.data() + sec0, ".text", 5);
    putU32(data, sec0 + 8, 0x1000u);
    putU32(data, sec0 + 12, 0x1000u);
    putU32(data, sec0 + 16, 0x200u);
    putU32(data, sec0 + 20, 0x200u);
    putU32(data, sec0 + 36, 0x60000020u);

    const std::size_t sec1 = sec0 + 40;
    std::memcpy(data.data() + sec1, ".data", 5);
    putU32(data, sec1 + 8, 0x800u);
    putU32(data, sec1 + 12, 0x2000u);
    putU32(data, sec1 + 16, 0x200u);
    putU32(data, sec1 + 20, 0x400u);
    putU32(data, sec1 + 36, 0xC0000040u);

    return data;
}

std::string buildPe32PlusFixture() {
    std::string data(0x600, '\0');
    data[0] = 'M';
    data[1] = 'Z';
    putU32(data, 0x3C, static_cast<std::uint32_t>(kPeOffset));

    data[kPeOffset] = 'P';
    data[kPeOffset + 1] = 'E';
    data[kPeOffset + 2] = '\0';
    data[kPeOffset + 3] = '\0';

    const std::size_t coff = kPeOffset + 4;
    putU16(data, coff, 0x8664);           // x64
    putU16(data, coff + 2, 2);            // 2 sections
    putU32(data, coff + 4, kTimestamp);
    putU16(data, coff + 16, 240);         // PE32+ optional header size
    putU16(data, coff + 18, 0x0022);      // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    const std::size_t opt = kOptionalOffset;
    putU16(data, opt, 0x020B);                        // PE32+
    data[opt + 2] = 14;                               // linker major
    data[opt + 3] = 44;                               // linker minor
    putU32(data, opt + 16, 0x00002000u);              // entry point
    putU64(data, opt + 24, 0x0000000140000000ull);    // image base
    putU16(data, opt + 68, 2);                        // WINDOWS_GUI
    putU16(data, opt + 70, 0x4160);                   // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF

    const std::size_t sec0 = opt + 240;
    std::memcpy(data.data() + sec0, ".text", 5);
    putU32(data, sec0 + 8, 0x1200u);
    putU32(data, sec0 + 12, 0x1000u);
    putU32(data, sec0 + 16, 0x200u);
    putU32(data, sec0 + 20, 0x200u);
    putU32(data, sec0 + 36, 0x60000020u);

    const std::size_t sec1 = sec0 + 40;
    std::memcpy(data.data() + sec1, ".rdata", 6);
    putU32(data, sec1 + 8, 0x400u);
    putU32(data, sec1 + 12, 0x3000u);
    putU32(data, sec1 + 16, 0x200u);
    putU32(data, sec1 + 20, 0x400u);
    putU32(data, sec1 + 36, 0x40000040u);

    return data;
}

bool containsNote(const std::vector<std::string>& notes, const std::string& expected) {
    for (const auto& note : notes) {
        if (note == expected) {
            return true;
        }
    }
    return false;
}

void testValidPe32() {
    const std::string pe32 = buildPe32Fixture();
    const auto parsed = parsePeMetadata(pe32);
    CHECK(parsed.has_value());
    if (!parsed.has_value()) {
        return;
    }

    CHECK(parsed->valid);
    CHECK_EQ(parsed->machine, std::string("0x014C"));
    CHECK_EQ(parsed->machineName, std::string("x86"));
    CHECK_EQ(parsed->numberOfSections, static_cast<std::uint64_t>(2));
    CHECK_EQ(parsed->timeDateStampRaw, static_cast<std::uint64_t>(kTimestamp));
    CHECK_EQ(parsed->timeDateStampUtc, std::string("2021-01-14T08:25:36Z"));
    CHECK_EQ(parsed->characteristics, std::string("EXECUTABLE_IMAGE|32BIT_MACHINE"));
    CHECK_EQ(parsed->subsystem, std::string("WINDOWS_CUI"));
    CHECK_EQ(parsed->linkerVersion, std::string("14.0"));
    CHECK_EQ(parsed->imageBase, std::string("0x00400000"));
    CHECK_EQ(parsed->entryPoint, std::string("0x00001000"));
    CHECK_EQ(parsed->dllCharacteristics, std::string("DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), GUARD_CF"));
    CHECK(parsed->notes.empty());

    CHECK_EQ(parsed->sections.size(), static_cast<std::size_t>(2));
    if (parsed->sections.size() == 2) {
        CHECK_EQ(parsed->sections[0].name, std::string(".text"));
        CHECK_EQ(parsed->sections[0].virtualSize, static_cast<std::uint64_t>(0x1000));
        CHECK_EQ(parsed->sections[0].rawSize, static_cast<std::uint64_t>(0x200));
        CHECK_EQ(parsed->sections[0].characteristics, static_cast<std::uint64_t>(0x60000020));

        CHECK_EQ(parsed->sections[1].name, std::string(".data"));
        CHECK_EQ(parsed->sections[1].virtualSize, static_cast<std::uint64_t>(0x800));
        CHECK_EQ(parsed->sections[1].rawSize, static_cast<std::uint64_t>(0x200));
        CHECK_EQ(parsed->sections[1].characteristics, static_cast<std::uint64_t>(0xC0000040));
    }
}

void testValidPe32Plus() {
    const std::string pe64 = buildPe32PlusFixture();
    const auto parsed = parsePeMetadata(pe64);
    CHECK(parsed.has_value());
    if (!parsed.has_value()) {
        return;
    }

    CHECK(parsed->valid);
    CHECK_EQ(parsed->machine, std::string("0x8664"));
    CHECK_EQ(parsed->machineName, std::string("x64"));
    CHECK_EQ(parsed->numberOfSections, static_cast<std::uint64_t>(2));
    CHECK_EQ(parsed->timeDateStampRaw, static_cast<std::uint64_t>(kTimestamp));
    CHECK_EQ(parsed->timeDateStampUtc, std::string("2021-01-14T08:25:36Z"));
    CHECK_EQ(parsed->characteristics, std::string("EXECUTABLE_IMAGE|LARGE_ADDRESS_AWARE"));
    CHECK_EQ(parsed->subsystem, std::string("WINDOWS_GUI"));
    CHECK_EQ(parsed->linkerVersion, std::string("14.44"));
    CHECK_EQ(parsed->imageBase, std::string("0x0000000140000000"));
    CHECK_EQ(parsed->entryPoint, std::string("0x00002000"));
    CHECK_EQ(parsed->dllCharacteristics,
             std::string("HIGH_ENTROPY_VA, DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), GUARD_CF"));
    CHECK(parsed->notes.empty());

    CHECK_EQ(parsed->sections.size(), static_cast<std::size_t>(2));
    if (parsed->sections.size() == 2) {
        CHECK_EQ(parsed->sections[0].name, std::string(".text"));
        CHECK_EQ(parsed->sections[0].virtualSize, static_cast<std::uint64_t>(0x1200));
        CHECK_EQ(parsed->sections[1].name, std::string(".rdata"));
        CHECK_EQ(parsed->sections[1].virtualSize, static_cast<std::uint64_t>(0x400));
    }
}

void testInvalidSignaturesRejected() {
    // Non-MZ magic.
    {
        std::string bad = buildPe32Fixture();
        bad[0] = 'X';
        CHECK(!parsePeMetadata(bad).has_value());
    }

    // All four bytes of PE\0\0 must match explicitly.
    const std::vector<std::string> badSignatures = {
        std::string("PE\0\x01", 4),
        std::string("PE\x01\0", 4),
        std::string("PEXX", 4),
        std::string("NE\0\0", 4),
        std::string("LE\0\0", 4),
        std::string("pe\0\0", 4),
        std::string("\0\0\0\0", 4),
    };
    for (const auto& sig : badSignatures) {
        std::string bad = buildPe32Fixture();
        std::memcpy(bad.data() + kPeOffset, sig.data(), 4);
        CHECK(!parsePeMetadata(bad).has_value());
    }
}

void testTruncatedInputsSafe() {
    CHECK(!parsePeMetadata("").has_value());
    CHECK(!parsePeMetadata("MZ").has_value());
    CHECK(!parsePeMetadata(std::string(0x3F, 'M')).has_value());

    // e_lfanew out of bounds and uint32 wrap boundary.
    {
        std::string bad = buildPe32Fixture();
        putU32(bad, 0x3C, static_cast<std::uint32_t>(bad.size()));
        CHECK(!parsePeMetadata(bad).has_value());

        putU32(bad, 0x3C, 0xFFFFFFFFu);
        CHECK(!parsePeMetadata(bad).has_value());

        putU32(bad, 0x3C, 0xFFFFFFF0u);
        CHECK(!parsePeMetadata(bad).has_value());
    }

    // Truncated inside the 4-byte signature or inside the 20-byte COFF header.
    const std::string validPe32 = buildPe32Fixture();
    for (std::size_t len : {kPeOffset, kPeOffset + 1, kPeOffset + 2, kPeOffset + 3, kPeOffset + 4, kPeOffset + 23}) {
        CHECK(!parsePeMetadata(validPe32.substr(0, len)).has_value());
    }

    // Truncated optional header: returns valid COFF metadata with a truncation note.
    for (std::size_t len : {kOptionalOffset, kOptionalOffset + 10, kOptionalOffset + 69}) {
        const auto parsed = parsePeMetadata(validPe32.substr(0, len));
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK(parsed->valid);
            CHECK_EQ(parsed->machine, std::string("0x014C"));
            CHECK(containsNote(parsed->notes, "optional header truncated"));
        }
    }

    // Truncated section table at boundary lengths that previously read out of bounds.
    const std::size_t secTable32 = kOptionalOffset + 224;
    for (std::size_t len : {secTable32, secTable32 + 24, secTable32 + 28, secTable32 + 36, secTable32 + 39}) {
        const auto parsed = parsePeMetadata(validPe32.substr(0, len));
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(parsed->sections.size(), static_cast<std::size_t>(0));
            CHECK(containsNote(parsed->notes, "section table truncated"));
        }
    }
    // Exactly one full 40-byte section header present when two are declared.
    {
        const auto parsed = parsePeMetadata(validPe32.substr(0, secTable32 + 40));
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(parsed->sections.size(), static_cast<std::size_t>(1));
            CHECK_EQ(parsed->sections[0].name, std::string(".text"));
            CHECK(containsNote(parsed->notes, "section table truncated"));
        }
    }

    // Same section boundary checks for PE32+.
    const std::string validPe64 = buildPe32PlusFixture();
    const std::size_t secTable64 = kOptionalOffset + 240;
    for (std::size_t len : {secTable64 + 24, secTable64 + 36, secTable64 + 39}) {
        const auto parsed = parsePeMetadata(validPe64.substr(0, len));
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(parsed->sections.size(), static_cast<std::size_t>(0));
            CHECK(containsNote(parsed->notes, "section table truncated"));
        }
    }
}

void testRealExecutablePeMetadata() {
#ifdef MEOWSEC_EXE_PATH
    const std::filesystem::path executable(MEOWSEC_EXE_PATH);
    if (!std::filesystem::exists(executable)) {
        return;
    }
    auto provider = createBuiltinMetadataProvider();
    const HashComputationResult before = HashCalculator::compute(executable);
    const MetadataBundle bundle = provider->extract(executable);
    const HashComputationResult after = HashCalculator::compute(executable);

    CHECK_EQ(after.sha256, before.sha256);
    CHECK(bundle.extracted);
    CHECK_EQ(bundle.provider, std::string("builtin"));
    CHECK(bundle.fields.is_object());
    CHECK_EQ(json::asString(bundle.fields.at("PE.Machine")), std::string("0x8664"));
    CHECK_EQ(json::asString(bundle.fields.at("PE.MachineName")), std::string("x64"));
    CHECK(bundle.fields.at("PE.Sections").is_array());
    CHECK(!bundle.fields.at("PE.Sections").empty());
#endif
}

void testAnalyzerUnicodeAndReadOnly() {
    const auto directory = meowtest::temporaryDirectory("pe-metadata");

    const std::filesystem::path pe32Path = meowtest::writeFile(directory / "sample32.exe", buildPe32Fixture());
    const std::filesystem::path pe64UnicodePath =
        meowtest::writeFile(directory / std::filesystem::path(L"r\u00e9sum\u00e9_\u6587\u4ef6.exe"),
                            buildPe32PlusFixture());

    // Invalid signature file must not produce PE.* metadata.
    std::string invalidSig = buildPe32Fixture();
    invalidSig[kPeOffset + 3] = '\x01';
    const std::filesystem::path badSigPath = meowtest::writeFile(directory / "bad_sig.exe", invalidSig);

    FileAnalyzer analyzer;
    AnalysisOptions options;

    const HashComputationResult pe32Before = HashCalculator::compute(pe32Path);
    const FileAnalysis pe32Analysis = analyzer.analyze(pe32Path, options);
    const HashComputationResult pe32After = HashCalculator::compute(pe32Path);
    CHECK_EQ(pe32After.sha256, pe32Before.sha256);
    CHECK(pe32Analysis.status != AnalysisStatus::Failed);
    CHECK_EQ(pe32Analysis.metadata.provider, std::string("builtin"));
    CHECK(pe32Analysis.metadata.extracted);
    CHECK_EQ(json::asString(pe32Analysis.metadata.fields.at("PE.Machine")), std::string("0x014C"));
    CHECK_EQ(json::asString(pe32Analysis.metadata.fields.at("PE.ImageBase")), std::string("0x00400000"));
    CHECK_EQ(json::asString(pe32Analysis.metadata.fields.at("PE.AddressOfEntryPoint")), std::string("0x00001000"));
    CHECK_EQ(pe32Analysis.metadata.fields.at("PE.Sections").size(), static_cast<std::size_t>(2));

    // Report schema version and top-level/result key sets remain unchanged.
    ReportContext context;
    context.command = "analyze";
    context.target = pe32Analysis.file.path;
    context.targetType = "file";
    const json::Value report = ReportGenerator::buildFileReport(pe32Analysis, context);
    CHECK_EQ(json::asString(report.at("schema_version")), std::string("1.1"));
    const json::Value& metaJson = report.at("results").at(0).at("metadata");
    CHECK_EQ(json::asString(metaJson.at("provider")), std::string("builtin"));
    CHECK(json::asBoolean(metaJson.at("extracted")));
    CHECK_EQ(json::asString(metaJson.at("fields").at("PE.MachineName")), std::string("x86"));

    // Unicode path with PE32+.
    const HashComputationResult pe64Before = HashCalculator::compute(pe64UnicodePath);
    const FileAnalysis pe64Analysis = analyzer.analyze(pe64UnicodePath, options);
    const HashComputationResult pe64After = HashCalculator::compute(pe64UnicodePath);
    CHECK_EQ(pe64After.sha256, pe64Before.sha256);
    CHECK(pe64Analysis.status != AnalysisStatus::Failed);
    CHECK_EQ(pe64Analysis.file.name, std::string("r\xc3\xa9sum\xc3\xa9_\xe6\x96\x87\xe4\xbb\xb6.exe"));
    CHECK_EQ(json::asString(pe64Analysis.metadata.fields.at("PE.Machine")), std::string("0x8664"));
    CHECK_EQ(json::asString(pe64Analysis.metadata.fields.at("PE.ImageBase")), std::string("0x0000000140000000"));
    CHECK_EQ(pe64Analysis.metadata.fields.at("PE.Sections").size(), static_cast<std::size_t>(2));

    // Invalid signature must not populate PE.* fields.
    const FileAnalysis badSigAnalysis = analyzer.analyze(badSigPath, options);
    CHECK(badSigAnalysis.metadata.fields.empty());

    std::filesystem::remove_all(directory);
}

void testNonPeMetadataUnchanged() {
    const auto directory = meowtest::temporaryDirectory("pe-metadata-nonpe");
    auto provider = createBuiltinMetadataProvider();

    // PNG header (320x240).
    std::string png(32, '\0');
    std::memcpy(png.data(), "\x89PNG\r\n\x1a\n", 8);
    std::memcpy(png.data() + 12, "IHDR", 4);
    png[18] = static_cast<char>(0x01);
    png[19] = static_cast<char>(0x40); // 320
    png[22] = static_cast<char>(0x00);
    png[23] = static_cast<char>(0xF0); // 240
    const auto pngPath = meowtest::writeFile(directory / "image.png", png);
    const MetadataBundle pngMeta = provider->extract(pngPath);
    CHECK(pngMeta.extracted);
    CHECK_EQ(json::asString(pngMeta.fields.at("Image.Format")), std::string("PNG"));
    CHECK_EQ(json::asInteger(pngMeta.fields.at("Image.Width")), 320LL);
    CHECK_EQ(json::asInteger(pngMeta.fields.at("Image.Height")), 240LL);
    CHECK(json::find(pngMeta.fields, "PE.Machine") == nullptr);

    // PDF header.
    const auto pdfPath = meowtest::writeFile(directory / "doc.pdf", "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");
    const MetadataBundle pdfMeta = provider->extract(pdfPath);
    CHECK(pdfMeta.extracted);
    CHECK_EQ(json::asString(pdfMeta.fields.at("PDF.Version")), std::string("1.7"));
    CHECK(json::find(pdfMeta.fields, "PE.Machine") == nullptr);

    // Plain text.
    const auto txtPath = meowtest::writeFile(directory / "note.txt", "plain text fixture\n");
    const MetadataBundle txtMeta = provider->extract(txtPath);
    CHECK(txtMeta.extracted);
    CHECK(txtMeta.fields.empty());
    CHECK(!txtMeta.notes.empty());

    std::filesystem::remove_all(directory);
}

} // namespace

int main() {
    meowtest::redirectHistoryToTemporaryFile();

    testValidPe32();
    testValidPe32Plus();
    testInvalidSignaturesRejected();
    testTruncatedInputsSafe();
    testRealExecutablePeMetadata();
    testAnalyzerUnicodeAndReadOnly();
    testNonPeMetadataUnchanged();

    return meowtest::summary("pe_metadata");
}
