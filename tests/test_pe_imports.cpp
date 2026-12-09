// Tests of the reader of the PE import table.
//
// The reader is used for the deployment check of the PDF helper: it verifies
// that every runtime library that the helper needs lies next to the
// executable. The reader only ever opens files for reading and loads nothing
// into the own process.
//
// The suite feeds the reader with the malformed files that an adversarial or
// a damaged file could produce. The reader must survive every one of them
// without a read outside of the file and without an unbounded read.
#include "meowsec/pe_imports.hpp"

#include "meowsec/pdf_inspector.hpp"

#include "test_framework.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

using namespace meowsec;

void writeBytes(const std::filesystem::path& path, const std::vector<unsigned char>& bytes) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    stream.close();
}

// A file that is not a PE file at all.
void testNotAPeFile(const std::filesystem::path& directory) {
    const std::filesystem::path path = directory / "not-a-pe.bin";
    writeBytes(path, std::vector<unsigned char>(128, 0x41));

    CHECK(pe::importedDlls(path).empty());
    CHECK(pe::requiredRuntimeLibraries(path).empty());
}

// The offset of the PE header is taken from the file. An offset that lies far
// outside the file must be rejected. The addition in the check must not wrap
// around: an offset of 0xFFFFFFFC would pass a 32 bit addition and would make
// the reader access the file far beyond its end.
void testHeaderOffsetOutsideTheFile(const std::filesystem::path& directory) {
    for (const std::uint32_t offset : {0xFFFFFFF0u, 0xFFFFFFFCu, 0xFFFFFFFFu, 0x7FFFFFFFu}) {
        std::vector<unsigned char> bytes(0x40, 0);
        bytes[0x3C] = static_cast<unsigned char>(offset & 0xFFu);
        bytes[0x3D] = static_cast<unsigned char>((offset >> 8) & 0xFFu);
        bytes[0x3E] = static_cast<unsigned char>((offset >> 16) & 0xFFu);
        bytes[0x3F] = static_cast<unsigned char>((offset >> 24) & 0xFFu);
        const std::filesystem::path path = directory / ("offset-" + std::to_string(offset) + ".bin");
        writeBytes(path, bytes);

        // The reader must not crash and must not report an import.
        CHECK(pe::importedDlls(path).empty());
        CHECK(pe::requiredRuntimeLibraries(path).empty());
    }
}

// A PE header that is cut off after the signature.
void testTruncatedHeader(const std::filesystem::path& directory) {
    std::vector<unsigned char> bytes(0x40, 0);
    bytes[0x3C] = 0x40;
    bytes[0x40] = 'P';
    bytes[0x41] = 'E';
    for (std::size_t i = 0x42; i < bytes.size(); ++i) {
        bytes[i] = static_cast<unsigned char>(i);
    }
    const std::filesystem::path path = directory / "truncated.bin";
    writeBytes(path, bytes);

    CHECK(pe::importedDlls(path).empty());
    CHECK(pe::requiredRuntimeLibraries(path).empty());
}

// A PE header whose import directory points at an address outside of the file
// and whose section table is inconsistent.
void testWildImportDirectory(const std::filesystem::path& directory) {
    std::vector<unsigned char> bytes(0x200, 0);
    bytes[0x3C] = 0x40;
    bytes[0x40] = 'P';
    bytes[0x41] = 'E';
    // NumberOfSections = 3, SizeOfOptionalHeader = 0xF0, magic PE32+
    bytes[0x46] = 3;
    bytes[0x54] = 0xF0;
    bytes[0x58] = 0x0B;
    bytes[0x59] = 0x02;
    // The import directory points at 0xFFFF0000.
    const std::size_t directoryOffset = 0x58 + 112 + 8;
    bytes[directoryOffset] = 0x00;
    bytes[directoryOffset + 1] = 0x00;
    bytes[directoryOffset + 2] = 0xFF;
    bytes[directoryOffset + 3] = 0xFF;
    const std::filesystem::path path = directory / "wild-import.bin";
    writeBytes(path, bytes);

    CHECK(pe::importedDlls(path).empty());
    CHECK(pe::requiredRuntimeLibraries(path).empty());
}

// The reader works on a real PE file: the helper of the installation imports
// the library of QPDF.
void testRealHelper(const std::filesystem::path& directory) {
    const std::filesystem::path helper = pdfHelperPath();
    if (helper.empty() || !std::filesystem::is_regular_file(helper)) {
        return;
    }
    const auto imports = pe::importedDlls(helper);
    CHECK(!imports.empty());
    bool found = false;
    for (const std::string& name : imports) {
        if (name == "qpdf30.dll") {
            found = true;
        }
    }
    CHECK(found);
    // The libraries of the installation lie next to the helper, so nothing is
    // missing.
    CHECK(pe::requiredRuntimeLibraries(helper).empty());

    // A copy of the helper in a directory without the libraries: the missing
    // libraries are named.
    const std::filesystem::path isolated = directory / "isolated";
    std::filesystem::create_directories(isolated);
    const std::filesystem::path copy = isolated / helper.filename();
    std::filesystem::copy_file(helper, copy, std::filesystem::copy_options::overwrite_existing);
    const auto missing = pe::requiredRuntimeLibraries(copy);
    CHECK(!missing.empty());
    bool named = false;
    for (const std::string& name : missing) {
        if (name == "qpdf30.dll") {
            named = true;
        }
    }
    CHECK(named);
}

} // namespace

int main() {
    const std::filesystem::path directory = meowtest::temporaryDirectory("pe-imports");

    testNotAPeFile(directory);
    testHeaderOffsetOutsideTheFile(directory);
    testTruncatedHeader(directory);
    testWildImportDirectory(directory);
    testRealHelper(directory);

    return meowtest::summary("pe_imports");
}
