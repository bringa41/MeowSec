// The PE (Portable Executable) inspection engine (phase M12).
//
// The engine reads one PE file and reports its structure. It never loads,
// never maps executable, never starts and never writes the file.
//
// Two readers work together:
//   - the native reader of this file reads the DOS header, the COFF header,
//     the optional header, the section table and the data directories, and
//     it validates every offset against the size of the file. The structural
//     anomalies come from this reader, so the validation does not depend on a
//     third party library.
//   - pe-parse (MIT, 2.1.1) reads the deep structures: the imports, the
//     exports, the resources, the debug directory and the Rich header.
//
// The native reader is the authority for the header fields, the sections, the
// data directories, the TLS directory and the anomalies; pe-parse is the
// authority for the imports, the exports, the resources, the debug directory
// and the Rich header. When the two disagree, the conflict is reported as an
// anomaly; it is never silently resolved.
#include "meowsec/pe_inspector.hpp"

#include "meowsec/json.hpp"
#include "meowsec/pe_metadata.hpp"
#include "meowsec/text.hpp"

#ifdef MEOWSEC_WITH_PE_PARSE
#include <pe-parse/nt-headers.h>
#include <pe-parse/parse.h>
#include <pe-parse/to_string.h>
#endif

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace meowsec {

namespace {

// The format allows at most 96 sections. A file with more is reported.
constexpr std::size_t kFormatSectionLimit = 96;
// The window that is handed to the built-in reader (parsePeMetadata). The
// headers and the section table are at the beginning of the file.
constexpr std::size_t kFallbackWindow = 64u * 1024u;
// The number of the data directories of the optional header.
constexpr std::size_t kDataDirectoryCount = 16;

// ---------------------------------------------------------------------------
// The bounded reads
// ---------------------------------------------------------------------------

bool inRange(const std::vector<unsigned char>& data, std::size_t offset, std::size_t length) {
    // The subtraction avoids the overflow of "offset + length".
    return offset <= data.size() && length <= data.size() - offset;
}

bool readU16(const std::vector<unsigned char>& data, std::size_t offset, std::uint16_t& out) {
    if (!inRange(data, offset, 2)) {
        return false;
    }
    out = static_cast<std::uint16_t>(data[offset] | (static_cast<std::uint16_t>(data[offset + 1]) << 8));
    return true;
}

bool readU32(const std::vector<unsigned char>& data, std::size_t offset, std::uint32_t& out) {
    if (!inRange(data, offset, 4)) {
        return false;
    }
    out = static_cast<std::uint32_t>(data[offset]) |
          (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
          (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
          (static_cast<std::uint32_t>(data[offset + 3]) << 24);
    return true;
}

bool readU64(const std::vector<unsigned char>& data, std::size_t offset, std::uint64_t& out) {
    std::uint32_t low = 0;
    std::uint32_t high = 0;
    if (!readU32(data, offset, low) || !readU32(data, offset + 4, high)) {
        return false;
    }
    out = static_cast<std::uint64_t>(low) | (static_cast<std::uint64_t>(high) << 32);
    return true;
}

std::string hexString(std::uint64_t value, int digits) {
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "0x%0*llX", digits, static_cast<unsigned long long>(value));
    return std::string(buffer);
}

std::string timestampUtc(std::uint32_t stamp) {
    const std::time_t seconds = static_cast<std::time_t>(stamp);
    std::tm utc{};
    if (gmtime_s(&utc, &seconds) != 0) {
        return std::string();
    }
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02dZ", utc.tm_year + 1900,
                  utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
    return std::string(buffer);
}

// ---------------------------------------------------------------------------
// The names of the flags
// ---------------------------------------------------------------------------

std::vector<std::string> fileCharacteristics(std::uint16_t flags) {
    std::vector<std::string> names;
    if (flags & 0x0001) names.emplace_back("RELOCS_STRIPPED");
    if (flags & 0x0002) names.emplace_back("EXECUTABLE_IMAGE");
    if (flags & 0x0004) names.emplace_back("LINE_NUMS_STRIPPED");
    if (flags & 0x0008) names.emplace_back("LOCAL_SYMS_STRIPPED");
    if (flags & 0x0010) names.emplace_back("AGGRESSIVE_WS_TRIM");
    if (flags & 0x0020) names.emplace_back("LARGE_ADDRESS_AWARE");
    if (flags & 0x0080) names.emplace_back("BYTES_REVERSED_LO");
    if (flags & 0x0100) names.emplace_back("32BIT_MACHINE");
    if (flags & 0x0200) names.emplace_back("DEBUG_STRIPPED");
    if (flags & 0x0400) names.emplace_back("REMOVABLE_RUN_FROM_SWAP");
    if (flags & 0x0800) names.emplace_back("NET_RUN_FROM_SWAP");
    if (flags & 0x1000) names.emplace_back("SYSTEM");
    if (flags & 0x2000) names.emplace_back("DLL");
    if (flags & 0x4000) names.emplace_back("UP_SYSTEM_ONLY");
    if (flags & 0x8000) names.emplace_back("BYTES_REVERSED_HI");
    return names;
}

std::vector<std::string> dllCharacteristics(std::uint16_t flags) {
    std::vector<std::string> names;
    if (flags & 0x0020) names.emplace_back("HIGH_ENTROPY_VA");
    if (flags & 0x0040) names.emplace_back("DYNAMIC_BASE");
    if (flags & 0x0080) names.emplace_back("FORCE_INTEGRITY");
    if (flags & 0x0100) names.emplace_back("NX_COMPAT");
    if (flags & 0x0200) names.emplace_back("NO_ISOLATION");
    if (flags & 0x0400) names.emplace_back("NO_SEH");
    if (flags & 0x0800) names.emplace_back("NO_BIND");
    if (flags & 0x1000) names.emplace_back("APPCONTAINER");
    if (flags & 0x2000) names.emplace_back("WDM_DRIVER");
    if (flags & 0x4000) names.emplace_back("GUARD_CF");
    if (flags & 0x8000) names.emplace_back("TERMINAL_SERVER_AWARE");
    return names;
}

std::vector<std::string> sectionCharacteristics(std::uint32_t flags) {
    std::vector<std::string> names;
    if (flags & 0x00000020u) names.emplace_back("CODE");
    if (flags & 0x00000040u) names.emplace_back("INITIALIZED_DATA");
    if (flags & 0x00000080u) names.emplace_back("UNINITIALIZED_DATA");
    if (flags & 0x02000000u) names.emplace_back("MEM_DISCARDABLE");
    if (flags & 0x04000000u) names.emplace_back("MEM_NOT_CACHED");
    if (flags & 0x08000000u) names.emplace_back("MEM_NOT_PAGED");
    if (flags & 0x10000000u) names.emplace_back("MEM_SHARED");
    if (flags & 0x20000000u) names.emplace_back("MEM_EXECUTE");
    if (flags & 0x40000000u) names.emplace_back("MEM_READ");
    if (flags & 0x80000000u) names.emplace_back("MEM_WRITE");
    return names;
}

std::string subsystemName(std::uint16_t subsystem) {
    switch (subsystem) {
    case 0: return "UNKNOWN";
    case 1: return "NATIVE";
    case 2: return "WINDOWS_GUI";
    case 3: return "WINDOWS_CUI";
    case 5: return "OS2_CUI";
    case 7: return "POSIX_CUI";
    case 9: return "WINDOWS_CE_GUI";
    case 10: return "EFI_APPLICATION";
    case 11: return "EFI_BOOT_SERVICE_DRIVER";
    case 12: return "EFI_RUNTIME_DRIVER";
    case 13: return "EFI_ROM";
    case 14: return "XBOX";
    case 16: return "WINDOWS_BOOT_APPLICATION";
    default: return "OTHER";
    }
}

std::string machineName(std::uint16_t machine) {
    switch (machine) {
    case 0x014c: return "x86";
    case 0x0166: return "MIPS R4000";
    case 0x0169: return "MIPS R10000";
    case 0x0184: return "Alpha";
    case 0x01a2: return "SH3";
    case 0x01a3: return "SH3DSP";
    case 0x01a6: return "SH4";
    case 0x01a8: return "SH5";
    case 0x01c0: return "ARM";
    case 0x01c2: return "ARMNT";
    case 0x01c4: return "ARMv7";
    case 0x01d3: return "AM33";
    case 0x01f0: return "PowerPC";
    case 0x01f1: return "PowerPC FP";
    case 0x0200: return "IA64";
    case 0x0266: return "MIPS16";
    case 0x0ebc: return "EFI byte code";
    case 0x8664: return "x64";
    case 0x9041: return "MIPS32";
    case 0xaa64: return "ARM64";
    default: return "unknown";
    }
}

const char* const kDataDirectoryNames[kDataDirectoryCount] = {
    "EXPORT",       "IMPORT",         "RESOURCE",       "EXCEPTION",
    "SECURITY",     "BASE_RELOC",     "DEBUG",          "ARCHITECTURE",
    "GLOBAL_PTR",   "TLS",            "LOAD_CONFIG",    "BOUND_IMPORT",
    "IAT",          "DELAY_IMPORT",   "COM_DESCRIPTOR", "RESERVED"};

std::string debugTypeName(std::uint32_t type) {
    switch (type) {
    case 0: return "UNKNOWN";
    case 1: return "COFF";
    case 2: return "CODEVIEW";
    case 3: return "FPO";
    case 4: return "MISC";
    case 5: return "EXCEPTION";
    case 6: return "FIXUP";
    case 7: return "OMAP_TO_SRC";
    case 8: return "OMAP_FROM_SRC";
    case 9: return "BORLAND";
    case 10: return "RESERVED10";
    case 11: return "CLSID";
    case 12: return "VC_FEATURE";
    case 13: return "POGO";
    case 14: return "ILTCG";
    case 15: return "MPX";
    case 16: return "REPRO";
    default: return "OTHER";
    }
}

// ---------------------------------------------------------------------------
// The native reader
// ---------------------------------------------------------------------------

struct SectionInfo {
    std::string name;
    std::uint32_t virtualAddress{0};
    std::uint32_t virtualSize{0};
    std::uint32_t rawOffset{0};
    std::uint32_t rawSize{0};
    std::uint32_t characteristics{0};
};

struct DataDirectoryInfo {
    std::uint32_t virtualAddress{0};
    std::uint32_t size{0};
};

struct NativeHeaders {
    bool dosPresent{false};
    std::uint32_t peOffset{0};

    bool coffPresent{false};
    std::uint16_t machine{0};
    std::uint16_t numberOfSections{0};
    std::uint32_t timeDateStamp{0};
    std::uint16_t characteristics{0};
    std::uint16_t sizeOfOptionalHeader{0};

    bool optionalPresent{false};
    std::uint16_t optionalMagic{0};
    bool pe32Plus{false};
    std::uint8_t linkerMajor{0};
    std::uint8_t linkerMinor{0};
    std::uint32_t sizeOfCode{0};
    std::uint32_t sizeOfInitializedData{0};
    std::uint32_t sizeOfUninitializedData{0};
    std::uint32_t addressOfEntryPoint{0};
    std::uint32_t baseOfCode{0};
    std::uint64_t imageBase{0};
    std::uint32_t sectionAlignment{0};
    std::uint32_t fileAlignment{0};
    std::uint32_t sizeOfImage{0};
    std::uint32_t sizeOfHeaders{0};
    std::uint32_t checksum{0};
    std::uint16_t subsystem{0};
    std::uint16_t dllCharacteristics{0};
    std::uint64_t sizeOfStackReserve{0};
    std::uint64_t sizeOfStackCommit{0};
    std::uint64_t sizeOfHeapReserve{0};
    std::uint64_t sizeOfHeapCommit{0};
    std::uint32_t numberOfRvaAndSizes{0};

    std::vector<SectionInfo> sections;
    std::vector<DataDirectoryInfo> dataDirectories;
};

struct Anomaly {
    std::string code;
    std::string message;
    json::Value context{json::Value::object()};
};

struct NativeReadResult {
    bool isPe{false};     // the MZ magic and the PE signature are present
    bool broken{false};   // the MZ magic is present, the PE is damaged
    NativeHeaders headers;
    std::vector<Anomaly> anomalies;
};

bool isPowerOfTwo(std::uint32_t value) {
    return value != 0 && (value & (value - 1)) == 0;
}

// The mapping of a relative virtual address to a position in the file. It
// only uses the sections that are completely inside the file and it never
// returns an offset behind the end of the file.
bool rvaToOffset(const NativeHeaders& headers, std::uint32_t rva, std::size_t fileSize,
                 std::size_t& offset) {
    if (rva < headers.sizeOfHeaders && rva < fileSize) {
        offset = rva;
        return true;
    }
    for (const SectionInfo& section : headers.sections) {
        const std::uint32_t start = section.virtualAddress;
        const std::uint32_t extent = std::max(section.virtualSize, section.rawSize);
        if (rva < start || rva - start >= extent) {
            continue;
        }
        const std::uint64_t delta = rva - start;
        if (delta > section.rawSize) {
            return false;  // the address is in the virtual part of the section
        }
        const std::uint64_t absolute = static_cast<std::uint64_t>(section.rawOffset) + delta;
        if (absolute > fileSize) {
            return false;
        }
        offset = static_cast<std::size_t>(absolute);
        return true;
    }
    return false;
}

NativeReadResult readNativeHeaders(const std::vector<unsigned char>& data) {
    NativeReadResult result;
    auto addAnomaly = [&result](std::string code, std::string message,
                                json::Value context = json::Value::object()) {
        Anomaly anomaly;
        anomaly.code = std::move(code);
        anomaly.message = std::move(message);
        anomaly.context = std::move(context);
        result.anomalies.push_back(std::move(anomaly));
    };

    const std::size_t fileSize = data.size();
    if (fileSize < 0x40 || data[0] != 'M' || data[1] != 'Z') {
        // Not a PE image at all. This is not an anomaly: the file simply is
        // something else.
        return result;
    }
    result.headers.dosPresent = true;

    std::uint32_t peOffset = 0;
    if (!readU32(data, 0x3C, peOffset)) {
        addAnomaly("dos_header_truncated", "the DOS header of the file is truncated");
        result.broken = true;
        return result;
    }
    result.headers.peOffset = peOffset;

    if (!inRange(data, peOffset, 4)) {
        json::Value context = json::Value::object();
        context["pe_offset"] = static_cast<long long>(peOffset);
        context["file_size"] = static_cast<long long>(fileSize);
        addAnomaly("pe_offset_out_of_file",
                   "the offset of the PE header lies outside the file", std::move(context));
        result.broken = true;
        return result;
    }
    if (data[peOffset] != 'P' || data[peOffset + 1] != 'E' || data[peOffset + 2] != 0 ||
        data[peOffset + 3] != 0) {
        json::Value context = json::Value::object();
        context["pe_offset"] = static_cast<long long>(peOffset);
        addAnomaly("pe_signature_invalid",
                   "the PE signature is missing at the offset of the PE header", std::move(context));
        result.broken = true;
        return result;
    }
    result.isPe = true;

    // The COFF header.
    const std::size_t coffOffset = static_cast<std::size_t>(peOffset) + 4;
    if (!inRange(data, coffOffset, 20)) {
        addAnomaly("file_header_out_of_file", "the COFF header lies outside the file");
        result.broken = true;
        return result;
    }
    NativeHeaders& headers = result.headers;
    headers.coffPresent = true;
    readU16(data, coffOffset, headers.machine);
    readU16(data, coffOffset + 2, headers.numberOfSections);
    readU32(data, coffOffset + 4, headers.timeDateStamp);
    readU16(data, coffOffset + 16, headers.sizeOfOptionalHeader);
    readU16(data, coffOffset + 18, headers.characteristics);

    if (headers.numberOfSections == 0) {
        addAnomaly("number_of_sections_zero", "the file has no section");
    } else if (headers.numberOfSections > kFormatSectionLimit) {
        json::Value context = json::Value::object();
        context["number_of_sections"] = static_cast<long long>(headers.numberOfSections);
        context["format_limit"] = static_cast<long long>(kFormatSectionLimit);
        addAnomaly("number_of_sections_above_format_limit",
                   "the file has more sections than the format allows", std::move(context));
    }

    // The optional header.
    const std::size_t optionalOffset = coffOffset + 20;
    if (headers.sizeOfOptionalHeader == 0) {
        addAnomaly("optional_header_missing", "the file has no optional header");
    } else if (!inRange(data, optionalOffset, headers.sizeOfOptionalHeader)) {
        addAnomaly("optional_header_out_of_file", "the optional header lies outside the file");
        result.broken = true;
        return result;
    } else {
        headers.optionalPresent = true;
        readU16(data, optionalOffset, headers.optionalMagic);
        if (headers.optionalMagic == 0x20B) {
            headers.pe32Plus = true;
        } else if (headers.optionalMagic != 0x10B) {
            json::Value context = json::Value::object();
            context["optional_magic"] = hexString(headers.optionalMagic, 4);
            addAnomaly("unknown_optional_header_magic",
                       "the optional header has an unknown magic value", std::move(context));
        }
        headers.linkerMajor = data[optionalOffset + 2];
        headers.linkerMinor = data[optionalOffset + 3];
        readU32(data, optionalOffset + 4, headers.sizeOfCode);
        readU32(data, optionalOffset + 8, headers.sizeOfInitializedData);
        readU32(data, optionalOffset + 12, headers.sizeOfUninitializedData);
        readU32(data, optionalOffset + 16, headers.addressOfEntryPoint);
        readU32(data, optionalOffset + 20, headers.baseOfCode);
        const std::size_t imageBaseOffset = optionalOffset + (headers.pe32Plus ? 24 : 28);
        // The section alignment and the file alignment are at the same
        // offset in both formats: the formats differ in the size of the
        // image base, not in the position of the alignments.
        const std::size_t sectionAlignmentOffset = optionalOffset + 32;
        const std::size_t fileAlignmentOffset = optionalOffset + 36;
        const std::size_t sizeOfImageOffset = optionalOffset + (headers.pe32Plus ? 56 : 56);
        const std::size_t sizeOfHeadersOffset = optionalOffset + (headers.pe32Plus ? 60 : 60);
        const std::size_t checksumOffset = optionalOffset + (headers.pe32Plus ? 64 : 64);
        const std::size_t subsystemOffset = optionalOffset + (headers.pe32Plus ? 68 : 68);
        const std::size_t dllCharacteristicsOffset = optionalOffset + (headers.pe32Plus ? 70 : 70);
        const std::size_t stackReserveOffset = optionalOffset + (headers.pe32Plus ? 72 : 72);
        const std::size_t stackCommitOffset = optionalOffset + (headers.pe32Plus ? 80 : 76);
        const std::size_t heapReserveOffset = optionalOffset + (headers.pe32Plus ? 88 : 80);
        const std::size_t heapCommitOffset = optionalOffset + (headers.pe32Plus ? 96 : 84);
        const std::size_t numberOfRvaOffset = optionalOffset + (headers.pe32Plus ? 108 : 92);
        const std::size_t directoryOffset = optionalOffset + (headers.pe32Plus ? 112 : 96);
        if (headers.pe32Plus) {
            readU64(data, imageBaseOffset, headers.imageBase);
            readU64(data, stackReserveOffset, headers.sizeOfStackReserve);
            readU64(data, stackCommitOffset, headers.sizeOfStackCommit);
            readU64(data, heapReserveOffset, headers.sizeOfHeapReserve);
            readU64(data, heapCommitOffset, headers.sizeOfHeapCommit);
        } else {
            std::uint32_t value = 0;
            readU32(data, imageBaseOffset, value);
            headers.imageBase = value;
            readU32(data, stackReserveOffset, value);
            headers.sizeOfStackReserve = value;
            readU32(data, stackCommitOffset, value);
            headers.sizeOfStackCommit = value;
            readU32(data, heapReserveOffset, value);
            headers.sizeOfHeapReserve = value;
            readU32(data, heapCommitOffset, value);
            headers.sizeOfHeapCommit = value;
        }
        readU32(data, sectionAlignmentOffset, headers.sectionAlignment);
        readU32(data, fileAlignmentOffset, headers.fileAlignment);
        readU32(data, sizeOfImageOffset, headers.sizeOfImage);
        readU32(data, sizeOfHeadersOffset, headers.sizeOfHeaders);
        readU32(data, checksumOffset, headers.checksum);
        readU16(data, subsystemOffset, headers.subsystem);
        readU16(data, dllCharacteristicsOffset, headers.dllCharacteristics);
        readU32(data, numberOfRvaOffset, headers.numberOfRvaAndSizes);

        if (headers.numberOfRvaAndSizes > kDataDirectoryCount) {
            json::Value context = json::Value::object();
            context["number_of_rva_and_sizes"] = static_cast<long long>(headers.numberOfRvaAndSizes);
            context["format_limit"] = static_cast<long long>(kDataDirectoryCount);
            addAnomaly("number_of_rva_and_sizes_above_format_limit",
                       "the optional header announces more data directories than the format allows",
                       std::move(context));
        }

        // The size of the optional header has to match the format.
        const std::size_t expectedSize =
            headers.pe32Plus ? 112u + kDataDirectoryCount * 8u : 96u + kDataDirectoryCount * 8u;
        if (headers.sizeOfOptionalHeader != expectedSize) {
            json::Value context = json::Value::object();
            context["size_of_optional_header"] = static_cast<long long>(headers.sizeOfOptionalHeader);
            context["expected_size"] = static_cast<long long>(expectedSize);
            addAnomaly("optional_header_size_mismatch",
                       "the size of the optional header does not match its format", std::move(context));
        }

        // The data directories.
        const std::size_t directories =
            std::min<std::size_t>(headers.numberOfRvaAndSizes, kDataDirectoryCount);
        for (std::size_t i = 0; i < directories; ++i) {
            DataDirectoryInfo directory;
            if (!readU32(data, directoryOffset + i * 8, directory.virtualAddress) ||
                !readU32(data, directoryOffset + i * 8 + 4, directory.size)) {
                addAnomaly("data_directory_out_of_file",
                           "a data directory lies outside the optional header");
                break;
            }
            headers.dataDirectories.push_back(directory);
        }

        if (!isPowerOfTwo(headers.fileAlignment) && headers.fileAlignment != 0) {
            json::Value context = json::Value::object();
            context["file_alignment"] = static_cast<long long>(headers.fileAlignment);
            addAnomaly("file_alignment_not_power_of_two",
                       "the file alignment is not a power of two", std::move(context));
        }
        if (!isPowerOfTwo(headers.sectionAlignment) && headers.sectionAlignment != 0) {
            json::Value context = json::Value::object();
            context["section_alignment"] = static_cast<long long>(headers.sectionAlignment);
            addAnomaly("section_alignment_not_power_of_two",
                       "the section alignment is not a power of two", std::move(context));
        }
        if (headers.sectionAlignment != 0 && headers.fileAlignment != 0 &&
            headers.sectionAlignment < headers.fileAlignment) {
            json::Value context = json::Value::object();
            context["section_alignment"] = static_cast<long long>(headers.sectionAlignment);
            context["file_alignment"] = static_cast<long long>(headers.fileAlignment);
            addAnomaly("section_alignment_below_file_alignment",
                       "the section alignment is smaller than the file alignment", std::move(context));
        }
        if (headers.imageBase != 0 && (headers.imageBase % 0x10000u) != 0) {
            json::Value context = json::Value::object();
            context["image_base"] = hexString(headers.imageBase, 16);
            addAnomaly("image_base_not_aligned",
                       "the image base is not aligned to 64 KiB", std::move(context));
        }

        // The section table.
        const std::size_t sectionTable = optionalOffset + headers.sizeOfOptionalHeader;
        const std::size_t sectionEntrySize = 40;
        for (std::uint16_t i = 0; i < headers.numberOfSections; ++i) {
            const std::size_t entry = sectionTable + static_cast<std::size_t>(i) * sectionEntrySize;
            if (!inRange(data, entry, sectionEntrySize)) {
                addAnomaly("section_table_out_of_file", "the section table lies outside the file");
                break;
            }
            SectionInfo section;
            const std::size_t nameLength = strnlen(reinterpret_cast<const char*>(data.data() + entry), 8);
            section.name.assign(reinterpret_cast<const char*>(data.data() + entry), nameLength);
            readU32(data, entry + 8, section.virtualSize);
            readU32(data, entry + 12, section.virtualAddress);
            readU32(data, entry + 16, section.rawSize);
            readU32(data, entry + 20, section.rawOffset);
            readU32(data, entry + 36, section.characteristics);
            headers.sections.push_back(std::move(section));
        }
    }

    // The validation of the section table.
    for (std::size_t i = 0; i < headers.sections.size(); ++i) {
        const SectionInfo& section = headers.sections[i];
        if (section.rawSize > 0) {
            const std::uint64_t end = static_cast<std::uint64_t>(section.rawOffset) + section.rawSize;
            if (section.rawOffset > fileSize || end > fileSize) {
                json::Value context = json::Value::object();
                context["section"] = section.name;
                context["raw_offset"] = static_cast<long long>(section.rawOffset);
                context["raw_size"] = static_cast<long long>(section.rawSize);
                context["file_size"] = static_cast<long long>(fileSize);
                addAnomaly("section_raw_range_out_of_file",
                           "the raw data of a section lies outside the file", std::move(context));
            }
        }
        for (std::size_t j = i + 1; j < headers.sections.size(); ++j) {
            const SectionInfo& other = headers.sections[j];
            if (section.rawSize == 0 || other.rawSize == 0) {
                continue;
            }
            const std::uint64_t startA = section.rawOffset;
            const std::uint64_t endA = startA + section.rawSize;
            const std::uint64_t startB = other.rawOffset;
            const std::uint64_t endB = startB + other.rawSize;
            if (startA < endB && startB < endA) {
                json::Value context = json::Value::object();
                context["section"] = section.name;
                context["other_section"] = other.name;
                addAnomaly("section_raw_overlap",
                           "the raw data of two sections overlaps", std::move(context));
            }
            const std::uint64_t virtualStartA = section.virtualAddress;
            const std::uint64_t virtualEndA =
                virtualStartA + std::max<std::uint64_t>(section.virtualSize, section.rawSize);
            const std::uint64_t virtualStartB = other.virtualAddress;
            const std::uint64_t virtualEndB =
                virtualStartB + std::max<std::uint64_t>(other.virtualSize, other.rawSize);
            if (virtualStartA < virtualEndB && virtualStartB < virtualEndA) {
                json::Value context = json::Value::object();
                context["section"] = section.name;
                context["other_section"] = other.name;
                addAnomaly("section_virtual_overlap",
                           "the virtual address range of two sections overlaps", std::move(context));
            }
        }
    }

    // The entry point.
    if (headers.optionalPresent) {
        if (headers.addressOfEntryPoint == 0) {
            addAnomaly("entry_point_zero", "the file has no entry point");
        } else {
            bool found = false;
            std::string sectionName;
            bool executable = false;
            for (const SectionInfo& section : headers.sections) {
                const std::uint32_t extent = std::max(section.virtualSize, section.rawSize);
                if (headers.addressOfEntryPoint < section.virtualAddress ||
                    headers.addressOfEntryPoint - section.virtualAddress >= extent) {
                    continue;
                }
                found = true;
                sectionName = section.name;
                executable = (section.characteristics & 0x20000000u) != 0;
                break;
            }
            if (!found) {
                json::Value context = json::Value::object();
                context["address_of_entry_point"] = static_cast<long long>(headers.addressOfEntryPoint);
                addAnomaly("entry_point_outside_sections",
                           "the entry point lies outside of every section", std::move(context));
            } else if (!executable) {
                json::Value context = json::Value::object();
                context["section"] = sectionName;
                context["address_of_entry_point"] = static_cast<long long>(headers.addressOfEntryPoint);
                addAnomaly("entry_point_not_executable",
                           "the entry point lies in a section that is not executable",
                           std::move(context));
            }
        }
    }

    // The data directories that point outside the file.
    for (std::size_t i = 0; i < headers.dataDirectories.size(); ++i) {
        const DataDirectoryInfo& directory = headers.dataDirectories[i];
        if (directory.size == 0) {
            continue;
        }
        std::size_t offset = 0;
        if (!rvaToOffset(headers, directory.virtualAddress, fileSize, offset)) {
            json::Value context = json::Value::object();
            context["index"] = static_cast<long long>(i);
            context["name"] = kDataDirectoryNames[i];
            context["virtual_address"] = static_cast<long long>(directory.virtualAddress);
            context["size"] = static_cast<long long>(directory.size);
            addAnomaly("data_directory_unmapped",
                       "a data directory does not point into a section of the file", std::move(context));
        }
    }

    return result;
}

// ---------------------------------------------------------------------------
// The JSON projection of the native headers
// ---------------------------------------------------------------------------

json::Value flagsToJson(const std::vector<std::string>& flags) {
    json::Value array = json::Value::array();
    for (const std::string& flag : flags) {
        array.push_back(flag);
    }
    return array;
}

std::string resourceTypeName(std::uint32_t type) {
    switch (type) {
    case 1: return "RT_CURSOR";
    case 2: return "RT_BITMAP";
    case 3: return "RT_ICON";
    case 4: return "RT_MENU";
    case 5: return "RT_DIALOG";
    case 6: return "RT_STRING";
    case 7: return "RT_FONTDIR";
    case 8: return "RT_FONT";
    case 9: return "RT_ACCELERATOR";
    case 10: return "RT_RCDATA";
    case 11: return "RT_MESSAGETABLE";
    case 12: return "RT_GROUP_CURSOR";
    case 14: return "RT_GROUP_ICON";
    case 16: return "RT_VERSION";
    case 17: return "RT_DLGINCLUDE";
    case 19: return "RT_PLUGPLAY";
    case 20: return "RT_VXD";
    case 21: return "RT_ANICURSOR";
    case 22: return "RT_ANIICON";
    case 23: return "RT_HTML";
    case 24: return "RT_MANIFEST";
    default: return "";
    }
}

json::Value sectionToJson(const SectionInfo& section, bool rawRangeWithinFile) {
    json::Value object = json::Value::object();
    object["name"] = section.name;
    object["virtual_address"] = static_cast<long long>(section.virtualAddress);
    object["virtual_size"] = static_cast<long long>(section.virtualSize);
    object["raw_offset"] = static_cast<long long>(section.rawOffset);
    object["raw_size"] = static_cast<long long>(section.rawSize);
    object["characteristics"] = static_cast<long long>(section.characteristics);
    object["flags"] = flagsToJson(sectionCharacteristics(section.characteristics));
    object["raw_range_within_file"] = rawRangeWithinFile;
    return object;
}

#ifdef MEOWSEC_WITH_PE_PARSE
// ---------------------------------------------------------------------------
// The reader of the deep structures (pe-parse)
//
// The parser collects the imports, the exports and the resources while it
// reads the file. The iteration over them is bounded by the limits of the
// inspection: the list that is cut is reported as cut, and the true count is
// always reported, also when the list was cut.
// ---------------------------------------------------------------------------

struct ImportCollector {
    std::uint64_t imageBase{0};
    std::size_t limit{0};
    std::size_t total{0};        // the true count of the imported functions
    std::size_t stored{0};
    bool truncated{false};
    std::vector<std::string> order;
    std::map<std::string, std::size_t> index;
    json::Value dlls{json::Value::array()};
};

int collectImport(void* context, const peparse::VA& address, const std::string& module,
                  const std::string& symbol) {
    auto& collector = *static_cast<ImportCollector*>(context);
    ++collector.total;
    if (collector.stored >= collector.limit) {
        collector.truncated = true;
        return 0;  // the count continues, the list is not extended
    }
    auto found = collector.index.find(module);
    if (found == collector.index.end()) {
        found = collector.index.emplace(module, collector.order.size()).first;
        collector.order.push_back(module);
        json::Value entry = json::Value::object();
        entry["name"] = module;
        entry["functions"] = json::Value::array();
        collector.dlls.push_back(std::move(entry));
    }
    json::Value function = json::Value::object();
    const std::string prefix = "ORDINAL_" + module + "_";
    const bool byOrdinal = symbol.rfind(prefix, 0) == 0;
    function["name"] = byOrdinal ? json::Value() : json::Value(symbol);
    function["by_ordinal"] = byOrdinal;
    if (byOrdinal) {
        function["ordinal"] = std::strtoul(symbol.c_str() + prefix.size(), nullptr, 10);
    } else {
        function["ordinal"] = json::Value();
    }
    if (address >= collector.imageBase) {
        function["iat_rva"] = static_cast<long long>(address - collector.imageBase);
    } else {
        function["iat_rva"] = json::Value();
    }
    json::Value& functions = collector.dlls[found->second]["functions"];
    functions.push_back(std::move(function));
    ++collector.stored;
    return 0;
}

struct ExportCollector {
    std::uint64_t imageBase{0};
    std::size_t limit{0};
    std::size_t total{0};
    std::size_t stored{0};
    bool truncated{false};
    std::string moduleName;
    json::Value entries{json::Value::array()};
};

int collectExport(void* context, const peparse::VA& address, std::uint16_t ordinal,
                  const std::string& module, const std::string& symbol,
                  const std::string& forward) {
    auto& collector = *static_cast<ExportCollector*>(context);
    ++collector.total;
    if (collector.moduleName.empty()) {
        collector.moduleName = module;
    }
    if (collector.stored >= collector.limit) {
        collector.truncated = true;
        return 0;
    }
    json::Value entry = json::Value::object();
    entry["name"] = symbol;
    entry["ordinal"] = static_cast<long long>(ordinal);
    if (address == 0) {
        entry["rva"] = json::Value();
        entry["va"] = json::Value();
    } else {
        if (address >= collector.imageBase) {
            entry["rva"] = static_cast<long long>(address - collector.imageBase);
        } else {
            entry["rva"] = json::Value();
        }
        entry["va"] = static_cast<long long>(address);
    }
    entry["forwarded_to"] = forward.empty() ? json::Value() : json::Value(forward);
    collector.entries.push_back(std::move(entry));
    ++collector.stored;
    return 0;
}

struct ResourceCollector {
    std::size_t limit{0};
    std::size_t total{0};
    std::size_t stored{0};
    bool truncated{false};
    json::Value entries{json::Value::array()};
};

int collectResource(void* context, const peparse::resource& resource) {
    auto& collector = *static_cast<ResourceCollector*>(context);
    ++collector.total;
    if (collector.stored >= collector.limit) {
        collector.truncated = true;
        return 0;
    }
    json::Value entry = json::Value::object();
    entry["type"] = static_cast<long long>(resource.type);
    const std::string typeName = resourceTypeName(resource.type);
    entry["type_name"] = typeName.empty() ? json::Value() : json::Value(typeName);
    entry["name"] = resource.name_str.empty() ? json::Value() : json::Value(resource.name_str);
    entry["language"] = static_cast<long long>(resource.lang);
    entry["codepage"] = static_cast<long long>(resource.codepage);
    entry["rva"] = static_cast<long long>(resource.RVA);
    entry["size"] = static_cast<long long>(resource.size);
    collector.entries.push_back(std::move(entry));
    ++collector.stored;
    return 0;
}

// The comparison of the headers of the native reader with the headers of the
// parser library. A difference is reported as an anomaly.
void compareWithParser(const NativeHeaders& headers, const peparse::pe_header& parserHeader,
                       std::vector<Anomaly>& anomalies) {
    auto addConflict = [&anomalies](std::string field, std::string nativeValue,
                                    std::string parserValue) {
        Anomaly anomaly;
        anomaly.code = "parser_conflict";
        anomaly.message = "the native reader and the parser library report different values";
        anomaly.context["field"] = std::move(field);
        anomaly.context["native_reader"] = std::move(nativeValue);
        anomaly.context["parser_library"] = std::move(parserValue);
        anomalies.push_back(std::move(anomaly));
    };
    if (headers.machine != parserHeader.nt.FileHeader.Machine) {
        addConflict("machine", hexString(headers.machine, 4),
                    hexString(parserHeader.nt.FileHeader.Machine, 4));
    }
    if (headers.numberOfSections != parserHeader.nt.FileHeader.NumberOfSections) {
        addConflict("number_of_sections", std::to_string(headers.numberOfSections),
                    std::to_string(parserHeader.nt.FileHeader.NumberOfSections));
    }
    if (headers.timeDateStamp != parserHeader.nt.FileHeader.TimeDateStamp) {
        addConflict("time_date_stamp", std::to_string(headers.timeDateStamp),
                    std::to_string(parserHeader.nt.FileHeader.TimeDateStamp));
    }
    if (headers.characteristics != parserHeader.nt.FileHeader.Characteristics) {
        addConflict("characteristics", std::to_string(headers.characteristics),
                    std::to_string(parserHeader.nt.FileHeader.Characteristics));
    }
    // The optional header of a PE32+ file is only filled in the 64 bit
    // structure of the parser.
    const bool pe32Plus = parserHeader.nt.OptionalMagic == peparse::NT_OPTIONAL_64_MAGIC;
    const std::uint32_t parserEntryPoint = pe32Plus ? parserHeader.nt.OptionalHeader64.AddressOfEntryPoint
                                                     : parserHeader.nt.OptionalHeader.AddressOfEntryPoint;
    const std::uint64_t parserImageBase = pe32Plus ? parserHeader.nt.OptionalHeader64.ImageBase
                                                    : parserHeader.nt.OptionalHeader.ImageBase;
    if (headers.addressOfEntryPoint != parserEntryPoint) {
        addConflict("entry_point", std::to_string(headers.addressOfEntryPoint),
                    std::to_string(parserEntryPoint));
    }
    if (headers.imageBase != parserImageBase) {
        addConflict("image_base", hexString(headers.imageBase, 16),
                    hexString(parserImageBase, 16));
    }
}

void readDeepStructures(peparse::parsed_pe* parsed, const NativeHeaders& headers,
                        const PeInspectionLimits& limits, json::Value& imports,
                        json::Value& exports, json::Value& resources, json::Value& rich,
                        std::vector<Anomaly>& anomalies, std::vector<std::string>& notes,
                        FormatExtractionStatus& status) {
    compareWithParser(headers, parsed->peHeader, anomalies);

    const std::uint64_t imageBase =
        parsed->peHeader.nt.OptionalMagic == peparse::NT_OPTIONAL_64_MAGIC
            ? parsed->peHeader.nt.OptionalHeader64.ImageBase
            : parsed->peHeader.nt.OptionalHeader.ImageBase;

    // The imports.
    ImportCollector importCollector;
    importCollector.imageBase = imageBase;
    importCollector.limit = limits.maxImports;
    peparse::IterImpVAString(parsed, collectImport, &importCollector);
    imports["dll_count"] = static_cast<long long>(importCollector.order.size());
    imports["function_count"] = static_cast<long long>(importCollector.stored);
    imports["total_function_count"] = static_cast<long long>(importCollector.total);
    imports["truncated"] = importCollector.truncated;
    imports["dlls"] = std::move(importCollector.dlls);
    if (importCollector.truncated) {
        notes.push_back("the list of the imported functions was cut at the limit of " +
                        std::to_string(limits.maxImports) +
                        " entries; the true count (" + std::to_string(importCollector.total) +
                        ") is reported");
        status = FormatExtractionStatus::Partial;
    }

    // The exports.
    ExportCollector exportCollector;
    exportCollector.imageBase = imageBase;
    exportCollector.limit = limits.maxExports;
    peparse::IterExpFull(parsed, collectExport, &exportCollector);
    exports["count"] = static_cast<long long>(exportCollector.stored);
    exports["total_count"] = static_cast<long long>(exportCollector.total);
    exports["truncated"] = exportCollector.truncated;
    exports["module_name"] = exportCollector.moduleName.empty()
                                  ? json::Value()
                                  : json::Value(exportCollector.moduleName);
    exports["entries"] = std::move(exportCollector.entries);
    if (exportCollector.truncated) {
        notes.push_back("the list of the exported functions was cut at the limit of " +
                        std::to_string(limits.maxExports) +
                        " entries; the true count (" + std::to_string(exportCollector.total) +
                        ") is reported");
        status = FormatExtractionStatus::Partial;
    }

    // The resources.
    ResourceCollector resourceCollector;
    resourceCollector.limit = limits.maxResources;
    peparse::IterRsrc(parsed, collectResource, &resourceCollector);
    resources["count"] = static_cast<long long>(resourceCollector.stored);
    resources["total_count"] = static_cast<long long>(resourceCollector.total);
    resources["truncated"] = resourceCollector.truncated;
    resources["entries"] = std::move(resourceCollector.entries);
    if (resourceCollector.truncated) {
        notes.push_back("the list of the resources was cut at the limit of " +
                        std::to_string(limits.maxResources) +
                        " entries; the true count (" + std::to_string(resourceCollector.total) +
                        ") is reported");
        status = FormatExtractionStatus::Partial;
    }

    // The Rich header.
    rich["present"] = parsed->peHeader.rich.isPresent;
    rich["valid"] = parsed->peHeader.rich.isValid;
    rich["checksum"] = static_cast<long long>(parsed->peHeader.rich.Checksum);
    rich["decryption_key"] = static_cast<long long>(parsed->peHeader.rich.DecryptionKey);
    json::Value richEntries = json::Value::array();
    for (const peparse::rich_entry& entry : parsed->peHeader.rich.Entries) {
        json::Value item = json::Value::object();
        item["product_id"] = static_cast<long long>(entry.ProductId);
        item["build_number"] = static_cast<long long>(entry.BuildNumber);
        item["count"] = static_cast<long long>(entry.Count);
        const std::string& objectType = peparse::GetRichObjectType(entry.ProductId);
        const std::string& productName = peparse::GetRichProductName(entry.BuildNumber);
        item["object_type"] = objectType.empty() ? json::Value() : json::Value(objectType);
        item["product_name"] = productName.empty() ? json::Value() : json::Value(productName);
        richEntries.push_back(std::move(item));
    }
    rich["entries"] = std::move(richEntries);
}
#endif // MEOWSEC_WITH_PE_PARSE

} // namespace

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

std::string PeInspector::parserName() { return "pe-parse"; }

bool peEngineAvailable() {
#ifdef MEOWSEC_WITH_PE_PARSE
    return true;
#else
    return false;
#endif
}

std::string peEngineVersion() { return PeInspector::parserVersion(); }

std::string PeInspector::parserVersion() {
#ifdef MEOWSEC_WITH_PE_PARSE
    return MEOWSEC_PE_PARSE_VERSION;
#else
    return std::string();
#endif
}

std::string PeInspector::name() const { return "pe"; }

bool PeInspector::available() const {
#ifdef MEOWSEC_WITH_PE_PARSE
    return true;
#else
    return false;
#endif
}

std::string PeInspector::statusText() const {
#ifdef MEOWSEC_WITH_PE_PARSE
    return "pe-parse " MEOWSEC_PE_PARSE_VERSION;
#else
    return "pe-parse was not compiled into this build";
#endif
}

namespace {

// The reader of the built-in metadata provider. It is the fallback of the
// PE engine: it is used when the parser library is not available or when it
// rejects the file.
json::Value fallbackToJson(const std::optional<PeMetadata>& metadata) {
    json::Value object = json::Value::object();
    if (!metadata.has_value() || !metadata->valid) {
        object["available"] = false;
        return object;
    }
    object["available"] = true;
    object["source"] = "built-in reader (parsePeMetadata)";
    object["machine"] = metadata->machine;
    object["machine_name"] = metadata->machineName;
    object["number_of_sections"] = static_cast<long long>(metadata->numberOfSections);
    object["time_date_stamp"] = static_cast<long long>(metadata->timeDateStampRaw);
    object["time_date_stamp_utc"] = metadata->timeDateStampUtc;
    object["characteristics"] = metadata->characteristics;
    object["subsystem"] = metadata->subsystem;
    object["linker_version"] = metadata->linkerVersion;
    object["image_base"] = metadata->imageBase;
    object["entry_point"] = metadata->entryPoint;
    object["dll_characteristics"] = metadata->dllCharacteristics;
    json::Value sections = json::Value::array();
    for (const PeSection& section : metadata->sections) {
        json::Value entry = json::Value::object();
        entry["name"] = section.name;
        entry["virtual_size"] = static_cast<long long>(section.virtualSize);
        entry["raw_size"] = static_cast<long long>(section.rawSize);
        entry["characteristics"] = static_cast<long long>(section.characteristics);
        sections.push_back(std::move(entry));
    }
    object["sections"] = std::move(sections);
    json::Value notes = json::Value::array();
    for (const std::string& note : metadata->notes) {
        notes.push_back(note);
    }
    object["notes"] = std::move(notes);
    return object;
}

// The conflict between the native reader and the built-in reader. The values
// of the two readers are compared field by field; a difference is reported,
// it is never resolved silently.
void compareWithFallback(const NativeHeaders& headers, const std::optional<PeMetadata>& metadata,
                         std::vector<Anomaly>& anomalies) {
    if (!metadata.has_value() || !metadata->valid) {
        return;
    }
    auto addConflict = [&anomalies](std::string field, std::string nativeValue,
                                    std::string fallbackValue) {
        Anomaly anomaly;
        anomaly.code = "reader_conflict";
        anomaly.message = "the native reader and the built-in reader report different values";
        anomaly.context["field"] = std::move(field);
        anomaly.context["native_reader"] = std::move(nativeValue);
        anomaly.context["built_in_reader"] = std::move(fallbackValue);
        anomalies.push_back(std::move(anomaly));
    };
    if (headers.machine != 0) {
        const std::uint32_t machine = headers.machine;
        if (metadata->machine != hexString(machine, 4)) {
            addConflict("machine", hexString(machine, 4), metadata->machine);
        }
    }
    if (headers.numberOfSections != 0 && metadata->numberOfSections != headers.numberOfSections) {
        addConflict("number_of_sections", std::to_string(headers.numberOfSections),
                    std::to_string(metadata->numberOfSections));
    }
    if (headers.coffPresent && metadata->timeDateStampRaw != headers.timeDateStamp) {
        addConflict("time_date_stamp", std::to_string(headers.timeDateStamp),
                    std::to_string(metadata->timeDateStampRaw));
    }
    if (headers.optionalPresent) {
        const std::string subsystem = subsystemName(headers.subsystem);
        if (!metadata->subsystem.empty() && metadata->subsystem != subsystem) {
            addConflict("subsystem", subsystem, metadata->subsystem);
        }
        const std::string linker =
            std::to_string(static_cast<unsigned>(headers.linkerMajor)) + "." +
            std::to_string(static_cast<unsigned>(headers.linkerMinor));
        if (!metadata->linkerVersion.empty() && metadata->linkerVersion != linker) {
            addConflict("linker_version", linker, metadata->linkerVersion);
        }
        const std::string imageBase = hexString(headers.imageBase, headers.pe32Plus ? 16 : 8);
        if (!metadata->imageBase.empty() && metadata->imageBase != imageBase) {
            addConflict("image_base", imageBase, metadata->imageBase);
        }
        const std::string entryPoint = hexString(headers.addressOfEntryPoint, 8);
        if (!metadata->entryPoint.empty() && metadata->entryPoint != entryPoint) {
            addConflict("entry_point", entryPoint, metadata->entryPoint);
        }
    }
}

} // namespace

FormatExtractionResult PeInspector::inspect(const std::filesystem::path& file) {
    PeInspectionLimits limits;
    return inspect(file, limits);
}

FormatExtractionResult PeInspector::inspect(const std::filesystem::path& file,
                                             const PeInspectionLimits& limits) {
    FormatExtractionResult result;
    result.status = FormatExtractionStatus::Ok;
    result.engine = PeInspector::parserName();
    result.engineVersion = PeInspector::parserVersion();

    std::error_code ec;
    if (!std::filesystem::exists(file, ec) || ec) {
        result.status = FormatExtractionStatus::Failed;
        result.errors.push_back({"", "the file does not exist"});
        return result;
    }
    if (!std::filesystem::is_regular_file(file, ec) || ec) {
        result.status = FormatExtractionStatus::Failed;
        result.errors.push_back({"", "the path is not a regular file"});
        return result;
    }

    const std::uintmax_t fileSize = std::filesystem::file_size(file, ec);
    if (ec) {
        result.status = FormatExtractionStatus::Failed;
        result.errors.push_back({"", "the size of the file could not be determined"});
        return result;
    }

    if (limits.maxInputBytes > 0 && fileSize > limits.maxInputBytes) {
        result.status = FormatExtractionStatus::SizeLimitExceeded;
        result.notes.push_back("the file is larger than the limit of the PE engine (" +
                               std::to_string(limits.maxInputBytes) +
                               " bytes); it was not analysed");
        return result;
    }

    std::vector<unsigned char> data;
    data.resize(static_cast<std::size_t>(fileSize));
    {
        std::ifstream stream(file, std::ios::binary);
        if (!stream) {
            result.status = FormatExtractionStatus::Failed;
            result.errors.push_back({"", "the file could not be opened for reading"});
            return result;
        }
        if (!data.empty()) {
            stream.read(reinterpret_cast<char*>(data.data()),
                        static_cast<std::streamsize>(data.size()));
            if (stream.gcount() != static_cast<std::streamsize>(data.size())) {
                result.status = FormatExtractionStatus::Failed;
                result.errors.push_back({"", "the file could not be read completely"});
                return result;
            }
        }
    }

    // The native reader: the headers, the sections, the data directories and
    // the anomalies.
    NativeReadResult native = readNativeHeaders(data);
    std::vector<Anomaly>& anomalies = native.anomalies;

    // The built-in reader: the fallback of the engine.
    const std::size_t window = std::min<std::size_t>(data.size(), kFallbackWindow);
    const std::string fallbackWindow(reinterpret_cast<const char*>(data.data()), window);
    const std::optional<PeMetadata> fallback = parsePeMetadata(fallbackWindow);

    if (!native.isPe) {
        // Not a PE image. That is not an error: the file is simply something
        // else. A file with the MZ magic but a broken PE is damaged.
        if (!native.broken) {
            result.status = FormatExtractionStatus::Unsupported;
            result.notes.emplace_back("the file is not a PE image");
            if (fallback.has_value() && fallback->valid) {
                result.details["fallback"] = fallbackToJson(fallback);
            }
            return result;
        }
    }

    const NativeHeaders& headers = native.headers;
    compareWithFallback(headers, fallback, anomalies);

    json::Value payload = json::Value::object();

    // The DOS header.
    json::Value dos = json::Value::object();
    dos["e_magic"] = "MZ";
    dos["e_lfanew"] = static_cast<long long>(headers.peOffset);
    payload["dos_header"] = std::move(dos);

    // The COFF header.
    json::Value coff = json::Value::object();
    coff["machine"] = hexString(headers.machine, 4);
    coff["machine_name"] = machineName(headers.machine);
    coff["number_of_sections"] = static_cast<long long>(headers.numberOfSections);
    coff["time_date_stamp"] = static_cast<long long>(headers.timeDateStamp);
    coff["time_date_stamp_utc"] = timestampUtc(headers.timeDateStamp);
    coff["characteristics"] = static_cast<long long>(headers.characteristics);
    coff["characteristics_flags"] = flagsToJson(fileCharacteristics(headers.characteristics));
    coff["size_of_optional_header"] = static_cast<long long>(headers.sizeOfOptionalHeader);
    payload["coff_header"] = std::move(coff);

    // The optional header.
    json::Value optional = json::Value::object();
    optional["magic"] = hexString(headers.optionalMagic, 4);
    optional["format"] = headers.pe32Plus ? "PE32+" : "PE32";
    optional["linker_version"] =
        std::to_string(static_cast<unsigned>(headers.linkerMajor)) + "." +
        std::to_string(static_cast<unsigned>(headers.linkerMinor));
    optional["size_of_code"] = static_cast<long long>(headers.sizeOfCode);
    optional["size_of_initialized_data"] = static_cast<long long>(headers.sizeOfInitializedData);
    optional["size_of_uninitialized_data"] = static_cast<long long>(headers.sizeOfUninitializedData);
    optional["address_of_entry_point"] = static_cast<long long>(headers.addressOfEntryPoint);
    optional["base_of_code"] = static_cast<long long>(headers.baseOfCode);
    optional["image_base"] = static_cast<long long>(headers.imageBase);
    optional["image_base_hex"] = hexString(headers.imageBase, headers.pe32Plus ? 16 : 8);
    optional["section_alignment"] = static_cast<long long>(headers.sectionAlignment);
    optional["file_alignment"] = static_cast<long long>(headers.fileAlignment);
    optional["size_of_image"] = static_cast<long long>(headers.sizeOfImage);
    optional["size_of_headers"] = static_cast<long long>(headers.sizeOfHeaders);
    optional["checksum"] = static_cast<long long>(headers.checksum);
    optional["subsystem"] = static_cast<long long>(headers.subsystem);
    optional["subsystem_name"] = subsystemName(headers.subsystem);
    optional["dll_characteristics"] = static_cast<long long>(headers.dllCharacteristics);
    optional["dll_characteristics_flags"] = flagsToJson(dllCharacteristics(headers.dllCharacteristics));
    optional["size_of_stack_reserve"] = static_cast<long long>(headers.sizeOfStackReserve);
    optional["size_of_stack_commit"] = static_cast<long long>(headers.sizeOfStackCommit);
    optional["size_of_heap_reserve"] = static_cast<long long>(headers.sizeOfHeapReserve);
    optional["size_of_heap_commit"] = static_cast<long long>(headers.sizeOfHeapCommit);
    optional["number_of_rva_and_sizes"] = static_cast<long long>(headers.numberOfRvaAndSizes);
    payload["optional_header"] = std::move(optional);

    // The entry point.
    json::Value entryPoint = json::Value::object();
    entryPoint["rva"] = static_cast<long long>(headers.addressOfEntryPoint);
    entryPoint["va"] = static_cast<long long>(headers.imageBase + headers.addressOfEntryPoint);
    std::string entrySection;
    bool entryExecutable = false;
    bool entryFound = false;
    for (const SectionInfo& section : headers.sections) {
        const std::uint32_t extent = std::max(section.virtualSize, section.rawSize);
        if (headers.addressOfEntryPoint < section.virtualAddress ||
            headers.addressOfEntryPoint - section.virtualAddress >= extent) {
            continue;
        }
        entryFound = true;
        entrySection = section.name;
        entryExecutable = (section.characteristics & 0x20000000u) != 0;
        break;
    }
    if (entryFound) {
        entryPoint["section"] = entrySection;
        entryPoint["in_executable_section"] = entryExecutable;
    } else {
        entryPoint["section"] = json::Value();
        entryPoint["in_executable_section"] = json::Value();
    }
    payload["entry_point"] = std::move(entryPoint);

    // The sections. The format allows at most 96 of them; a file with more
    // is reported with the excess cut and the true count.
    json::Value sections = json::Value::object();
    const std::size_t reportedSections = std::min(headers.sections.size(), kFormatSectionLimit);
    sections["count"] = static_cast<long long>(reportedSections);
    // The count that the header announces; the list is shorter when the
    // table leaves the file or when the file has more sections than the
    // format allows.
    sections["total_count"] = static_cast<long long>(headers.numberOfSections);
    sections["truncated"] = reportedSections < headers.numberOfSections;
    json::Value sectionEntries = json::Value::array();
    for (std::size_t i = 0; i < reportedSections; ++i) {
        const SectionInfo& section = headers.sections[i];
        const std::uint64_t end = static_cast<std::uint64_t>(section.rawOffset) + section.rawSize;
        const bool withinFile =
            section.rawSize == 0 || (section.rawOffset <= data.size() && end <= data.size());
        sectionEntries.push_back(sectionToJson(section, withinFile));
    }
    sections["entries"] = std::move(sectionEntries);
    const bool sectionsCut = reportedSections < headers.numberOfSections;
    payload["sections"] = std::move(sections);
    if (sectionsCut) {
        result.notes.push_back("the list of the sections is shorter than the header announces (" +
                               std::to_string(headers.numberOfSections) +
                               "); the true count is reported");
        result.status = FormatExtractionStatus::Partial;
    }

    // The data directories.
    json::Value directories = json::Value::array();
    for (std::size_t i = 0; i < headers.dataDirectories.size(); ++i) {
        const DataDirectoryInfo& directory = headers.dataDirectories[i];
        json::Value entry = json::Value::object();
        entry["index"] = static_cast<long long>(i);
        entry["name"] = kDataDirectoryNames[i];
        entry["virtual_address"] = static_cast<long long>(directory.virtualAddress);
        entry["size"] = static_cast<long long>(directory.size);
        std::size_t offset = 0;
        entry["mapped"] = directory.size == 0
                              ? json::Value(true)
                              : json::Value(rvaToOffset(headers, directory.virtualAddress, data.size(),
                                                        offset));
        directories.push_back(std::move(entry));
    }
    payload["data_directories"] = std::move(directories);

    // The security directory: its address is a position in the file, not a
    // relative virtual address.
    json::Value security = json::Value::object();
    bool securityPresent = false;
    std::uint64_t securityOffset = 0;
    std::uint64_t securitySize = 0;
    if (headers.dataDirectories.size() > 4) {
        const DataDirectoryInfo& directory = headers.dataDirectories[4];
        securityPresent = directory.size != 0;
        securityOffset = directory.virtualAddress;
        securitySize = directory.size;
    }
    security["present"] = securityPresent;
    if (securityPresent) {
        security["file_offset"] = static_cast<long long>(securityOffset);
        security["size"] = static_cast<long long>(securitySize);
        const std::uint64_t end = securityOffset + securitySize;
        security["within_file"] = securityOffset <= data.size() && end <= data.size();
        if (securityOffset > data.size() || end > data.size()) {
            json::Value context = json::Value::object();
            context["file_offset"] = static_cast<long long>(securityOffset);
            context["size"] = static_cast<long long>(securitySize);
            context["file_size"] = static_cast<long long>(data.size());
            Anomaly anomaly;
            anomaly.code = "security_directory_out_of_file";
            anomaly.message = "the certificate table lies outside the file";
            anomaly.context = std::move(context);
            anomalies.push_back(std::move(anomaly));
        }
    } else {
        security["file_offset"] = json::Value();
        security["size"] = json::Value();
        security["within_file"] = json::Value();
    }
    payload["security_directory"] = std::move(security);

    // The TLS directory and its callbacks.
    json::Value tls = json::Value::object();
    bool tlsPresent = false;
    std::size_t tlsDirectoryOffset = 0;
    if (headers.dataDirectories.size() > 9) {
        const DataDirectoryInfo& directory = headers.dataDirectories[9];
        tlsPresent = directory.size != 0;
        if (tlsPresent) {
            tlsPresent = rvaToOffset(headers, directory.virtualAddress, data.size(), tlsDirectoryOffset);
        }
    }
    tls["present"] = tlsPresent;
    if (tlsPresent && inRange(data, tlsDirectoryOffset, headers.pe32Plus ? 40u : 24u)) {
        std::uint64_t startOfRawData = 0;
        std::uint64_t endOfRawData = 0;
        std::uint64_t addressOfIndex = 0;
        std::uint64_t addressOfCallbacks = 0;
        std::uint32_t sizeOfZeroFill = 0;
        std::uint32_t characteristics = 0;
        const std::size_t base = tlsDirectoryOffset;
        if (headers.pe32Plus) {
            readU64(data, base, startOfRawData);
            readU64(data, base + 8, endOfRawData);
            readU64(data, base + 16, addressOfIndex);
            readU64(data, base + 24, addressOfCallbacks);
            readU32(data, base + 32, sizeOfZeroFill);
            readU32(data, base + 36, characteristics);
        } else {
            std::uint32_t value = 0;
            readU32(data, base, value);
            startOfRawData = value;
            readU32(data, base + 4, value);
            endOfRawData = value;
            readU32(data, base + 8, value);
            addressOfIndex = value;
            readU32(data, base + 12, value);
            addressOfCallbacks = value;
            readU32(data, base + 16, sizeOfZeroFill);
            readU32(data, base + 20, characteristics);
        }
        tls["start_address_of_raw_data"] = static_cast<long long>(startOfRawData);
        tls["end_address_of_raw_data"] = static_cast<long long>(endOfRawData);
        tls["address_of_index"] = static_cast<long long>(addressOfIndex);
        tls["address_of_callbacks"] = static_cast<long long>(addressOfCallbacks);
        tls["size_of_zero_fill"] = static_cast<long long>(sizeOfZeroFill);
        tls["characteristics"] = static_cast<long long>(characteristics);

        // The array of the callbacks ends with a null value.
        json::Value callbacks = json::Value::array();
        std::size_t callbackCount = 0;
        bool callbacksTruncated = false;
        if (addressOfCallbacks != 0 && headers.imageBase != 0 &&
            addressOfCallbacks >= headers.imageBase) {
            const std::uint64_t callbackRva = addressOfCallbacks - headers.imageBase;
            if (callbackRva <= 0xFFFFFFFFull) {
                std::size_t callbackOffset = 0;
                if (rvaToOffset(headers, static_cast<std::uint32_t>(callbackRva), data.size(),
                                callbackOffset)) {
                    const std::size_t width = headers.pe32Plus ? 8u : 4u;
                    while (callbackCount < limits.maxTlsCallbacks) {
                        std::uint64_t value = 0;
                        const bool read = headers.pe32Plus
                                              ? readU64(data, callbackOffset, value)
                                              : [&] {
                                                    std::uint32_t narrow = 0;
                                                    const bool ok =
                                                        readU32(data, callbackOffset, narrow);
                                                    value = narrow;
                                                    return ok;
                                                }();
                        if (!read) {
                            break;
                        }
                        if (value == 0) {
                            break;
                        }
                        json::Value entry = json::Value::object();
                        entry["va"] = static_cast<long long>(value);
                        if (value >= headers.imageBase) {
                            entry["rva"] = static_cast<long long>(value - headers.imageBase);
                        } else {
                            entry["rva"] = json::Value();
                        }
                        callbacks.push_back(std::move(entry));
                        ++callbackCount;
                        callbackOffset += width;
                    }
                    // Was the array cut, or does it end behind the file?
                    std::uint64_t next = 0;
                    const bool readNext = headers.pe32Plus
                                              ? readU64(data, callbackOffset, next)
                                              : [&] {
                                                    std::uint32_t narrow = 0;
                                                    const bool ok =
                                                        readU32(data, callbackOffset, narrow);
                                                    next = narrow;
                                                    return ok;
                                                }();
                    if (readNext && next != 0) {
                        callbacksTruncated = true;
                    }
                } else {
                    json::Value context = json::Value::object();
                    context["address_of_callbacks"] = static_cast<long long>(addressOfCallbacks);
                    Anomaly anomaly;
                    anomaly.code = "tls_callbacks_unmapped";
                    anomaly.message = "the array of the TLS callbacks lies outside the file";
                    anomaly.context = std::move(context);
                    anomalies.push_back(std::move(anomaly));
                }
            }
        }
        tls["callback_count"] = static_cast<long long>(callbackCount);
        tls["callbacks_truncated"] = callbacksTruncated;
        tls["callbacks"] = std::move(callbacks);
        if (callbacksTruncated) {
            result.notes.push_back("the list of the TLS callbacks was cut at the limit of " +
                                   std::to_string(limits.maxTlsCallbacks) + " entries");
            result.status = FormatExtractionStatus::Partial;
        }
    } else {
        tls["start_address_of_raw_data"] = json::Value();
        tls["end_address_of_raw_data"] = json::Value();
        tls["address_of_index"] = json::Value();
        tls["address_of_callbacks"] = json::Value();
        tls["size_of_zero_fill"] = json::Value();
        tls["characteristics"] = json::Value();
        tls["callback_count"] = 0;
        tls["callbacks_truncated"] = false;
        tls["callbacks"] = json::Value::array();
    }
    payload["tls_directory"] = std::move(tls);

    // The debug directory. Every entry is 28 bytes long.
    json::Value debugEntries = json::Value::array();
    if (headers.dataDirectories.size() > 6) {
        const DataDirectoryInfo& directory = headers.dataDirectories[6];
        std::size_t debugOffset = 0;
        if (directory.size != 0 &&
            rvaToOffset(headers, directory.virtualAddress, data.size(), debugOffset)) {
            const std::size_t entrySize = 28;
            const std::size_t count = directory.size / entrySize;
            for (std::size_t i = 0; i < count; ++i) {
                const std::size_t entry = debugOffset + i * entrySize;
                if (!inRange(data, entry, entrySize)) {
                    break;
                }
                json::Value item = json::Value::object();
                std::uint32_t characteristics = 0;
                std::uint32_t timeStamp = 0;
                std::uint16_t majorVersion = 0;
                std::uint16_t minorVersion = 0;
                std::uint32_t type = 0;
                std::uint32_t sizeOfData = 0;
                std::uint32_t addressOfRawData = 0;
                std::uint32_t pointerToRawData = 0;
                readU32(data, entry, characteristics);
                readU32(data, entry + 4, timeStamp);
                readU16(data, entry + 8, majorVersion);
                readU16(data, entry + 10, minorVersion);
                readU32(data, entry + 12, type);
                readU32(data, entry + 16, sizeOfData);
                readU32(data, entry + 20, addressOfRawData);
                readU32(data, entry + 24, pointerToRawData);
                item["type"] = static_cast<long long>(type);
                item["type_name"] = debugTypeName(type);
                item["characteristics"] = static_cast<long long>(characteristics);
                item["time_date_stamp"] = static_cast<long long>(timeStamp);
                item["time_date_stamp_utc"] = timestampUtc(timeStamp);
                item["version"] = std::to_string(static_cast<unsigned>(majorVersion)) + "." +
                                  std::to_string(static_cast<unsigned>(minorVersion));
                item["size_of_data"] = static_cast<long long>(sizeOfData);
                item["address_of_raw_data"] = static_cast<long long>(addressOfRawData);
                item["pointer_to_raw_data"] = static_cast<long long>(pointerToRawData);
                const std::uint64_t rawEnd =
                    static_cast<std::uint64_t>(pointerToRawData) + sizeOfData;
                item["within_file"] = sizeOfData == 0 ||
                                      (pointerToRawData <= data.size() && rawEnd <= data.size());
                if (sizeOfData != 0 && (pointerToRawData > data.size() || rawEnd > data.size())) {
                    json::Value context = json::Value::object();
                    context["pointer_to_raw_data"] = static_cast<long long>(pointerToRawData);
                    context["size_of_data"] = static_cast<long long>(sizeOfData);
                    Anomaly anomaly;
                    anomaly.code = "debug_entry_out_of_file";
                    anomaly.message = "the data of a debug entry lies outside the file";
                    anomaly.context = std::move(context);
                    anomalies.push_back(std::move(anomaly));
                }
                debugEntries.push_back(std::move(item));
            }
        }
    }

    // The deep structures: they come from the parser library.
    json::Value imports = json::Value::object();
    json::Value exports = json::Value::object();
    json::Value resources = json::Value::object();
    json::Value rich = json::Value::object();

#ifdef MEOWSEC_WITH_PE_PARSE
    peparse::parsed_pe* parsed = peparse::ParsePEFromPointer(
        data.data(), static_cast<std::uint32_t>(data.size()));
    if (parsed == nullptr) {
        result.status = FormatExtractionStatus::Malformed;
        const std::uint32_t code = peparse::GetPEErr();
        result.errors.push_back(
            {"pe_parse", "pe-parse: " + peparse::GetPEErrString() + " (code " +
                             std::to_string(code) + ", " + peparse::GetPEErrLoc() + ")"});
    } else {
        readDeepStructures(parsed, headers, limits, imports, exports, resources, rich, anomalies,
                           result.notes, result.status);
        peparse::DestructParsedPE(parsed);
    }
#else
    // Without the parser library the deep structures cannot be read. The
    // status reports that, unless the file is damaged anyway: a damaged file
    // is the more important fact.
    if (!native.broken) {
        result.status = FormatExtractionStatus::ToolUnavailable;
    }
    result.errors.push_back({"", "the PE parser (pe-parse) is not part of this build"});
    result.notes.emplace_back(
        "the imports, the exports, the resources, the debug directory and the Rich header were not read");
    imports["available"] = false;
    exports["available"] = false;
    resources["available"] = false;
    rich["available"] = false;
#endif

    payload["imports"] = std::move(imports);
    payload["exports"] = std::move(exports);
    payload["resources"] = std::move(resources);
    payload["debug_directory"] = std::move(debugEntries);
    payload["rich_header"] = std::move(rich);

    // The anomalies.
    json::Value anomalyValues = json::Value::array();
    for (const Anomaly& anomaly : anomalies) {
        json::Value entry = json::Value::object();
        entry["code"] = anomaly.code;
        entry["message"] = anomaly.message;
        for (auto& item : anomaly.context.items()) {
            entry[item.key()] = item.value();
        }
        anomalyValues.push_back(std::move(entry));
    }
    payload["anomalies"] = std::move(anomalyValues);

    // The fallback of the built-in reader.
    if (fallback.has_value() && fallback->valid) {
        payload["fallback"] = fallbackToJson(fallback);
    }

    if (native.broken && result.status == FormatExtractionStatus::Ok) {
        result.status = FormatExtractionStatus::Malformed;
        result.errors.push_back({"", "the file is a damaged PE image"});
    }

    result.details = std::move(payload);
    return result;
}

} // namespace meowsec
