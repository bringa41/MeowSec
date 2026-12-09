#include "meowsec/pe_metadata.hpp"

#include "meowsec/text.hpp"

#include <cstring>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace meowsec {

namespace {

std::uint16_t readU16(const std::string& data, std::size_t offset) {
    return static_cast<std::uint16_t>(static_cast<unsigned char>(data[offset]) |
                                      (static_cast<unsigned char>(data[offset + 1]) << 8));
}

std::uint32_t readU32(const std::string& data, std::size_t offset) {
    return static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset])) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 1])) << 8) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 2])) << 16) |
           (static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + 3])) << 24);
}

std::uint64_t readU64(const std::string& data, std::size_t offset) {
    return static_cast<std::uint64_t>(readU32(data, offset)) |
           (static_cast<std::uint64_t>(readU32(data, offset + 4)) << 32);
}

std::string machineName(std::uint16_t machine) {
    switch (machine) {
    case 0x014c: return "x86";
    case 0x8664: return "x64";
    case 0x01c0: return "ARM";
    case 0x01c4: return "ARMv7";
    case 0xAA64: return "ARM64";
    case 0x0200: return "IA64";
    default: return "unknown";
    }
}

std::string characteristics(std::uint16_t flags) {
    std::vector<std::string> parts;
    if (flags & 0x0001) parts.emplace_back("RELOCS_STRIPPED");
    if (flags & 0x0002) parts.emplace_back("EXECUTABLE_IMAGE");
    if (flags & 0x0004) parts.emplace_back("LINE_NUMS_STRIPPED");
    if (flags & 0x0008) parts.emplace_back("LOCAL_SYMS_STRIPPED");
    if (flags & 0x0020) parts.emplace_back("LARGE_ADDRESS_AWARE");
    if (flags & 0x0100) parts.emplace_back("32BIT_MACHINE");
    if (flags & 0x0200) parts.emplace_back("DEBUG_STRIPPED");
    if (flags & 0x2000) parts.emplace_back("DLL");
    return parts.empty() ? std::string("none") : [&] {
        std::string joined;
        for (std::size_t i = 0; i < parts.size(); ++i) {
            if (i != 0) joined += "|";
            joined += parts[i];
        }
        return joined;
    }();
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
    case 16: return "WINDOWS_BOOT_APPLICATION";
    default: return "other";
    }
}

} // namespace

std::optional<PeMetadata> parsePeMetadata(const std::string& bytes) {
    if (bytes.size() < 0x40) {
        return std::nullopt;
    }
    if (bytes.compare(0, 2, "MZ") != 0) {
        return std::nullopt;
    }
    const std::size_t peOffset = readU32(bytes, 0x3C);
    if (peOffset > bytes.size() || bytes.size() - peOffset < 24) {
        return std::nullopt;
    }
    if (bytes.compare(peOffset, 4, "PE\0\0", 4) != 0) {
        return std::nullopt;
    }

    PeMetadata metadata;
    metadata.valid = true;

    const std::size_t coffHeader = peOffset + 4;
    const std::uint16_t machine = readU16(bytes, coffHeader);
    metadata.machine = "0x" + [&] {
        char buffer[8]{};
        std::snprintf(buffer, sizeof(buffer), "%04X", machine);
        return std::string(buffer);
    }();
    metadata.machineName = machineName(machine);
    metadata.numberOfSections = readU16(bytes, coffHeader + 2);
    metadata.timeDateStampRaw = readU32(bytes, coffHeader + 4);
    const std::uint16_t flags = readU16(bytes, coffHeader + 18);
    metadata.characteristics = characteristics(flags);

    const std::size_t optionalHeader = coffHeader + 20;
    if (bytes.size() - optionalHeader < 70) {
        metadata.notes.emplace_back("optional header truncated");
        return metadata;
    }
    const std::uint16_t magic = readU16(bytes, optionalHeader);
    const bool pe32Plus = magic == 0x20B;
    metadata.linkerVersion = std::to_string(static_cast<unsigned char>(bytes[optionalHeader + 2])) + "." +
                            std::to_string(static_cast<unsigned char>(bytes[optionalHeader + 3]));
    metadata.subsystem = subsystemName(readU16(bytes, optionalHeader + 68));

    if (pe32Plus) {
        metadata.imageBase = "0x" + [&] {
            char buffer[32]{};
            std::snprintf(buffer, sizeof(buffer), "%016llX", static_cast<unsigned long long>(readU64(bytes, optionalHeader + 24)));
            return std::string(buffer);
        }();
        metadata.entryPoint = "0x" + [&] {
            char buffer[32]{};
            std::snprintf(buffer, sizeof(buffer), "%08llX",
                          static_cast<unsigned long long>(readU32(bytes, optionalHeader + 16)));
            return std::string(buffer);
        }();
    } else {
        metadata.imageBase = "0x" + [&] {
            char buffer[32]{};
            std::snprintf(buffer, sizeof(buffer), "%08llX",
                          static_cast<unsigned long long>(readU32(bytes, optionalHeader + 28)));
            return std::string(buffer);
        }();
        metadata.entryPoint = "0x" + [&] {
            char buffer[32]{};
            std::snprintf(buffer, sizeof(buffer), "%08llX",
                          static_cast<unsigned long long>(readU32(bytes, optionalHeader + 16)));
            return std::string(buffer);
        }();
    }

    const std::size_t dataDirectoryOffset = optionalHeader + (pe32Plus ? 112 : 96);
    if (dataDirectoryOffset <= bytes.size() && bytes.size() - dataDirectoryOffset >= 2) {
        const std::uint16_t dllCharacteristics = readU16(bytes, optionalHeader + 70);
        std::vector<std::string> dllFlags;
        if (dllCharacteristics & 0x0020) dllFlags.emplace_back("HIGH_ENTROPY_VA");
        if (dllCharacteristics & 0x0040) dllFlags.emplace_back("DYNAMIC_BASE (ASLR)");
        if (dllCharacteristics & 0x0100) dllFlags.emplace_back("NX_COMPAT (DEP)");
        if (dllCharacteristics & 0x0400) dllFlags.emplace_back("NO_SEH");
        if (dllCharacteristics & 0x1000) dllFlags.emplace_back("APPCONTAINER");
        if (dllCharacteristics & 0x4000) dllFlags.emplace_back("GUARD_CF");
        if (!dllFlags.empty()) {
            metadata.dllCharacteristics.clear();
            for (std::size_t i = 0; i < dllFlags.size(); ++i) {
                if (i != 0) metadata.dllCharacteristics += ", ";
                metadata.dllCharacteristics += dllFlags[i];
            }
        }
    }

    constexpr std::size_t kSectionHeaderSize = 40;
    const std::uint16_t sizeOfOptionalHeader = readU16(bytes, coffHeader + 16);
    const std::size_t sectionTable =
        optionalHeader + (sizeOfOptionalHeader != 0 ? static_cast<std::size_t>(sizeOfOptionalHeader)
                                                    : static_cast<std::size_t>(pe32Plus ? 240 : 224));
    const std::size_t availableSections =
        sectionTable <= bytes.size() ? (bytes.size() - sectionTable) / kSectionHeaderSize : 0;
    for (std::uint64_t i = 0; i < metadata.numberOfSections; ++i) {
        if (i >= availableSections) {
            metadata.notes.emplace_back("section table truncated");
            break;
        }
        const std::size_t entry = sectionTable + static_cast<std::size_t>(i) * kSectionHeaderSize;
        PeSection section;
        const std::size_t nameLength = strnlen(bytes.data() + entry, 8);
        section.name.assign(bytes.data() + entry, nameLength);
        section.virtualSize = readU32(bytes, entry + 8);
        section.rawSize = readU32(bytes, entry + 16);
        section.characteristics = readU32(bytes, entry + 36);
        metadata.sections.push_back(std::move(section));
    }

    if (metadata.timeDateStampRaw != 0) {
        const std::time_t stamp = static_cast<std::time_t>(metadata.timeDateStampRaw);
        std::tm utc{};
        if (gmtime_s(&utc, &stamp) == 0) {
            char buffer[32]{};
            std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02dZ", utc.tm_year + 1900,
                          utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
            metadata.timeDateStampUtc = buffer;
        }
    }

    return metadata;
}

} // namespace meowsec
