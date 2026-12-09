#include "meowsec/pe_imports.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <set>
#include <system_error>

namespace meowsec::pe {

namespace {

// The offsets of the fields of the headers of a PE file.
constexpr std::size_t kDosE_lfanew = 0x3C;
constexpr std::size_t kNtSignature = 0x50; // "PE\0\0"
constexpr std::size_t kCoffSize = 20;
constexpr std::size_t kOptionalHeaderSize32 = 96;
constexpr std::size_t kOptionalHeaderSize64 = 112;
constexpr std::size_t kImportDirectoryEntry = 1; // the second data directory

struct Section {
    std::uint32_t virtualAddress{0};
    std::uint32_t virtualSize{0};
    std::uint32_t rawAddress{0};
    std::uint32_t rawSize{0};
};

class Image {
public:
    explicit Image(const std::filesystem::path& file) : path_(file) {
        std::ifstream stream(file, std::ios::binary);
        if (!stream) {
            return;
        }
        stream.seekg(0, std::ios::end);
        const auto size = stream.tellg();
        if (size <= 0) {
            return;
        }
        stream.seekg(0, std::ios::beg);
        data_.resize(static_cast<std::size_t>(size));
        stream.read(reinterpret_cast<char*>(data_.data()), static_cast<std::streamsize>(size));
        if (!stream) {
            data_.clear();
            return;
        }
        parse();
    }

    [[nodiscard]] bool valid() const { return valid_; }

    [[nodiscard]] std::vector<std::string> imports() const {
        std::vector<std::string> names;
        if (!valid_ || importRva_ == 0) {
            return names;
        }
        const std::size_t descriptorOffset = rvaToOffset(importRva_);
        if (descriptorOffset == kInvalid) {
            return names;
        }
        // The array of the import descriptors ends with an empty descriptor.
        for (std::size_t offset = descriptorOffset; offset + 20 <= data_.size(); offset += 20) {
            const std::uint32_t nameRva = readU32(offset + 12);
            if (nameRva == 0) {
                break;
            }
            const std::size_t nameOffset = rvaToOffset(nameRva);
            if (nameOffset == kInvalid) {
                continue;
            }
            const std::string name = readString(nameOffset);
            if (!name.empty()) {
                names.push_back(name);
            }
        }
        return names;
    }

    [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
    static constexpr std::size_t kInvalid = static_cast<std::size_t>(-1);

    [[nodiscard]] std::uint16_t readU16(std::size_t offset) const {
        if (offset + 2 > data_.size()) {
            return 0;
        }
        return static_cast<std::uint16_t>(data_[offset] | (data_[offset + 1] << 8));
    }

    [[nodiscard]] std::uint32_t readU32(std::size_t offset) const {
        if (offset + 4 > data_.size()) {
            return 0;
        }
        return static_cast<std::uint32_t>(data_[offset]) |
               (static_cast<std::uint32_t>(data_[offset + 1]) << 8) |
               (static_cast<std::uint32_t>(data_[offset + 2]) << 16) |
               (static_cast<std::uint32_t>(data_[offset + 3]) << 24);
    }

    [[nodiscard]] std::string readString(std::size_t offset) const {
        std::string text;
        for (std::size_t i = offset; i < data_.size(); ++i) {
            const char character = static_cast<char>(data_[i]);
            if (character == '\0') {
                break;
            }
            text.push_back(character);
        }
        return text;
    }

    [[nodiscard]] std::size_t rvaToOffset(std::uint32_t rva) const {
        for (const Section& section : sections_) {
            const std::uint32_t span = std::max(section.virtualSize, section.rawSize);
            if (rva >= section.virtualAddress && rva < section.virtualAddress + span) {
                const std::uint32_t delta = rva - section.virtualAddress;
                if (delta >= section.rawSize) {
                    return kInvalid;
                }
                const std::size_t offset = section.rawAddress + delta;
                return offset < data_.size() ? offset : kInvalid;
            }
        }
        return kInvalid;
    }

    void parse() {
        if (data_.size() < 0x40) {
            return;
        }
        const std::uint32_t ntOffset = readU32(kDosE_lfanew);
        // The addition is done in 64 bit: in 32 bit arithmetic the offset
        // would wrap around and the check would pass for an offset that lies
        // far outside the file.
        if (ntOffset == 0 || static_cast<std::size_t>(ntOffset) + 4 + kCoffSize > data_.size()) {
            return;
        }
        if (data_[ntOffset] != 'P' || data_[ntOffset + 1] != 'E') {
            return;
        }
        const std::size_t coff = ntOffset + 4;
        const std::uint16_t numberOfSections = readU16(coff + 2);
        const std::uint16_t optionalSize = readU16(coff + 16);
        const std::size_t optional = coff + kCoffSize;
        if (optional + optionalSize > data_.size()) {
            return;
        }
        const std::uint16_t magic = readU16(optional);
        std::size_t directoryOffset = 0;
        if (magic == 0x20B) {
            directoryOffset = optional + kOptionalHeaderSize64;
        } else if (magic == 0x10B) {
            directoryOffset = optional + kOptionalHeaderSize32;
        } else {
            return;
        }
        // The import directory is the second entry of the data directory.
        importRva_ = readU32(directoryOffset + 8 * kImportDirectoryEntry);

        const std::size_t sectionTable = optional + optionalSize;
        for (std::uint16_t index = 0; index < numberOfSections; ++index) {
            const std::size_t entry = sectionTable + index * 40;
            if (entry + 40 > data_.size()) {
                break;
            }
            Section section;
            section.virtualSize = readU32(entry + 8);
            section.virtualAddress = readU32(entry + 12);
            section.rawSize = readU32(entry + 16);
            section.rawAddress = readU32(entry + 20);
            sections_.push_back(section);
        }
        valid_ = true;
    }

    std::filesystem::path path_;
    std::vector<unsigned char> data_;
    std::vector<Section> sections_;
    std::uint32_t importRva_{0};
    bool valid_{false};
};

bool isApiSet(const std::string& name) {
    static constexpr const char* kPrefixes[] = {"api-ms-win-", "api-ms-ext-", "ext-ms-"};
    for (const char* prefix : kPrefixes) {
        if (name.rfind(prefix, 0) == 0) {
            return true;
        }
    }
    return false;
}

std::filesystem::path systemDirectory() {
    std::wstring buffer(MAX_PATH, L'\0');
    const UINT written = GetSystemDirectoryW(buffer.data(), static_cast<UINT>(buffer.size()));
    if (written == 0 || written >= buffer.size()) {
        return {};
    }
    buffer.resize(written);
    return std::filesystem::path(buffer);
}

} // namespace

std::vector<std::string> importedDlls(const std::filesystem::path& file) {
    const Image image(file);
    if (!image.valid()) {
        return {};
    }
    return image.imports();
}

std::vector<std::string> requiredRuntimeLibraries(const std::filesystem::path& file) {
    std::set<std::string> missing;
    std::set<std::string> visited;
    const std::filesystem::path directory = file.parent_path();
    const std::filesystem::path system = systemDirectory();

    std::vector<std::pair<std::filesystem::path, std::vector<std::string>>> queue;
    queue.emplace_back(file, importedDlls(file));
    visited.insert(file.filename().string());

    while (!queue.empty()) {
        const auto entry = std::move(queue.back());
        queue.pop_back();
        for (const std::string& name : entry.second) {
            if (name.empty() || isApiSet(name)) {
                continue;
            }
            std::error_code ec;
            const std::filesystem::path beside = directory / name;
            if (std::filesystem::is_regular_file(beside, ec) && !ec) {
                // A library of the deployment: its own dependencies are checked
                // as well.
                if (visited.insert(name).second) {
                    queue.emplace_back(beside, importedDlls(beside));
                }
                continue;
            }
            if (!system.empty() && std::filesystem::is_regular_file(system / name, ec) && !ec) {
                // A library of Windows: the operating system provides it.
                continue;
            }
            missing.insert(name);
        }
    }

    return std::vector<std::string>(missing.begin(), missing.end());
}

} // namespace meowsec::pe
