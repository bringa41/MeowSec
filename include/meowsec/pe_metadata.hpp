// Minimal PE (Portable Executable) header parser used by the built-in
// metadata provider.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

struct PeSection {
    std::string name;
    std::uint64_t virtualSize{0};
    std::uint64_t rawSize{0};
    std::uint64_t characteristics{0};
};

struct PeMetadata {
    bool valid{false};
    std::string machine;
    std::string machineName;
    std::uint64_t numberOfSections{0};
    std::uint64_t timeDateStampRaw{0};
    std::string timeDateStampUtc;
    std::string characteristics;
    std::string subsystem;
    std::string linkerVersion;
    std::string imageBase;
    std::string entryPoint;
    std::string dllCharacteristics;
    std::vector<PeSection> sections;
    std::vector<std::string> notes;
};

[[nodiscard]] std::optional<PeMetadata> parsePeMetadata(const std::string& bytes);

} // namespace meowsec
