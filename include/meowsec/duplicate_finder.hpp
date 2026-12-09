// Duplicate detection based on the SHA-256 digest.
#pragma once

#include "meowsec/models.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

struct DuplicateGroup {
    std::string sha256;
    std::vector<std::filesystem::path> files;
    std::uint64_t sizeBytes{0};
    std::uint64_t redundantBytes{0};   // bytes occupied by the copies
};

struct DuplicateSummary {
    std::vector<DuplicateGroup> groups;
    std::size_t duplicateFiles{0};
    std::uint64_t redundantBytes{0};
};

[[nodiscard]] DuplicateSummary findDuplicates(const std::vector<FileAnalysis>& analyses);

} // namespace meowsec
