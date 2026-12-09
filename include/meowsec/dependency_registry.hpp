// Central registry of the optional external tools MeowSec can use.
//
// Every dependency is optional. When a tool is missing MeowSec reports the
// honest status instead of pretending that the corresponding analysis ran.
#pragma once

#include "meowsec/models.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

class DependencyRegistry {
public:
    static DependencyRegistry& instance();

    // Re-scans the environment (PATH, environment overrides, local tools).
    void refresh();

    [[nodiscard]] const std::vector<DependencyStatus>& all() const { return statuses_; }
    [[nodiscard]] const DependencyStatus* find(const std::string& name) const;

    [[nodiscard]] std::optional<std::filesystem::path> exiftoolPath() const;
    [[nodiscard]] std::optional<std::filesystem::path> yaraPath() const;

    // Directory that holds the shipped YARA rule files.
    [[nodiscard]] std::filesystem::path rulesDirectory() const;

    // Version string of an arbitrary executable, empty when unavailable.
    [[nodiscard]] static std::string queryVersion(const std::filesystem::path& executable,
                                                  const std::vector<std::string>& arguments);

private:
    DependencyRegistry() = default;

    std::vector<DependencyStatus> statuses_;
};

} // namespace meowsec
