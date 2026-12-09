// Metadata extraction: an interface plus the ExifTool, Exiv2 helper, and
// built-in providers.
#pragma once

#include "meowsec/json.hpp"
#include "meowsec/models.hpp"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace meowsec {

class IMetadataProvider {
public:
    virtual ~IMetadataProvider() = default;

    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual bool available() const = 0;

    // Extracts metadata. Implementations never modify the file.
    [[nodiscard]] virtual MetadataBundle extract(const std::filesystem::path& file) = 0;

    // Human readable status of the provider (version, fallback reason, ...).
    [[nodiscard]] virtual std::string statusText() const = 0;
};

class MetadataExtractor {
public:
    MetadataExtractor();
    explicit MetadataExtractor(std::vector<std::unique_ptr<IMetadataProvider>> providers);

    // Extracts metadata with the best available provider in deterministic
    // precedence order: ExifTool -> Exiv2 -> built-in.
    [[nodiscard]] MetadataBundle extract(const std::filesystem::path& file) const;

    [[nodiscard]] const std::string& providerName() const { return providerName_; }
    [[nodiscard]] const std::string& providerStatus() const { return providerStatus_; }
    [[nodiscard]] const std::vector<std::string>& warnings() const { return warnings_; }

private:
    std::vector<std::unique_ptr<IMetadataProvider>> providers_;
    std::string providerName_{"none"};
    std::string providerStatus_;
    std::vector<std::string> warnings_;
};

// Factories used by the MetadataExtractor.
[[nodiscard]] std::unique_ptr<IMetadataProvider> createExifToolProvider();
[[nodiscard]] std::unique_ptr<IMetadataProvider> createExiv2Provider();
[[nodiscard]] std::unique_ptr<IMetadataProvider> createBuiltinMetadataProvider();

} // namespace meowsec
