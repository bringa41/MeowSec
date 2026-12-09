// File type detection based on file signatures (magic numbers).
#pragma once

#include "meowsec/models.hpp"

#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace meowsec {

struct Signature {
    std::size_t offset{0};
    std::string magicHex;         // hexadecimal bytes, "??" = wildcard nibble
    std::string typeId;
    std::string description;
    std::string mimeType;
    std::vector<std::string> extensions;
};

class FileTypeDetector {
public:
    // Detects the type from the first bytes of a file (the built-in
    // signature table).
    [[nodiscard]] static TypeDetection detect(const std::string& header);

    // Detects the type of a file with the native engine (libmagic). The
    // built-in signature table is the fallback: it is used when the native
    // engine is not available, when its database could not be loaded and
    // when the native engine cannot identify the content.
    //
    // The header holds the first bytes of the file (they are read once and
    // used by both engines).
    [[nodiscard]] static TypeDetection detectFile(const std::string& header);

    // Checks whether the declared extension agrees with the detected type.
    [[nodiscard]] static ExtensionMismatch checkExtension(const std::string& extension,
                                                          const TypeDetection& detection);

    // All known signatures (exposed for tests and documentation).
    [[nodiscard]] static const std::vector<Signature>& signatures();

    // The type id of the MIME types of the native engine that belong to the
    // own vocabulary (exposed for tests and documentation). The key is the
    // MIME type, the value is the type id of the project.
    [[nodiscard]] static const std::unordered_map<std::string, std::string>& mimeTypeIds();
};

} // namespace meowsec
