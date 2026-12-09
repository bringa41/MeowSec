// High level file analysis: metadata, type detection, hashing, metadata
// extraction and detection.
#pragma once

#include "meowsec/format_inspector.hpp"
#include "meowsec/metadata_extractor.hpp"
#include "meowsec/models.hpp"
#include "meowsec/threat_detector.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace meowsec {

struct AnalysisOptions {
    bool computeHashes{true};
    bool extractMetadata{true};
    bool runDetection{true};
    bool collectOwner{true};
    bool inspectFormats{true};
    std::size_t headerBytes{64 * 1024};
};

class FileAnalyzer {
public:
    FileAnalyzer();

    [[nodiscard]] FileAnalysis analyze(const std::filesystem::path& path, const AnalysisOptions& options) const;

    // The optional format inspection of a file. The engine is chosen by the
    // detected content type, so that only the files of a format that an engine
    // can read are handed over to it. An empty result means that no optional
    // engine applies to the file.
    [[nodiscard]] std::optional<FormatExtractionResult> inspectFormat(const std::filesystem::path& path,
                                                                      const std::string& typeId) const;

    [[nodiscard]] const ThreatDetector& detector() const { return *detector_; }
    [[nodiscard]] const MetadataExtractor& metadataExtractor() const { return *metadataExtractor_; }

private:
    std::unique_ptr<MetadataExtractor> metadataExtractor_;
    std::unique_ptr<ThreatDetector> detector_;
    std::unique_ptr<IFormatInspector> archiveInspector_;
    std::unique_ptr<IFormatInspector> pdfInspector_;
    std::unique_ptr<IFormatInspector> mediaInspector_;
};

} // namespace meowsec
