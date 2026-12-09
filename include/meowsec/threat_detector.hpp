// Explainable heuristic and pattern based detection.
#pragma once

#include "meowsec/detection.hpp"
#include "meowsec/models.hpp"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace meowsec {

struct DetectionInput {
    const FileRecord* file{nullptr};
    const TypeDetection* type{nullptr};
    const ExtensionMismatch* mismatch{nullptr};
    std::string header;           // first bytes of the file (up to 64 KiB)
    bool hashingSucceeded{false};
};

class ThreatDetector {
public:
    ThreatDetector();

    // Runs the heuristic rule set and the configured pattern scanner.
    [[nodiscard]] std::vector<Finding> analyze(const DetectionInput& input) const;

    [[nodiscard]] const std::string& scannerName() const { return scannerName_; }
    [[nodiscard]] const std::string& scannerStatus() const { return scannerStatus_; }

    // Problems of the pattern scanner or of the rule set (for example rules
    // that could not be parsed). They are surfaced in the JSON report so that
    // an incomplete rule set is never presented as a complete analysis.
    [[nodiscard]] const std::vector<std::string>& scannerWarnings() const { return scannerWarnings_; }

    void setRulesDirectory(std::filesystem::path directory);

private:
    void collectScannerWarnings() const;

    std::unique_ptr<IPatternScanner> scanner_;
    std::string scannerName_;
    std::string scannerStatus_;
    mutable std::vector<std::string> scannerWarnings_;
};

} // namespace meowsec
