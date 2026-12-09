#include "meowsec/threat_detector.hpp"

#include "meowsec/builtin_rules.hpp"
#include "meowsec/dependency_registry.hpp"
#include "meowsec/text.hpp"

#include <algorithm>
#include <utility>

namespace meowsec {

ThreatDetector::ThreatDetector() : scanner_(createPatternScanner()) {
    scannerName_ = scanner_->name();
    scannerStatus_ = scanner_->statusText();
    // Problems of the rule set (unparseable rules, unsupported syntax, a
    // missing rule directory) are known before the first file is scanned and
    // are reported for the whole run.
    collectScannerWarnings();
}

void ThreatDetector::setRulesDirectory(std::filesystem::path directory) {
    (void)directory; // the scanner resolves the rules directory itself
}

std::vector<Finding> ThreatDetector::analyze(const DetectionInput& input) const {
    std::vector<Finding> findings = evaluateBuiltinRules(input);

    if (scanner_ == nullptr) {
        return findings;
    }

    const auto matches = scanner_->scan(input.file->path);
    collectScannerWarnings();

    for (const auto& match : matches) {
        Finding finding;
        finding.ruleId = "YARA-" + match.ruleName;
        finding.ruleName = match.ruleName;
        finding.category = match.category.empty() ? std::string("yara") : match.category;
        finding.severity = severityFromString(match.severity);
        finding.description = match.description;
        finding.evidence = "matched by the " + scannerName_ + " engine";
        if (!match.ruleFile.empty()) {
            finding.evidence += " (rule file " + match.ruleFile + ")";
        }
        if (!match.matchedStrings.empty()) {
            finding.evidence += " (string identifiers: ";
            for (std::size_t i = 0; i < match.matchedStrings.size(); ++i) {
                finding.evidence += match.matchedStrings[i];
                if (i + 1 < match.matchedStrings.size()) {
                    finding.evidence += ", ";
                }
            }
            finding.evidence += ")";
        }
        finding.rationale =
            "A YARA rule describing a known pattern matched the file content. A match is an indicator that "
            "requires further investigation; it does not prove malicious intent.";
        finding.source = "yara";
        finding.offset = match.offset;
        findings.push_back(std::move(finding));
    }

    std::stable_sort(findings.begin(), findings.end(), [](const Finding& lhs, const Finding& rhs) {
        return static_cast<int>(lhs.severity) > static_cast<int>(rhs.severity);
    });
    return findings;
}

void ThreatDetector::collectScannerWarnings() const {
    if (scanner_ == nullptr) {
        return;
    }
    for (const auto& warning : scanner_->warnings()) {
        if (warning.empty()) {
            continue;
        }
        if (std::find(scannerWarnings_.begin(), scannerWarnings_.end(), warning) == scannerWarnings_.end()) {
            scannerWarnings_.push_back(warning);
        }
    }
}

} // namespace meowsec
