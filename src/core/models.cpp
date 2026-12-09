#include "meowsec/models.hpp"

#include "meowsec/text.hpp"

#include <algorithm>

namespace meowsec {

std::string toString(Severity severity) {
    switch (severity) {
    case Severity::Info: return "info";
    case Severity::Low: return "low";
    case Severity::Medium: return "medium";
    case Severity::High: return "high";
    case Severity::Critical: return "critical";
    }
    return "info";
}

Severity severityFromString(std::string_view text) {
    const std::string lowered = text::toLowerAscii(text);
    if (lowered == "low") return Severity::Low;
    if (lowered == "medium") return Severity::Medium;
    if (lowered == "high") return Severity::High;
    if (lowered == "critical") return Severity::Critical;
    return Severity::Info;
}

std::vector<std::string> FileAttributes::asList() const {
    std::vector<std::string> list;
    auto add = [&list](bool flag, const char* name) {
        if (flag) {
            list.emplace_back(name);
        }
    };
    add(hidden, "hidden");
    add(readOnly, "read-only");
    add(system, "system");
    add(archive, "archive");
    add(encrypted, "encrypted");
    add(compressed, "compressed");
    add(reparsePoint, "reparse-point");
    add(offline, "offline");
    add(sparseFile, "sparse");
    add(executable, "executable-extension");
    add(directory, "directory");
    return list;
}

std::string toString(Verdict verdict) {
    switch (verdict) {
    case Verdict::None: return "none";
    case Verdict::NotSuspicious: return "not-suspicious";
    case Verdict::Suspicious: return "suspicious";
    case Verdict::HighlySuspicious: return "highly-suspicious";
    }
    return "none";
}

Verdict verdictFor(const std::vector<Finding>& findings) {
    bool mediumOrAbove = false;
    for (const auto& finding : findings) {
        if (finding.severity >= Severity::High) {
            return Verdict::HighlySuspicious;
        }
        if (finding.severity == Severity::Medium) {
            mediumOrAbove = true;
        }
    }
    return mediumOrAbove ? Verdict::Suspicious : Verdict::NotSuspicious;
}

} // namespace meowsec
