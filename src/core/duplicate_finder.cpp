#include "meowsec/duplicate_finder.hpp"

#include <map>

namespace meowsec {

DuplicateSummary findDuplicates(const std::vector<FileAnalysis>& analyses) {
    DuplicateSummary summary;

    std::map<std::string, DuplicateGroup> groups;
    for (const auto& analysis : analyses) {
        if (!analysis.hashes.computed || analysis.hashes.sha256.empty()) {
            continue;
        }
        auto& group = groups[analysis.hashes.sha256];
        if (group.sha256.empty()) {
            group.sha256 = analysis.hashes.sha256;
            group.sizeBytes = analysis.file.sizeBytes;
        }
        group.files.push_back(analysis.file.path);
    }

    for (auto& [digest, group] : groups) {
        (void)digest;
        if (group.files.size() < 2) {
            continue;
        }
        group.redundantBytes = group.sizeBytes * (group.files.size() - 1);
        summary.duplicateFiles += group.files.size() - 1;
        summary.redundantBytes += group.redundantBytes;
        summary.groups.push_back(std::move(group));
    }

    return summary;
}

} // namespace meowsec
