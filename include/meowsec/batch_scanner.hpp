// Recursive folder scanning.
#pragma once

#include "meowsec/duplicate_finder.hpp"
#include "meowsec/file_analyzer.hpp"
#include "meowsec/models.hpp"

#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace meowsec {

struct BatchOptions {
    bool recursive{true};
    std::size_t maxFiles{0};            // 0 = unlimited
    bool computeHashes{true};
    bool extractMetadata{true};
    bool runDetection{true};
    bool collectOwner{false};
    bool followSymlinks{false};
    bool skipHidden{false};
};

// Called during the scan so that a GUI (or the console) can show progress.
using ProgressCallback = std::function<void(const std::string& message)>;

struct BatchResult {
    std::vector<FileAnalysis> files;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;   // scanner or rule set problems
    DuplicateSummary duplicates;
    std::size_t directoriesVisited{0};
    bool truncated{false};               // maxFiles reached
    bool incomplete{false};              // at least one file could not be analysed
};

class BatchScanner {
public:
    BatchScanner();

    [[nodiscard]] BatchResult scan(const std::filesystem::path& root, const BatchOptions& options,
                                   const ProgressCallback& progress = {}) const;

private:
    std::unique_ptr<FileAnalyzer> analyzer_;
};

} // namespace meowsec
