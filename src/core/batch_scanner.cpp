#include "meowsec/batch_scanner.hpp"

#include "meowsec/logging.hpp"

#include "meowsec/text.hpp"

#include <algorithm>

namespace meowsec {

BatchScanner::BatchScanner() : analyzer_(std::make_unique<FileAnalyzer>()) {}

BatchResult BatchScanner::scan(const std::filesystem::path& root, const BatchOptions& options,
                                const ProgressCallback& progress) const {
    BatchResult result;

    std::error_code ec;
    if (!std::filesystem::exists(root, ec) || ec) {
        result.errors.push_back("path does not exist: " + text::pathToUtf8(root));
        result.incomplete = true;
        return result;
    }
    if (!std::filesystem::is_directory(root, ec) || ec) {
        result.errors.push_back("path is not a directory: " + text::pathToUtf8(root));
        result.incomplete = true;
        return result;
    }

    AnalysisOptions analysisOptions;
    analysisOptions.computeHashes = options.computeHashes;
    analysisOptions.extractMetadata = options.extractMetadata;
    analysisOptions.runDetection = options.runDetection;
    analysisOptions.collectOwner = options.collectOwner;

    std::vector<std::filesystem::path> files;
    std::vector<std::filesystem::path> pending = {root};

    while (!pending.empty()) {
        const std::filesystem::path directory = pending.back();
        pending.pop_back();

        ++result.directoriesVisited;

        std::filesystem::directory_iterator iterator(directory, std::filesystem::directory_options::none, ec);
        if (ec) {
            result.errors.push_back("cannot read directory " + text::pathToUtf8(directory) + ": " + ec.message());
            result.incomplete = true;
            continue;
        }

        for (const auto& entry : iterator) {
            std::error_code entryError;
            const auto status = entry.symlink_status(entryError);
            if (entryError) {
                result.errors.push_back("cannot stat " + text::pathToUtf8(entry.path()) + ": " + entryError.message());
                result.incomplete = true;
                continue;
            }

            if (status.type() == std::filesystem::file_type::symlink) {
                if (!options.followSymlinks) {
                    result.errors.push_back("symlink skipped: " + text::pathToUtf8(entry.path()));
                    result.incomplete = true;
                    continue;
                }
                std::error_code targetError;
                if (!std::filesystem::is_regular_file(entry.path(), targetError) || targetError) {
                    result.errors.push_back("symlink target is not a regular file: " + text::pathToUtf8(entry.path()));
                    result.incomplete = true;
                    continue;
                }
            }

            if (status.type() == std::filesystem::file_type::directory) {
                if (options.recursive) {
                    pending.push_back(entry.path());
                }
                continue;
            }

            if (status.type() != std::filesystem::file_type::regular) {
                continue;
            }

            const bool hidden = text::pathToUtf8(entry.path().filename()).starts_with(".");
            if (options.skipHidden && hidden) {
                continue;
            }

            files.push_back(entry.path());
            if (options.maxFiles != 0 && files.size() >= options.maxFiles) {
                result.truncated = true;
                break;
            }
        }

        if (result.truncated) {
            break;
        }
    }

    std::sort(files.begin(), files.end());

    for (std::size_t index = 0; index < files.size(); ++index) {
        if (progress) {
            progress("analysing " + text::pathToUtf8(files[index]) + " (" + std::to_string(index + 1) + "/" +
                     std::to_string(files.size()) + ")");
        }

        FileAnalysis analysis = analyzer_->analyze(files[index], analysisOptions);
        if (analysis.status == AnalysisStatus::Failed) {
            result.errors.push_back(text::pathToUtf8(files[index]) + ": " + analysis.statusMessage);
            logging::warn("a file of the batch could not be analysed: " + analysis.statusMessage);
            result.incomplete = true;
        }
        result.files.push_back(std::move(analysis));
    }

    if (result.truncated) {
        logging::info("the scan was stopped after the limit of the number of files");
        result.errors.push_back("the scan was stopped after " + std::to_string(options.maxFiles) +
                                 " files (--max-files); the remaining files were NOT analysed");
        result.incomplete = true;
    }

    if (options.computeHashes) {
        result.duplicates = findDuplicates(result.files);
    }

    // Problems of the pattern scanner or of the rule set belong to the whole
    // run, not to a single file, and are reported once.
    result.warnings = analyzer_->detector().scannerWarnings();

    return result;
}

} // namespace meowsec
