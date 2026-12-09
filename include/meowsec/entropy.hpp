// The entropy analysis: the Shannon entropy of a file.
//
// The engine is native, it has no dependency and it streams the file: the
// memory does not grow with the size of the evidence.
//
// The entropy is measured in bits per byte (0.0 to 8.0):
//   - the whole file is measured with the histogram of all its bytes,
//   - the file is cut into blocks of a configurable size and every block is
//     measured on its own.
//
// The entropy is an **indicator**, never a verdict. A high entropy shows
// that the bytes of a region are hard to predict; it does **not** prove that
// the region is encrypted, compressed or malicious, and a low entropy does
// not prove that a file is safe.
#pragma once

#include "meowsec/content_inspector.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

// The Shannon entropy of the given weights, in bits per byte.
// The weights are the counts of the byte values; the sum of the weights is
// the number of the bytes. The function returns 0.0 for an empty input.
[[nodiscard]] double shannonEntropy(const std::vector<std::uint64_t>& weights);

// One block of the analysis.
struct EntropyBlock {
    std::uint64_t offset{0};   // the byte offset of the block in the file
    std::size_t sizeBytes{0};  // the number of the bytes of the block
    double entropy{0.0};       // the entropy of the block, in bits per byte
};

// One bin of the histogram of the block entropies.
struct EntropyHistogramBin {
    double lowerBound{0.0};  // the lower bound of the bin
    double upperBound{0.0};  // the upper bound of the bin
    std::size_t count{0};    // the number of the blocks in the bin
};

// The result of an analysis.
struct EntropyAnalysis {
    double wholeFileEntropy{0.0};  // the entropy of the whole file, in bits per byte
    std::uint64_t wholeFileBytes{0};
    std::vector<EntropyBlock> blocks;    // the reported blocks
    bool sampled{false};                 // the blocks were sampled
    std::size_t totalBlocks{0};          // the number of the blocks of the file
    double minEntropy{0.0};              // over all the blocks of the file
    double maxEntropy{0.0};
    double meanEntropy{0.0};
    double stdDeviation{0.0};
    std::vector<EntropyHistogramBin> histogram;  // the distribution of the block entropies
    std::uint64_t bytesProcessed{0};     // the number of the bytes that were read
    bool sizeLimitExceeded{false};       // the input reached the limit
    bool empty{false};                   // the file is empty
    std::string errorMessage;            // the reason of a failure
};

// The entropy engine.
class EntropyAnalyzer final : public IContentInspector {
public:
    [[nodiscard]] std::string name() const override { return "entropy"; }
    [[nodiscard]] std::string version() const override;

    // The analysis of a file. The file is only read.
    [[nodiscard]] ContentInspectionOutcome inspect(const std::filesystem::path& file,
                                                   const ContentInspectionOptions& options) const override;

    // The analysis of a buffer. The unit tests use it.
    [[nodiscard]] EntropyAnalysis analyze(const std::vector<char>& data,
                                          const ContentInspectionOptions& options) const;
};

// The analysis of a buffer.
[[nodiscard]] EntropyAnalysis analyzeEntropyBuffer(const std::vector<char>& data,
                                                    const ContentInspectionOptions& options);

}  // namespace meowsec
