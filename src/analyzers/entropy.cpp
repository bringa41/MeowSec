// The native entropy analysis (phase M11).
//
// The analysis reads the evidence without modifying it, never executes it and
// never extracts anything. It streams the file: the memory is a constant, the
// histograms of the 256 byte values of the whole file and of the current
// block, so a file of any size can be measured.

#include "meowsec/entropy.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <fstream>
#include <system_error>
#include <vector>

#include "meowsec/version.hpp"

namespace meowsec {
namespace {

// The number of the byte values.
constexpr std::size_t kByteValues = 256;
// The size of the read window.
constexpr std::size_t kWindowSize = 1u << 20;
// The number of the bins of the histogram of the block entropies.
constexpr std::size_t kHistogramBins = 32;

// The bytes of the evidence.
class ByteSource {
public:
    virtual ~ByteSource() = default;
    virtual std::size_t read(char* buffer, std::size_t size) = 0;
    virtual std::uint64_t totalSize() const = 0;
};

class FileByteSource final : public ByteSource {
public:
    explicit FileByteSource(const std::filesystem::path& path) : stream_(path, std::ios::binary) {
        if (stream_) {
            stream_.seekg(0, std::ios::end);
            if (stream_) {
                size_ = static_cast<std::uint64_t>(stream_.tellg());
                stream_.seekg(0, std::ios::beg);
            }
        }
    }

    bool good() const { return static_cast<bool>(stream_); }

    std::size_t read(char* buffer, std::size_t size) override {
        if (!stream_) {
            return 0;
        }
        stream_.read(buffer, static_cast<std::streamsize>(size));
        return static_cast<std::size_t>(stream_.gcount());
    }

    std::uint64_t totalSize() const override { return size_; }

private:
    std::ifstream stream_;
    std::uint64_t size_ = 0;
};

class MemoryByteSource final : public ByteSource {
public:
    explicit MemoryByteSource(const std::vector<char>& bytes) : bytes_(bytes) {}

    std::size_t read(char* buffer, std::size_t size) override {
        const std::size_t available = bytes_.size() - offset_;
        const std::size_t count = std::min(size, available);
        if (count > 0) {
            std::memcpy(buffer, bytes_.data() + offset_, count);
            offset_ += count;
        }
        return count;
    }

    std::uint64_t totalSize() const override { return bytes_.size(); }

private:
    const std::vector<char>& bytes_;
    std::size_t offset_ = 0;
};

// The moments of a series of values, without the sum of the squares.
class Moments {
public:
    void add(double value) {
        ++count_;
        const double delta = value - mean_;
        mean_ += delta / static_cast<double>(count_);
        sumSquaredDeltas_ += delta * (value - mean_);
    }

    [[nodiscard]] std::size_t count() const { return count_; }
    [[nodiscard]] double mean() const { return mean_; }
    [[nodiscard]] double variance() const {
        if (count_ < 2) {
            return 0.0;
        }
        return sumSquaredDeltas_ / static_cast<double>(count_ - 1);
    }
    [[nodiscard]] double standardDeviation() const { return std::sqrt(variance()); }

private:
    std::size_t count_ = 0;
    double mean_ = 0.0;
    double sumSquaredDeltas_ = 0.0;
};

// The analysis of a source.
class EntropyScanner {
public:
    EntropyScanner(ByteSource& source, const ContentInspectionOptions& options)
        : source_(source), options_(options) {
        if (options_.maxInputBytes > 0 && source_.totalSize() > options_.maxInputBytes) {
            inputLimitReached_ = true;
        }
    }

    // The analysis of the complete source.
    EntropyAnalysis run() {
        std::vector<char> buffer(kWindowSize);
        while (true) {
            std::size_t room = buffer.size();
            if (options_.maxInputBytes > 0) {
                const std::uint64_t remaining = options_.maxInputBytes - bytesProcessed_;
                if (remaining == 0) {
                    inputLimitReached_ = true;
                    break;
                }
                if (remaining < room) {
                    room = static_cast<std::size_t>(remaining);
                }
            }
            const std::size_t got = source_.read(buffer.data(), room);
            if (got == 0) {
                break;
            }
            consume(reinterpret_cast<const unsigned char*>(buffer.data()), got);
            if (inputLimitReached_) {
                break;
            }
        }
        // The last block, which may be shorter than the block size.
        if (blockBytes_ > 0) {
            closeBlock();
        }
        return buildResult();
    }

private:
    void consume(const unsigned char* data, std::size_t size) {
        std::size_t offset = 0;
        while (offset < size) {
            const std::size_t room = options_.blockSize - blockBytes_;
            const std::size_t count = std::min(room, size - offset);
            for (std::size_t index = 0; index < count; ++index) {
                ++wholeFileHistogram_[data[offset + index]];
                ++blockHistogram_[data[offset + index]];
            }
            blockBytes_ += count;
            bytesProcessed_ += count;
            offset += count;
            if (blockBytes_ == options_.blockSize) {
                closeBlock();
            }
        }
    }

    // The end of a block: its entropy is measured and it is added to the
    // summary of all the blocks.
    void closeBlock() {
        const double value = entropyOf(blockHistogram_);
        blocks_.push_back(EntropyBlock{blockOffset_, blockBytes_, value});
        moments_.add(value);
        ++histogramBins_[binOf(value)];
        minEntropy_ = moments_.count() == 1 ? value : std::min(minEntropy_, value);
        maxEntropy_ = moments_.count() == 1 ? value : std::max(maxEntropy_, value);
        blockOffset_ += blockBytes_;
        blockBytes_ = 0;
        blockHistogram_.fill(0);
    }

    static std::size_t binOf(double value) {
        if (value <= 0.0) {
            return 0;
        }
        if (value >= 8.0) {
            return kHistogramBins - 1;
        }
        const double scaled = value / 8.0 * static_cast<double>(kHistogramBins);
        const auto bin = static_cast<std::size_t>(scaled);
        return bin >= kHistogramBins ? kHistogramBins - 1 : bin;
    }

    static double entropyOf(const std::array<std::uint64_t, kByteValues>& histogram) {
        std::uint64_t total = 0;
        for (const auto count : histogram) {
            total += count;
        }
        if (total == 0) {
            return 0.0;
        }
        double sum = 0.0;
        for (const auto count : histogram) {
            if (count == 0) {
                continue;
            }
            const double probability = static_cast<double>(count) / static_cast<double>(total);
            sum -= probability * (std::log2(probability));
        }
        return sum;
    }

    EntropyAnalysis buildResult() const {
        EntropyAnalysis result;
        result.wholeFileEntropy = roundEntropy(entropyOf(wholeFileHistogram_));
        result.wholeFileBytes = bytesProcessed_;
        result.bytesProcessed = bytesProcessed_;
        result.totalBlocks = blocks_.size();
        result.empty = bytesProcessed_ == 0;
        result.sizeLimitExceeded = inputLimitReached_;

        // The reported blocks: a sample, if there are more blocks than the
        // limit. The values are rounded, so that two runs on the same file
        // produce the same document.
        if (blocks_.size() <= options_.maxBlocks) {
            result.blocks.reserve(blocks_.size());
            for (const auto& block : blocks_) {
                EntropyBlock rounded = block;
                rounded.entropy = roundEntropy(block.entropy);
                result.blocks.push_back(rounded);
            }
        } else {
            result.sampled = true;
            const double step = static_cast<double>(blocks_.size()) /
                                static_cast<double>(options_.maxBlocks);
            for (std::size_t index = 0; index < options_.maxBlocks; ++index) {
                auto position = static_cast<std::size_t>(static_cast<double>(index) * step);
                if (position >= blocks_.size()) {
                    position = blocks_.size() - 1;
                }
                EntropyBlock rounded = blocks_[position];
                rounded.entropy = roundEntropy(rounded.entropy);
                result.blocks.push_back(rounded);
            }
        }

        // The summary describes all the blocks of the file, also when only a
        // sample is reported.
        result.minEntropy = roundEntropy(minEntropy_);
        result.maxEntropy = roundEntropy(maxEntropy_);
        result.meanEntropy = roundEntropy(moments_.mean());
        result.stdDeviation = roundEntropy(moments_.standardDeviation());
        for (std::size_t index = 0; index < kHistogramBins; ++index) {
            EntropyHistogramBin bin;
            bin.lowerBound = roundEntropy(8.0 * static_cast<double>(index) /
                                          static_cast<double>(kHistogramBins));
            bin.upperBound = roundEntropy(8.0 * static_cast<double>(index + 1) /
                                          static_cast<double>(kHistogramBins));
            bin.count = histogramBins_[index];
            result.histogram.push_back(bin);
        }
        return result;
    }

    // The rounding to four decimals: the JSON of the entropy is stable.
    static double roundEntropy(double value) { return std::round(value * 10000.0) / 10000.0; }

    ByteSource& source_;
    const ContentInspectionOptions& options_;
    std::array<std::uint64_t, kByteValues> wholeFileHistogram_{};
    std::array<std::uint64_t, kByteValues> blockHistogram_{};
    std::array<std::size_t, kHistogramBins> histogramBins_{};
    std::vector<EntropyBlock> blocks_;
    Moments moments_;
    std::uint64_t bytesProcessed_ = 0;
    std::uint64_t blockOffset_ = 0;
    std::size_t blockBytes_ = 0;
    double minEntropy_ = 0.0;
    double maxEntropy_ = 0.0;
    bool inputLimitReached_ = false;
};

}  // namespace

double shannonEntropy(const std::vector<std::uint64_t>& weights) {
    std::uint64_t total = 0;
    for (const auto weight : weights) {
        total += weight;
    }
    if (total == 0) {
        return 0.0;
    }
    double sum = 0.0;
    for (const auto weight : weights) {
        if (weight == 0) {
            continue;
        }
        const double probability = static_cast<double>(weight) / static_cast<double>(total);
        sum -= probability * (std::log2(probability));
    }
    return sum;
}

std::string EntropyAnalyzer::version() const { return meowsec::version(); }

EntropyAnalysis analyzeEntropyBuffer(const std::vector<char>& data,
                                     const ContentInspectionOptions& options) {
    MemoryByteSource source(data);
    EntropyScanner scanner(source, options);
    return scanner.run();
}

EntropyAnalysis EntropyAnalyzer::analyze(const std::vector<char>& data,
                                         const ContentInspectionOptions& options) const {
    return analyzeEntropyBuffer(data, options);
}

ContentInspectionOutcome EntropyAnalyzer::inspect(const std::filesystem::path& file,
                                                   const ContentInspectionOptions& options) const {
    ContentInspectionOutcome outcome;

    FileByteSource source(file);
    if (!source.good()) {
        outcome.status = ContentInspectionStatus::Failed;
        outcome.errors.push_back("the file could not be opened for reading");
        return outcome;
    }

    EntropyScanner scanner(source, options);
    const EntropyAnalysis analysis = scanner.run();

    json::Value wholeFile = json::Value::object();
    wholeFile["entropy"] = analysis.wholeFileEntropy;
    wholeFile["size_bytes"] = static_cast<long long>(analysis.wholeFileBytes);
    outcome.payload["whole_file"] = std::move(wholeFile);

    json::Value blocks = json::Value::array();
    for (const auto& block : analysis.blocks) {
        json::Value item = json::Value::object();
        item["offset"] = static_cast<long long>(block.offset);
        item["size_bytes"] = static_cast<long long>(block.sizeBytes);
        item["entropy"] = block.entropy;
        blocks.push_back(std::move(item));
    }
    outcome.payload["blocks"] = std::move(blocks);

    json::Value summary = json::Value::object();
    summary["min"] = analysis.minEntropy;
    summary["max"] = analysis.maxEntropy;
    summary["mean"] = analysis.meanEntropy;
    summary["stddev"] = analysis.stdDeviation;
    json::Value histogram = json::Value::array();
    for (const auto& bin : analysis.histogram) {
        json::Value item = json::Value::object();
        item["lower_bound"] = bin.lowerBound;
        item["upper_bound"] = bin.upperBound;
        item["count"] = static_cast<long long>(bin.count);
        histogram.push_back(std::move(item));
    }
    summary["histogram"] = std::move(histogram);
    summary["total_blocks"] = static_cast<long long>(analysis.totalBlocks);
    outcome.payload["summary"] = std::move(summary);

    outcome.payload["sampled"] = analysis.sampled;

    json::Value limits = json::Value::object();
    limits["block_size"] = static_cast<long long>(options.blockSize);
    limits["max_blocks"] = static_cast<long long>(options.maxBlocks);
    limits["max_file_bytes"] = static_cast<long long>(options.maxInputBytes);
    outcome.payload["limits"] = std::move(limits);

    if (analysis.empty) {
        outcome.notes.push_back("the file is empty: it has no block and no entropy");
    }
    if (analysis.sampled) {
        outcome.notes.push_back("the file has " + std::to_string(analysis.totalBlocks) +
                                " blocks, which is more than the limit: only a sample of " +
                                std::to_string(analysis.blocks.size()) + " blocks is reported");
    }
    if (analysis.sizeLimitExceeded) {
        outcome.notes.push_back("the maximum size of the input was reached: the file was read partially");
    }
    if (!analysis.errorMessage.empty()) {
        outcome.errors.push_back(analysis.errorMessage);
    }

    if (analysis.sizeLimitExceeded) {
        outcome.status = ContentInspectionStatus::SizeLimitExceeded;
    } else if (analysis.sampled) {
        outcome.status = ContentInspectionStatus::Partial;
    } else {
        outcome.status = ContentInspectionStatus::Ok;
    }
    return outcome;
}

}  // namespace meowsec
