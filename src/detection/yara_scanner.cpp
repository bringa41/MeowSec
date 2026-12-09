// Pattern scanners: the official YARA command line tool (preferred) and the
// built-in YARA compatible engine (fallback).
#include "meowsec/detection.hpp"

#include "meowsec/dependency_registry.hpp"
#include "meowsec/logging.hpp"
#include "meowsec/mini_yara.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/text.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <vector>

namespace meowsec {

namespace {

constexpr std::uint64_t kMaxScanBytes = 64ull * 1024ull * 1024ull; // 64 MiB per file

std::vector<PatternMatch> toPatternMatches(const std::vector<miniyara::MatchResult>& matches) {
    std::vector<PatternMatch> converted;
    converted.reserve(matches.size());
    for (const auto& match : matches) {
        PatternMatch pattern;
        pattern.ruleName = match.ruleName;
        pattern.ruleId = match.ruleName;
        pattern.category = match.tag.empty() ? std::string("yara") : match.tag;
        pattern.severity = match.meta.severity.empty() ? std::string("medium") : match.meta.severity;
        pattern.description = match.meta.description.empty()
                                  ? ("YARA rule '" + match.ruleName + "' matched")
                                  : match.meta.description;
        pattern.metaDescription = match.meta.description;
        pattern.matchedStrings = match.matchedIdentifiers;
        if (!match.offsets.empty()) {
            pattern.offset = match.offsets.front();
        }
        converted.push_back(std::move(pattern));
    }
    return converted;
}

} // namespace

// ---------------------------------------------------------------------------
// Built-in engine
// ---------------------------------------------------------------------------
class MiniYaraScanner final : public IPatternScanner {
public:
    MiniYaraScanner() : MiniYaraScanner(DependencyRegistry::instance().rulesDirectory()) {}

    explicit MiniYaraScanner(std::filesystem::path rulesDirectory) : rulesDirectory_(std::move(rulesDirectory)) {
        reloadRules();
    }

    void reloadRules() {
        ++compileOperations_;
        rules_.clear();
        errors_.clear();
        supportedRules_ = 0;

        std::error_code ec;
        if (!std::filesystem::is_directory(rulesDirectory_, ec) || ec) {
            errors_.push_back("YARA rules directory not found: " + text::pathToUtf8(rulesDirectory_));
            logging::warn("the built-in rule engine found no rule directory");
            return;
        }
        std::vector<std::filesystem::path> files;
        for (const auto& entry : std::filesystem::directory_iterator(rulesDirectory_, ec)) {
            if (entry.is_regular_file() && entry.path().extension() == ".yar") {
                files.push_back(entry.path());
            }
        }
        std::sort(files.begin(), files.end());
        for (const auto& file : files) {
            const auto parsed = miniyara::parseRuleFile(file);
            for (const auto& rule : parsed.rules) {
                if (rule.supported) {
                    ++supportedRules_;
                }
                rules_.push_back(rule);
            }
            for (const auto& error : parsed.errors) {
                errors_.push_back(error);
            }
        }
    }

    [[nodiscard]] std::string name() const override { return "meowsec-builtin-yara"; }

    // The engine is only available if it can actually evaluate a rule. A rule
    // set that consists only of rules with unsupported syntax is reported as
    // unusable instead of pretending to be a complete analysis.
    [[nodiscard]] bool available() const override { return supportedRules_ > 0; }

    [[nodiscard]] std::vector<PatternMatch> scan(const std::filesystem::path& file) override {
        lastError_.clear();
        if (rules_.empty()) {
            lastError_ = "no YARA rules loaded";
            return {};
        }

        std::ifstream stream(file, std::ios::binary);
        if (!stream) {
            lastError_ = "cannot open file for reading";
            return {};
        }

        std::string buffer;
        buffer.reserve(1 << 20);
        char chunk[1 << 16];
        while (buffer.size() < kMaxScanBytes && stream) {
            stream.read(chunk, sizeof(chunk));
            const std::streamsize read = stream.gcount();
            if (read <= 0) {
                break;
            }
            buffer.append(chunk, static_cast<std::size_t>(read));
        }

        std::error_code ec;
        const std::uint64_t fileSize = std::filesystem::file_size(file, ec);
        const std::uint64_t effectiveSize = ec ? buffer.size() : fileSize;

        std::string error;
        const auto matches = miniyara::evaluate(rules_, buffer, effectiveSize, error);
        if (!error.empty()) {
            lastError_ = error;
        }
        return toPatternMatches(matches);
    }

    [[nodiscard]] std::string statusText() const override {
        // The built-in engine implements a documented subset of the YARA
        // language. It is never presented as a complete YARA implementation.
        return "built-in fallback engine with a reduced YARA feature set (" + std::to_string(supportedRules_) +
               " of " + std::to_string(rules_.size()) + " rules from " + text::pathToUtf8(rulesDirectory_) + ")";
    }

    [[nodiscard]] const std::string& lastError() const override { return lastError_; }

    // Every rule that could not be parsed (or that uses syntax the built-in
    // engine does not support) is reported here. Silently skipping a rule
    // would present an incomplete rule set as a complete analysis.
    [[nodiscard]] std::vector<std::string> warnings() const override {
        std::vector<std::string> collected = errors_;
        if (!lastError_.empty()) {
            collected.push_back(lastError_);
        }
        return collected;
    }

    void addWarning(const std::string& warning) override {
        if (!warning.empty() && std::find(errors_.begin(), errors_.end(), warning) == errors_.end()) {
            errors_.push_back(warning);
        }
    }

    [[nodiscard]] std::size_t compileOperations() const override { return compileOperations_; }

    [[nodiscard]] const std::vector<std::string>& errors() const { return errors_; }

private:
    std::filesystem::path rulesDirectory_;
    std::vector<miniyara::Rule> rules_;
    std::vector<std::string> errors_;
    std::string lastError_;
    std::size_t compileOperations_{0};
    std::size_t supportedRules_{0};
};

// ---------------------------------------------------------------------------
// Official YARA command line tool
// ---------------------------------------------------------------------------
class YaraCliScanner final : public IPatternScanner {
public:
    explicit YaraCliScanner(std::filesystem::path executable,
                            std::filesystem::path rulesDirectory = std::filesystem::path())
        : executable_(std::move(executable)),
          rulesDirectory_(std::move(rulesDirectory)) {
        if (rulesDirectory_.empty()) {
            rulesDirectory_ = DependencyRegistry::instance().rulesDirectory();
        }
    }

    [[nodiscard]] std::string name() const override { return "yara-cli"; }

    [[nodiscard]] bool available() const override {
        return std::filesystem::is_regular_file(executable_);
    }

    [[nodiscard]] std::vector<PatternMatch> scan(const std::filesystem::path& file) override {
        lastError_.clear();
        std::vector<PatternMatch> matches;

        std::error_code ec;
        if (!std::filesystem::is_directory(rulesDirectory_, ec) || ec) {
            lastError_ = "YARA rules directory not found: " + text::pathToUtf8(rulesDirectory_);
            return matches;
        }

        std::vector<std::filesystem::path> ruleFiles;
        for (const auto& entry : std::filesystem::directory_iterator(rulesDirectory_, ec)) {
            if (entry.is_regular_file() && entry.path().extension() == ".yar") {
                ruleFiles.push_back(entry.path());
            }
        }
        if (ruleFiles.empty()) {
            lastError_ = "no YARA rule files found in " + text::pathToUtf8(rulesDirectory_);
            return matches;
        }
        std::sort(ruleFiles.begin(), ruleFiles.end());

        // One invocation per rule file keeps the output format stable and
        // keeps the arguments short.
        for (const auto& ruleFile : ruleFiles) {
            const ProcessResult result =
                runProcess(executable_, {text::pathToUtf8(ruleFile), text::pathToUtf8(file)},
                           std::chrono::seconds(30));
            if (!result.started) {
                lastError_ = result.errorMessage;
                continue;
            }
            if (result.timedOut) {
                lastError_ = "yara timed out for rule file " + text::pathToUtf8(ruleFile.filename());
                continue;
            }
            std::istringstream stream(result.stdoutText);
            std::string line;
            while (std::getline(stream, line)) {
                line = text::trim(line);
                if (line.empty()) {
                    continue;
                }
                const std::size_t separator = line.find(' ');
                std::string ruleName = separator == std::string::npos ? line : line.substr(0, separator);
                std::string target = separator == std::string::npos ? std::string() : line.substr(separator + 1);
                PatternMatch match;
                match.ruleName = ruleName;
                match.ruleId = ruleName;
                match.category = "yara";
                match.severity = "medium";
                match.description = "YARA rule '" + ruleName + "' matched";
                match.matchedStrings.push_back(target);
                matches.push_back(std::move(match));
            }
        }
        return matches;
    }

    [[nodiscard]] std::string statusText() const override {
        return "YARA command line tool (" + text::pathToUtf8(executable_) + ")";
    }

    [[nodiscard]] const std::string& lastError() const override { return lastError_; }

    [[nodiscard]] std::vector<std::string> warnings() const override {
        if (lastError_.empty()) {
            return {};
        }
        return {lastError_};
    }

private:
    std::filesystem::path executable_;
    std::filesystem::path rulesDirectory_;
    std::string lastError_;
};

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------
std::unique_ptr<IPatternScanner> createPatternScanner() {
    return createPatternScanner(DependencyRegistry::instance().rulesDirectory());
}

std::unique_ptr<IPatternScanner> createPatternScanner(const std::filesystem::path& rulesDirectory) {
    // The native engine is preferred: it is linked into the executable, it
    // supports the complete YARA language and it does not start a process per
    // rule file per evidence file.
    if (auto native = createNativePatternScanner(rulesDirectory)) {
        if (native->available()) {
            return native;
        }
        // The native engine could not compile the rule set. The built-in
        // engine takes over, but the problems of the native engine (a syntax
        // error with the file that caused it) are carried over, so that an
        // incomplete rule set is never presented as a complete analysis.
        auto fallback = std::make_unique<MiniYaraScanner>(rulesDirectory);
        for (const auto& warning : native->warnings()) {
            fallback->addWarning(warning);
        }
        return fallback;
    }

    // The build does not contain libyara: the official command line tool is
    // the next best choice.
    if (const auto yaraPath = DependencyRegistry::instance().yaraPath()) {
        auto scanner = std::make_unique<YaraCliScanner>(*yaraPath, rulesDirectory);
        if (scanner->available()) {
            return scanner;
        }
    }
    return std::make_unique<MiniYaraScanner>(rulesDirectory);
}

std::unique_ptr<IPatternScanner> createBuiltinPatternScanner() {
    return std::make_unique<MiniYaraScanner>(DependencyRegistry::instance().rulesDirectory());
}

std::unique_ptr<IPatternScanner> createBuiltinPatternScanner(const std::filesystem::path& rulesDirectory) {
    return std::make_unique<MiniYaraScanner>(rulesDirectory);
}

} // namespace meowsec
