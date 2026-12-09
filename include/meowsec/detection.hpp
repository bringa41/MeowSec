// Interfaces that isolate the external pattern matching engines.
#pragma once

#include "meowsec/models.hpp"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace meowsec {

struct PatternMatch {
    std::string ruleName;
    std::string ruleId;
    // The rule file the rule comes from (empty when the engine does not
    // provide this information).
    std::string ruleFile;
    std::string category;
    std::string severity{"medium"};
    std::string description;
    std::string metaDescription;
    std::vector<std::string> matchedStrings;
    std::optional<std::uint64_t> offset{};
};

class IPatternScanner {
public:
    virtual ~IPatternScanner() = default;

    [[nodiscard]] virtual std::string name() const = 0;
    [[nodiscard]] virtual bool available() const = 0;

    // Scans a single file. Never throws; failures are reported through the
    // returned matches and the scanner status.
    virtual std::vector<PatternMatch> scan(const std::filesystem::path& file) = 0;

    // Human readable status (for example "yara 4.3.0" or "built-in engine").
    [[nodiscard]] virtual std::string statusText() const = 0;

    // Last error message, empty when the last run succeeded.
    [[nodiscard]] virtual const std::string& lastError() const = 0;

    // Non fatal problems of the scanner or of the rule set: rules that could
    // not be parsed, unsupported rule syntax, a missing rule directory.
    // They are surfaced in the report so that a partial rule set is never
    // presented as a complete analysis.
    [[nodiscard]] virtual std::vector<std::string> warnings() const { return {}; }

    // Adds a warning that was produced by another engine. It is used when the
    // native engine could not compile the rule set and the built-in engine
    // takes over: the problems of the native engine must not be lost.
    virtual void addWarning(const std::string& warning) { (void)warning; }

    // The number of times the rule set was compiled during the life of the
    // scanner. A healthy run compiles the rule set exactly once, even when
    // many files are scanned.
    [[nodiscard]] virtual std::size_t compileOperations() const { return 0; }
};

// Creates the best available scanner: the native YARA engine (libyara) if
// the build contains it, otherwise the official YARA binary when it is
// installed, otherwise the built-in engine with a reduced feature set.
[[nodiscard]] std::unique_ptr<IPatternScanner> createPatternScanner();
[[nodiscard]] std::unique_ptr<IPatternScanner> createBuiltinPatternScanner();

// The native engine (libyara is linked into the executable). Returns nullptr
// when the build does not contain libyara.
[[nodiscard]] std::unique_ptr<IPatternScanner> createNativePatternScanner();
[[nodiscard]] bool nativeYaraAvailable();
[[nodiscard]] std::string nativeYaraVersion();

// Variants that use an explicit rule directory (used by the tests and by
// tools that ship their own rule set).
[[nodiscard]] std::unique_ptr<IPatternScanner> createPatternScanner(const std::filesystem::path& rulesDirectory);
[[nodiscard]] std::unique_ptr<IPatternScanner> createBuiltinPatternScanner(const std::filesystem::path& rulesDirectory);
[[nodiscard]] std::unique_ptr<IPatternScanner> createNativePatternScanner(const std::filesystem::path& rulesDirectory);

} // namespace meowsec
