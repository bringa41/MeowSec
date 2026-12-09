// The native YARA engine.
//
// libyara is linked into the executable (the vcpkg port "yara" builds a
// static library, therefore no YARA DLL has to be deployed). The rule set is
// compiled once when the scanner is created and the compiled rules are reused
// for every file of a run.
//
// The scanner is compiled only if the build found libyara. Without it the
// built-in engine (mini_yara.cpp) takes over; that fallback is reported.
#include "meowsec/detection.hpp"

#ifdef MEOWSEC_WITH_YARA

#include "meowsec/dependency_registry.hpp"
#include "meowsec/logging.hpp"
#include "meowsec/text.hpp"

#include <yara.h>

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

namespace meowsec {

namespace {

// The scan of a single file is aborted after this many seconds.
constexpr int kScanTimeoutSeconds = 30;

// YARA is initialized once per process.
class YaraRuntime {
public:
    static YaraRuntime& instance() {
        static YaraRuntime runtime;
        return runtime;
    }

    [[nodiscard]] bool initialize() {
        if (!initialized_) {
            if (yr_initialize() != ERROR_SUCCESS) {
                return false;
            }
            initialized_ = true;
        }
        return true;
    }

    YaraRuntime(const YaraRuntime&) = delete;
    YaraRuntime& operator=(const YaraRuntime&) = delete;

    ~YaraRuntime() {
        if (initialized_) {
            yr_finalize();
        }
    }

private:
    YaraRuntime() = default;
    bool initialized_{false};
};

// The version of the linked libyara.
std::string yaraVersion() {
    return std::to_string(YR_MAJOR_VERSION) + "." + std::to_string(YR_MINOR_VERSION) + "." +
           std::to_string(YR_MICRO_VERSION);
}

// libyara does not export a function for the message of a scan error, the
// known error codes are translated here.
std::string describeYaraError(int error) {
    if (error == ERROR_SUCCESS) {
        return {};
    }
    std::string message;
    switch (error) {
    case ERROR_INSUFFICIENT_MEMORY:
        message = "not enough memory";
        break;
    case ERROR_COULD_NOT_ATTACH_TO_PROCESS:
        message = "the process could not be attached";
        break;
    case ERROR_COULD_NOT_OPEN_FILE:
        message = "the file could not be opened";
        break;
    case ERROR_COULD_NOT_MAP_FILE:
        message = "the file could not be mapped into memory";
        break;
    case ERROR_INVALID_FILE:
        message = "the file is invalid";
        break;
    case ERROR_CORRUPT_FILE:
        message = "the file is corrupt";
        break;
    case ERROR_UNSUPPORTED_FILE_VERSION:
        message = "the file version is not supported";
        break;
    case ERROR_INVALID_REGULAR_EXPRESSION:
        message = "the rule contains an invalid regular expression";
        break;
    case ERROR_INVALID_HEX_STRING:
        message = "the rule contains an invalid hex string";
        break;
    case ERROR_SYNTAX_ERROR:
        message = "the rule contains a syntax error";
        break;
    case ERROR_LOOP_NESTING_LIMIT_EXCEEDED:
        message = "the nesting limit of the loops is exceeded";
        break;
    case ERROR_DUPLICATED_IDENTIFIER:
        message = "the rule uses an identifier twice";
        break;
    case ERROR_UNDEFINED_STRING:
        message = "the rule uses an undefined string";
        break;
    case ERROR_UNDEFINED_IDENTIFIER:
        message = "the rule uses an undefined identifier";
        break;
    case ERROR_EXEC_STACK_OVERFLOW:
        message = "the execution stack of the rule overflowed";
        break;
    case ERROR_SCAN_TIMEOUT:
        message = "the scan of the file was aborted after the timeout";
        break;
    case ERROR_CALLBACK_ERROR:
        message = "the scan was aborted by the callback";
        break;
    case ERROR_INVALID_ARGUMENT:
        message = "an invalid argument was passed to the scanner";
        break;
    default:
        message = "unknown YARA error";
        break;
    }
    return "YARA error " + std::to_string(error) + ": " + message;
}

// The messages of the compiler. Every entry belongs to one rule file.
struct CompilerMessages {
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

void compilerCallback(int errorLevel, const char* fileName, int lineNumber, const YR_RULE* /*rule*/,
                      const char* message, void* userData) {
    auto* messages = static_cast<CompilerMessages*>(userData);
    if (messages == nullptr) {
        return;
    }
    std::string entry;
    if (fileName != nullptr && *fileName != '\0') {
        entry = std::string("rule file ") + fileName + ":";
        if (lineNumber > 0) {
            entry += std::to_string(lineNumber) + ":";
        }
        entry += " ";
    }
    entry += message != nullptr ? message : "unknown error";
    if (errorLevel == YARA_ERROR_LEVEL_WARNING) {
        messages->warnings.push_back(entry);
    } else {
        messages->errors.push_back(entry);
    }
}

// Collects the matches of one scan. There is one entry per rule, so a rule
// that matches several strings does not produce duplicate findings.
class ScanCollector {
public:
    void onRuleMatching(YR_SCAN_CONTEXT* context, YR_RULE* rule) {
        if (rule == nullptr || rule->identifier == nullptr) {
            return;
        }
        const std::string name = rule->identifier;
        const auto found = index_.find(name);
        if (found != index_.end()) {
            return; // the same rule must not produce a second finding
        }

        PatternMatch match;
        match.ruleName = name;
        match.ruleId = name;
        if (rule->ns != nullptr) {
            match.ruleFile = text::pathToUtf8(fileNameOf(rule));
        }
        match.category = "yara";
        {
            const char* tag = rule->tags;
            if (tag != nullptr && *tag != '\0') {
                match.category = tag;
            }
        }
        YR_META* meta = nullptr;
        yr_rule_metas_foreach(rule, meta) {
            if (meta->identifier == nullptr) {
                continue;
            }
            const std::string key = meta->identifier;
            if (meta->type != META_TYPE_STRING || meta->string == nullptr) {
                continue;
            }
            const std::string value = meta->string;
            if (key == "severity" && !value.empty()) {
                match.severity = value;
            } else if (key == "description" && !value.empty()) {
                match.description = value;
                match.metaDescription = value;
            }
        }
        if (match.description.empty()) {
            match.description = "YARA rule '" + match.ruleName + "' matched";
        }

        // The strings that matched and the offset of the first one.
        if (context != nullptr) {
            YR_STRING* string = nullptr;
            yr_rule_strings_foreach(rule, string) {
                if (string->identifier == nullptr) {
                    continue;
                }
                const std::string identifier = string->identifier;
                YR_MATCH* matched = nullptr;
                yr_string_matches_foreach(context, string, matched) {
                    if (std::find(match.matchedStrings.begin(), match.matchedStrings.end(), identifier) ==
                        match.matchedStrings.end()) {
                        match.matchedStrings.push_back(identifier);
                    }
                    if (!match.offset.has_value()) {
                        match.offset = static_cast<std::uint64_t>(matched->base + matched->offset);
                    }
                }
            }
        }

        index_.emplace(name, matches_.size());
        matches_.push_back(std::move(match));
    }

    [[nodiscard]] std::vector<PatternMatch> take() { return std::move(matches_); }

private:
    // The name of the rule file is kept in the namespace of the rules.
    static const char* fileNameOf(const YR_RULE* rule) {
        return rule->ns != nullptr && rule->ns->name != nullptr ? rule->ns->name : "";
    }

    std::vector<PatternMatch> matches_;
    std::map<std::string, std::size_t> index_;
};

int scanCallback(YR_SCAN_CONTEXT* context, int message, void* messageData, void* userData) {
    auto* collector = static_cast<ScanCollector*>(userData);
    if (collector == nullptr) {
        return CALLBACK_CONTINUE;
    }
    if (message == CALLBACK_MSG_RULE_MATCHING) {
        collector->onRuleMatching(context, static_cast<YR_RULE*>(messageData));
    }
    return CALLBACK_CONTINUE;
}

// A read only memory mapping of a file. The evidence is not read into the
// heap; the scanner works directly on the mapped pages. The wide character
// API is used so that file names outside of ASCII are supported. (The
// yr_rules_scan_file() of YARA opens the file with the code page of the
// system and would fail on such names.)
class MappedFile {
public:
    explicit MappedFile(const std::filesystem::path& path) {
        const std::wstring native = path.wstring();
        file_ = CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file_ == INVALID_HANDLE_VALUE) {
            error_ = "cannot open file for reading";
            return;
        }

        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file_, &size)) {
            error_ = "cannot determine the size of the file";
            return;
        }
        size_ = static_cast<std::size_t>(size.QuadPart);
        if (size_ == 0) {
            // An empty file cannot be mapped; YARA is called with an empty
            // buffer instead.
            return;
        }

        mapping_ = CreateFileMappingW(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (mapping_ == nullptr) {
            error_ = "cannot map the file into memory";
            return;
        }
        view_ = MapViewOfFile(mapping_, FILE_MAP_READ, 0, 0, 0);
        if (view_ == nullptr) {
            error_ = "cannot map the file into memory";
        }
    }

    ~MappedFile() {
        if (view_ != nullptr) {
            UnmapViewOfFile(view_);
        }
        if (mapping_ != nullptr) {
            CloseHandle(mapping_);
        }
        if (file_ != INVALID_HANDLE_VALUE && file_ != nullptr) {
            CloseHandle(file_);
        }
    }

    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    [[nodiscard]] bool valid() const { return error_.empty(); }
    [[nodiscard]] const std::string& error() const { return error_; }
    [[nodiscard]] const unsigned char* data() const { return static_cast<const unsigned char*>(view_); }
    [[nodiscard]] std::size_t size() const { return size_; }

private:
    HANDLE file_{INVALID_HANDLE_VALUE};
    HANDLE mapping_{nullptr};
    void* view_{nullptr};
    std::size_t size_{0};
    std::string error_;
};

// Compiles one rule file. The messages of the compiler carry the name of the
// file and the line, so that a syntax error can be attributed.
bool compileFile(const std::filesystem::path& file, const std::string& namespace_, CompilerMessages& messages) {
    YR_COMPILER* compiler = nullptr;
    if (yr_compiler_create(&compiler) != 0 || compiler == nullptr) {
        messages.errors.push_back("the YARA compiler could not be created");
        return false;
    }
    yr_compiler_set_callback(compiler, compilerCallback, &messages);

    const std::wstring nativePath = file.wstring();
    FILE* handle = _wfopen(nativePath.c_str(), L"rb");
    if (handle == nullptr) {
        messages.errors.push_back("rule file " + text::pathToUtf8(file) + ": the file could not be opened");
        yr_compiler_destroy(compiler);
        return false;
    }

    const std::string fileName = text::pathToUtf8(file.filename());
    const int result = yr_compiler_add_file(compiler, handle, namespace_.c_str(), fileName.c_str());
    fclose(handle);
    yr_compiler_destroy(compiler);

    if (result != 0 && messages.errors.empty()) {
        messages.errors.push_back("rule file " + text::pathToUtf8(file) + ": the rules could not be compiled");
    }
    return result == 0;
}

} // namespace

// ---------------------------------------------------------------------------
// Native engine
// ---------------------------------------------------------------------------
class NativeYaraScanner final : public IPatternScanner {
public:
    NativeYaraScanner() : NativeYaraScanner(DependencyRegistry::instance().rulesDirectory()) {}

    explicit NativeYaraScanner(std::filesystem::path rulesDirectory) : rulesDirectory_(std::move(rulesDirectory)) {
        if (!YaraRuntime::instance().initialize()) {
            errors_.push_back("the native YARA engine could not be initialized");
            logging::error("the native YARA engine could not be initialized");
            return;
        }
        compileRules();
        logging::info("the native YARA engine was initialised with " + std::to_string(ruleCount_) + " rules");
    }

    ~NativeYaraScanner() override {
        if (rules_ != nullptr) {
            yr_rules_destroy(rules_);
            rules_ = nullptr;
        }
    }

    NativeYaraScanner(const NativeYaraScanner&) = delete;
    NativeYaraScanner& operator=(const NativeYaraScanner&) = delete;

    [[nodiscard]] std::string name() const override { return "meowsec-libyara"; }

    [[nodiscard]] bool available() const override { return rules_ != nullptr; }

    [[nodiscard]] std::vector<PatternMatch> scan(const std::filesystem::path& file) override {
        lastError_.clear();
        std::vector<PatternMatch> matches;
        if (rules_ == nullptr) {
            lastError_ = "no YARA rules compiled";
            return matches;
        }

        const MappedFile mapped(file);
        if (!mapped.valid()) {
            lastError_ = mapped.error();
            return matches;
        }

        ScanCollector collector;
        static const unsigned char empty = 0;
        const unsigned char* buffer = mapped.data() != nullptr ? mapped.data() : &empty;
        const std::size_t size = mapped.data() != nullptr ? mapped.size() : 0;

        const int result = yr_rules_scan_mem(rules_, buffer, size, SCAN_FLAGS_REPORT_RULES_MATCHING, scanCallback,
                                             &collector, kScanTimeoutSeconds);
        if (result != ERROR_SUCCESS) {
            lastError_ = describeYaraError(result);
            return {};
        }
        return collector.take();
    }

    [[nodiscard]] std::string statusText() const override {
        return "native YARA engine " + yaraVersion() + " (" + std::to_string(ruleCount_) +
               " rules from " + text::pathToUtf8(rulesDirectory_) + ")";
    }

    [[nodiscard]] const std::string& lastError() const override { return lastError_; }

    [[nodiscard]] std::vector<std::string> warnings() const override {
        std::vector<std::string> collected = errors_;
        if (!lastError_.empty()) {
            collected.push_back(lastError_);
        }
        return collected;
    }

    void addWarning(const std::string& warning) override {
        if (!warning.empty()) {
            errors_.push_back(warning);
        }
    }

    [[nodiscard]] std::size_t compileOperations() const override { return compileOperations_; }

    [[nodiscard]] std::size_t ruleCount() const { return ruleCount_; }
    [[nodiscard]] std::size_t compiledFileCount() const { return compiledFiles_; }

private:
    void compileRules() {
        ++compileOperations_;
        std::error_code ec;
        if (!std::filesystem::is_directory(rulesDirectory_, ec) || ec) {
            errors_.push_back("YARA rules directory not found: " + text::pathToUtf8(rulesDirectory_));
            return;
        }

        std::vector<std::filesystem::path> files;
        for (const auto& entry : std::filesystem::directory_iterator(rulesDirectory_, ec)) {
            if (entry.is_regular_file() && entry.path().extension() == ".yar") {
                files.push_back(entry.path());
            }
        }
        if (files.empty()) {
            errors_.push_back("no YARA rule files found in " + text::pathToUtf8(rulesDirectory_));
            return;
        }
        std::sort(files.begin(), files.end());

        // First pass: every file is compiled on its own. A file with a syntax
        // error is reported with its name and its line and is left out; the
        // other files are still used. (A YARA compiler must not be used after
        // a failed compilation, so the files are checked separately.)
        std::vector<std::filesystem::path> validFiles;
        for (const auto& file : files) {
            CompilerMessages messages;
            const std::string namespace_ = text::pathToUtf8(file.filename());
            if (compileFile(file, namespace_, messages)) {
                validFiles.push_back(file);
                for (const auto& warning : messages.warnings) {
                    errors_.push_back(warning);
                }
            } else {
                for (const auto& error : messages.errors) {
                    errors_.push_back(error);
                }
            }
        }
        compiledFiles_ = validFiles.size();

        if (validFiles.empty()) {
            errors_.push_back("no YARA rule could be compiled");
            return;
        }

        // Second pass: the valid files are compiled into one rule set, so
        // that the rule set exists exactly once per run and every evidence
        // file is scanned only once.
        YR_COMPILER* compiler = nullptr;
        if (yr_compiler_create(&compiler) != 0 || compiler == nullptr) {
            errors_.push_back("the YARA compiler could not be created");
            return;
        }
        CompilerMessages messages;
        yr_compiler_set_callback(compiler, compilerCallback, &messages);

        bool compiled = false;
        for (const auto& file : validFiles) {
            const std::wstring nativePath = file.wstring();
            FILE* handle = _wfopen(nativePath.c_str(), L"rb");
            if (handle == nullptr) {
                continue;
            }
            const std::string namespace_ = text::pathToUtf8(file.filename());
            const std::string fileName = text::pathToUtf8(file.filename());
            if (yr_compiler_add_file(compiler, handle, namespace_.c_str(), fileName.c_str()) == 0) {
                compiled = true;
            }
            fclose(handle);
        }

        YR_RULES* rules = nullptr;
        const int rulesResult = yr_compiler_get_rules(compiler, &rules);
        yr_compiler_destroy(compiler);

        for (const auto& message : messages.errors) {
            errors_.push_back(message);
        }
        for (const auto& warning : messages.warnings) {
            errors_.push_back(warning);
        }
        if (!compiled || rulesResult != 0 || rules == nullptr) {
            errors_.push_back("no YARA rule could be compiled");
            if (rules != nullptr) {
                yr_rules_destroy(rules);
            }
            return;
        }

        rules_ = rules;
        ruleCount_ = static_cast<std::size_t>(countRules(rules_));
    }

    static int countRules(YR_RULES* rules) {
        int count = 0;
        YR_RULE* rule = nullptr;
        yr_rules_foreach(rules, rule) {
            ++count;
        }
        return count;
    }

    std::filesystem::path rulesDirectory_;
    YR_RULES* rules_{nullptr};
    std::size_t ruleCount_{0};
    std::size_t compiledFiles_{0};
    std::size_t compileOperations_{0};
    std::vector<std::string> errors_;
    std::string lastError_;
};

std::unique_ptr<IPatternScanner> createNativePatternScanner(const std::filesystem::path& rulesDirectory) {
    return std::make_unique<NativeYaraScanner>(rulesDirectory);
}

std::unique_ptr<IPatternScanner> createNativePatternScanner() {
    return std::make_unique<NativeYaraScanner>(DependencyRegistry::instance().rulesDirectory());
}

bool nativeYaraAvailable() {
    return YaraRuntime::instance().initialize();
}

std::string nativeYaraVersion() {
    return yaraVersion();
}

} // namespace meowsec

#else // MEOWSEC_WITH_YARA

// The build does not contain libyara: the native engine is not available and
// the built-in engine takes over. The report says so.
namespace meowsec {

std::unique_ptr<IPatternScanner> createNativePatternScanner() { return nullptr; }

std::unique_ptr<IPatternScanner> createNativePatternScanner(const std::filesystem::path& /*rulesDirectory*/) {
    return nullptr;
}

bool nativeYaraAvailable() { return false; }

std::string nativeYaraVersion() { return {}; }

} // namespace meowsec

#endif // MEOWSEC_WITH_YARA
