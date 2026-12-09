// Tests of the native YARA engine (libyara) and of the fallback to the
// built-in engine.
//
// The tests cover: the compilation of the rule set, several rule files, a
// rule file with a syntax error, matching and non matching files, the reuse
// of the compiled rule set over several files, runtime failures, the
// activation of the fallback and the deployment of the portable folder.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/detection.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>

namespace {

bool contains(const std::vector<std::string>& values, const std::string& needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

bool mentions(const std::vector<std::string>& values, const std::string& needle) {
    for (const auto& value : values) {
        if (value.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// Counts the findings of a scan of one file.
std::size_t countMatches(const std::vector<meowsec::PatternMatch>& matches, const std::string& ruleName) {
    return static_cast<std::size_t>(
        std::count_if(matches.begin(), matches.end(),
                      [&ruleName](const meowsec::PatternMatch& match) { return match.ruleName == ruleName; }));
}

struct ProcessResult {
    int exitCode{-1};
    std::string output;
    DWORD launchError{0};
};

// Runs a program in a given working directory. The portable deployment is
// tested from a directory that does not contain the runtime libraries: they
// have to be found next to the executable.
ProcessResult runInDirectory(const std::filesystem::path& executable,
                             const std::vector<std::wstring>& arguments,
                             const std::filesystem::path& workingDirectory) {
    ProcessResult result;
    // The test must not write into the history database of the user.
    meowtest::redirectHistoryToTemporaryFile();

    std::wstring commandLine = L"\"" + executable.wstring() + L"\"";
    for (const auto& argument : arguments) {
        commandLine += L" \"";
        commandLine += argument;
        commandLine += L"\"";
    }

    STARTUPINFOW startupInfo{};
    startupInfo.cb = sizeof(startupInfo);
    startupInfo.dwFlags = STARTF_USESTDHANDLES;
    SECURITY_ATTRIBUTES securityAttributes{};
    securityAttributes.nLength = sizeof(securityAttributes);
    securityAttributes.bInheritHandle = TRUE;
    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &securityAttributes, 0)) {
        return result;
    }
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
    startupInfo.hStdInput = nullptr;
    startupInfo.hStdOutput = writePipe;
    startupInfo.hStdError = writePipe;

    PROCESS_INFORMATION processInfo{};
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    const std::wstring workingDirectoryNative = workingDirectory.wstring();
    if (CreateProcessW(executable.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, workingDirectoryNative.c_str(), &startupInfo, &processInfo) == FALSE) {
        result.launchError = GetLastError();
        CloseHandle(readPipe);
        CloseHandle(writePipe);
        return result;
    }

    CloseHandle(writePipe);
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
        result.output.append(buffer, read);
    }
    CloseHandle(readPipe);
    WaitForSingleObject(processInfo.hProcess, 60000);
    DWORD exitCode = 1;
    GetExitCodeProcess(processInfo.hProcess, &exitCode);
    result.exitCode = static_cast<int>(exitCode);
    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);
    return result;
}

} // namespace

int main() {
    const auto directory = meowtest::temporaryDirectory("native-yara");
    const auto rulesDirectory = directory / "rules";
    std::filesystem::create_directories(rulesDirectory);

    // -----------------------------------------------------------------------
    // The shipped demonstration rules compile with the native engine.
    // -----------------------------------------------------------------------
    {
        auto scanner = meowsec::createNativePatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            CHECK(scanner->available());
            CHECK_EQ(scanner->name(), std::string("meowsec-libyara"));
            CHECK(scanner->statusText().find("native YARA engine") != std::string::npos);
            CHECK(scanner->lastError().empty());
            CHECK(scanner->warnings().empty());
        }
    }

    // -----------------------------------------------------------------------
    // The rule set of the delivery: two files, they are compiled together.
    // -----------------------------------------------------------------------
    {
        auto scanner = meowsec::createNativePatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            CHECK(scanner->available());
            const auto warnings = scanner->warnings();
            CHECK(warnings.empty());
            // The demonstration rules: four file type rules and three marker
            // rules.
            CHECK(scanner->statusText().find("7 rules") != std::string::npos);
        }
    }

    // -----------------------------------------------------------------------
    // A matching and a non matching file.
    // -----------------------------------------------------------------------
    {
        auto scanner = meowsec::createNativePatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            const auto executable = meowtest::writeFile(directory / "sample.exe", std::string("MZ") + std::string(64, '\0'));
            const auto text = meowtest::writeFile(directory / "sample.txt", "nothing to see here");
            const auto marker = meowtest::writeFile(directory / "marker.txt", "prefix MEOWSEC_TEST_MARKER suffix");

            const auto executableMatches = scanner->scan(executable);
            CHECK_EQ(countMatches(executableMatches, "MeowSec_Demo_PE_Executable"), static_cast<std::size_t>(1));
            CHECK_EQ(countMatches(executableMatches, "MeowSec_Demo_Zip_Container"), static_cast<std::size_t>(0));

            const auto textMatches = scanner->scan(text);
            CHECK(textMatches.empty());

            const auto markerMatches = scanner->scan(marker);
            CHECK_EQ(countMatches(markerMatches, "MeowSec_Demo_Text_Marker"), static_cast<std::size_t>(1));
            if (!markerMatches.empty()) {
                CHECK_EQ(markerMatches.front().severity, std::string("info"));
                CHECK_EQ(markerMatches.front().description,
                         std::string("File contains the MeowSec test marker"));
                CHECK_EQ(markerMatches.front().category, std::string("yara"));
                // The rule file of the rule is known.
                CHECK(markerMatches.front().ruleFile.find("demo_markers.yar") != std::string::npos);
                // The offset of the first matched string is reported.
                CHECK(markerMatches.front().offset.has_value());
            }
        }
    }

    // -----------------------------------------------------------------------
    // Several rule files, one of them with a syntax error. The error is
    // attributed to the file that caused it and the other files are still
    // used.
    // -----------------------------------------------------------------------
    {
        const auto mixed = directory / "mixed-rules";
        std::filesystem::create_directories(mixed);
        meowtest::writeFile(mixed / "good.yar", R"(
rule MeowSec_Test_Good
{
    meta:
        description = "a valid rule"
        severity = "low"
    strings:
        $a = "MEOWSEC_GOOD"
    condition:
        $a
}
)");
        meowtest::writeFile(mixed / "broken.yar", R"(
rule MeowSec_Test_Broken
{
    strings:
        $a = "unterminated
    condition:
        $a
)");

        auto scanner = meowsec::createNativePatternScanner(mixed);
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            CHECK(scanner->available());
            const auto warnings = scanner->warnings();
            // The syntax error is reported with the file name.
            CHECK(mentions(warnings, "broken.yar"));
            // The valid file was still compiled.
            const auto sample = meowtest::writeFile(directory / "good.txt", "MEOWSEC_GOOD");
            const auto matches = scanner->scan(sample);
            CHECK_EQ(countMatches(matches, "MeowSec_Test_Good"), static_cast<std::size_t>(1));
        }
    }

    // -----------------------------------------------------------------------
    // A rule set that cannot be compiled at all: the native engine is not
    // available and the factory falls back to the built-in engine. The
    // problems of the native engine are carried over.
    // -----------------------------------------------------------------------
    {
        const auto broken = directory / "broken-rules";
        std::filesystem::create_directories(broken);
        meowtest::writeFile(broken / "broken.yar", "this is not a rule at all");

        auto native = meowsec::createNativePatternScanner(broken);
        CHECK(native != nullptr);
        if (native != nullptr) {
            CHECK(!native->available());
            CHECK(!native->warnings().empty());
        }

        auto fallback = meowsec::createPatternScanner(broken);
        CHECK(fallback != nullptr);
        if (fallback != nullptr) {
            // The built-in engine is used and it is named as such: it is never
            // presented as a complete YARA implementation.
            CHECK_EQ(fallback->name(), std::string("meowsec-builtin-yara"));
            CHECK(fallback->statusText().find("fallback") != std::string::npos);
            CHECK(fallback->statusText().find("reduced") != std::string::npos);
            // The error of the native engine was not lost.
            CHECK(mentions(fallback->warnings(), "broken.yar"));
        }
    }

    // -----------------------------------------------------------------------
    // The built-in engine is available on its own and parses the demo rules.
    // -----------------------------------------------------------------------
    {
        auto builtin = meowsec::createBuiltinPatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(builtin != nullptr);
        if (builtin != nullptr) {
            CHECK(builtin->available());
            const auto marker = meowtest::writeFile(directory / "marker2.txt", "MEOWSEC_TEST_MARKER");
            const auto matches = builtin->scan(marker);
            CHECK_EQ(countMatches(matches, "MeowSec_Demo_Text_Marker"), static_cast<std::size_t>(1));
        }
    }

    // -----------------------------------------------------------------------
    // Runtime failures are reported, not hidden.
    // -----------------------------------------------------------------------
    {
        auto scanner = meowsec::createNativePatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            const auto missing = scanner->scan(directory / "does-not-exist.bin");
            CHECK(missing.empty());
            CHECK(!scanner->lastError().empty());
            CHECK(scanner->statusText().find("native YARA engine") != std::string::npos);

            const auto directoryScan = scanner->scan(directory);
            CHECK(directoryScan.empty());
            CHECK(!scanner->lastError().empty());
        }
    }

    // -----------------------------------------------------------------------
    // A rule that matches several strings produces one finding, not one
    // finding per string.
    // -----------------------------------------------------------------------
    {
        const auto duplicate = directory / "duplicate-rules";
        std::filesystem::create_directories(duplicate);
        meowtest::writeFile(duplicate / "duplicate.yar", R"(
rule MeowSec_Test_Duplicate
{
    meta:
        description = "two strings match"
    strings:
        $a = "FIRST_MARKER"
        $b = "SECOND_MARKER"
    condition:
        any of them
}
)");

        auto scanner = meowsec::createNativePatternScanner(duplicate);
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            const auto sample = meowtest::writeFile(directory / "duplicate.txt", "FIRST_MARKER and SECOND_MARKER");
            const auto matches = scanner->scan(sample);
            CHECK_EQ(matches.size(), static_cast<std::size_t>(1));
            CHECK_EQ(countMatches(matches, "MeowSec_Test_Duplicate"), static_cast<std::size_t>(1));
            if (!matches.empty()) {
                CHECK_EQ(matches.front().matchedStrings.size(), static_cast<std::size_t>(2));
            }
        }
    }

    // -----------------------------------------------------------------------
    // The rule set is compiled once and reused for every file of a run.
    // -----------------------------------------------------------------------
    {
        auto scanner = meowsec::createNativePatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            const auto first = meowtest::writeFile(directory / "first.txt", "MEOWSEC_TEST_MARKER");
            const auto second = meowtest::writeFile(directory / "second.txt", "MEOWSEC_TEST_MARKER");
            const auto third = meowtest::writeFile(directory / "third.txt", "no marker here");

            CHECK_EQ(countMatches(scanner->scan(first), "MeowSec_Demo_Text_Marker"), static_cast<std::size_t>(1));
            CHECK_EQ(countMatches(scanner->scan(second), "MeowSec_Demo_Text_Marker"), static_cast<std::size_t>(1));
            CHECK(scanner->scan(third).empty());
            // The rule set was compiled exactly once, not once per file.
            CHECK_EQ(scanner->compileOperations(), static_cast<std::size_t>(1));
        }
    }

    // -----------------------------------------------------------------------
    // A large file is scanned without being read into the heap: the evidence
    // is mapped.
    // -----------------------------------------------------------------------
    {
        auto scanner = meowsec::createNativePatternScanner(std::string(MEOWSEC_TEST_RULES_DIR));
        CHECK(scanner != nullptr);
        if (scanner != nullptr) {
            const auto largeFile = directory / "large.bin";
            {
                std::ofstream stream(largeFile, std::ios::binary | std::ios::trunc);
                const std::string block(1024 * 1024, 'A');
                for (int index = 0; index < 16; ++index) {
                    stream.write(block.data(), static_cast<std::streamsize>(block.size()));
                }
                stream.write("MEOWSEC_TEST_MARKER", 19);
            }
            const auto matches = scanner->scan(largeFile);
            CHECK_EQ(countMatches(matches, "MeowSec_Demo_Text_Marker"), static_cast<std::size_t>(1));
        }
    }

    // -----------------------------------------------------------------------
    // A rule with a regular expression: the native engine supports it, the
    // built-in engine reports it as unsupported. The difference is documented
    // (docs/TECHNICAL_DECISIONS.md).
    // -----------------------------------------------------------------------
    {
        const auto regexRules = directory / "regex-rules";
        std::filesystem::create_directories(regexRules);
        meowtest::writeFile(regexRules / "regex.yar", R"(
rule MeowSec_Test_Regex
{
    meta:
        description = "regular expression"
    strings:
        $re = /MEOWSEC_MARKER_[0-9]+/
    condition:
        $re
}
)");

        auto native = meowsec::createNativePatternScanner(regexRules);
        CHECK(native != nullptr);
        if (native != nullptr) {
            CHECK(native->available());
            CHECK(native->warnings().empty());
            const auto sample = meowtest::writeFile(directory / "regex.txt", "value MEOWSEC_MARKER_42 end");
            CHECK_EQ(countMatches(native->scan(sample), "MeowSec_Test_Regex"), static_cast<std::size_t>(1));
        }

        auto builtin = meowsec::createBuiltinPatternScanner(regexRules);
        CHECK(builtin != nullptr);
        if (builtin != nullptr) {
            // The built-in engine does not support regular expressions and says
            // so; it does not pretend the rule was analysed. The engine is not
            // available, because none of its rules can be evaluated.
            CHECK(!builtin->available());
            CHECK(mentions(builtin->warnings(), "regular expressions are not supported"));
            CHECK(mentions(builtin->warnings(), "was skipped"));
        }
    }

    // -----------------------------------------------------------------------
    // The version of the engine is reported.
    // -----------------------------------------------------------------------
    {
        CHECK(meowsec::nativeYaraAvailable());
        const std::string version = meowsec::nativeYaraVersion();
        CHECK(!version.empty());
        CHECK(version.find("4.") == 0);
    }

    // -----------------------------------------------------------------------
    // The portable deployment: the executable, the runtime libraries and the
    // rules are copied into a new directory and started with a minimal PATH.
    // The runtime libraries have to be found next to the executable.
    // -----------------------------------------------------------------------
    {
        const std::filesystem::path executable(MEOWSEC_EXE_PATH);
        const auto portable = directory / "portable";
        std::filesystem::create_directories(portable);
        std::filesystem::copy_file(executable, portable / "meowsec.exe");
        std::size_t copiedLibraries = 0;
        for (const auto& entry : std::filesystem::directory_iterator(executable.parent_path())) {
            if (entry.is_regular_file() && entry.path().extension() == ".dll") {
                std::filesystem::copy_file(entry.path(), portable / entry.path().filename());
                ++copiedLibraries;
            }
        }
        std::filesystem::create_directories(portable / "resources");
        std::filesystem::copy(std::string(MEOWSEC_TEST_RULES_DIR), portable / "resources" / "yara_rules",
                              std::filesystem::copy_options::recursive);
        // The OpenSSL runtime belongs to the native YARA engine.
        CHECK(copiedLibraries >= 1);

        const auto sample = meowtest::writeFile(portable / "evidence.txt", "MEOWSEC_TEST_MARKER");

        // The program is started in a directory that does not contain the
        // runtime libraries. The OpenSSL DLL therefore has to be found next to
        // the executable of the portable folder.
        const auto result = runInDirectory(portable / "meowsec.exe",
                                           {L"analyze", sample.wstring(), L"--compact", L"--history-db",
                                            (portable / "history.db").wstring()},
                                           std::filesystem::path("C:\\Windows\\System32"));
        if (result.exitCode != 0) {
            std::cerr << "launch error: " << result.launchError << std::endl;
        }
        CHECK_EQ(result.exitCode, 0);
        // The native engine was used in the portable folder.
        CHECK(result.output.find("meowsec-libyara") != std::string::npos);
        CHECK(result.output.find("MeowSec_Demo_Text_Marker") != std::string::npos);
    }

    // -----------------------------------------------------------------------
    // The regression of finding F-7: the released binary must not carry the
    // path of the machine that built it. A path of the build tree in the
    // binary means that the fallback of the rule directory only works on
    // that machine and that the package leaks the layout of the developer's
    // disk.
    // -----------------------------------------------------------------------
    {
        const std::filesystem::path executable(MEOWSEC_EXE_PATH);
        std::ifstream stream(executable, std::ios::binary);
        CHECK(stream.good());
        const std::string bytes((std::istreambuf_iterator<char>(stream)),
                                std::istreambuf_iterator<char>());
        // The path of the source tree of this build must not be in the
        // executable.
        CHECK(bytes.find(std::string(MEOWSEC_TEST_RULES_DIR)) == std::string::npos);
        // No absolute path of a user directory at all.
        CHECK(bytes.find("C:/Users/") == std::string::npos);
        CHECK(bytes.find("C:\\Users\\") == std::string::npos);
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("native_yara");
}
