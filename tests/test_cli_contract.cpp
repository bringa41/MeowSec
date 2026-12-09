// End to end test of the command line contract.
//
// The Qt front end drives meowsec.exe through QProcess and depends on the
// JSON document on stdout and on the exit codes. This test pins both.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/hash_calculator.hpp"
#include "meowsec/json.hpp"
#include "meowsec/text.hpp"
#include "meowsec/version.hpp"

#include <windows.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

struct CliResult {
    int exitCode{-1};
    std::string stdoutText;
    std::string stderrText;
    bool started{false};
};

CliResult runCli(const std::filesystem::path& executable, const std::vector<std::string>& arguments) {
    CliResult result;
    // The tests must not write into the history database of the user.
    meowtest::redirectHistoryToTemporaryFile();
    std::string commandLine = "\"" + executable.string() + "\"";
    for (const auto& argument : arguments) {
        commandLine += " \"";
        commandLine += argument;
        commandLine += "\"";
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

    if (CreateProcessW(executable.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &startupInfo, &processInfo) == FALSE) {
        CloseHandle(readPipe);
        CloseHandle(writePipe);
        return result;
    }
    result.started = true;
    CloseHandle(writePipe);

    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) != FALSE && read > 0) {
        result.stdoutText.append(buffer, read);
    }
    CloseHandle(readPipe);

    WaitForSingleObject(processInfo.hProcess, 30000);
    DWORD exitCode = 0;
    GetExitCodeProcess(processInfo.hProcess, &exitCode);
    result.exitCode = static_cast<int>(exitCode);
    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);
    return result;
}

std::filesystem::path meowsecExecutable() {
#ifdef MEOWSEC_EXE_PATH
    return std::filesystem::path(MEOWSEC_EXE_PATH);
#else
    return {};
#endif
}

// The same, but with a wide command line. A narrow command line would be
// converted with the code page of the system, a file name outside of the
// ASCII range would arrive mangled at the tool.
CliResult runCliWide(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments) {
    CliResult result;
    // The tests must not write into the history database of the user.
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

    if (CreateProcessW(executable.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &startupInfo, &processInfo) == FALSE) {
        CloseHandle(readPipe);
        CloseHandle(writePipe);
        return result;
    }
    result.started = true;
    CloseHandle(writePipe);

    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) != FALSE && read > 0) {
        result.stdoutText.append(buffer, read);
    }
    CloseHandle(readPipe);

    WaitForSingleObject(processInfo.hProcess, 30000);
    DWORD exitCode = 0;
    GetExitCodeProcess(processInfo.hProcess, &exitCode);
    result.exitCode = static_cast<int>(exitCode);
    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);
    return result;
}

} // namespace

int main() {
    const auto executable = meowsecExecutable();
    if (executable.empty() || !std::filesystem::is_regular_file(executable)) {
        std::cerr << "meowsec.exe was not found - the CLI contract test is skipped\n";
        return meowtest::summary("cli_contract");
    }

    const auto historyDatabase =
        std::filesystem::temp_directory_path() / "meowsec-cli-contract-test.db";
    std::filesystem::remove(historyDatabase);

    // --- version ----------------------------------------------------------
    {
        const auto result = runCli(executable, {"version", "--compact"});
        CHECK(result.started);
        CHECK_EQ(result.exitCode, 0);
        const auto parsed = meowsec::json::parse(result.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsed->at("schema_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(parsed->at("tool").at("name")), std::string("MeowSec"));
        }
    }

    // --- help -------------------------------------------------------------
    {
        const auto result = runCli(executable, {"--help"});
        CHECK_EQ(result.exitCode, 0);
        CHECK(result.stdoutText.find("Usage:") != std::string::npos);
        CHECK(result.stdoutText.find("Exit codes:") != std::string::npos);
    }

    // --- analyse ----------------------------------------------------------
    const auto directory = meowtest::temporaryDirectory("cli-contract");
    const auto evidence = meowtest::writeFile(directory / "evidence.txt", "MeowSec CLI contract test\n");

    {
        const auto result = runCli(executable,
                                   {"analyze", evidence.string(), "--compact",
                                    "--history-db", historyDatabase.string()});
        CHECK_EQ(result.exitCode, 0);
        const auto parsed = meowsec::json::parse(result.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            // The analysis report carries the version 1.1 (the optional
            // format inspection).
            CHECK_EQ(meowsec::json::asString(parsed->at("schema_version")), std::string("1.1"));
            const auto& results = parsed->at("results");
            CHECK_EQ(results.size(), static_cast<std::size_t>(1));
            if (results.size() == 1) {
                CHECK_EQ(meowsec::json::asString(results[0].at("hashes").at("sha256")).size(),
                         static_cast<std::size_t>(64));
                CHECK_EQ(meowsec::json::asString(results[0].at("hashes").at("md5")).size(),
                         static_cast<std::size_t>(32));
                CHECK_EQ(meowsec::json::asString(results[0].at("status")), std::string("ok"));
                // A text file belongs to no optional engine: the key is left
                // out instead of being reported as an empty result.
                CHECK(meowsec::json::find(results[0], "format_extraction") == nullptr);
            }
            // The summary and the disclaimer are part of the contract.
            CHECK(meowsec::json::find(*parsed, "summary") != nullptr);
            CHECK(meowsec::json::find(*parsed, "disclaimer") != nullptr);
        }
    }

    // --- a file name outside of the ASCII range ---------------------------
    {
        // The name is built from a wide string, a narrow string would be
        // converted with the code page of the system.
        const std::filesystem::path unicodeName = std::filesystem::path(L"r\u00e9sum\u00e9 \u6587\u4ef6.txt");
        // Its own directory, the batch scan above counts the files of the
        // other directory.
        const auto unicodeDirectory = meowtest::temporaryDirectory("cli-contract-unicode");
        meowtest::writeFile(unicodeDirectory / unicodeName, "unicode file name\n");
        const std::filesystem::path unicodeTarget = unicodeDirectory / unicodeName;
        const auto result = runCliWide(executable,
                                       {L"analyze", unicodeTarget.wstring(), L"--compact", L"--history-db",
                                        historyDatabase.wstring()});
        CHECK_EQ(result.exitCode, 0);
        const auto parsed = meowsec::json::parse(result.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(parsed->at("results").size(), static_cast<std::size_t>(1));
            if (parsed->at("results").size() == 1) {
                const std::string name = meowsec::json::asString(parsed->at("results")[0].at("name"));
                CHECK(name.find("\xe6\x96\x87\xe4\xbb\xb6") != std::string::npos);
            }
        }
        // The raw output keeps the UTF-8, it is not escaped to \uXXXX.
        CHECK(result.stdoutText.find("\\u00e9") == std::string::npos);
        std::filesystem::remove_all(unicodeDirectory);
    }

    // --- exit codes -------------------------------------------------------
    {
        // A missing target is a target error.
        const auto missing = runCli(executable, {"analyze", (directory / "missing.bin").string()});
        CHECK_EQ(missing.exitCode, 3);

        // An unknown command is a usage error.
        const auto bogus = runCli(executable, {"definitely-not-a-command"});
        CHECK_EQ(bogus.exitCode, 2);

        // A missing argument is a usage error.
        const auto noArgument = runCli(executable, {"analyze"});
        CHECK_EQ(noArgument.exitCode, 2);
    }

    // --- batch ------------------------------------------------------------
    {
        const auto result = runCli(executable,
                                   {"batch", directory.string(), "--compact", "--quiet",
                                    "--history-db", historyDatabase.string()});
        CHECK_EQ(result.exitCode, 0);
        const auto parsed = meowsec::json::parse(result.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(meowsec::json::asInteger(parsed->at("summary").at("files_analyzed")), 1LL);
            // The batch report uses the same schema version and the same
            // shape of the optional format inspection as the analysis report.
            CHECK_EQ(meowsec::json::asString(parsed->at("schema_version")), std::string("1.1"));
            CHECK_EQ(parsed->at("results").size(), static_cast<std::size_t>(1));
            if (parsed->at("results").size() == 1) {
                CHECK(meowsec::json::find(parsed->at("results")[0], "format_extraction") == nullptr);
            }
        }
    }

    // --- the content analyses (phase M11) ----------------------------------
    {
        const auto contentDirectory = meowtest::temporaryDirectory("cli-contract-content");
        std::string content;
        content += "alpha";
        content.push_back('\0');
        content.push_back('\1');
        content += "bravo";
        content.push_back('\0');
        content += "charlie";
        content.push_back('\0');
        content += "delta";
        content.push_back('\0');
        content += "echo";
        content.push_back('\0');
        const auto evidenceFile = meowtest::writeFile(contentDirectory / "evidence.txt", content);
        const auto digestBefore = meowsec::HashCalculator::compute(evidenceFile).sha256;
        const auto timeBefore = std::filesystem::last_write_time(evidenceFile);

        // The strings document.
        const auto strings = runCli(executable,
                                    {"strings", evidenceFile.string(), "--compact", "--history-db",
                                     historyDatabase.string()});
        CHECK_EQ(strings.exitCode, 0);
        const auto parsedStrings = meowsec::json::parse(strings.stdoutText);
        CHECK(parsedStrings.has_value());
        if (parsedStrings.has_value()) {
            // The document family and its own schema version.
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("document_type")),
                     std::string("meowsec-strings"));
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("schema_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("command").at("name")), std::string("strings"));
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("engine").at("name")), std::string("strings"));
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("engine").at("version")),
                     std::string(meowsec::version()));
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("status")), std::string("ok"));
            // The envelope of the released reports is complete.
            for (const char* key : {"tool", "generated_at", "command", "target", "dependencies", "warnings",
                                    "errors", "disclaimer"}) {
                CHECK(meowsec::json::find(*parsedStrings, key) != nullptr);
            }
            // The keys of the family.
            for (const char* key : {"document_type", "options", "strings", "encoding_counts", "truncated",
                                    "limits"}) {
                CHECK(meowsec::json::find(*parsedStrings, key) != nullptr);
            }
            // The target carries the identity of the examined file.
            CHECK_EQ(meowsec::json::asString(parsedStrings->at("target").at("sha256")).size(),
                     static_cast<std::size_t>(64));
            // The applied options are reported.
            CHECK_EQ(meowsec::json::asInteger(parsedStrings->at("options").at("min_length")), 4LL);
            CHECK_EQ(meowsec::json::asInteger(parsedStrings->at("options").at("max_strings")), 10000LL);
            // The strings themselves.
            const auto& entries = parsedStrings->at("strings");
            CHECK_EQ(entries.size(), static_cast<std::size_t>(5));
            if (entries.size() == 5) {
                CHECK_EQ(meowsec::json::asInteger(entries[0].at("offset")), 0LL);
                CHECK_EQ(meowsec::json::asString(entries[0].at("encoding")), std::string("ascii"));
                CHECK_EQ(meowsec::json::asString(entries[0].at("text")), std::string("alpha"));
                CHECK_EQ(meowsec::json::asInteger(entries[1].at("offset")), 7LL);
                CHECK_EQ(meowsec::json::asString(entries[1].at("text")), std::string("bravo"));
            }
            // The counters per encoding.
            CHECK_EQ(meowsec::json::asInteger(parsedStrings->at("encoding_counts").at("ascii")), 5LL);
            CHECK(!meowsec::json::asBoolean(parsedStrings->at("truncated")));
        }

        // The entropy document.
        const auto entropy = runCli(executable,
                                    {"entropy", evidenceFile.string(), "--compact", "--history-db",
                                     historyDatabase.string()});
        CHECK_EQ(entropy.exitCode, 0);
        const auto parsedEntropy = meowsec::json::parse(entropy.stdoutText);
        CHECK(parsedEntropy.has_value());
        if (parsedEntropy.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsedEntropy->at("document_type")), std::string("meowsec-entropy"));
            CHECK_EQ(meowsec::json::asString(parsedEntropy->at("schema_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(parsedEntropy->at("engine").at("name")), std::string("entropy"));
            CHECK_EQ(meowsec::json::asString(parsedEntropy->at("status")), std::string("ok"));
            for (const char* key : {"whole_file", "blocks", "summary", "sampled", "limits", "options"}) {
                CHECK(meowsec::json::find(*parsedEntropy, key) != nullptr);
            }
            CHECK_EQ(meowsec::json::asInteger(parsedEntropy->at("whole_file").at("size_bytes")), 32LL);
            CHECK_EQ(meowsec::json::asInteger(parsedEntropy->at("options").at("block_size")), 4096LL);
            CHECK_EQ(parsedEntropy->at("blocks").size(), static_cast<std::size_t>(1));
            CHECK(!meowsec::json::asBoolean(parsedEntropy->at("sampled")));
        }

        // The read only guarantee: the digest and the modification time of the
        // evidence are identical before and after the two analyses.
        CHECK_EQ(meowsec::HashCalculator::compute(evidenceFile).sha256, digestBefore);
        CHECK(std::filesystem::last_write_time(evidenceFile) == timeBefore);

        // The limit of the number of the strings: the document is complete as
        // a command, the exit code stays 0 and the status says "partial".
        const auto limited = runCli(executable,
                                    {"strings", evidenceFile.string(), "--compact", "--max-strings", "2",
                                     "--history-db", historyDatabase.string()});
        CHECK_EQ(limited.exitCode, 0);
        const auto parsedLimited = meowsec::json::parse(limited.stdoutText);
        CHECK(parsedLimited.has_value());
        if (parsedLimited.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsedLimited->at("status")), std::string("partial"));
            CHECK_EQ(parsedLimited->at("strings").size(), static_cast<std::size_t>(2));
            CHECK(meowsec::json::asBoolean(parsedLimited->at("truncated")));
            CHECK(!parsedLimited->at("warnings").empty());
        }

        // The argument validation (the criterion 24 of the roadmap).
        const auto noTarget = runCli(executable, {"strings"});
        CHECK_EQ(noTarget.exitCode, 2);
        const auto noTargetEntropy = runCli(executable, {"entropy"});
        CHECK_EQ(noTargetEntropy.exitCode, 2);
        const auto unknownOption = runCli(executable, {"strings", evidenceFile.string(), "--unknown"});
        CHECK_EQ(unknownOption.exitCode, 2);
        const auto zeroMinimum = runCli(executable, {"strings", evidenceFile.string(), "--min-length", "0"});
        CHECK_EQ(zeroMinimum.exitCode, 2);
        const auto notANumber = runCli(executable, {"strings", evidenceFile.string(), "--min-length", "abc"});
        CHECK_EQ(notANumber.exitCode, 2);
        const auto notAPowerOfTwo = runCli(executable, {"entropy", evidenceFile.string(), "--block-size", "3000"});
        CHECK_EQ(notAPowerOfTwo.exitCode, 2);
        // An abbreviation is not accepted.
        const auto abbreviation = runCli(executable, {"strings", evidenceFile.string(), "--min-len", "4"});
        CHECK_EQ(abbreviation.exitCode, 2);
        // The option of the other command is not accepted either.
        const auto wrongOption = runCli(executable, {"strings", evidenceFile.string(), "--block-size", "1024"});
        CHECK_EQ(wrongOption.exitCode, 2);

        // The target errors (the criterion 25 of the roadmap).
        const auto missingTarget = runCli(executable, {"strings", (contentDirectory / "missing.bin").string()});
        CHECK_EQ(missingTarget.exitCode, 3);
        const auto directoryTarget = runCli(executable, {"entropy", contentDirectory.string()});
        CHECK_EQ(directoryTarget.exitCode, 3);

        // The file name outside of the ASCII range is handled like in the
        // analysis (the criterion 22 of the roadmap).
        const std::filesystem::path unicodeName =
            std::filesystem::path(L"r\u00e9sum\u00e9 \u6587\u4ef6.txt");
        const auto unicodeDirectory = meowtest::temporaryDirectory("cli-contract-content-unicode");
        meowtest::writeFile(unicodeDirectory / unicodeName, "unicode file name\n");
        const std::filesystem::path unicodeTarget = unicodeDirectory / unicodeName;
        const auto unicode = runCliWide(executable,
                                        {L"strings", unicodeTarget.wstring(), L"--compact", L"--history-db",
                                         historyDatabase.wstring()});
        CHECK_EQ(unicode.exitCode, 0);
        const auto parsedUnicode = meowsec::json::parse(unicode.stdoutText);
        CHECK(parsedUnicode.has_value());
        if (parsedUnicode.has_value()) {
            CHECK_EQ(parsedUnicode->at("strings").size(), static_cast<std::size_t>(1));
        }
        std::filesystem::remove_all(unicodeDirectory);
        std::filesystem::remove_all(contentDirectory);
    }

    // --- the PE inspection (phase M12) -------------------------------------
    {
        const auto peDirectory = meowtest::temporaryDirectory("cli-contract-pe");
        // A small PE image with known values.
        std::string image(0x200, '\0');
        image[0] = 'M';
        image[1] = 'Z';
        image[0x3C] = static_cast<char>(0x80);     // the offset of the PE header
        image[0x80] = 'P';
        image[0x81] = 'E';
        image[0x84] = static_cast<char>(0x4C);     // the machine: x86
        image[0x84 + 1] = static_cast<char>(0x01);
        image[0x84 + 2] = 1;                      // one section
        image[0x84 + 16] = static_cast<char>(0xE0);  // the size of the optional header
        image[0x84 + 17] = static_cast<char>(0x00);
        image[0x98] = static_cast<char>(0x0B);    // the magic: PE32
        image[0x98 + 1] = static_cast<char>(0x01);
        image[0x98 + 28] = static_cast<char>(0x00);  // the image base 0x400000
        image[0x98 + 29] = static_cast<char>(0x00);
        image[0x98 + 30] = static_cast<char>(0x40);
        image[0x98 + 32] = static_cast<char>(0x00);  // the section alignment
        image[0x98 + 33] = static_cast<char>(0x10);
        image[0x98 + 36] = static_cast<char>(0x00);  // the file alignment
        image[0x98 + 37] = static_cast<char>(0x02);
        image[0x98 + 68] = static_cast<char>(3);    // the subsystem: WINDOWS_CUI
        image[0x98 + 92] = 16;                     // the number of the data directories
        const auto peFile = meowtest::writeFile(peDirectory / "sample.exe", image);
        const auto digestBefore = meowsec::HashCalculator::compute(peFile).sha256;

        const auto pe = runCli(executable,
                               {"pe", peFile.string(), "--compact", "--history-db",
                                historyDatabase.string()});
        CHECK_EQ(pe.exitCode, 0);
        CHECK(pe.stderrText.empty());
        const auto parsed = meowsec::json::parse(pe.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsed->at("document_type")), std::string("meowsec-pe"));
            CHECK_EQ(meowsec::json::asString(parsed->at("schema_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(parsed->at("command").at("name")), std::string("pe"));
            CHECK_EQ(meowsec::json::asString(parsed->at("engine").at("name")), std::string("pe-parse"));
            // The key set of the document family.
            for (const char* key : {"document_type", "schema_version", "tool", "generated_at", "command",
                                    "target", "options", "engine", "status", "dos_header", "coff_header",
                                    "optional_header", "entry_point", "sections", "data_directories",
                                    "security_directory", "tls_directory", "debug_directory", "imports",
                                    "exports", "resources", "rich_header", "anomalies", "dependencies",
                                    "warnings", "errors", "disclaimer"}) {
                CHECK(meowsec::json::find(*parsed, key) != nullptr);
            }
            CHECK_EQ(meowsec::json::asInteger(parsed->at("coff_header").at("number_of_sections")), 1LL);
            CHECK_EQ(meowsec::json::asInteger(parsed->at("options").at("max_imports")), 4096LL);
            CHECK_EQ(meowsec::json::asInteger(parsed->at("options").at("max_exports")), 4096LL);
            CHECK_EQ(meowsec::json::asInteger(parsed->at("options").at("max_resources")), 1024LL);
            CHECK_EQ(meowsec::json::asInteger(parsed->at("options").at("max_file_bytes")), 67108864LL);
        }

        // The evidence is not touched.
        const auto digestAfter = meowsec::HashCalculator::compute(peFile).sha256;
        CHECK_EQ(digestAfter, digestBefore);

        // A file that is not a PE image is a result, not an error.
        const auto textFile = meowtest::writeFile(peDirectory / "note.txt", "not an executable\n");
        const auto notPe = runCli(executable,
                                  {"pe", textFile.string(), "--compact", "--history-db",
                                   historyDatabase.string()});
        CHECK_EQ(notPe.exitCode, 0);
        const auto parsedNotPe = meowsec::json::parse(notPe.stdoutText);
        CHECK(parsedNotPe.has_value());
        if (parsedNotPe.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsedNotPe->at("status")), std::string("unsupported"));
        }

        // The argument validation.
        const auto noTarget = runCli(executable, {"pe"});
        CHECK_EQ(noTarget.exitCode, 2);
        const auto unknownOption = runCli(executable, {"pe", peFile.string(), "--unknown"});
        CHECK_EQ(unknownOption.exitCode, 2);
        const auto zeroImports = runCli(executable, {"pe", peFile.string(), "--max-imports", "0"});
        CHECK_EQ(zeroImports.exitCode, 2);
        const auto notANumber = runCli(executable, {"pe", peFile.string(), "--max-exports", "abc"});
        CHECK_EQ(notANumber.exitCode, 2);
        // The option of the other command is not accepted.
        const auto wrongOption = runCli(executable, {"pe", peFile.string(), "--min-length", "4"});
        CHECK_EQ(wrongOption.exitCode, 2);
        const auto wrongOption2 = runCli(executable, {"strings", peFile.string(), "--max-imports", "4"});
        CHECK_EQ(wrongOption2.exitCode, 2);
        // The target errors.
        const auto missingTarget = runCli(executable, {"pe", (peDirectory / "missing.exe").string()});
        CHECK_EQ(missingTarget.exitCode, 3);
        const auto directoryTarget = runCli(executable, {"pe", peDirectory.string()});
        CHECK_EQ(directoryTarget.exitCode, 3);

        std::filesystem::remove_all(peDirectory);
    }

    // --- carve (phase M15) ------------------------------------------------
    {
        const auto carveDirectory = directory / "carve";
        std::filesystem::create_directories(carveDirectory);
        const auto blobFile = carveDirectory / "carrier.bin";
        {
            std::ofstream stream(blobFile, std::ios::binary | std::ios::trunc);
            const std::string pdfPayload =
                "PADDING_HEADER_%PDF-1.4\n1 0 obj\n<<>>\nendobj\nstartxref\n9\n%%EOF\nTRAILING";
            stream.write(pdfPayload.data(), static_cast<std::streamsize>(pdfPayload.size()));
            stream.close();
        }

        // Scan-only mode (default): writes nothing, exit 0, meowsec-carving schema 1.0.
        const auto scanRes = runCli(executable, {"carve", blobFile.string(), "--compact", "--history-db",
                                                 historyDatabase.string()});
        CHECK_EQ(scanRes.exitCode, 0);
        const auto parsedScan = meowsec::json::parse(scanRes.stdoutText);
        CHECK(parsedScan.has_value());
        if (parsedScan.has_value()) {
            CHECK_EQ(meowsec::json::asString(parsedScan->at("document_type")), std::string("meowsec-carving"));
            CHECK_EQ(meowsec::json::asString(parsedScan->at("schema_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(parsedScan->at("status")), std::string("ok"));
            CHECK_EQ(meowsec::json::asInteger(parsedScan->at("summary").at("candidates_valid")), 1LL);
            CHECK(parsedScan->at("exports").empty());
        }

        // Export requires explicit --output-dir; --output-dir requires --export / --export-all.
        CHECK_EQ(runCli(executable, {"carve", blobFile.string(), "--export-all"}).exitCode, 2);
        CHECK_EQ(runCli(executable, {"carve", blobFile.string(), "--output-dir",
                                     (carveDirectory / "out").string()})
                     .exitCode,
                 2);

        // Export with explicit --output-dir succeeds (exit 0) and second run collides (exit 4).
        const auto outDir = carveDirectory / "out";
        const auto exp1 = runCli(executable, {"carve", blobFile.string(), "--export-all", "--output-dir",
                                              outDir.string(), "--compact", "--history-db",
                                              historyDatabase.string()});
        CHECK_EQ(exp1.exitCode, 0);
        const auto exp2 = runCli(executable, {"carve", blobFile.string(), "--export-all", "--output-dir",
                                              outDir.string(), "--compact", "--history-db",
                                              historyDatabase.string()});
        CHECK_EQ(exp2.exitCode, 4);

        // Missing target & directory target -> exit 3.
        CHECK_EQ(runCli(executable, {"carve", (carveDirectory / "missing.bin").string()}).exitCode, 3);
        CHECK_EQ(runCli(executable, {"carve", carveDirectory.string()}).exitCode, 3);

        // M16 regression: version lists existing + additive M7-M15 feature tags.
        const auto verRes = runCli(executable, {"version"});
        CHECK_EQ(verRes.exitCode, 0);
        const auto verJson = meowsec::json::parse(verRes.stdoutText);
        CHECK(verJson.has_value());
        if (verJson.has_value()) {
            const auto& feats = verJson->at("features");
            CHECK(feats.is_array());
            auto hasFeature = [&](const std::string& tag) {
                for (const auto& f : feats) {
                    if (meowsec::json::asString(f) == tag) {
                        return true;
                    }
                }
                return false;
            };
            // Preserved M0 features + additive M7-M15 features.
            CHECK(hasFeature("file-analysis"));
            CHECK(hasFeature("sqlite-history"));
            CHECK(hasFeature("forensic-integrity"));
            CHECK(hasFeature("format-inspection"));
            CHECK(hasFeature("strings-extraction"));
            CHECK(hasFeature("entropy-analysis"));
            CHECK(hasFeature("pe-inspection"));
            CHECK(hasFeature("exiv2-image-metadata"));
            CHECK(hasFeature("mediainfo-media-inspection"));
            CHECK(hasFeature("file-carving"));
        }

        // M16 regression: batch never invokes deep-dive engines (strings, entropy, pe, carve)
        // by default and preserves schema 1.1 key sets.
        const auto batchRes = runCli(executable, {"batch", carveDirectory.string(), "--compact", "--quiet",
                                                  "--history-db", historyDatabase.string()});
        CHECK_EQ(batchRes.exitCode, 0);
        const auto batchJson = meowsec::json::parse(batchRes.stdoutText);
        CHECK(batchJson.has_value());
        if (batchJson.has_value()) {
            CHECK_EQ(meowsec::json::asString(batchJson->at("schema_version")), std::string("1.1"));
            CHECK(!batchJson->contains("document_type"));
            CHECK(!batchJson->contains("candidates"));
            CHECK(!batchJson->contains("strings"));
            CHECK(!batchJson->contains("whole_file"));
            for (const auto& item : batchJson->at("results")) {
                CHECK(!item.contains("strings"));
                CHECK(!item.contains("blocks"));
                CHECK(!item.contains("sections"));
                CHECK(!item.contains("candidates"));
                CHECK(!item.contains("exports"));
            }
        }

        std::filesystem::remove_all(carveDirectory);
    }

    // --- batch with a file that cannot be read ----------------------------
    // The regression documentation of finding F-5. A file that exists but
    // cannot be opened is reported with the status "partial"; the report
    // counts it in "files_partial" and the exit code stays 0. The exit code
    // is NOT changed here: the public contract may only be changed with the
    // approval of the owner. The proposal is in
    // docs/FORENSIC_VALIDATION_MATRIX.md, chapter 13.
    {
        const auto lockedDirectory = directory / "locked";
        std::filesystem::create_directories(lockedDirectory);
        const auto locked = lockedDirectory / "locked.txt";
        {
            std::ofstream stream(locked, std::ios::binary | std::ios::trunc);
            stream << "this file is held open\n";
            stream.close();
        }
        meowtest::writeFile(lockedDirectory / "readable.txt", "this file can be read\n");

        // The handle denies every other access to the file.
        HANDLE handle = CreateFileW(locked.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(handle != INVALID_HANDLE_VALUE);

        const auto result = runCli(executable,
                                   {"batch", lockedDirectory.string(), "--compact", "--quiet",
                                    "--history-db", historyDatabase.string()});
        const auto parsed = meowsec::json::parse(result.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            // The report knows that one file could not be read completely.
            CHECK_EQ(meowsec::json::asInteger(parsed->at("summary").at("files_partial")), 1LL);
            // The scan itself was complete: every file was visited.
            CHECK_EQ(meowsec::json::asInteger(parsed->at("summary").at("files_analyzed")), 2LL);
            bool sawPartial = false;
            for (const auto& entry : parsed->at("results")) {
                if (meowsec::json::asString(entry.at("status")) == "partial") {
                    sawPartial = true;
                }
            }
            CHECK(sawPartial);
        }
        // The exit code of the current contract. See the note above.
        CHECK_EQ(result.exitCode, 0);
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
        }
    }

    // --- history ----------------------------------------------------------
    {
        const auto result = runCli(executable, {"history", "--compact", "--history-db", historyDatabase.string()});
        CHECK_EQ(result.exitCode, 0);
        const auto parsed = meowsec::json::parse(result.stdoutText);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            CHECK(meowsec::json::asBoolean(parsed->at("available")));
            CHECK(meowsec::json::asInteger(parsed->at("entry_count")) >= 2);
            // The SQLite version of the pinned library is part of the report.
            CHECK(!meowsec::json::asString(parsed->at("sqlite_version")).empty());
        }
    }

    // --- the history of the environment and no other ------------------------
    // The program writes its analyses into the database that
    // MEOWSEC_HISTORY_DB names and into no other. The database of the user
    // must stay byte identical: a test (and every tool that starts the
    // program) must not fill the history of the examiner.
    {
        const auto disposable = directory / "history-of-the-environment.db";
        std::filesystem::remove(disposable);

        // The state of the database of the user before the run.
        wchar_t localAppData[MAX_PATH]{};
        const DWORD written = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
        std::filesystem::path userDatabase;
        if (written > 0 && written < MAX_PATH) {
            userDatabase = std::filesystem::path(localAppData) / "MeowSec" / "history.db";
        }
        const bool userDatabaseExists = !userDatabase.empty() && std::filesystem::exists(userDatabase);
        std::uintmax_t userSizeBefore = 0;
        std::filesystem::file_time_type userTimeBefore;
        if (userDatabaseExists) {
            std::error_code ec;
            userSizeBefore = std::filesystem::file_size(userDatabase, ec);
            userTimeBefore = std::filesystem::last_write_time(userDatabase, ec);
        }

        // The environment of the child process names the disposable file.
        wchar_t previousDatabase[MAX_PATH]{};
        const DWORD previous = GetEnvironmentVariableW(L"MEOWSEC_HISTORY_DB", previousDatabase, MAX_PATH);
        SetEnvironmentVariableW(L"MEOWSEC_HISTORY_DB", disposable.c_str());
        const auto result = runCli(executable, {"analyze", evidence.string(), "--compact"});
        if (previous > 0 && previous < MAX_PATH) {
            SetEnvironmentVariableW(L"MEOWSEC_HISTORY_DB", previousDatabase);
        } else {
            SetEnvironmentVariableW(L"MEOWSEC_HISTORY_DB", nullptr);
        }

        CHECK_EQ(result.exitCode, 0);
        CHECK(std::filesystem::exists(disposable));

        if (userDatabaseExists) {
            std::error_code ec;
            const std::uintmax_t userSizeAfter = std::filesystem::file_size(userDatabase, ec);
            const auto userTimeAfter = std::filesystem::last_write_time(userDatabase, ec);
            CHECK_EQ(userSizeAfter, userSizeBefore);
            CHECK(userTimeAfter == userTimeBefore);
        }
    }

    // --- history: damaged database ---------------------------------------
    {
        const auto damagedDatabase = directory / "damaged-history.db";
        // A file that is not a database at all.
        {
            std::ofstream stream(damagedDatabase, std::ios::binary | std::ios::trunc);
            stream << "this is not a SQLite database, it is a damaged history file";
            stream.close();
        }

        // Without --recover the damage is reported and nothing is changed.
        const auto damaged = runCli(executable,
                                    {"history", "--compact", "--history-db", damagedDatabase.string()});
        CHECK_EQ(damaged.exitCode, 5);
        const auto damagedReport = meowsec::json::parse(damaged.stdoutText);
        CHECK(damagedReport.has_value());
        if (damagedReport.has_value()) {
            CHECK(!meowsec::json::asBoolean(damagedReport->at("available")));
            CHECK(!damagedReport->at("errors").empty());
        }
        CHECK(std::filesystem::exists(damagedDatabase));

        // With --recover the damaged file is moved aside, not deleted.
        const auto recovered = runCli(
            executable, {"history", "--compact", "--recover", "--history-db", damagedDatabase.string()});
        CHECK_EQ(recovered.exitCode, 0);
        const auto recoveredReport = meowsec::json::parse(recovered.stdoutText);
        CHECK(recoveredReport.has_value());
        if (recoveredReport.has_value()) {
            CHECK(meowsec::json::asBoolean(recoveredReport->at("available")));
            CHECK(meowsec::json::asBoolean(recoveredReport->at("recovered")));
            const std::string backup = meowsec::json::asString(recoveredReport->at("damaged_database_backup"));
            CHECK(!backup.empty());
            CHECK(std::filesystem::exists(std::filesystem::path(backup)));
        }

        // The new database works.
        const auto afterwards = runCli(
            executable, {"history", "--compact", "--history-db", damagedDatabase.string()});
        CHECK_EQ(afterwards.exitCode, 0);
        const auto afterwardsReport = meowsec::json::parse(afterwards.stdoutText);
        CHECK(afterwardsReport.has_value());
        if (afterwardsReport.has_value()) {
            CHECK(meowsec::json::asBoolean(afterwardsReport->at("available")));
            CHECK_EQ(meowsec::json::asInteger(afterwardsReport->at("entry_count")), 0LL);
        }
    }


    // ------------------------------------------------------------------
    // The forensic integrity commands (phase M7)
    // ------------------------------------------------------------------
    {
        const auto evidenceFile = meowtest::writeFile(directory / "evidence.txt", "the content of the evidence\n");
        const auto manifestPath = directory / "manifest.json";
        const auto ledgerPath = directory / "custody.jsonl";
        const auto m7HistoryDatabase = directory / "m7-history.db";

        const auto manifest = runCli(executable,
                                     {"manifest", evidence.string(), "--compact", "--output", manifestPath.string(),
                                      "--actor", "examiner", "--history-db", m7HistoryDatabase.string()});
        CHECK_EQ(manifest.exitCode, 0);
        const auto manifestReport = meowsec::json::parse(manifest.stdoutText);
        CHECK(manifestReport.has_value());
        if (manifestReport.has_value()) {
            CHECK_EQ(meowsec::json::asString(manifestReport->at("manifest_type")),
                     std::string("meowsec-evidence-manifest"));
            CHECK_EQ(meowsec::json::asString(manifestReport->at("manifest_version")), std::string("1.0"));
            CHECK_EQ(meowsec::json::asString(manifestReport->at("schema_version")), std::string("1.0"));
            const std::string evidenceId =
                meowsec::json::asString(manifestReport->at("registration").at("evidence_id"));
            CHECK(!evidenceId.empty());
            CHECK_EQ(meowsec::json::asString(manifestReport->at("registration").at("actor")),
                     std::string("examiner"));
            CHECK(!meowsec::json::asString(manifestReport->at("evidence").at("hashes").at("sha256")).empty());
            CHECK(manifestReport->at("timeline").at("entries").size() == 4);
        }
        // The manifest was written to the file as well.
        CHECK(std::filesystem::exists(manifestPath));

        std::string evidenceId;
        {
            const auto parsed = meowsec::json::parse(manifest.stdoutText);
            if (parsed.has_value()) {
                evidenceId = meowsec::json::asString(parsed->at("registration").at("evidence_id"));
            }
        }
        const auto custody = runCli(executable,
                                    {"custody", ledgerPath.string(), "--compact", "--event", "registered",
                                     "--evidence", evidenceId, "--actor", "examiner", "--operation", "register",
                                     "--outcome", "success", "--history-db", m7HistoryDatabase.string()});
        CHECK_EQ(custody.exitCode, 0);
        const auto custodyReport = meowsec::json::parse(custody.stdoutText);
        CHECK(custodyReport.has_value());
        if (custodyReport.has_value()) {
            CHECK_EQ(meowsec::json::asInteger(custodyReport->at("event").at("sequence")), 1LL);
            CHECK_EQ(meowsec::json::asString(custodyReport->at("event").at("previous_hash")),
                     std::string("0000000000000000000000000000000000000000000000000000000000000000"));
            CHECK_EQ(meowsec::json::asString(custodyReport->at("event").at("event_hash")).size(),
                     static_cast<std::size_t>(64));
        }

        // The verification of the chain.
        const auto custodyVerify = runCli(executable, {"custody-verify", ledgerPath.string(), "--compact"});
        CHECK_EQ(custodyVerify.exitCode, 0);
        const auto chainReport = meowsec::json::parse(custodyVerify.stdoutText);
        CHECK(chainReport.has_value());
        if (chainReport.has_value()) {
            CHECK(meowsec::json::asBoolean(chainReport->at("custody_chain").at("valid")));
            CHECK_EQ(meowsec::json::asInteger(chainReport->at("custody_chain").at("event_count")), 1LL);
        }

        const auto verify = runCli(executable,
                                   {"verify", "--manifest", manifestPath.string(), "--compact", "--ledger",
                                    ledgerPath.string(), "--history-db", m7HistoryDatabase.string()});
        CHECK_EQ(verify.exitCode, 0);
        const auto verifyReport = meowsec::json::parse(verify.stdoutText);
        CHECK(verifyReport.has_value());
        if (verifyReport.has_value()) {
            CHECK_EQ(meowsec::json::asString(verifyReport->at("status")), std::string("verified"));
            CHECK(meowsec::json::asBoolean(verifyReport->at("manifest").at("valid")));
            CHECK(!verifyReport->at("checks").empty());
        }

        // The evidence was not modified by the verification.
        {
            std::ifstream stream(evidence, std::ios::binary);
            std::string content((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
            CHECK_EQ(content, std::string("the content of the evidence\n"));
        }

        // The evidence is changed: the verification reports it.
        meowtest::writeFile(evidenceFile, "the content of the evidence and more" + std::string(1, '\n'));
        const auto changed = runCli(executable, {"verify", "--manifest", manifestPath.string(), "--compact"});
        CHECK_EQ(changed.exitCode, 6);
        const auto changedReport = meowsec::json::parse(changed.stdoutText);
        CHECK(changedReport.has_value());
        if (changedReport.has_value()) {
            CHECK_EQ(meowsec::json::asString(changedReport->at("status")), std::string("changed"));
        }

        // The evidence is missing: the verification reports it.
        std::filesystem::remove(evidenceFile);
        const auto missing = runCli(executable, {"verify", "--manifest", manifestPath.string(), "--compact"});
        CHECK_EQ(missing.exitCode, 3);
        const auto missingReport = meowsec::json::parse(missing.stdoutText);
        CHECK(missingReport.has_value());
        if (missingReport.has_value()) {
            CHECK_EQ(meowsec::json::asString(missingReport->at("status")), std::string("missing"));
        }

        const auto invalidPath = directory / "invalid-manifest.json";
        meowtest::writeFile(invalidPath, "{\"not\": \"a manifest\"}");
        const auto invalid = runCli(executable, {"verify", "--manifest", invalidPath.string(), "--compact"});
        CHECK_EQ(invalid.exitCode, 6);
        const auto invalidReport = meowsec::json::parse(invalid.stdoutText);
        CHECK(invalidReport.has_value());
        if (invalidReport.has_value()) {
            CHECK_EQ(meowsec::json::asString(invalidReport->at("status")), std::string("invalid-manifest"));
        }

        {
            std::ifstream stream(ledgerPath, std::ios::binary);
            std::string content((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
            const std::size_t position = content.find("\"outcome\":\"success\"");
            if (position != std::string::npos) {
                content.replace(position, std::string("\"outcome\":\"success\"").size(),
                                "\"outcome\":\"failed\"");
            }
            std::ofstream out(ledgerPath, std::ios::binary | std::ios::trunc);
            out << content;
        }
        const auto broken = runCli(executable, {"custody-verify", ledgerPath.string(), "--compact"});
        CHECK_EQ(broken.exitCode, 6);
        const auto brokenReport = meowsec::json::parse(broken.stdoutText);
        CHECK(brokenReport.has_value());
        if (brokenReport.has_value()) {
            CHECK(!meowsec::json::asBoolean(brokenReport->at("custody_chain").at("valid")));
            CHECK(!brokenReport->at("custody_chain").at("problems").empty());
        }

        // A broken chain is not extended: the event is refused.
        const auto refused = runCli(executable,
                                    {"custody", ledgerPath.string(), "--compact", "--event", "analysed",
                                     "--evidence", evidenceId, "--actor", "examiner"});
        CHECK_EQ(refused.exitCode, 6);
        // The ledger still has exactly one event.
        {
            std::ifstream stream(ledgerPath, std::ios::binary);
            std::string content((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
            std::size_t lines = 0;
            for (const char character : content) {
                if (character == '\n') {
                    ++lines;
                }
            }
            CHECK_EQ(lines, static_cast<std::size_t>(1));
        }

        const auto timelineFile = meowtest::writeFile(directory / "timeline.txt", "content\n");
        const auto timeline = runCli(executable, {"timeline", timelineFile.string(), "--compact"});
        CHECK_EQ(timeline.exitCode, 0);
        const auto timelineReport = meowsec::json::parse(timeline.stdoutText);
        CHECK(timelineReport.has_value());
        if (timelineReport.has_value()) {
            CHECK_EQ(meowsec::json::asString(timelineReport->at("command").at("name")), std::string("timeline"));
            const auto& entries = timelineReport->at("timeline").at("entries");
            CHECK(entries.size() == 4);
            bool foundMtime = false;
            for (const auto& entry : entries) {
                const std::string kind = meowsec::json::asString(entry.at("kind"));
                CHECK(!kind.empty());
                CHECK(!meowsec::json::asString(entry.at("source")).empty());
                CHECK(!meowsec::json::asString(entry.at("semantics")).empty());
                if (kind == "mtime") {
                    foundMtime = true;
                    CHECK(meowsec::json::asBoolean(entry.at("available")));
                    CHECK(!meowsec::json::asString(entry.at("utc")).empty());
                }
            }
            CHECK(foundMtime);
        }

        const auto noManifest = runCli(executable, {"verify", "--compact"});
        CHECK_EQ(noManifest.exitCode, 2);
        const auto noEvent = runCli(executable, {"custody", ledgerPath.string(), "--compact"});
        CHECK_EQ(noEvent.exitCode, 2);
        const auto noFile = runCli(executable, {"manifest", "--compact"});
        CHECK_EQ(noFile.exitCode, 2);

        std::filesystem::remove_all(m7HistoryDatabase);
    }

    std::filesystem::remove(historyDatabase);
    std::filesystem::remove_all(directory);
    return meowtest::summary("cli_contract");
}
