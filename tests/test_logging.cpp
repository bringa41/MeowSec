// Tests of the logging.
//
// The tests cover: the configuration from the environment, the rotating file
// log, the optional log on stderr, the levels, the stdout that stays clean,
// an invalid configuration, a log directory that cannot be written, a
// repeated initialisation and shutdown, the log of a batch that must not
// flood the log file and the log of the command line tool.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/batch_scanner.hpp"
#include "meowsec/logging.hpp"

#include <windows.h>
#include <io.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

void setEnvironment(const char* name, const char* value) {
    _putenv_s(name, value != nullptr ? value : "");
}

std::string readFile(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream content;
    content << stream.rdbuf();
    return content.str();
}

std::size_t countLines(const std::string& text) {
    std::size_t lines = 0;
    for (const char character : text) {
        if (character == '\n') {
            ++lines;
        }
    }
    return lines;
}

std::filesystem::path meowsecExecutable() {
    const std::filesystem::path configured = MEOWSEC_EXE_PATH;
    std::error_code ec;
    if (std::filesystem::exists(configured, ec) && !ec) {
        return std::filesystem::absolute(configured);
    }
    return {};
}

struct CliResult {
    int exitCode{-1};
    std::string stdoutText;
    std::string stderrText;
    bool started{false};
};

CliResult runCli(const std::filesystem::path& executable, const std::vector<std::string>& arguments,
                 const std::filesystem::path& workingDirectory = {}) {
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
    HANDLE stdoutRead = nullptr;
    HANDLE stdoutWrite = nullptr;
    HANDLE stderrRead = nullptr;
    HANDLE stderrWrite = nullptr;
    if (!CreatePipe(&stdoutRead, &stdoutWrite, &securityAttributes, 0) ||
        !CreatePipe(&stderrRead, &stderrWrite, &securityAttributes, 0)) {
        return result;
    }
    SetHandleInformation(stdoutRead, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(stderrRead, HANDLE_FLAG_INHERIT, 0);
    startupInfo.hStdInput = nullptr;
    startupInfo.hStdOutput = stdoutWrite;
    startupInfo.hStdError = stderrWrite;

    PROCESS_INFORMATION processInfo{};
    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    if (CreateProcessW(executable.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, workingDirectory.empty() ? nullptr : workingDirectory.c_str(), &startupInfo,
                       &processInfo) == FALSE) {
        CloseHandle(stdoutRead);
        CloseHandle(stdoutWrite);
        CloseHandle(stderrRead);
        CloseHandle(stderrWrite);
        return result;
    }
    result.started = true;
    CloseHandle(stdoutWrite);
    CloseHandle(stderrWrite);

    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(stdoutRead, buffer, sizeof(buffer), &read, nullptr) != FALSE && read > 0) {
        result.stdoutText.append(buffer, read);
    }
    CloseHandle(stdoutRead);
    while (ReadFile(stderrRead, buffer, sizeof(buffer), &read, nullptr) != FALSE && read > 0) {
        result.stderrText.append(buffer, read);
    }
    CloseHandle(stderrRead);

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
    using namespace meowsec;

    // ------------------------------------------------------------------
    // The configuration from the environment
    // ------------------------------------------------------------------
    {
        setEnvironment("MEOWSEC_LOG_FILE", nullptr);
        setEnvironment("MEOWSEC_LOG_DIR", nullptr);
        setEnvironment("MEOWSEC_LOG_MAX_SIZE_MB", nullptr);
        setEnvironment("MEOWSEC_LOG_MAX_FILES", nullptr);
        setEnvironment("MEOWSEC_LOG_LEVEL", nullptr);
        setEnvironment("MEOWSEC_LOG_STDERR", nullptr);
        setEnvironment("MEOWSEC_LOG_STDERR_LEVEL", nullptr);

        const logging::LogSettings defaults = logging::settingsFromEnvironment();
        CHECK(defaults.fileEnabled);
        CHECK(!defaults.stderrEnabled);
        CHECK_EQ(defaults.maxFileSizeBytes, static_cast<std::size_t>(10u * 1024u * 1024u));
        CHECK_EQ(defaults.maxFiles, static_cast<std::size_t>(5));
        CHECK_EQ(defaults.level, std::string("info"));
        // The directory lies next to the executable, not in the current
        // working directory.
        CHECK(defaults.directory.find("logs") != std::string::npos);
        CHECK(defaults.filePath.find("meowsec.log") != std::string::npos);
    }

    {
        // An invalid configuration keeps the defaults.
        setEnvironment("MEOWSEC_LOG_LEVEL", "nonsense");
        setEnvironment("MEOWSEC_LOG_MAX_SIZE_MB", "not-a-number");
        setEnvironment("MEOWSEC_LOG_MAX_FILES", "-3");
        setEnvironment("MEOWSEC_LOG_STDERR_LEVEL", "");
        const logging::LogSettings settings = logging::settingsFromEnvironment();
        CHECK_EQ(settings.level, std::string("info"));
        CHECK_EQ(settings.maxFileSizeBytes, static_cast<std::size_t>(10u * 1024u * 1024u));
        CHECK_EQ(settings.maxFiles, static_cast<std::size_t>(5));

        // A valid configuration is taken over.
        setEnvironment("MEOWSEC_LOG_LEVEL", "DEBUG");
        setEnvironment("MEOWSEC_LOG_MAX_SIZE_MB", "2");
        setEnvironment("MEOWSEC_LOG_MAX_FILES", "3");
        setEnvironment("MEOWSEC_LOG_STDERR", "1");
        setEnvironment("MEOWSEC_LOG_STDERR_LEVEL", "warn");
        const logging::LogSettings custom = logging::settingsFromEnvironment();
        CHECK_EQ(custom.level, std::string("debug"));
        CHECK_EQ(custom.maxFileSizeBytes, static_cast<std::size_t>(2u * 1024u * 1024u));
        CHECK_EQ(custom.maxFiles, static_cast<std::size_t>(3));
        CHECK(custom.stderrEnabled);
        CHECK_EQ(custom.stderrLevel, std::string("warn"));

        setEnvironment("MEOWSEC_LOG_LEVEL", nullptr);
        setEnvironment("MEOWSEC_LOG_MAX_SIZE_MB", nullptr);
        setEnvironment("MEOWSEC_LOG_MAX_FILES", nullptr);
        setEnvironment("MEOWSEC_LOG_STDERR", nullptr);
        setEnvironment("MEOWSEC_LOG_STDERR_LEVEL", nullptr);
    }

    {
        CHECK(logging::isKnownLevel("trace"));
        CHECK(logging::isKnownLevel("debug"));
        CHECK(logging::isKnownLevel("info"));
        CHECK(logging::isKnownLevel("warn"));
        CHECK(logging::isKnownLevel("error"));
        CHECK(logging::isKnownLevel("critical"));
        CHECK(logging::isKnownLevel("off"));
        CHECK(!logging::isKnownLevel("verbose"));
    }

    // ------------------------------------------------------------------
    // The rotating file log
    // ------------------------------------------------------------------
    const auto directory = meowtest::temporaryDirectory("logging");
    {
        logging::LogSettings settings;
        settings.directory = (directory / "logs").string();
        settings.filePath = (directory / "logs" / "meowsec.log").string();
        settings.level = "info";
        logging::initialize(settings);
        CHECK(logging::initialized());
        CHECK(logging::errorMessage().empty());

        logging::info("the analysis of the file started");
        logging::debug("a detail that is not in the log at the level info");
        logging::warn("a warning in the log");
        logging::shutdown();

        const std::string content = readFile(settings.filePath);
        CHECK(content.find("the analysis of the file started") != std::string::npos);
        CHECK(content.find("a warning in the log") != std::string::npos);
        // The level debug is below the level info and must not appear.
        CHECK(content.find("a detail that is not in the log") == std::string::npos);
        CHECK(content.find("[info]") != std::string::npos);
        CHECK(content.find("[warning]") != std::string::npos);
    }

    {
        // A repeated initialisation does not create a second logger.
        logging::LogSettings settings;
        settings.directory = (directory / "logs2").string();
        settings.filePath = (directory / "logs2" / "meowsec.log").string();
        logging::initialize(settings);
        const logging::LogSettings first = logging::settings();
        logging::initialize(settings);
        const logging::LogSettings second = logging::settings();
        CHECK_EQ(first.filePath, second.filePath);
        logging::info("only one logger");
        logging::shutdown();
        // A shutdown that is repeated is harmless.
        logging::shutdown();
        CHECK(!logging::initialized());
    }

    {
        // The rotation: a small file size and a small number of files.
        logging::LogSettings settings;
        settings.directory = (directory / "rotate").string();
        settings.filePath = (directory / "rotate" / "meowsec.log").string();
        settings.maxFileSizeBytes = 1024;
        settings.maxFiles = 3;
        settings.level = "info";
        logging::initialize(settings);
        for (int index = 0; index < 200; ++index) {
            logging::info("a line that makes the file grow: " + std::to_string(index));
        }
        logging::shutdown();

        std::size_t files = 0;
        for (const auto& entry : std::filesystem::directory_iterator(directory / "rotate")) {
            if (entry.path().extension() == ".log" || entry.path().filename().string().find(".log.") != std::string::npos) {
                ++files;
            }
        }
        // spdlog keeps the current file and maxFiles rotated files.
        CHECK(files >= 2);
        CHECK(files <= settings.maxFiles + 1);
    }

    // ------------------------------------------------------------------
    // The log on stderr
    // ------------------------------------------------------------------
    {
        logging::LogSettings settings;
        settings.directory = (directory / "stderr").string();
        settings.filePath = (directory / "stderr" / "meowsec.log").string();
        settings.fileEnabled = false;
        settings.stderrEnabled = true;
        settings.stderrLevel = "info";

        // The stderr of the test process is redirected into a file.
        const std::filesystem::path stderrFile = directory / "stderr.txt";
        std::fflush(stderr);
        const int savedStderr = _dup(_fileno(stderr));
        FILE* redirected = nullptr;
        freopen_s(&redirected, stderrFile.string().c_str(), "w", stderr);

        logging::initialize(settings);
        logging::info("a message on stderr");
        logging::shutdown();

        fflush(stderr);
        // The stream "stderr" itself stays open: only its handle is restored.
        if (savedStderr != -1) {
            _dup2(savedStderr, _fileno(stderr));
            _close(savedStderr);
        }
        (void)redirected;

        const std::string content = readFile(stderrFile);
        CHECK(content.find("a message on stderr") != std::string::npos);
    }

    // ------------------------------------------------------------------
    // A log directory that cannot be written
    // ------------------------------------------------------------------
    {
        // The "directory" is a file, so no log file can be created.
        const std::filesystem::path blocker = directory / "blocker.txt";
        std::ofstream blockerStream(blocker);
        blockerStream << "not a directory";
        blockerStream.close();

        logging::LogSettings settings;
        settings.directory = blocker.string();
        settings.filePath = (blocker / "meowsec.log").string();
        logging::initialize(settings);
        // The application continues, the problem is reported.
        CHECK(logging::initialized());
        CHECK(!logging::errorMessage().empty());
        // The log calls do not throw and do not stop the program.
        logging::info("a message without a log file");
        logging::error("another message without a log file");
        logging::shutdown();
    }

    {
        // The log file is disabled: the logger discards everything, stdout
        // stays clean.
        logging::LogSettings settings;
        settings.fileEnabled = false;
        settings.stderrEnabled = false;
        logging::initialize(settings);
        CHECK(logging::initialized());
        logging::info("a message that is discarded");
        logging::shutdown();
    }

    // ------------------------------------------------------------------
    // A batch does not flood the log
    // ------------------------------------------------------------------
    {
        const auto batchDirectory = meowtest::temporaryDirectory("logging_batch");
        for (int index = 0; index < 12; ++index) {
            meowtest::writeFile(batchDirectory / ("file" + std::to_string(index) + ".txt"), "content");
        }

        logging::LogSettings settings;
        settings.directory = (directory / "batch").string();
        settings.filePath = (directory / "batch" / "meowsec.log").string();
        settings.level = "info";
        logging::initialize(settings);

        BatchOptions options;
        options.recursive = false;
        options.computeHashes = false;
        options.extractMetadata = false;
        options.runDetection = false;
        BatchScanner scanner;
        BatchResult result = scanner.scan(batchDirectory, options);

        logging::shutdown();

        CHECK_EQ(result.files.size(), static_cast<std::size_t>(12));
        const std::string content = readFile(settings.filePath);
        // Twelve files must not produce twelve log lines.
        CHECK(countLines(content) < 12);
    }

    std::filesystem::remove_all(directory);

    // ------------------------------------------------------------------
    // The command line tool: stdout stays clean, the log file is written
    // ------------------------------------------------------------------
    {
        const std::filesystem::path executable = meowsecExecutable();
        if (!executable.empty()) {
            const auto cliDirectory = meowtest::temporaryDirectory("logging_cli");
            const auto evidence = meowtest::writeFile(cliDirectory / "evidence.txt", "content");
            const auto logDirectory = cliDirectory / "logs";

            CliResult result = runCli(executable, {"analyze", evidence.string()},
                                      std::filesystem::path("C:\\Windows\\System32"));
            CHECK(result.started);
            CHECK_EQ(result.exitCode, 0);
            // The stdout carries the JSON report and nothing else.
            CHECK(result.stdoutText.find("\"schema_version\"") != std::string::npos);
            CHECK(result.stdoutText.find("[info]") == std::string::npos);
            CHECK(result.stdoutText.find("meowsec started") == std::string::npos);
            CHECK(result.stderrText.empty());

            // The log file lies next to the executable, the log of the run is
            // in it.
            const logging::LogSettings settings = logging::settingsFromEnvironment();
            const std::filesystem::path logPath = std::filesystem::path(executable).parent_path() / "logs" /
                                                 "meowsec.log";
            CHECK(std::filesystem::exists(logPath));
            const std::string content = readFile(logPath);
            CHECK(content.find("meowsec started") != std::string::npos);
            CHECK(content.find("meowsec finished") != std::string::npos);
            (void)settings;
            (void)logDirectory;
            std::filesystem::remove_all(logPath.parent_path());

            // The log on stderr: stdout stays clean, stderr carries the log.
            setEnvironment("MEOWSEC_LOG_STDERR", "1");
            setEnvironment("MEOWSEC_LOG_STDERR_LEVEL", "info");
            CliResult withStderr = runCli(executable, {"analyze", evidence.string()},
                                          std::filesystem::path("C:/Windows/System32"));
            CHECK(withStderr.started);
            CHECK_EQ(withStderr.exitCode, 0);
            CHECK(withStderr.stdoutText.find("\"schema_version\"") != std::string::npos);
            CHECK(withStderr.stdoutText.find("[info]") == std::string::npos);
            CHECK(withStderr.stderrText.find("meowsec started") != std::string::npos);
            setEnvironment("MEOWSEC_LOG_STDERR", nullptr);
            setEnvironment("MEOWSEC_LOG_STDERR_LEVEL", nullptr);
            std::filesystem::remove_all(logPath.parent_path());

            // A log directory that cannot be written: the analysis still
            // works and the report is valid.
            const std::filesystem::path blocker = cliDirectory / "blocker.txt";
            meowtest::writeFile(blocker, "not a directory");
            setEnvironment("MEOWSEC_LOG_DIR", blocker.string().c_str());
            CliResult withoutLog = runCli(executable, {"analyze", evidence.string()},
                                          std::filesystem::path("C:/Windows/System32"));
            CHECK(withoutLog.started);
            CHECK_EQ(withoutLog.exitCode, 0);
            CHECK(withoutLog.stdoutText.find("\"schema_version\"") != std::string::npos);
            setEnvironment("MEOWSEC_LOG_DIR", nullptr);
            std::filesystem::remove_all(logPath.parent_path());
            std::filesystem::remove_all(cliDirectory);
        }
    }

    return meowtest::summary("logging");
}
