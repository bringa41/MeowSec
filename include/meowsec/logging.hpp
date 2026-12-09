// The logging of the application.
//
// The logger writes to a rotating file next to the executable and, if it is
// enabled, to stderr. **It never writes to stdout**: stdout carries the
// JSON report and must stay valid JSON.
//
// The logger is optional: if it cannot be created (a read only installation,
// a missing directory, a full disk), the application continues without a log
// file and reports the problem in the report of the command.
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace meowsec::logging {

// The configuration of the logger.
struct LogSettings {
    bool fileEnabled{true};               // the rotating file log is on by default
    std::size_t maxFileSizeBytes{10u * 1024u * 1024u}; // 10 MB per file
    std::size_t maxFiles{5};              // the number of rotated files (the current file is additional)
    std::string level{"info"};            // the minimum level of the file log
    bool stderrEnabled{false};            // stderr is off by default
    std::string stderrLevel{"info"};      // the minimum level of the stderr log
    std::string directory;                // <executable>/logs
    std::string filePath;                 // <executable>/logs/meowsec.log
};

// The settings that the environment produces:
//
// | Variable | Meaning | Default |
// | --- | --- | --- |
// | `MEOWSEC_LOG_FILE` | `0` disables the file log | enabled |
// | `MEOWSEC_LOG_DIR` | the directory of the log files | `<executable>/logs` |
// | `MEOWSEC_LOG_MAX_SIZE_MB` | the size of one log file in MB | 10 |
// | `MEOWSEC_LOG_MAX_FILES` | the number of rotated log files (the current file is additional) | 5 |
// | `MEOWSEC_LOG_LEVEL` | the minimum level of the file log | info |
// | `MEOWSEC_LOG_STDERR` | `1` enables the log on stderr | disabled |
// | `MEOWSEC_LOG_STDERR_LEVEL` | the minimum level of the stderr log | info |
//
// The levels are `trace`, `debug`, `info`, `warn`, `error`, `critical` and
// `off`.
[[nodiscard]] LogSettings settingsFromEnvironment();

// The directory of the log files next to the executable.
[[nodiscard]] std::string defaultLogDirectory();

// Initializes the logger. The function never throws and never stops the
// application: if no sink can be created, a sink that discards everything
// is used, so that stdout stays clean in any case. A second call does
// nothing (the logger is not initialized twice).
void initialize();

// Initializes the logger with explicit settings (used by the tests and by
// tools that embed the backend).
void initialize(const LogSettings& settings);

// Flushes the pending log entries and releases the logger. It is safe to
// call it more than once.
void shutdown();

// True if the logger was initialized.
[[nodiscard]] bool initialized();

// The settings of the running logger.
[[nodiscard]] const LogSettings& settings();

// The reason why the log file could not be created (empty if there was no
// problem).
[[nodiscard]] std::string errorMessage();

// The level names that the configuration accepts.
[[nodiscard]] bool isKnownLevel(const std::string& level);

// The log calls. The message is prepared by the caller, a formatting error
// is therefore impossible. A failure of the logger never throws.
void trace(std::string_view message);
void debug(std::string_view message);
void info(std::string_view message);
void warn(std::string_view message);
void error(std::string_view message);

} // namespace meowsec::logging
