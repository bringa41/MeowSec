// Safe external process execution.
//
// Rules enforced here:
//   * No shell is ever used (no cmd.exe / powershell.exe involved).
//   * The executable is launched with an absolute path (CreateProcessW with
//     lpApplicationName set) so that no PATH based resolution happens.
//   * The command line is built with strict argument quoting.
//   * stdout and stderr are captured with a hard timeout; the child is killed
//     when the timeout expires.
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace meowsec {

struct ProcessResult {
    bool started{false};
    int exitCode{-1};
    std::string stdoutText;
    std::string stderrText;
    bool timedOut{false};
    std::string errorMessage;
    std::uint64_t durationMs{0};
};

// Quotes a single argument according to the Windows command line rules.
[[nodiscard]] std::string quoteArgument(std::string_view argument);

// Builds a Windows command line from already quoted/validated arguments.
[[nodiscard]] std::string buildCommandLine(const std::vector<std::string>& arguments);

// Locates an executable in PATH (and in the given extra directories).
[[nodiscard]] std::optional<std::filesystem::path> findExecutable(std::string_view name,
                                                                  const std::vector<std::filesystem::path>& extraDirectories = {});

// Options of a child process.
struct ProcessOptions {
    // When it is set, stdout and stderr are captured separately. The default
    // merges both into stdoutText, which is what the version probes and the
    // external metadata tools need.
    bool separateErrorStream{false};

    // Optional controlled working directory for the child process. When empty,
    // the child inherits the parent's current working directory (existing
    // default behavior).
    std::filesystem::path workingDirectory;
};

ProcessResult runProcess(const std::filesystem::path& executable,
                          const std::vector<std::string>& arguments,
                          std::chrono::milliseconds timeout);

ProcessResult runProcess(const std::filesystem::path& executable,
                          const std::vector<std::string>& arguments,
                          std::chrono::milliseconds timeout,
                          const ProcessOptions& options);

} // namespace meowsec
