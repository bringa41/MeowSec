#include "meowsec/process_runner.hpp"

#include "meowsec/text.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>
#include <system_error>

namespace meowsec {

namespace {

struct UniqueHandle {
    HANDLE handle{INVALID_HANDLE_VALUE};
    ~UniqueHandle() {
        if (handle != INVALID_HANDLE_VALUE && handle != nullptr) {
            CloseHandle(handle);
        }
    }
    UniqueHandle() = default;
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle(other.handle) { other.handle = INVALID_HANDLE_VALUE; }

    // Closes the handle and releases the ownership.
    void close() {
        if (handle != INVALID_HANDLE_VALUE && handle != nullptr) {
            CloseHandle(handle);
        }
        handle = INVALID_HANDLE_VALUE;
    }
};

std::wstring toWide(const std::string& text) {
    return text::utf8ToWide(text);
}

std::string systemErrorMessage(DWORD code) {
    char* buffer = nullptr;
    const DWORD length = FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                            FORMAT_MESSAGE_IGNORE_INSERTS,
                                        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                        reinterpret_cast<char*>(&buffer), 0, nullptr);
    std::string message;
    if (length != 0 && buffer != nullptr) {
        message.assign(buffer, length);
        while (!message.empty() && (message.back() == '\n' || message.back() == '\r')) {
            message.pop_back();
        }
    }
    if (buffer != nullptr) {
        LocalFree(buffer);
    }
    if (message.empty()) {
        message = "Windows error " + std::to_string(code);
    }
    return message;
}

std::optional<std::filesystem::path> directoryContainsExecutable(const std::filesystem::path& directory,
                                                                  std::string_view name) {
    std::error_code ec;
    if (!std::filesystem::is_directory(directory, ec) || ec) {
        return std::nullopt;
    }
    const std::filesystem::path candidate = directory / std::filesystem::path(std::wstring(name.begin(), name.end()));
    if (std::filesystem::is_regular_file(candidate, ec) && !ec) {
        return candidate;
    }
    return std::nullopt;
}

} // namespace

std::string quoteArgument(std::string_view argument) {
    if (!argument.empty() && argument.find_first_of(" \t\n\v\"") == std::string_view::npos) {
        return std::string(argument);
    }
    std::string out;
    out.reserve(argument.size() + 2);
    out += '"';
    for (std::size_t i = 0; i < argument.size(); ++i) {
        std::size_t backslashes = 0;
        while (i < argument.size() && argument[i] == '\\') {
            ++backslashes;
            ++i;
        }
        if (i == argument.size()) {
            out.append(backslashes * 2, '\\');
            break;
        }
        if (argument[i] == '"') {
            out.append(backslashes * 2 + 1, '\\');
        } else {
            out.append(backslashes, '\\');
        }
        out += argument[i];
    }
    out += '"';
    return out;
}

std::string buildCommandLine(const std::vector<std::string>& arguments) {
    std::string line;
    for (const auto& argument : arguments) {
        if (!line.empty()) {
            line += ' ';
        }
        line += quoteArgument(argument);
    }
    return line;
}

std::optional<std::filesystem::path> findExecutable(std::string_view name,
                                                     const std::vector<std::filesystem::path>& extraDirectories) {
    if (name.empty()) {
        return std::nullopt;
    }
    const std::wstring wideName(name.begin(), name.end());

    // Absolute paths are used as-is.
    const std::filesystem::path asPath(std::wstring(name.begin(), name.end()));
    std::error_code ec;
    if (asPath.has_root_directory() || asPath.has_root_name()) {
        if (std::filesystem::is_regular_file(asPath, ec) && !ec) {
            return asPath;
        }
        return std::nullopt;
    }

    for (const auto& directory : extraDirectories) {
        if (auto found = directoryContainsExecutable(directory, name)) {
            return found;
        }
    }

    const DWORD needed = GetEnvironmentVariableW(L"PATH", nullptr, 0);
    if (needed == 0) {
        return std::nullopt;
    }
    std::wstring pathBuffer(needed, L'\0');
    const DWORD written = GetEnvironmentVariableW(L"PATH", pathBuffer.data(), needed);
    if (written == 0) {
        return std::nullopt;
    }
    pathBuffer.resize(written);

    std::size_t start = 0;
    while (start <= pathBuffer.size()) {
        const std::size_t separator = pathBuffer.find(L';', start);
        const std::wstring chunk = pathBuffer.substr(
            start, separator == std::wstring::npos ? std::wstring::npos : separator - start);
        if (!chunk.empty()) {
            const std::filesystem::path directory(chunk);
            if (auto found = directoryContainsExecutable(directory, name)) {
                return found;
            }
        }
        if (separator == std::wstring::npos) {
            break;
        }
        start = separator + 1;
    }
    return std::nullopt;
}

ProcessResult runProcess(const std::filesystem::path& executable,
                          const std::vector<std::string>& arguments,
                          std::chrono::milliseconds timeout) {
    return runProcess(executable, arguments, timeout, ProcessOptions{});
}

ProcessResult runProcess(const std::filesystem::path& executable,
                          const std::vector<std::string>& arguments,
                          std::chrono::milliseconds timeout,
                          const ProcessOptions& options) {
    ProcessResult result;
    const auto started = std::chrono::steady_clock::now();

    SECURITY_ATTRIBUTES securityAttributes{};
    securityAttributes.nLength = sizeof(securityAttributes);
    securityAttributes.bInheritHandle = TRUE;

    UniqueHandle readPipe;
    UniqueHandle writePipe;
    UniqueHandle errorReadPipe;
    UniqueHandle errorWritePipe;
    if (!CreatePipe(&readPipe.handle, &writePipe.handle, &securityAttributes, 0)) {
        result.errorMessage = "CreatePipe failed: " + systemErrorMessage(GetLastError());
        return result;
    }
    SetHandleInformation(readPipe.handle, HANDLE_FLAG_INHERIT, 0);

    if (options.separateErrorStream) {
        if (!CreatePipe(&errorReadPipe.handle, &errorWritePipe.handle, &securityAttributes, 0)) {
            result.errorMessage = "CreatePipe failed: " + systemErrorMessage(GetLastError());
            return result;
        }
        SetHandleInformation(errorReadPipe.handle, HANDLE_FLAG_INHERIT, 0);
    }

    std::wstring commandLine = L"\"" + executable.wstring() + L"\"";
    for (const auto& argument : arguments) {
        commandLine += L" ";
        commandLine += toWide(quoteArgument(argument));
    }

    STARTUPINFOW startupInfo{};
    startupInfo.cb = sizeof(startupInfo);
    startupInfo.dwFlags = STARTF_USESTDHANDLES;
    startupInfo.hStdInput = nullptr;
    startupInfo.hStdOutput = writePipe.handle;
    startupInfo.hStdError = options.separateErrorStream ? errorWritePipe.handle : writePipe.handle;

    PROCESS_INFORMATION processInfo{};

    std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
    mutableCommandLine.push_back(L'\0');

    const wchar_t* workingDirPtr = nullptr;
    std::wstring workingDirWide;
    if (!options.workingDirectory.empty()) {
        workingDirWide = options.workingDirectory.wstring();
        workingDirPtr = workingDirWide.c_str();
    }

    const BOOL created = CreateProcessW(executable.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, workingDirPtr, &startupInfo,
                                        &processInfo);
    if (!created) {
        result.errorMessage = "CreateProcessW failed: " + systemErrorMessage(GetLastError());
        return result;
    }
    result.started = true;

    // Resume the suspended child, then close our copy of the write end so the
    // read side sees EOF when the child exits. The handle has to be closed,
    // not only detached: an open write end would keep the pipe alive and the
    // final read would block forever.
    ResumeThread(processInfo.hThread);
    writePipe.close();
    errorWritePipe.close();

    std::string output;
    std::string errorOutput;
    char buffer[4096];
    const auto deadline = std::chrono::steady_clock::now() + timeout;

    // Reads what is available from a pipe without blocking.
    auto drainAvailable = [&buffer](UniqueHandle& pipe, std::string& target) {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe.handle, nullptr, 0, nullptr, &available, nullptr) || available == 0) {
            return false;
        }
        DWORD read = 0;
        if (!ReadFile(pipe.handle, buffer, sizeof(buffer), &read, nullptr) || read == 0) {
            return false;
        }
        target.append(buffer, read);
        return true;
    };

    while (true) {
        if (std::chrono::steady_clock::now() > deadline) {
            result.timedOut = true;
            TerminateProcess(processInfo.hProcess, 124);
            break;
        }
        bool progressed = false;
        if (drainAvailable(readPipe, output)) {
            progressed = true;
        }
        if (options.separateErrorStream && drainAvailable(errorReadPipe, errorOutput)) {
            progressed = true;
        }
        if (progressed) {
            continue;
        }
        const DWORD wait = WaitForSingleObject(processInfo.hProcess, 25);
        if (wait == WAIT_OBJECT_0) {
            // Drain the remaining output.
            while (true) {
                DWORD read = 0;
                if (!ReadFile(readPipe.handle, buffer, sizeof(buffer), &read, nullptr) || read == 0) {
                    break;
                }
                output.append(buffer, read);
            }
            if (options.separateErrorStream) {
                while (true) {
                    DWORD read = 0;
                    if (!ReadFile(errorReadPipe.handle, buffer, sizeof(buffer), &read, nullptr) || read == 0) {
                        break;
                    }
                    errorOutput.append(buffer, read);
                }
            }
            break;
        }
    }

    DWORD exitCode = 0;
    if (WaitForSingleObject(processInfo.hProcess, 5000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(processInfo.hProcess, &exitCode);
    }
    result.exitCode = static_cast<int>(exitCode);
    result.stdoutText = std::move(output);
    result.stderrText = std::move(errorOutput);

    CloseHandle(processInfo.hThread);
    CloseHandle(processInfo.hProcess);

    const auto elapsed = std::chrono::steady_clock::now() - started;
    result.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count());
    if (result.timedOut) {
        result.errorMessage = "process exceeded the " + std::to_string(timeout.count()) + " ms time limit";
    }
    return result;
}

} // namespace meowsec
