// Execution test for the safe process runner.
//
// The runner is used for the optional external tools, therefore it has to
// start a process, capture its output, respect the timeout and report every
// failure. The test prints its progress to stderr so that a hang can be
// located from the test log.
#include "test_framework.hpp"

#include "meowsec/process_runner.hpp"

#include <windows.h>

#include <chrono>
#include <filesystem>
#include <string>

namespace {

std::filesystem::path systemExecutable(const char* name) {
    wchar_t buffer[MAX_PATH]{};
    const DWORD written = GetEnvironmentVariableW(L"SystemRoot", buffer, MAX_PATH);
    if (written == 0 || written >= MAX_PATH) {
        return {};
    }
    return std::filesystem::path(buffer) / "System32" / name;
}

void progress(const char* message) {
    std::cerr << "[process_execution] " << message << std::endl;
}

} // namespace

int main() {
    // 1. A short living system program must run and produce output.
    progress("starting whoami.exe");
    const auto whoami = systemExecutable("whoami.exe");
    CHECK(!whoami.empty());
    if (!whoami.empty() && std::filesystem::is_regular_file(whoami)) {
        const auto result = meowsec::runProcess(whoami, {}, std::chrono::seconds(10));
        progress("whoami.exe returned");
        CHECK(result.started);
        CHECK(!result.timedOut);
        CHECK_EQ(result.exitCode, 0);
        CHECK(!result.stdoutText.empty());
        CHECK(result.errorMessage.empty());
    }

    // 2. A program that does not exist must fail cleanly.
    progress("starting a missing executable");
    const auto missing =
        meowsec::runProcess(std::filesystem::path("C:\\does-not-exist\\tool.exe"), {}, std::chrono::seconds(5));
    progress("the missing executable returned");
    CHECK(!missing.started);
    CHECK(!missing.errorMessage.empty());

    // 3. The timeout must terminate the child and be reported.
    progress("starting the timeout test");
    const auto ping = systemExecutable("PING.EXE");
    CHECK(!ping.empty());
    if (!ping.empty() && std::filesystem::is_regular_file(ping)) {
        const auto timedOut =
            meowsec::runProcess(ping, {"-n", "30", "127.0.0.1"}, std::chrono::milliseconds(700));
        progress("the timeout test returned");
        CHECK(timedOut.started);
        CHECK(timedOut.timedOut);
        CHECK(!timedOut.errorMessage.empty());
    }

    progress("finished");
    return meowtest::summary("process_execution");
}
