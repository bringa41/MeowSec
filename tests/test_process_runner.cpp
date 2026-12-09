// Tests for the safe process runner.
//
// The runner is the component that starts external tools. Quoting errors here
// would turn into command injection, therefore the argument quoting is tested
// exhaustively and the real child process handling is tested with the
// meowsec executable itself.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/process_runner.hpp"

#include <windows.h>

#include <chrono>
#include <filesystem>
#include <string>

namespace {

std::filesystem::path meowsecExecutable() {
#ifdef MEOWSEC_EXE_PATH
    return std::filesystem::path(MEOWSEC_EXE_PATH);
#else
    return {};
#endif
}

std::filesystem::path systemExecutable(const char* name) {
    wchar_t buffer[MAX_PATH]{};
    const DWORD written = GetEnvironmentVariableW(L"SystemRoot", buffer, MAX_PATH);
    if (written == 0 || written >= MAX_PATH) {
        return {};
    }
    return std::filesystem::path(buffer) / "System32" / name;
}

} // namespace

int main() {
    // --- argument quoting ------------------------------------------------
    // Plain arguments are passed through unchanged.
    CHECK_EQ(meowsec::quoteArgument("plain"), std::string("plain"));

    // Arguments with spaces are quoted.
    CHECK_EQ(meowsec::quoteArgument("with space"), std::string("\"with space\""));

    // An empty argument must stay an argument.
    CHECK_EQ(meowsec::quoteArgument(""), std::string("\"\""));

    // Embedded quotes are escaped.
    CHECK_EQ(meowsec::quoteArgument("a\"b"), std::string("\"a\\\"b\""));

    // A trailing backslash only needs doubling inside a quoted argument; an
    // argument without a space or a quote is passed through unchanged.
    CHECK_EQ(meowsec::quoteArgument("a\\"), std::string("a\\"));
    CHECK_EQ(meowsec::quoteArgument("a\\ b"), std::string("\"a\\ b\""));

    // Backslashes before a quote must be doubled, the quote must be escaped.
    CHECK_EQ(meowsec::quoteArgument("a\\\"b"), std::string("\"a\\\\\\\"b\""));

    // Command line assembly separates the arguments with single spaces.
    CHECK_EQ(meowsec::buildCommandLine({"analyze", "C:\\Evidence\\a b.txt"}),
             std::string("analyze \"C:\\Evidence\\a b.txt\""));
    CHECK_EQ(meowsec::buildCommandLine({}), std::string(""));

    // --- process execution ------------------------------------------------
    const auto executable = meowsecExecutable();
    if (executable.empty() || !std::filesystem::is_regular_file(executable)) {
        std::cerr << "meowsec.exe was not found - the process execution test is skipped\n";
        return meowtest::summary("process_runner");
    }

    const auto result = meowsec::runProcess(executable, {"version", "--compact"}, std::chrono::seconds(30));
    CHECK(result.started);
    CHECK(!result.timedOut);
    CHECK_EQ(result.exitCode, 0);
    CHECK(result.stdoutText.find("MeowSec") != std::string::npos);
    CHECK(result.errorMessage.empty());

    // A non existing executable must fail without starting anything.
    const auto missing = meowsec::runProcess(std::filesystem::path("C:\\does-not-exist\\tool.exe"), {},
                                             std::chrono::seconds(5));
    CHECK(!missing.started);
    CHECK(!missing.errorMessage.empty());

    // A timeout must terminate the child and be reported.
    const auto ping = systemExecutable("PING.EXE");
    if (!ping.empty() && std::filesystem::is_regular_file(ping)) {
        const auto timedOut =
            meowsec::runProcess(ping, {"-n", "30", "127.0.0.1"}, std::chrono::milliseconds(700));
        CHECK(timedOut.started);
        CHECK(timedOut.timedOut);
        CHECK(!timedOut.errorMessage.empty());
    } else {
        std::cerr << "PING.EXE was not found - the timeout test is skipped\n";
    }

    // Executable lookup: a program that exists must be found, a bogus name
    // must not be found.
    CHECK(meowsec::findExecutable("cmd.exe").has_value());
    CHECK(!meowsec::findExecutable("definitely-not-a-real-tool-12345.exe").has_value());

    return meowtest::summary("process_runner");
}
