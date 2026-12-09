// Helpers shared by the MeowSec tests.
#pragma once

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <string>

namespace meowtest {

// A test must never write into the history database of the user. The tool
// reads the path of the database from the environment, so a test that starts
// the program points it at a disposable file. Without this redirection every
// run of the test suite would put its analyses into the history of the
// examiner.
inline void redirectHistoryToTemporaryFile() {
    // The variable is set once per test process. A test that wants another
    // database sets the variable itself and restores the old value.
    static const bool installed = [] {
        const std::filesystem::path path =
            std::filesystem::temp_directory_path() / "meowsec-tests-history" / "history.db";
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        SetEnvironmentVariableW(L"MEOWSEC_HISTORY_DB", path.c_str());
        return true;
    }();
    (void)installed;
}

inline std::filesystem::path temporaryDirectory(const std::string& name) {
    const std::filesystem::path root =
        std::filesystem::temp_directory_path() / ("meowsec-tests-" + name);
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    return root;
}

inline std::filesystem::path writeFile(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << content;
    stream.close();
    return path;
}

} // namespace meowtest
