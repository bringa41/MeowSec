// Minimal test harness for MeowSec.
//
// The build environment has no network access, so no external unit test
// framework (GoogleTest, Catch2, ...) could be fetched. This small harness
// provides the few primitives the test suite needs.
#pragma once

#include <iostream>
#include <sstream>
#include <string>

namespace meowtest {

inline int& failureCount() {
    static int failures = 0;
    return failures;
}

inline int& checkCount() {
    static int checks = 0;
    return checks;
}

inline void report(bool ok, const std::string& expression, const char* file, int line) {
    ++checkCount();
    if (ok) {
        return;
    }
    ++failureCount();
    std::cerr << "FAILED: " << expression << " (" << file << ":" << line << ")\n";
}

template <typename A, typename B>
void reportEqual(const A& actual, const B& expected, const std::string& expression, const char* file, int line) {
    ++checkCount();
    if (actual == expected) {
        return;
    }
    ++failureCount();
    std::cerr << "FAILED: " << expression << " (" << file << ":" << line << ")\n";
    std::ostringstream message;
    message << "        actual:   " << actual << "\n        expected: " << expected << "\n";
    std::cerr << message.str();
}

inline int summary(const char* suiteName) {
    std::cout << suiteName << ": " << (checkCount() - failureCount()) << "/" << checkCount() << " checks passed\n";
    if (failureCount() != 0) {
        std::cerr << suiteName << ": " << failureCount() << " FAILED\n";
        return 1;
    }
    return 0;
}

} // namespace meowtest

#define CHECK(expression) meowtest::report(static_cast<bool>(expression), #expression, __FILE__, __LINE__)

#define CHECK_EQ(actual, expected)                                                                                    \
    meowtest::reportEqual((actual), (expected), #actual " == " #expected, __FILE__, __LINE__)
