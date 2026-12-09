// Text/encoding and time helpers used across the code base.
#pragma once

#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>

namespace meowsec::text {

// UTF-8 <-> UTF-16 conversion (Windows wide APIs use UTF-16).
[[nodiscard]] std::string widenToUtf8(std::wstring_view text);
[[nodiscard]] std::wstring utf8ToWide(std::string_view text);

// Converts a native path to UTF-8 (the JSON reports always use UTF-8).
[[nodiscard]] std::string pathToUtf8(const std::filesystem::path& path);

// True when the bytes are a valid UTF-8 sequence.
[[nodiscard]] bool isValidUtf8(std::string_view text);

// Replaces every byte that is not part of a valid UTF-8 sequence with the
// replacement character. Names that are read from an archive are controlled by
// the archive and can contain arbitrary bytes; the JSON serialiser refuses
// invalid UTF-8, so every such name has to be sanitised before it is used.
[[nodiscard]] std::string sanitizeUtf8(std::string_view text);
[[nodiscard]] std::string toLowerAscii(std::string_view text);
[[nodiscard]] std::string trim(std::string_view text);
[[nodiscard]] std::string toHex(std::string_view bytes);

// ISO-8601 UTC timestamp, e.g. "2026-09-28T09:43:11Z".
[[nodiscard]] std::string toIso8601Utc(std::chrono::system_clock::time_point tp);

// ISO-8601 UTC timestamp with milliseconds, e.g. "2026-09-28T09:43:11.482Z".
[[nodiscard]] std::string toIso8601UtcMillis(std::chrono::system_clock::time_point tp);
[[nodiscard]] std::chrono::system_clock::time_point now();

} // namespace meowsec::text
