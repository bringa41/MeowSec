// Substitute MediaInfo helper used by tests/test_media_inspector.cpp to
// exercise deterministic failure modes (timeout, crash, non-zero exit code,
// invalid/empty/non-object JSON, oversized output) and controlled working
// directory verification.
//
// Selected via environment variable MEOWSEC_FAKE_MEDIA_MODE.
// This binary is a test artifact only and is never deployed with MeowSec.
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

std::string mode() {
    const char* value = std::getenv("MEOWSEC_FAKE_MEDIA_MODE");
    return value != nullptr ? std::string(value) : std::string("ok");
}

void writeOut(const std::string& text) {
    std::fwrite(text.data(), 1, text.size(), stdout);
    std::fflush(stdout);
}

std::string escapeJson(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else out.push_back(c);
    }
    return out;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    (void)argc;
    (void)argv;
    const std::string selected = mode();

    if (selected == "crash") {
        volatile int* invalid = nullptr;
        *invalid = 1;
        return 3;
    }
    if (selected == "hang") {
        Sleep(60000);
        return 0;
    }
    if (selected == "exit-code") {
        std::fprintf(stderr, "the fake media helper failed intentionally\n");
        return 9;
    }
    if (selected == "exit-code-with-ok-json") {
        std::fprintf(stderr, "abnormal exit after json\n");
        writeOut("{\"status\":\"ok\",\"engine\":\"mediainfo\",\"engine_version\":\"26.01\","
                 "\"truncated\":false,\"general\":{},\"stream_counts\":{\"video\":0,\"audio\":1,\"text\":0,\"image\":0},"
                 "\"video_streams\":[],\"audio_streams\":[],\"text_streams\":[],\"warnings\":[],\"error\":null}");
        return 7;
    }
    if (selected == "garbage") {
        writeOut("not valid json {{{");
        return 0;
    }
    if (selected == "empty") {
        std::fflush(stdout);
        return 0;
    }
    if (selected == "non-object") {
        writeOut("[1, 2, 3]");
        return 0;
    }
    if (selected == "missing-status") {
        writeOut("{\"engine\":\"mediainfo\"}");
        return 0;
    }
    if (selected == "huge") {
        const std::string block(1024 * 1024, 'm');
        for (int i = 0; i < 6; ++i) {
            std::fwrite(block.data(), 1, block.size(), stdout);
        }
        std::fflush(stdout);
        return 0;
    }
    if (selected == "echo-cwd") {
        wchar_t buf[1024]{};
        const DWORD len = GetCurrentDirectoryW(1024, buf);
        std::string utf8;
        if (len > 0 && len < 1024) {
            const int needed = WideCharToMultiByte(CP_UTF8, 0, buf, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
            if (needed > 0) {
                utf8.resize(static_cast<std::size_t>(needed));
                WideCharToMultiByte(CP_UTF8, 0, buf, static_cast<int>(len), utf8.data(), needed, nullptr, nullptr);
            }
        }
        writeOut("{\"status\":\"ok\",\"engine\":\"mediainfo\",\"engine_version\":\"26.01\","
                 "\"truncated\":false,\"general\":{\"format\":\"Fake\",\"cwd\":\"" + escapeJson(utf8) + "\"},"
                 "\"stream_counts\":{\"video\":0,\"audio\":1,\"text\":0,\"image\":0},"
                 "\"video_streams\":[],\"audio_streams\":[],\"text_streams\":[],\"warnings\":[],\"error\":null}");
        return 0;
    }

    writeOut("{\"status\":\"ok\",\"engine\":\"mediainfo\",\"engine_version\":\"26.01\","
             "\"truncated\":false,\"general\":{\"format\":\"Wave\"},"
             "\"stream_counts\":{\"video\":0,\"audio\":1,\"text\":0,\"image\":0},"
             "\"video_streams\":[],\"audio_streams\":[{\"format\":\"PCM\"}],\"text_streams\":[],"
             "\"warnings\":[],\"error\":null}");
    return 0;
}
