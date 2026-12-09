// Substitute Exiv2 helper used by tests/test_exiv2_provider.cpp to exercise
// deterministic failure modes: crash, timeout (hang), non-zero exit code,
// invalid/empty/non-object JSON, oversized output, partial truncation, and
// no-metadata responses.
//
// Selected via environment variable MEOWSEC_FAKE_EXIV2_MODE.
// This binary is a test artifact only and is never deployed with MeowSec.
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

std::string mode() {
    const char* value = std::getenv("MEOWSEC_FAKE_EXIV2_MODE");
    return value != nullptr ? std::string(value) : std::string("ok");
}

void writeOut(const char* text) {
    std::fwrite(text, 1, std::strlen(text), stdout);
    std::fflush(stdout);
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
        std::fprintf(stderr, "the fake exiv2 helper failed intentionally\n");
        return 9;
    }
    if (selected == "exit-code-with-ok-json") {
        std::fprintf(stderr, "abnormal exit after json\n");
        writeOut("{\"status\":\"ok\",\"engine\":\"exiv2\",\"engine_version\":\"0.28.9\","
                 "\"has_metadata\":false,\"truncated\":false,\"normalized\":{},\"warnings\":[],\"error\":null}");
        return 7;
    }
    if (selected == "garbage") {
        writeOut("not valid json at all {{{");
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
        writeOut("{\"engine\":\"exiv2\"}");
        return 0;
    }
    if (selected == "huge") {
        const std::string block(1024 * 1024, 'a');
        for (int i = 0; i < 6; ++i) {
            std::fwrite(block.data(), 1, block.size(), stdout);
        }
        std::fflush(stdout);
        return 0;
    }
    if (selected == "partial") {
        writeOut("{\"status\":\"partial\",\"engine\":\"exiv2\",\"engine_version\":\"0.28.9\","
                 "\"has_metadata\":true,\"truncated\":true,"
                 "\"normalized\":{\"Image.Format\":\"JPEG\",\"Camera.Make\":\"FakeCam\"},"
                 "\"exif\":{\"Exif.Image.Make\":\"FakeCam\"},\"iptc\":{},\"xmp\":{},"
                 "\"warnings\":[\"sample warning\"],\"error\":null}");
        return 0;
    }
    if (selected == "no-metadata") {
        writeOut("{\"status\":\"ok\",\"engine\":\"exiv2\",\"engine_version\":\"0.28.9\","
                 "\"has_metadata\":false,\"truncated\":false,"
                 "\"normalized\":{\"Image.Format\":\"JPEG\",\"Image.Width\":1,\"Image.Height\":1},"
                 "\"exif\":{},\"iptc\":{},\"xmp\":{},\"warnings\":[],\"error\":null}");
        return 0;
    }

    writeOut("{\"status\":\"ok\",\"engine\":\"exiv2\",\"engine_version\":\"0.28.9\","
             "\"has_metadata\":true,\"truncated\":false,"
             "\"normalized\":{\"Image.Format\":\"JPEG\",\"Camera.Make\":\"FakeCam\"},"
             "\"exif\":{\"Exif.Image.Make\":\"FakeCam\"},\"iptc\":{},\"xmp\":{},"
             "\"warnings\":[],\"error\":null}");
    return 0;
}
