// A substitute for the PDF helper, used by the tests of the PDF engine.
//
// The real helper (meowsec_pdf_helper.exe) links QPDF and can only fail in
// ways that depend on a document. The tests also need the failure modes that
// a real helper produces only rarely: a crash, a hang, an exit code that is
// not zero, output that is not JSON and output that is far too large.
//
// The behaviour is selected with the environment variable
// MEOWSEC_FAKE_HELPER_MODE:
//
//   ok           a valid result document
//   crash        the process dies with an access violation
//   hang         the process waits until it is killed
//   exit-code    the process exits with the code 9
//   garbage      the process writes text that is not JSON
//   empty        the process writes nothing
//   huge         the process writes more output than the engine accepts
//
// This program is a test artefact. It is not part of the application and it
// is never deployed with it.
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

std::string mode() {
    const char* value = std::getenv("MEOWSEC_FAKE_HELPER_MODE");
    return value != nullptr ? std::string(value) : std::string("ok");
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    (void)argc;
    (void)argv;
    const std::string selected = mode();

    if (selected == "crash") {
        // A deliberate access violation: the engine has to survive the death
        // of the helper.
        volatile int* invalid = nullptr;
        *invalid = 1;
        return 3;
    }
    if (selected == "hang") {
        Sleep(60000);
        return 0;
    }
    if (selected == "exit-code") {
        std::fprintf(stderr, "the fake helper fails on purpose\n");
        return 9;
    }
    if (selected == "garbage") {
        const char* text = "this is not a JSON document\n";
        std::fwrite(text, 1, std::strlen(text), stdout);
        std::fflush(stdout);
        return 0;
    }
    if (selected == "empty") {
        std::fflush(stdout);
        return 0;
    }
    if (selected == "huge") {
        const std::string block(1024 * 1024, 'x');
        for (int index = 0; index < 8; ++index) {
            std::fwrite(block.data(), 1, block.size(), stdout);
        }
        std::fflush(stdout);
        return 0;
    }

    const char* document =
        "{\"status\":\"ok\",\"pdf_version\":\"1.7\",\"page_count\":3,\"encrypted\":false,"
        "\"linearized\":false,\"warnings\":[],\"document_information\":{\"Title\":\"Fake\"},"
        "\"size_bytes\":1234}";
    std::fwrite(document, 1, std::strlen(document), stdout);
    std::fflush(stdout);
    return 0;
}
