// The PDF helper: a small process that inspects one PDF document.
//
// The helper exists for **security containment, not for licensing**: QPDF is
// Apache-2.0 and could be linked into MeowSec directly. It runs in its own
// process so that a parser bug, an endless loop or a crash of the PDF parser
// cannot affect the analysis of MeowSec, and so that the work can be stopped
// after a hard time limit.
//
// The helper does exactly one thing:
//
//   meowsec_pdf_helper <path to the PDF>
//
// It reads the document, it never writes it, it never renders it and it never
// executes anything from it. It writes one JSON document to stdout and
// nothing else; diagnostics go to stderr. The exit code tells the caller what
// happened:
//
//   0  the document was inspected
//   1  the helper itself failed
//   2  the file is not a PDF document
//   3  the document is a PDF but it is damaged
//   4  the file is larger than the limit of the helper
//
// The JSON document on stdout is the internal protocol between the helper and
// MeowSec. It is not the report contract of the application.
#include <qpdf/QPDF.hh>
#include <qpdf/QPDFExc.hh>
#include <qpdf/QPDFObjectHandle.hh>

#include <nlohmann/json.hpp>

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <string>
#include <vector>

namespace {

using json = nlohmann::ordered_json;

// The hard limit of the helper. MeowSec checks the size before it starts the
// helper; the helper checks it again, so that the limit also holds when the
// helper is started by hand.
constexpr std::uint64_t kMaxInputBytes = 64ull * 1024ull * 1024ull;

constexpr int kExitOk = 0;
constexpr int kExitInternalError = 1;
constexpr int kExitUnsupported = 2;
constexpr int kExitMalformed = 3;
constexpr int kExitTooLarge = 4;

bool fileSizeOf(const std::filesystem::path& path, std::uint64_t& size) {
    std::error_code ec;
    const auto status = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::is_regular_file(status)) {
        return false;
    }
    const auto bytes = std::filesystem::file_size(path, ec);
    if (ec) {
        return false;
    }
    size = static_cast<std::uint64_t>(bytes);
    return true;
}

// Reads the file with a wide path, so that a file name outside of the ASCII
// range is handled correctly. The contents are needed in memory because QPDF
// takes the path as a narrow string on Windows.
bool readFile(const std::filesystem::path& path, std::vector<char>& content, std::string& errorMessage) {
    std::FILE* handle = nullptr;
    if (_wfopen_s(&handle, path.c_str(), L"rb") != 0 || handle == nullptr) {
        errorMessage = "the file could not be opened for reading";
        return false;
    }
    content.assign(65536, '\0');
    std::size_t filled = 0;
    while (true) {
        if (filled == content.size()) {
            content.resize(content.size() * 2);
        }
        const std::size_t read = std::fread(content.data() + filled, 1, content.size() - filled, handle);
        filled += read;
        if (read == 0) {
            break;
        }
    }
    const bool failed = std::ferror(handle) != 0;
    std::fclose(handle);
    if (failed) {
        errorMessage = "the file could not be read completely";
        return false;
    }
    content.resize(filled);
    return true;
}

// Converts a value of the document information dictionary into a string.
std::string objectToString(const QPDFObjectHandle& object) {
    try {
        if (object.isString()) {
            return object.getStringValue();
        }
        if (object.isName()) {
            return object.getName();
        }
        if (object.isInteger()) {
            return std::to_string(object.getIntValue());
        }
        if (object.isReal()) {
            return std::to_string(object.getNumericValue());
        }
        if (object.isBool()) {
            return object.getBoolValue() ? "true" : "false";
        }
    } catch (const std::exception&) {
        return {};
    }
    return {};
}

json describeWarnings(const std::vector<QPDFExc>& warnings) {
    json list = json::array();
    for (const QPDFExc& warning : warnings) {
        json item = json::object();
        item["message"] = warning.what();
        list.push_back(std::move(item));
    }
    return list;
}

int writeResult(const json& document, int exitCode) {
    const std::string text = document.dump();
    const std::size_t written = std::fwrite(text.data(), 1, text.size(), stdout);
    std::fflush(stdout);
    if (written != text.size()) {
        return kExitInternalError;
    }
    return exitCode;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: meowsec_pdf_helper <pdf file>\n");
        return kExitInternalError;
    }

    const std::filesystem::path path(argv[1]);
    std::uint64_t size = 0;
    if (!fileSizeOf(path, size)) {
        json document = json::object();
        document["status"] = "error";
        document["error"] = json::object();
        document["error"]["code"] = "file_not_found";
        document["error"]["message"] = "the file does not exist or is not a regular file";
        return writeResult(document, kExitInternalError);
    }

    if (size > kMaxInputBytes) {
        json document = json::object();
        document["status"] = "too-large";
        document["size_bytes"] = size;
        document["limit_bytes"] = kMaxInputBytes;
        document["error"] = json::object();
        document["error"]["code"] = "size_limit_exceeded";
        document["error"]["message"] = "the document is larger than the limit of the helper";
        return writeResult(document, kExitTooLarge);
    }

    std::vector<char> content;
    std::string readError;
    if (!readFile(path, content, readError)) {
        json document = json::object();
        document["status"] = "error";
        document["error"] = json::object();
        document["error"]["code"] = "file_not_readable";
        document["error"]["message"] = readError;
        return writeResult(document, kExitInternalError);
    }

    QPDF qpdf;
    // The warnings are collected instead of being printed; they are part of
    // the result and they never reach the console of the application.
    qpdf.setSuppressWarnings(true);

    try {
        qpdf.processMemoryFile("evidence", content.data(), content.size());
    } catch (const QPDFExc& exception) {
        const std::vector<QPDFExc> warnings = qpdf.getWarnings();
        const std::string message = exception.what();

        // An encrypted document cannot be read without the password. The
        // document is recognised, but its structure is not available.
        if (message.find("invalid password") != std::string::npos) {
            json document = json::object();
            document["status"] = "partial";
            document["pdf_version"] = qpdf.getPDFVersion();
            document["page_count"] = nullptr;
            document["encrypted"] = true;
            document["linearized"] = nullptr;
            document["warnings"] = describeWarnings(warnings);
            document["document_information"] = json::object();
            document["size_bytes"] = size;
            json info = json::object();
            info["code"] = "document_encrypted";
            info["message"] = message;
            info["note"] = "the document is encrypted; its structure was not read and nothing was decrypted";
            document["error"] = std::move(info);
            return writeResult(document, kExitOk);
        }

        // A file that does not start with a PDF header is not a PDF document
        // at all; everything else is a damaged document.
        bool unsupported = false;
        for (const QPDFExc& warning : warnings) {
            if (std::string(warning.what()).find("can't find PDF header") != std::string::npos) {
                unsupported = true;
                break;
            }
        }
        if (message.find("can't find PDF header") != std::string::npos) {
            unsupported = true;
        }

        json document = json::object();
        document["status"] = unsupported ? "unsupported" : "malformed";
        document["warnings"] = describeWarnings(warnings);
        document["error"] = json::object();
        document["error"]["code"] = unsupported ? "not_a_pdf_document" : "pdf_damaged";
        document["error"]["message"] = message;
        return writeResult(document, unsupported ? kExitUnsupported : kExitMalformed);
    } catch (const std::exception& exception) {
        json document = json::object();
        document["status"] = "error";
        document["error"] = json::object();
        document["error"]["code"] = "parser_exception";
        document["error"]["message"] = exception.what();
        return writeResult(document, kExitInternalError);
    }

    json document = json::object();
    document["status"] = "ok";
    document["pdf_version"] = qpdf.getPDFVersion();
    document["page_count"] = qpdf.getAllPages().size();
    document["encrypted"] = qpdf.isEncrypted();
    document["linearized"] = qpdf.isLinearized();
    document["warnings"] = describeWarnings(qpdf.getWarnings());

    // The document information dictionary: title, author, the producer and the
    // creation date, as far as the document states them.
    json information = json::object();
    try {
        const QPDFObjectHandle info = qpdf.getTrailer().getKey("/Info");
        if (info.isDictionary()) {
            for (const std::string& key : info.getKeys()) {
                const std::string value = objectToString(info.getKey(key));
                if (!value.empty()) {
                    information[key.substr(1)] = value;
                }
            }
        }
    } catch (const std::exception&) {
        // A document with a broken information dictionary is still a document.
    }
    document["document_information"] = std::move(information);
    document["size_bytes"] = size;

    return writeResult(document, kExitOk);
}
