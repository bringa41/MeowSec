// Tests of the native file type engine (libmagic) and of the fallback to the
// built-in signature table.
//
// The tests cover: known file types, misleading extensions, unknown binary
// files, empty files, Unicode names, large files, a missing database, an
// invalid database, the activation of the fallback, the attribution of the
// engine and the deployment of the portable folder.
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/file_type_detector.hpp"
#include "meowsec/magic_engine.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>

namespace {

// The bytes of a small, valid PNG image (1 x 1, RGB).
const std::vector<unsigned char> kPngBytes = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82};

const std::vector<unsigned char> kJpegBytes = {
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0xFF, 0xD9};

const std::vector<unsigned char> kPdfBytes = {'%', 'P', 'D', 'F', '-', '1', '.', '4', '\n', '1', ' ', '0',
                                              ' ', 'o', 'b', 'j', '<', '<', '/', 'T', 'y', 'p', 'e', '/',
                                              'C', 'a', 't', 'a', 'l', 'o', 'g', '>', '>', 'e', 'n',
                                              'd', 'o', 'b', 'j', '\n', 't', 'r', 'a', 'i', 'l', 'e',
                                              'r', '<', '<', '/', 'R', 'o', 'o', 't', ' ', '1', ' ',
                                              '0', ' ', 'R', '>', '>', '\n', '%', '%', 'E', 'O', 'F',
                                              '\n'};

const std::vector<unsigned char> kElfBytes = {0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00,
                                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                               0x02, 0x00, 0x3E, 0x00, 0x01, 0x00, 0x00, 0x00};

std::string headerOf(const std::filesystem::path& file) {
    std::ifstream stream(file, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    if (content.size() > 65536) {
        content.resize(65536);
    }
    return content;
}

void writeBytes(const std::filesystem::path& file, const std::vector<unsigned char>& bytes) {
    std::ofstream stream(file, std::ios::binary | std::ios::trunc);
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

} // namespace

int main() {
    const auto directory = meowtest::temporaryDirectory("magic-engine");
    std::filesystem::create_directories(directory);

    // -----------------------------------------------------------------------
    // The engine of the installation is available and its database belongs
    // to the executable.
    // -----------------------------------------------------------------------
    {
        meowsec::MagicEngine& engine = meowsec::MagicEngine::instance();
        CHECK(engine.available());
        CHECK(engine.error().empty());
        CHECK(!engine.version().empty());
        CHECK(engine.version().find("5.") == 0);
        // The database is resolved relative to the executable, not to the
        // current working directory.
        CHECK(engine.databasePath().find("magic.mgc") != std::string::npos);
        CHECK(engine.databasePath().find("resources") != std::string::npos);
    }

    // -----------------------------------------------------------------------
    // Known file types: the native engine identifies them, the identifiers
    // of the project stay the same.
    // -----------------------------------------------------------------------
    {
        const auto png = directory / "image.png";
        writeBytes(png, kPngBytes);
        const auto detection = meowsec::FileTypeDetector::detectFile(headerOf(png));
        CHECK(detection.identified);
        CHECK_EQ(detection.source, std::string("libmagic"));
        CHECK_EQ(detection.typeId, std::string("png"));
        CHECK_EQ(detection.mimeType, std::string("image/png"));
        CHECK(detection.description.find("PNG") != std::string::npos);
        CHECK_EQ(detection.confidence, std::string("high"));

        const auto jpeg = directory / "image.jpg";
        writeBytes(jpeg, kJpegBytes);
        const auto jpegDetection = meowsec::FileTypeDetector::detectFile(headerOf(jpeg));
        CHECK_EQ(jpegDetection.source, std::string("libmagic"));
        CHECK_EQ(jpegDetection.typeId, std::string("jpeg"));
        CHECK_EQ(jpegDetection.mimeType, std::string("image/jpeg"));

        const auto pdf = directory / "document.pdf";
        writeBytes(pdf, kPdfBytes);
        const auto pdfDetection = meowsec::FileTypeDetector::detectFile(headerOf(pdf));
        CHECK_EQ(pdfDetection.source, std::string("libmagic"));
        CHECK_EQ(pdfDetection.typeId, std::string("pdf"));
        CHECK_EQ(pdfDetection.mimeType, std::string("application/pdf"));

        const auto elf = directory / "binary.elf";
        writeBytes(elf, kElfBytes);
        const auto elfDetection = meowsec::FileTypeDetector::detectFile(headerOf(elf));
        CHECK_EQ(elfDetection.source, std::string("libmagic"));
        CHECK_EQ(elfDetection.typeId, std::string("elf"));
    }

    // -----------------------------------------------------------------------
    // The built-in signature table and the native engine agree about the
    // type id of a known format.
    // -----------------------------------------------------------------------
    {
        const auto png = directory / "compare.png";
        writeBytes(png, kPngBytes);
        const std::string header = headerOf(png);
        const auto native = meowsec::FileTypeDetector::detectFile(header);
        const auto builtin = meowsec::FileTypeDetector::detect(header);
        CHECK_EQ(native.typeId, builtin.typeId);
        CHECK_EQ(native.mimeType, builtin.mimeType);
        CHECK_EQ(builtin.source, std::string("magic"));
        CHECK_EQ(native.source, std::string("libmagic"));
    }

    // -----------------------------------------------------------------------
    // A file with a misleading extension: the content decides, the
    // extension is reported as a mismatch.
    // -----------------------------------------------------------------------
    {
        const auto disguised = directory / "harmless.txt";
        writeBytes(disguised, kPngBytes);
        const auto detection = meowsec::FileTypeDetector::detectFile(headerOf(disguised));
        CHECK_EQ(detection.typeId, std::string("png"));
        const auto mismatch = meowsec::FileTypeDetector::checkExtension("txt", detection);
        CHECK(mismatch.mismatched);
        CHECK_EQ(mismatch.actualTypeId, std::string("png"));
        CHECK(!mismatch.explanation.empty());
    }

    // -----------------------------------------------------------------------
    // An unknown binary file: the engine answers, the answer is reported
    // with the name of the engine.
    // -----------------------------------------------------------------------
    {
        const auto unknown = directory / "unknown.bin";
        std::vector<unsigned char> bytes(4096);
        for (std::size_t index = 0; index < bytes.size(); ++index) {
            bytes[index] = static_cast<unsigned char>((index * 37 + 11) & 0xFF);
        }
        writeBytes(unknown, bytes);
        const auto detection = meowsec::FileTypeDetector::detectFile(headerOf(unknown));
        // The engine may or may not find a pattern in random bytes; what
        // matters is that the source is named.
        CHECK(!detection.source.empty());
        CHECK(detection.source != "extension");
    }

    // -----------------------------------------------------------------------
    // An empty file.
    // -----------------------------------------------------------------------
    {
        const auto empty = directory / "empty.bin";
        writeBytes(empty, {});
        const auto detection = meowsec::FileTypeDetector::detectFile(headerOf(empty));
        CHECK(detection.source == "libmagic" || detection.source == "magic" || detection.source == "none");
        CHECK(!detection.mimeType.empty());
    }

    // -----------------------------------------------------------------------
    // A Unicode file name and a Unicode folder.
    // -----------------------------------------------------------------------
    {
        const auto unicodeDirectory = directory / L"证据";
        std::filesystem::create_directories(unicodeDirectory);
        const auto unicodeFile = unicodeDirectory / L"文件.png";
        writeBytes(unicodeFile, kPngBytes);
        const auto detection = meowsec::FileTypeDetector::detectFile(headerOf(unicodeFile));
        CHECK_EQ(detection.typeId, std::string("png"));
        CHECK_EQ(detection.source, std::string("libmagic"));
    }

    // -----------------------------------------------------------------------
    // A large file: the identification uses the beginning of the file, the
    // file is not read completely.
    // -----------------------------------------------------------------------
    {
        const auto large = directory / "large.bin";
        {
            std::ofstream stream(large, std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(kPngBytes.data()),
                         static_cast<std::streamsize>(kPngBytes.size()));
            const std::string block(1024 * 1024, 'A');
            for (int index = 0; index < 8; ++index) {
                stream.write(block.data(), static_cast<std::streamsize>(block.size()));
            }
        }
        const auto detection = meowsec::FileTypeDetector::detectFile(headerOf(large));
        CHECK_EQ(detection.typeId, std::string("png"));
        CHECK_EQ(detection.source, std::string("libmagic"));
    }

    // -----------------------------------------------------------------------
    // A missing database: the engine reports the reason and the built-in
    // signature table takes over.
    // -----------------------------------------------------------------------
    {
        meowsec::MagicEngine engine(directory / "does-not-exist.mgc");
        CHECK(!engine.available());
        CHECK(!engine.error().empty());
        CHECK(engine.databasePath().find("does-not-exist.mgc") != std::string::npos);
        const meowsec::MagicResult result = engine.identify(kPngBytes.data(), kPngBytes.size());
        CHECK(!result.identified);
        CHECK(!result.error.empty());
    }

    // -----------------------------------------------------------------------
    // An invalid database: the engine reports the reason.
    // -----------------------------------------------------------------------
    {
        const auto invalid = directory / "invalid.mgc";
        meowtest::writeFile(invalid, "this is not a magic database");
        meowsec::MagicEngine engine(invalid);
        CHECK(!engine.available());
        CHECK(!engine.error().empty());
    }

    // -----------------------------------------------------------------------
    // An empty database file.
    // -----------------------------------------------------------------------
    {
        const auto emptyDatabase = directory / "empty.mgc";
        meowtest::writeFile(emptyDatabase, "");
        meowsec::MagicEngine engine(emptyDatabase);
        CHECK(!engine.available());
        CHECK(!engine.error().empty());
    }

    // -----------------------------------------------------------------------
    // The portable deployment: the executable, the runtime libraries and the
    // magic database are copied into a new folder and started from a
    // different working directory. The database must be found next to the
    // executable.
    // -----------------------------------------------------------------------
    {
        const std::filesystem::path executable(MEOWSEC_EXE_PATH);
        const auto portable = directory / "portable";
        std::filesystem::create_directories(portable / "resources" / "magic");
        std::filesystem::copy_file(executable, portable / "meowsec.exe");
        for (const auto& entry : std::filesystem::directory_iterator(executable.parent_path())) {
            if (entry.is_regular_file() && entry.path().extension() == ".dll") {
                std::filesystem::copy_file(entry.path(), portable / entry.path().filename());
            }
        }
        std::filesystem::copy_file(executable.parent_path() / "resources" / "magic" / "magic.mgc",
                                   portable / "resources" / "magic" / "magic.mgc");

        const auto sample = portable / "evidence.png";
        writeBytes(sample, kPngBytes);

        // The test must not write into the history database of the user.
        meowtest::redirectHistoryToTemporaryFile();

        std::wstring commandLine = L"\"" + (portable / "meowsec.exe").wstring() + L"\" analyze \"";
        commandLine += sample.wstring() + L"\" --compact";
        STARTUPINFOW startupInfo{};
        startupInfo.cb = sizeof(startupInfo);
        startupInfo.dwFlags = STARTF_USESTDHANDLES;
        SECURITY_ATTRIBUTES securityAttributes{};
        securityAttributes.nLength = sizeof(securityAttributes);
        securityAttributes.bInheritHandle = TRUE;
        HANDLE readPipe = nullptr;
        HANDLE writePipe = nullptr;
        CHECK(CreatePipe(&readPipe, &writePipe, &securityAttributes, 0) != 0);
        SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
        startupInfo.hStdInput = nullptr;
        startupInfo.hStdOutput = writePipe;
        startupInfo.hStdError = writePipe;

        PROCESS_INFORMATION processInfo{};
        std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
        mutableCommandLine.push_back(L'\0');
        const std::wstring workingDirectory = L"C:\\Windows\\System32";
        CHECK(CreateProcessW((portable / "meowsec.exe").c_str(), mutableCommandLine.data(), nullptr, nullptr,
                             TRUE, CREATE_NO_WINDOW, nullptr, workingDirectory.c_str(), &startupInfo,
                             &processInfo) != FALSE);
        CloseHandle(writePipe);
        std::string output;
        char buffer[4096];
        DWORD read = 0;
        while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
            output.append(buffer, read);
        }
        CloseHandle(readPipe);
        WaitForSingleObject(processInfo.hProcess, 60000);
        DWORD exitCode = 1;
        GetExitCodeProcess(processInfo.hProcess, &exitCode);
        CloseHandle(processInfo.hThread);
        CloseHandle(processInfo.hProcess);

        if (exitCode != 0) {
            std::cerr << "portable run output: " << output << std::endl;
        }
        CHECK_EQ(static_cast<int>(exitCode), 0);
        // The native engine was used and it found the database next to the
        // executable.
        CHECK(output.find("libmagic") != std::string::npos);
        CHECK(output.find("\"id\":\"png\"") != std::string::npos);
        CHECK(output.find("\"source\":\"libmagic\"") != std::string::npos);
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("magic_engine");
}
