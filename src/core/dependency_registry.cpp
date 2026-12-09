#include "meowsec/dependency_registry.hpp"

#include "meowsec/archive_inspector.hpp"
#include "meowsec/detection.hpp"
#include "meowsec/exiv2_provider.hpp"
#include "meowsec/logging.hpp"
#include "meowsec/magic_engine.hpp"
#include "meowsec/media_inspector.hpp"
#include "meowsec/pdf_inspector.hpp"
#include "meowsec/pe_imports.hpp"
#include "meowsec/pe_inspector.hpp"
#include "meowsec/process_runner.hpp"
#include "meowsec/sqlite_api.hpp"
#include "meowsec/text.hpp"

#include <windows.h>

#include <cstdlib>
#include <thread>

namespace meowsec {

namespace {

std::optional<std::filesystem::path> executableDirectory() {
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const DWORD written = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (written == 0) {
            return std::nullopt;
        }
        if (written < buffer.size()) {
            buffer.resize(written);
            break;
        }
        buffer.resize(buffer.size() * 2);
    }
    return std::filesystem::path(buffer).parent_path();
}

std::optional<std::filesystem::path> environmentPath(const char* variable) {
    const char* value = std::getenv(variable);
    if (value == nullptr || *value == '\0') {
        return std::nullopt;
    }
    return std::filesystem::path(text::utf8ToWide(value));
}

std::vector<std::filesystem::path> candidateToolDirectories(const char* environmentVariable) {
    std::vector<std::filesystem::path> directories;
    if (const auto overridePath = environmentPath(environmentVariable)) {
        directories.push_back(*overridePath);
    }
    if (const auto exeDirectory = executableDirectory()) {
        directories.push_back(*exeDirectory);
        directories.push_back(*exeDirectory / "tools");
        directories.push_back(*exeDirectory / "bin");
    }
    return directories;
}

} // namespace

DependencyRegistry& DependencyRegistry::instance() {
    static DependencyRegistry registry;
    return registry;
}

void DependencyRegistry::refresh() {
    statuses_.clear();
    logging::info("the dependencies are checked");

    // --- ExifTool -------------------------------------------------------
    {
        DependencyStatus status;
        status.name = "exiftool";
        status.purpose = "Metadata extraction (EXIF, XMP, document properties)";
        const auto directories = candidateToolDirectories("MEOWSEC_EXIFTOOL");
        auto found = findExecutable("exiftool.exe", directories);
        if (!found) {
            found = findExecutable("exiftool", directories);
        }
        if (found) {
            status.available = true;
            status.path = text::pathToUtf8(*found);
            status.version = queryVersion(*found, {"-ver"});
            status.message = "ExifTool available. Metadata extracted with ExifTool.";
        } else {
            status.message = "ExifTool was not found in PATH. MeowSec falls back to its built-in "
                             "metadata reader (PE headers and common image headers) and reports the "
                             "fallback in the 'metadata.provider' field. Full EXIF/XMP extraction was "
                             "NOT performed.";
        }
        statuses_.push_back(status);
    }

    // --- Exiv2 (isolated image metadata helper) --------------------------
    {
        DependencyStatus status;
        status.name = "exiv2";
        status.purpose = "Image metadata extraction (EXIF, IPTC, XMP) via isolated helper";
        const std::filesystem::path helper = exiv2HelperPath();
        status.version = exiv2EngineVersion();
        if (!helper.empty() && std::filesystem::is_regular_file(helper)) {
            const std::vector<std::string> missing = pe::requiredRuntimeLibraries(helper);
            if (missing.empty()) {
                logging::info("the Exiv2 helper is available");
                status.available = true;
                status.path = text::pathToUtf8(helper);
                status.message = "The Exiv2 engine runs in a separate helper process (meowsec_exiv2_helper.exe, "
                                 "Exiv2 " + status.version + ", GPL-2.0-or-later) with a 10 s timeout, a 64 MiB "
                                 "input limit, a 4 MiB output limit, and filesystem/network access disabled. "
                                 "Provider precedence: ExifTool -> Exiv2 -> built-in.";
            } else {
                std::string missingList;
                for (const std::string& lib : missing) {
                    if (!missingList.empty()) {
                        missingList += ", ";
                    }
                    missingList += lib;
                }
                logging::warn("the runtime libraries of the Exiv2 helper are missing: " + missingList);
                status.available = false;
                status.path = text::pathToUtf8(helper);
                status.message = "The Exiv2 helper (meowsec_exiv2_helper.exe) is present, but required runtime "
                                 "libraries are missing next to meowsec.exe: " + missingList +
                                 ". MeowSec falls back to the built-in metadata reader.";
            }
        } else {
            logging::warn("the Exiv2 helper was not found next to the executable");
            status.available = false;
            status.message = "The Exiv2 helper (meowsec_exiv2_helper.exe) was not found next to meowsec.exe. "
                             "MeowSec falls back to the built-in metadata reader; every other analysis still works.";
        }
        statuses_.push_back(status);
    }

    // --- libmagic -------------------------------------------------------
    {
        DependencyStatus status;
        status.name = "libmagic";
        status.purpose = "File type identification from the content (magic database)";
        MagicEngine& engine = MagicEngine::instance();
        if (engine.available()) {
            logging::info("the native file type engine is available");
            status.available = true;
            status.path = engine.databasePath();
            status.version = engine.version();
            status.message = "The native file type engine (libmagic " + status.version +
                             ") is linked into the executable. The magic database of the installation is used; "
                             "the built-in signature table is only the fallback.";
        } else {
            logging::warn("the native file type engine is not available: " + engine.error());
            status.available = false;
            status.path = MagicEngine::defaultDatabasePath().empty() ? "" : text::pathToUtf8(MagicEngine::defaultDatabasePath());
            status.message = "The native file type engine (libmagic) could not be used: " + engine.error() +
                             " MeowSec uses its built-in signature table instead; the identification is "
                             "therefore based on a reduced set of file signatures (see "
                             "docs/TECHNICAL_DECISIONS.md).";
        }
        statuses_.push_back(status);
    }

    // --- YARA -----------------------------------------------------------
    {
        DependencyStatus status;
        status.name = "yara";
        status.purpose = "Pattern matching against YARA rules";
        if (nativeYaraAvailable()) {
            logging::info("the native YARA engine is available");
            status.available = true;
            status.path = "linked into the executable (libyara)";
            status.version = nativeYaraVersion();
            status.message = "The native YARA engine (libyara " + status.version +
                             ") is linked into the executable. The rule set is compiled once per run and "
                             "reused for every file.";
        } else {
            const auto directories = candidateToolDirectories("MEOWSEC_YARA");
            auto found = findExecutable("yara64.exe", directories);
            if (!found) {
                found = findExecutable("yara.exe", directories);
            }
            if (!found) {
                found = findExecutable("yara", directories);
            }
            if (found) {
                status.available = true;
                status.path = text::pathToUtf8(*found);
                status.version = queryVersion(*found, {"--version"});
                status.message = "YARA command line tool available.";
            } else {
                status.available = false;
                status.message = "Neither the native YARA engine (libyara is not linked into this build) nor the "
                                 "YARA command line tool was found. MeowSec uses its built-in fallback engine "
                                 "instead, which supports a reduced subset of the YARA language (see "
                                 "docs/TECHNICAL_DECISIONS.md).";
            }
        }
        statuses_.push_back(status);
    }

    // --- libarchive ------------------------------------------------------
    {
        DependencyStatus status;
        status.name = "libarchive";
        status.purpose = "Read only listing of the entries of an archive";
        if (archiveEngineAvailable()) {
            logging::info("the archive engine is available");
            status.available = true;
            status.path = "linked into the executable (libarchive)";
            status.version = archiveEngineVersion();
            status.message = "The archive engine (" + status.version +
                             ") is linked into the executable. It lists the entries of an archive; it never "
                             "extracts, never writes and never executes anything.";
        } else {
            logging::warn("the archive engine is not available");
            status.available = false;
            status.message = "The archive engine (libarchive) is not linked into this build of MeowSec, so "
                             "archives are not inspected. Every other analysis still works.";
        }
        statuses_.push_back(status);
    }

    // --- pe-parse (the PE engine) ----------------------------------------
    {
        DependencyStatus status;
        status.name = "pe-parse";
        status.purpose = "Structural inspection of PE files";
        if (peEngineAvailable()) {
            logging::info("the PE engine is available");
            status.available = true;
            status.path = "linked into the executable (pe-parse)";
            status.version = peEngineVersion();
            status.message = "The PE engine (pe-parse " + status.version +
                             ") is linked into the executable. It reads the structure of a PE file; it never "
                             "loads, never starts and never modifies the file.";
        } else {
            logging::warn("the PE engine is not available");
            status.available = false;
            status.message = "The PE engine (pe-parse) is not linked into this build of MeowSec, so the deep "
                             "structures of a PE file are not read. The headers and the structural anomalies "
                             "are still reported; every other analysis still works.";
        }
        statuses_.push_back(status);
    }

    // --- QPDF (the PDF helper) -------------------------------------------
    {
        DependencyStatus status;
        status.name = "qpdf";
        status.purpose = "Structural inspection of PDF documents";
        const std::filesystem::path helper = pdfHelperPath();
        if (!helper.empty() && std::filesystem::is_regular_file(helper)) {
            logging::info("the PDF helper is available");
            status.available = true;
            status.path = text::pathToUtf8(helper);
            status.version = pdfEngineVersion();
            status.message = "The PDF engine is a separate helper process (meowsec_pdf_helper.exe) that was built "
                             "with QPDF " + status.version + ". The helper runs with a hard time limit and a limit "
                             "of 64 MiB for the document; it never renders, extracts or modifies the document and "
                             "never writes a copy of it.";
        } else {
            logging::warn("the PDF helper was not found next to the executable");
            status.available = false;
            status.message = "The PDF helper (meowsec_pdf_helper.exe) was not found next to meowsec.exe, so PDF "
                             "documents are not inspected. Every other analysis still works.";
        }
        statuses_.push_back(status);
    }

    // --- MediaInfoLib (the audio/video media helper) ---------------------
    {
        DependencyStatus status;
        status.name = "mediainfo";
        status.purpose = "Structural container and stream metadata for audio and video files";
        const std::filesystem::path helper = mediaHelperPath();
        status.version = mediaEngineVersion();
        if (!helper.empty() && std::filesystem::is_regular_file(helper)) {
            const std::vector<std::string> missing = pe::requiredRuntimeLibraries(helper);
            if (missing.empty()) {
                logging::info("the MediaInfo helper is available");
                status.available = true;
                status.path = text::pathToUtf8(helper);
                status.message = "The media engine runs in a separate helper process (meowsec_media_helper.exe, "
                                 "MediaInfoLib " + status.version + ", BSD-2-Clause) with bounded 64 KiB buffer "
                                 "streaming (16 MiB read budget, 64 seeks max), a 10 s timeout, a 4 MiB output "
                                 "limit, and a controlled working directory. Metadata only: no playback, frame "
                                 "extraction, or transcoding.";
            } else {
                std::string missingList;
                for (const std::string& lib : missing) {
                    if (!missingList.empty()) {
                        missingList += ", ";
                    }
                    missingList += lib;
                }
                logging::warn("the runtime libraries of the MediaInfo helper are missing: " + missingList);
                status.available = false;
                status.path = text::pathToUtf8(helper);
                status.message = "The MediaInfo helper (meowsec_media_helper.exe) is present, but required runtime "
                                 "libraries are missing next to meowsec.exe: " + missingList +
                                 ". Audio and video containers are not inspected; every other analysis still works.";
            }
        } else {
            logging::warn("the MediaInfo helper was not found next to the executable");
            status.available = false;
            status.message = "The MediaInfo helper (meowsec_media_helper.exe) was not found next to meowsec.exe, "
                             "so audio and video containers are not inspected. Every other analysis still works.";
        }
        statuses_.push_back(status);
    }

    // --- SQLite ---------------------------------------------------------
    {
        DependencyStatus status;
        status.name = "sqlite";
        status.purpose = "Investigation history storage";
        const std::string version = sqlite::libraryVersion();
        const std::string runtimePath = sqlite::runtimeLibraryPath();
        status.path = runtimePath.empty() ? std::string("SQLite linked statically into the executable")
                                          : runtimePath;
        if (version.empty()) {
            status.available = false;
            status.message = "The SQLite library could not be loaded. The investigation history is "
                             "not available; every other feature still works.";
        } else {
            status.available = true;
            status.version = version;
            status.message = "SQLite is available (version " + version +
                             ", pinned through the vcpkg manifest); the investigation history is stored in a "
                             "local SQLite database.";
        }
        statuses_.push_back(status);
    }
}

const DependencyStatus* DependencyRegistry::find(const std::string& name) const {
    for (const auto& status : statuses_) {
        if (status.name == name) {
            return &status;
        }
    }
    return nullptr;
}

std::optional<std::filesystem::path> DependencyRegistry::exiftoolPath() const {
    const auto directories = candidateToolDirectories("MEOWSEC_EXIFTOOL");
    auto found = findExecutable("exiftool.exe", directories);
    if (!found) {
        found = findExecutable("exiftool", directories);
    }
    return found;
}

std::optional<std::filesystem::path> DependencyRegistry::yaraPath() const {
    const auto directories = candidateToolDirectories("MEOWSEC_YARA");
    auto found = findExecutable("yara64.exe", directories);
    if (!found) {
        found = findExecutable("yara.exe", directories);
    }
    if (!found) {
        found = findExecutable("yara", directories);
    }
    return found;
}

std::filesystem::path DependencyRegistry::rulesDirectory() const {
    // The rules are looked for next to the executable only. A path of the
    // build machine would be in the released binary and would work only
    // there; the working directory is not a candidate either, because a
    // directory of rules that lies in the evidence would let the evidence
    // decide what the tool finds.
    std::vector<std::filesystem::path> candidates;
    if (const auto exeDirectory = executableDirectory()) {
        candidates.push_back(*exeDirectory / "resources" / "yara_rules");
        candidates.push_back(*exeDirectory / "yara_rules");
    }
    for (const auto& candidate : candidates) {
        std::error_code ec;
        if (std::filesystem::is_directory(candidate, ec) && !ec) {
            return candidate;
        }
    }
    if (!candidates.empty()) {
        // No directory with rules: the first candidate is returned, so that
        // the engine names the place it looked at when it reports that no
        // rule could be loaded.
        return candidates.front();
    }
    // Only reachable when the directory of the executable cannot be
    // determined at all.
    return std::filesystem::current_path() / "resources" / "yara_rules";
}

std::string DependencyRegistry::queryVersion(const std::filesystem::path& executable,
                                             const std::vector<std::string>& arguments) {
    const ProcessResult result = runProcess(executable, arguments, std::chrono::milliseconds(5000));
    if (!result.started) {
        return {};
    }
    std::string output = text::trim(result.stdoutText);
    if (output.empty()) {
        output = text::trim(result.stderrText);
    }
    if (output.size() > 120) {
        output = output.substr(0, 120);
    }
    return output;
}

} // namespace meowsec
