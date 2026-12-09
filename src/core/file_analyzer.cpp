#include "meowsec/file_analyzer.hpp"

#include "meowsec/logging.hpp"

#include "meowsec/file_type_detector.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/text.hpp"
#include "meowsec/win_utils.hpp"

#include <chrono>
#include <fstream>
#include <set>

namespace meowsec {

namespace {

std::string lowerExtension(const std::filesystem::path& path) {
    std::string extension = text::pathToUtf8(path.extension());
    if (!extension.empty() && extension.front() == '.') {
        extension.erase(extension.begin());
    }
    return text::toLowerAscii(extension);
}

// The archive formats of the vocabulary of the project. The list only decides
// which engine is asked; the engine decides itself whether it can read the
// format. The list is based on the content, not on the extension, so that a
// renamed archive is still inspected.
bool isArchiveTypeId(const std::string& typeId) {
    static const std::set<std::string> kArchiveTypes = {
        "zip", "zip-empty", "rar", "7z", "gzip", "bzip2", "xz", "tar", "cab", "iso"};
    return kArchiveTypes.count(typeId) != 0;
}

// Audio and video container formats dispatched to the isolated MediaInfo helper
// (phase M14). Based on content type detection, never solely on extension.
bool isMediaTypeId(const std::string& typeId) {
    static const std::set<std::string> kMediaTypes = {
        "wav", "avi", "mp4", "matroska", "mp3", "flac", "ogg", "flv"};
    if (kMediaTypes.count(typeId) != 0) {
        return true;
    }
    if (typeId == "libmagic:audio/midi" || typeId == "libmagic:audio/x-midi") {
        return false;
    }
    if (typeId.rfind("libmagic:audio/", 0) == 0 || typeId.rfind("libmagic:video/", 0) == 0 ||
        typeId == "libmagic:application/ogg" || typeId == "libmagic:application/x-matroska") {
        return true;
    }
    return false;
}

} // namespace

FileAnalyzer::FileAnalyzer()
    : metadataExtractor_(std::make_unique<MetadataExtractor>()), detector_(std::make_unique<ThreatDetector>()),
      archiveInspector_(createArchiveInspector()), pdfInspector_(createPdfInspector()),
      mediaInspector_(createMediaInspector()) {}

FileAnalysis FileAnalyzer::analyze(const std::filesystem::path& path, const AnalysisOptions& options) const {
    const auto started = std::chrono::steady_clock::now();

    FileAnalysis analysis;
    analysis.file.path = path;
    analysis.file.name = text::pathToUtf8(path.filename());
    analysis.file.extension = lowerExtension(path);
    analysis.file.parent = path.parent_path();

    std::error_code ec;
    // The Win32 APIs need an absolute path; the report therefore contains the
    // absolute path of the analysed file.
    const std::filesystem::path absolutePath = std::filesystem::absolute(path, ec);
    const std::filesystem::path& nativePath = ec ? path : absolutePath;

    const bool exists = std::filesystem::exists(path, ec) && !ec;
    if (!exists) {
        analysis.status = AnalysisStatus::Failed;
        analysis.statusMessage = "path does not exist or cannot be accessed";
        logging::warn("the file could not be analysed: " + analysis.statusMessage);
        return analysis;
    }
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        analysis.status = AnalysisStatus::Failed;
        analysis.statusMessage = "path is not a regular file";
        logging::warn("the file could not be analysed: " + analysis.statusMessage);
        return analysis;
    }

    const RawFileInfo info = readFileInfo(nativePath);
    if (!info.errorMessage.empty()) {
        analysis.status = AnalysisStatus::Failed;
        analysis.statusMessage = info.errorMessage;
        return analysis;
    }
    analysis.file.path = nativePath;
    analysis.file.parent = nativePath.parent_path();

    analysis.file.sizeBytes = info.sizeBytes;
    analysis.file.created = info.created;
    analysis.file.modified = info.modified;
    analysis.file.accessed = info.accessed;
    analysis.file.timestampsAvailable = info.timestampsAvailable;
    analysis.file.attributes = info.attributes;
    analysis.file.attributes.executable = isExecutableExtension(analysis.file.extension);

    if (options.collectOwner) {
        analysis.file.ownerName = resolveOwnerName(nativePath);
    }

    // Alternate data streams (forensically relevant, e.g. Zone.Identifier).
    analysis.file.alternateDataStreams = listAlternateDataStreams(nativePath);

    // --- content sampling -------------------------------------------------
    std::string header;
    {
        std::ifstream stream(nativePath, std::ios::binary);
        if (stream) {
            header.resize(options.headerBytes);
            stream.read(header.data(), static_cast<std::streamsize>(options.headerBytes));
            header.resize(static_cast<std::size_t>(stream.gcount()));
            if (stream.bad()) {
                analysis.status = AnalysisStatus::Partial;
                analysis.statusMessage = "the file could only be read partially";
            }
        } else {
            analysis.status = AnalysisStatus::Partial;
            analysis.statusMessage = "the file could not be opened for reading";
        }
    }

    // --- type detection ---------------------------------------------------
    // The native engine (libmagic) identifies the content; the built-in
    // signature table is the fallback. The header that was read above is
    // used by both, the file is not read a second time.
    analysis.detectedType = FileTypeDetector::detectFile(header);
    analysis.extensionMismatch = FileTypeDetector::checkExtension(analysis.file.extension, analysis.detectedType);

    // --- hashing ----------------------------------------------------------
    if (options.computeHashes) {
        const HashComputationResult hashes = HashCalculator::compute(nativePath);
        if (hashes.ok) {
            analysis.hashes.sha256 = hashes.sha256;
            analysis.hashes.md5 = hashes.md5;
            analysis.hashes.computed = true;
        } else {
            analysis.status = AnalysisStatus::Partial;
            analysis.statusMessage = hashes.errorMessage;
        }
    }

    // --- metadata ---------------------------------------------------------
    if (options.extractMetadata) {
        analysis.metadata = metadataExtractor_->extract(nativePath);
        if (!analysis.metadata.extracted) {
            if (analysis.status != AnalysisStatus::Failed) {
                analysis.status = AnalysisStatus::Partial;
            }
            if (analysis.statusMessage.empty()) {
                analysis.statusMessage = "metadata could not be extracted";
            }
        }
    }

    // --- detection --------------------------------------------------------
    if (options.runDetection) {
        DetectionInput detectionInput;
        detectionInput.file = &analysis.file;
        detectionInput.type = &analysis.detectedType;
        detectionInput.mismatch = &analysis.extensionMismatch;
        detectionInput.header = header;
        detectionInput.hashingSucceeded = analysis.hashes.computed;
        analysis.findings = detector_->analyze(detectionInput);
    }

    // --- optional format inspection ---------------------------------------
    // The inspection runs after the hashing and the detection, so that it can
    // neither change the hashes nor the findings. A failure of an optional
    // engine never changes the status of the analysis: the analysis of the
    // file is complete, only the additional information is missing.
    if (options.inspectFormats) {
        analysis.formatExtraction = inspectFormat(nativePath, analysis.detectedType.typeId);
    }

    const auto elapsed = std::chrono::steady_clock::now() - started;
    analysis.durationMs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count());
    return analysis;
}

std::optional<FormatExtractionResult> FileAnalyzer::inspectFormat(const std::filesystem::path& path,
                                                                  const std::string& typeId) const {
    IFormatInspector* inspector = nullptr;
    if (isArchiveTypeId(typeId)) {
        inspector = archiveInspector_.get();
    } else if (typeId == "pdf") {
        inspector = pdfInspector_.get();
    } else if (isMediaTypeId(typeId)) {
        inspector = mediaInspector_.get();
    }
    if (inspector == nullptr) {
        // No optional engine applies to this format.
        return std::nullopt;
    }
    return inspector->inspect(path);
}

} // namespace meowsec
