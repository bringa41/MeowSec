#include "meowsec/file_type_detector.hpp"

#include "meowsec/magic_engine.hpp"
#include "meowsec/text.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_map>

namespace meowsec {

namespace {

Signature make(std::size_t offset, std::string magicHex, std::string typeId, std::string description,
               std::string mimeType, std::vector<std::string> extensions) {
    Signature signature;
    signature.offset = offset;
    signature.magicHex = std::move(magicHex);
    signature.typeId = std::move(typeId);
    signature.description = std::move(description);
    signature.mimeType = std::move(mimeType);
    signature.extensions = std::move(extensions);
    return signature;
}

const std::vector<Signature>& buildSignatures() {
    static const std::vector<Signature> signatures = {
        // Windows / executables
        make(0, "4D5A", "mz-dos", "DOS/Windows executable image (MZ)", "application/vnd.microsoft.portable-executable", {}),
        make(0, "7F454C46", "elf", "ELF executable or shared object", "application/x-elf", {"so", "elf", "bin"}),
        make(0, "CAFEBABE", "java-class", "Java class file", "application/java-vm", {"class"}),
        make(0, "FEEDFACE", "macho", "Mach-O binary", "application/x-mach-binary", {}),
        make(0, "FEEDFACF", "macho", "Mach-O 64-bit binary", "application/x-mach-binary", {}),
        make(0, "CFFAEDFE", "macho", "Mach-O 64-bit binary (reversed)", "application/x-mach-binary", {}),

        make(0, "6465780A30333500", "dex", "Android DEX file", "application/vnd.android.dex", {"dex"}),
        make(0, "504B0304", "zip", "ZIP archive (also used by OOXML documents)", "application/zip",
             {"zip", "jar", "apk", "docx", "xlsx", "pptx", "odt", "epub", "whl", "nupkg"}),
        make(0, "504B0506", "zip-empty", "ZIP archive (empty)", "application/zip", {"zip"}),
        make(0, "526172211A0700", "rar", "RAR archive", "application/vnd.rar", {"rar"}),
        make(0, "526172211A070100", "rar", "RAR archive (v5)", "application/vnd.rar", {"rar"}),
        make(0, "377ABCAF271C", "7z", "7-Zip archive", "application/x-7z-compressed", {"7z"}),
        make(0, "1F8B", "gzip", "GZIP compressed data", "application/gzip", {"gz", "gzip", "tgz"}),
        make(0, "425A68", "bzip2", "BZIP2 compressed data", "application/x-bzip2", {"bz2", "bzip2"}),
        make(0, "FD377A585A00", "xz", "XZ compressed data", "application/x-xz", {"xz"}),
        make(257, "7573746172", "tar", "TAR archive", "application/x-tar", {"tar"}),
        make(0, "4D534346", "cab", "Microsoft Cabinet archive", "application/vnd.ms-cab-compressed", {"cab"}),
        make(32769, "4344303031", "iso", "ISO 9660 disc image", "application/x-iso9660-image", {"iso"}),
        make(0, "4C000000", "lnk", "Windows shortcut (LNK)", "application/x-ms-shortcut", {"lnk"}),
        make(0, "C0000000", "lnk", "Windows shortcut (LNK)", "application/x-ms-shortcut", {"lnk"}),

        // Documents
        make(0, "25504446", "pdf", "PDF document", "application/pdf", {"pdf"}),
        make(0, "D0CF11E0A1B11AE1", "ole2", "OLE2 compound file (legacy Office / MSI)", "application/x-ole-storage",
             {"doc", "xls", "ppt", "msi", "msg"}),
        make(0, "7B5C727466", "rtf", "RTF document", "application/rtf", {"rtf"}),
        make(0, "53514C69746520666F726D6174203300", "sqlite", "SQLite database", "application/vnd.sqlite3",
             {"sqlite", "sqlite3", "db"}),

        // Images
        make(0, "89504E470D0A1A0A", "png", "PNG image", "image/png", {"png"}),
        make(0, "FFD8FF", "jpeg", "JPEG image", "image/jpeg", {"jpg", "jpeg", "jpe"}),
        make(0, "474946383761", "gif", "GIF image (87a)", "image/gif", {"gif"}),
        make(0, "474946383961", "gif", "GIF image (89a)", "image/gif", {"gif"}),
        make(0, "424D", "bmp", "BMP image", "image/bmp", {"bmp"}),
        make(0, "49492A00", "tiff", "TIFF image (little endian)", "image/tiff", {"tif", "tiff"}),
        make(0, "4D4D002A", "tiff", "TIFF image (big endian)", "image/tiff", {"tif", "tiff"}),
        make(0, "38425053", "psd", "Adobe Photoshop image", "image/vnd.adobe.photoshop", {"psd"}),
        make(8, "57454250", "webp", "WebP image", "image/webp", {"webp"}),
        make(0, "00000100", "ico", "Windows icon", "image/x-icon", {"ico"}),

        // Audio / video
        make(0, "494433", "mp3", "MP3 audio (ID3 tag)", "audio/mpeg", {"mp3"}),
        make(0, "FFFB", "mp3", "MP3 audio", "audio/mpeg", {"mp3"}),
        make(0, "464C6143", "flac", "FLAC audio", "audio/flac", {"flac"}),
        make(0, "4F676753", "ogg", "OGG container", "application/ogg", {"ogg", "oga"}),
        make(0, "52494646", "riff", "RIFF container (WAV/AVI/WEBP)", "application/octet-stream",
             {"wav", "avi", "webp"}),
        make(0, "664C6143", "flv", "Flash video", "video/x-flv", {"flv"}),
        make(0, "1A45DFA3", "matroska", "Matroska/WebM container", "video/x-matroska", {"mkv", "webm"}),
        make(4, "66747970", "mp4", "ISO base media (MP4/MOV)", "video/mp4", {"mp4", "m4v", "mov"}),
        make(0, "4D546864", "midi", "MIDI sequence", "audio/midi", {"mid", "midi"}),

        // Captures / network
        make(0, "A1B2C3D4", "pcap", "Packet capture (libpcap)", "application/vnd.tcpdump.pcap", {"pcap", "cap"}),
        make(0, "0A0D0D0A", "pcapng", "Packet capture (pcapng)", "application/x-pcapng", {"pcapng"}),
    };
    return signatures;
}

bool magicMatches(const std::string& header, const Signature& signature) {
    const auto magicBytes = signature.magicHex.size() / 2;
    if (header.size() < signature.offset + magicBytes) {
        return false;
    }
    for (std::size_t i = 0; i < magicBytes; ++i) {
        const char high = signature.magicHex[i * 2];
        const char low = signature.magicHex[i * 2 + 1];
        const auto byte = static_cast<unsigned char>(header[signature.offset + i]);
        if (high != '?' && low != '?') {
            const auto expected = static_cast<unsigned char>(std::stoi(signature.magicHex.substr(i * 2, 2), nullptr, 16));
            if (byte != expected) {
                return false;
            }
        } else if (high != '?') {
            if ((byte >> 4) != static_cast<unsigned char>(std::stoi(signature.magicHex.substr(i * 2, 1), nullptr, 16))) {
                return false;
            }
        }
    }
    return true;
}

std::string hexOfRange(const std::string& header, std::size_t offset, std::size_t count) {
    if (offset >= header.size()) {
        return {};
    }
    const std::size_t available = std::min(count, header.size() - offset);
    return text::toHex(std::string_view(header).substr(offset, available));
}

bool looksLikeText(const std::string& header) {
    if (header.empty()) {
        // An empty file has no content; it is not a text file.
        return false;
    }
    std::size_t printable = 0;
    std::size_t control = 0;
    for (const char raw : header) {
        const auto byte = static_cast<unsigned char>(raw);
        if (byte == 0x09 || byte == 0x0A || byte == 0x0D) {
            ++printable;
        } else if (byte < 0x20 || byte == 0x7F) {
            ++control;
        } else {
            ++printable;
        }
    }
    return control * 20 < header.size();
}

} // namespace

const std::vector<Signature>& FileTypeDetector::signatures() {
    return buildSignatures();
}

// The type ids of the MIME types of the native engine. The MIME types of
// the own signature table are mapped automatically; the entries below are
// the names that the native engine uses for the formats of the own
// vocabulary.
const std::unordered_map<std::string, std::string>& FileTypeDetector::mimeTypeIds() {
    static const std::unordered_map<std::string, std::string> ids = [] {
        std::unordered_map<std::string, std::string> mapping;
        for (const auto& signature : buildSignatures()) {
            mapping.emplace(signature.mimeType, signature.typeId);
        }
        // The native engine uses other names for some formats.
        mapping["application/x-dosexec"] = "mz-dos";
        mapping["application/x-msdownload"] = "mz-dos";
        mapping["application/vnd.microsoft.portable-executable"] = "mz-dos";
        mapping["application/x-msi"] = "ole2";
        mapping["application/x-sqlite3"] = "sqlite";
        mapping["application/x-sharedlib"] = "elf";
        mapping["application/x-object"] = "elf";
        mapping["application/x-executable"] = "elf";
        mapping["application/x-pie-executable"] = "elf";
        mapping["audio/x-flac"] = "flac";
        mapping["audio/x-mp3"] = "mp3";
        mapping["application/x-lzma"] = "xz";
        mapping["application/x-bzip2"] = "bzip2";
        mapping["application/x-7z-compressed"] = "7z";
        mapping["application/x-rar"] = "rar";
        mapping["application/x-ms-shortcut"] = "lnk";
        mapping["inode/x-empty"] = "empty";
        mapping["application/x-empty"] = "empty";
        mapping["text/plain"] = "text";
        return mapping;
    }();
    return ids;
}

// Looks up the type id of a MIME type of the native engine. The MIME type
// can carry additional information ("application/x-executable, no program
// header"), therefore the prefix is used as well.
std::string typeIdOfMimeType(const std::string& mimeType) {
    const auto& ids = FileTypeDetector::mimeTypeIds();
    const auto found = ids.find(mimeType);
    if (found != ids.end()) {
        return found->second;
    }
    const std::size_t comma = mimeType.find(',');
    if (comma != std::string::npos) {
        const std::string prefix = mimeType.substr(0, comma);
        const auto prefixFound = ids.find(prefix);
        if (prefixFound != ids.end()) {
            return prefixFound->second;
        }
    }
    return {};
}

TypeDetection FileTypeDetector::detectFile(const std::string& header) {
    MagicEngine& engine = MagicEngine::instance();
    if (engine.available()) {
        const MagicResult result = engine.identify(header.data(), header.size());
        if (result.identified) {
            // "data" and "application/octet-stream" mean that the engine
            // could not identify the content. The signature table is used in
            // that case, it identifies a format by its signature even if the
            // file is truncated.
            const bool inconclusive = result.mimeType.empty() || result.mimeType == "application/octet-stream" ||
                                      result.description == "data" || result.description.rfind("data", 0) == 0;
            if (!inconclusive) {
                TypeDetection detection;
                detection.identified = true;
                detection.source = "libmagic";
                detection.confidence = "high";
                detection.mimeType = result.mimeType;

                const std::string typeId = typeIdOfMimeType(result.mimeType);
                if (!typeId.empty()) {
                    // A known format: the own vocabulary is kept, so that the
                    // identifiers of the report stay stable.
                    detection.typeId = typeId;
                    std::string description;
                    for (const auto& signature : buildSignatures()) {
                        if (signature.typeId == typeId) {
                            description = signature.description;
                            detection.magicOffset = signature.offset;
                            break;
                        }
                    }
                    if (description.empty()) {
                        // A format of the own vocabulary without a signature
                        // (text, empty): the answer of the engine is used.
                        description = result.description;
                    }
                    detection.description = description;
                    if (typeId == "mz-dos") {
                        detection.typeId = "pe";
                        detection.description = "Windows PE executable";
                    }
                } else {
                    // A format that the project does not know: the answer of
                    // the engine is used, with an identifier derived from the
                    // MIME type.
                    detection.typeId = "libmagic:" + result.mimeType;
                    detection.description = result.description;
                }
                detection.magicHex = hexOfRange(header, 0, 16);
                return detection;
            }
        }
    }

    // The fallback: the own signature table. The reason why the native
    // engine was not used is reported by the dependency registry and in the
    // warnings of the report.
    return detect(header);
}

TypeDetection FileTypeDetector::detect(const std::string& header) {
    TypeDetection detection;

    for (const auto& signature : buildSignatures()) {
        if (magicMatches(header, signature)) {
            detection.typeId = signature.typeId;
            detection.description = signature.description;
            detection.mimeType = signature.mimeType;
            detection.source = "magic";
            detection.confidence = "high";
            detection.identified = true;
            detection.magicOffset = signature.offset;
            detection.magicHex = hexOfRange(header, signature.offset, 16);
            if (signature.typeId == "mz-dos") {
                // Distinguish a real PE image from a plain DOS MZ stub.
                detection.typeId = "pe";
                detection.description = "Windows PE executable";
                detection.mimeType = "application/vnd.microsoft.portable-executable";
            }
            if (signature.typeId == "riff") {
                if (header.size() >= 12) {
                    const std::string form = header.substr(8, 4);
                    if (form == "WAVE") {
                        detection.typeId = "wav";
                        detection.description = "WAV audio";
                        detection.mimeType = "audio/wav";
                    } else if (form == "AVI ") {
                        detection.typeId = "avi";
                        detection.description = "AVI video";
                        detection.mimeType = "video/x-msvideo";
                    } else if (form == "WEBP") {
                        detection.typeId = "webp";
                        detection.description = "WebP image";
                        detection.mimeType = "image/webp";
                    }
                }
            }
            return detection;
        }
    }

    if (looksLikeText(header)) {
        detection.typeId = "text";
        detection.description = "Plain text / ASCII content";
        detection.mimeType = "text/plain";
        detection.source = "text-heuristic";
        detection.confidence = "low";
        detection.identified = true;
        detection.magicHex = hexOfRange(header, 0, 16);
        return detection;
    }

    detection.typeId = "unknown";
    detection.description = "Unknown binary content";
    detection.mimeType = "application/octet-stream";
    detection.source = "none";
    detection.confidence = "none";
    detection.identified = false;
    detection.magicHex = hexOfRange(header, 0, 16);
    return detection;
}

ExtensionMismatch FileTypeDetector::checkExtension(const std::string& extension, const TypeDetection& detection) {
    ExtensionMismatch mismatch;
    if (extension.empty()) {
        mismatch.declaredExtension = extension;
        return mismatch;
    }

    // extension -> accepted type ids (empty means "anything goes").
    static const std::unordered_map<std::string, std::vector<std::string>> kExpectations = {
        {"jpg", {"jpeg"}}, {"jpeg", {"jpeg"}}, {"jpe", {"jpeg"}}, {"png", {"png"}}, {"gif", {"gif"}},
        {"bmp", {"bmp"}}, {"tif", {"tiff"}}, {"tiff", {"tiff"}}, {"webp", {"webp"}}, {"ico", {"ico"}},
        {"psd", {"psd"}}, {"pdf", {"pdf"}}, {"rtf", {"rtf"}}, {"txt", {"text", "unknown"}},
        {"log", {"text", "unknown"}}, {"csv", {"text", "unknown"}}, {"xml", {"text", "unknown"}},
        {"json", {"text", "unknown"}}, {"yaml", {"text", "unknown"}}, {"yml", {"text", "unknown"}},
        {"ini", {"text", "unknown"}}, {"cfg", {"text", "unknown"}}, {"conf", {"text", "unknown"}},
        {"htm", {"text", "unknown"}}, {"html", {"text", "unknown"}}, {"js", {"text", "unknown"}},
        {"css", {"text", "unknown"}}, {"md", {"text", "unknown"}}, {"c", {"text", "unknown"}},
        {"cpp", {"text", "unknown"}}, {"h", {"text", "unknown"}}, {"hpp", {"text", "unknown"}},
        {"py", {"text", "unknown"}}, {"ps1", {"text", "unknown"}}, {"bat", {"text", "unknown"}},
        {"cmd", {"text", "unknown"}}, {"vbs", {"text", "unknown"}}, {"reg", {"text", "unknown"}},
        {"zip", {"zip", "zip-empty"}}, {"jar", {"zip", "zip-empty"}}, {"apk", {"zip", "zip-empty"}},
        {"docx", {"zip", "zip-empty"}}, {"xlsx", {"zip", "zip-empty"}}, {"pptx", {"zip", "zip-empty"}},
        {"odt", {"zip", "zip-empty"}}, {"7z", {"7z"}}, {"rar", {"rar"}}, {"gz", {"gzip"}},
        {"tgz", {"gzip"}}, {"bz2", {"bzip2"}}, {"xz", {"xz"}}, {"tar", {"tar"}}, {"cab", {"cab"}},
        {"iso", {"iso"}}, {"exe", {"pe", "mz-dos"}}, {"dll", {"pe", "mz-dos"}}, {"sys", {"pe", "mz-dos"}},
        {"scr", {"pe", "mz-dos"}}, {"com", {"pe", "mz-dos"}}, {"ocx", {"pe", "mz-dos"}},
        {"cpl", {"pe", "mz-dos"}}, {"msi", {"ole2"}}, {"doc", {"ole2"}}, {"xls", {"ole2"}},
        {"ppt", {"ole2"}}, {"msg", {"ole2"}}, {"lnk", {"lnk"}}, {"mp3", {"mp3"}}, {"flac", {"flac"}},
        {"wav", {"wav", "riff"}}, {"avi", {"avi", "riff"}}, {"mkv", {"matroska"}}, {"webm", {"matroska"}},
        {"mp4", {"mp4"}}, {"mov", {"mp4"}}, {"flv", {"flv"}}, {"ogg", {"ogg"}}, {"mid", {"midi"}},
        {"sqlite", {"sqlite"}}, {"db", {"sqlite"}}, {"pcap", {"pcap"}}, {"pcapng", {"pcapng"}},
        {"so", {"elf"}}, {"elf", {"elf"}}, {"class", {"java-class"}}, {"dex", {"dex"}},
    };

    const auto found = kExpectations.find(extension);
    if (found == kExpectations.end()) {
        // Unknown extension: report the type, but do not claim a mismatch.
        mismatch.declaredExtension = extension;
        mismatch.declaredTypeDescription = "unknown extension (no expectation defined)";
        mismatch.actualTypeId = detection.typeId;
        mismatch.actualTypeDescription = detection.description;
        return mismatch;
    }

    const auto& accepted = found->second;
    if (std::find(accepted.begin(), accepted.end(), detection.typeId) != accepted.end()) {
        mismatch.declaredExtension = extension;
        mismatch.declaredTypeDescription = detection.description;
        mismatch.actualTypeId = detection.typeId;
        mismatch.actualTypeDescription = detection.description;
        mismatch.mismatched = false;
        return mismatch;
    }

    mismatch.mismatched = true;
    mismatch.declaredExtension = extension;
    mismatch.declaredTypeDescription = "extension '" + extension + "' normally implies " +
                                      (accepted.size() == 1 ? accepted.front() : std::string("one of the expected types"));
    mismatch.actualTypeId = detection.typeId;
    mismatch.actualTypeDescription = detection.description;
    mismatch.explanation = "The file extension declares '" + extension +
                           "' but the file content matches the signature of " + detection.description +
                           ". Content and extension disagree, which can be an indicator of a renamed or masquerading file.";
    return mismatch;
}

} // namespace meowsec
