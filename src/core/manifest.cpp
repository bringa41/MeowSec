#include "meowsec/manifest.hpp"

#include "meowsec/file_type_detector.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/json.hpp"
#include "meowsec/text.hpp"
#include "meowsec/version.hpp"
#include "meowsec/win_utils.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>

namespace meowsec {

namespace {

// 16 random bytes from the cryptographic random number generator of the
// operating system.
std::string randomHex(std::size_t byteCount) {
    std::array<unsigned char, 32> bytes{};
    if (byteCount > bytes.size()) {
        byteCount = bytes.size();
    }
    const NTSTATUS status = BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(byteCount),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(byteCount * 2);
    for (std::size_t index = 0; index < byteCount; ++index) {
        hex.push_back(kHex[(bytes[index] >> 4) & 0x0F]);
        hex.push_back(kHex[bytes[index] & 0x0F]);
    }
    return hex;
}

std::string compactUtc(std::chrono::system_clock::time_point tp) {
    const std::time_t seconds = std::chrono::system_clock::to_time_t(tp);
    std::tm utc{};
    if (gmtime_s(&utc, &seconds) != 0) {
        return "19700101T000000Z";
    }
    char buffer[24]{};
    std::snprintf(buffer, sizeof(buffer), "%04d%02d%02dT%02d%02d%02dZ", utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return buffer;
}

// Reads the first bytes of a file for the type identification. The file is
// opened for reading only.
std::string readHeader(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return {};
    }
    std::string header(65536, '\0');
    stream.read(header.data(), static_cast<std::streamsize>(header.size()));
    header.resize(static_cast<std::size_t>(stream.gcount()));
    return header;
}

void appendStringArray(json::Value& target, const std::vector<std::string>& values) {
    json::Value array = json::Value::array();
    for (const auto& value : values) {
        array.push_back(value);
    }
    target = std::move(array);
}

} // namespace

std::string generateEvidenceId() {
    const std::string random = randomHex(8);
    if (random.empty()) {
        // The random source failed: the identifier stays unique through the
        // timestamp and the process id.
        return "EV-" + compactUtc(text::now()) + "-" + std::to_string(GetCurrentProcessId());
    }
    return "EV-" + compactUtc(text::now()) + "-" + random;
}

EvidenceManifest createManifest(const std::filesystem::path& path, const ManifestOptions& options) {
    EvidenceManifest manifest;
    manifest.evidenceId = generateEvidenceId();
    manifest.registeredUtc = text::toIso8601UtcMillis(text::now());
    manifest.toolVersion = MEOWSEC_VERSION;
    manifest.actor = options.actor;

    std::error_code ec;
    const std::filesystem::path absolutePath = std::filesystem::absolute(path, ec);
    const std::filesystem::path& nativePath = ec ? path : absolutePath;

    // The path is recorded exactly as it was seen, the absolute form is kept
    // as well so that the location does not depend on the working directory.
    manifest.originalPath = text::pathToUtf8(nativePath);
    manifest.filename = text::pathToUtf8(nativePath.filename());

    const RawBasicFileInfo info = readBasicFileInfo(nativePath);
    if (!info.available) {
        manifest.errors.push_back("the metadata of the file could not be read: " + info.errorMessage);
        manifest.timeline = collectTimeline(nativePath);
        return manifest;
    }

    manifest.sizeBytes = info.sizeBytes;
    manifest.fileSystem = info.fileSystem;

    const RawFileInfo attributes = readFileInfo(nativePath);
    manifest.fileAttributes = attributes.attributes.asList();
    manifest.alternateDataStreams = listAlternateDataStreams(nativePath);

    manifest.timeline = collectTimeline(nativePath);

    if (options.computeHashes) {
        const HashComputationResult hashes = HashCalculator::compute(nativePath);
        if (hashes.ok) {
            manifest.sha256 = hashes.sha256;
            manifest.md5 = hashes.md5;
            manifest.hashesComputed = true;
        } else {
            manifest.errors.push_back("the digests could not be computed: " + hashes.errorMessage);
            manifest.warnings.push_back(
                "the file could not be read completely; the manifest contains no digests and the verification can "
                "only compare the size");
        }
    } else {
        manifest.warnings.push_back("the digests were not computed (--no-hashes); the verification cannot compare "
                                    "the content of the file");
    }

    // The content type is identified from the content: the native engine
    // (libmagic) identifies it, the built-in signature table is the fallback.
    // Only the header of the file is read for the identification.
    manifest.detectedType = FileTypeDetector::detectFile(readHeader(nativePath));
    if (!manifest.detectedType.identified) {
        manifest.warnings.push_back("the content type could not be identified; the manifest records the fallback of "
                                    "the engine");
    }

    return manifest;
}

json::Value manifestToJson(const EvidenceManifest& manifest) {
    json::Value root = json::Value::object();
    root["schema_version"] = "1.0";
    root["manifest_type"] = "meowsec-evidence-manifest";
    root["manifest_version"] = manifest.manifestVersion;

    json::Value registration = json::Value::object();
    registration["evidence_id"] = manifest.evidenceId;
    registration["registered_utc"] = manifest.registeredUtc;
    registration["actor"] = manifest.actor;
    registration["tool"] = json::Value::object({{"name", manifest.toolName}, {"version", manifest.toolVersion}});
    root["registration"] = std::move(registration);

    json::Value evidence = json::Value::object();
    evidence["original_path"] = manifest.originalPath;
    evidence["filename"] = manifest.filename;
    evidence["size_bytes"] = static_cast<long long>(manifest.sizeBytes);
    evidence["file_system"] = manifest.fileSystem;

    json::Value hashes = json::Value::object();
    hashes["sha256"] = manifest.sha256.empty() ? json::Value(nullptr) : json::Value(manifest.sha256);
    hashes["md5"] = manifest.md5.empty() ? json::Value(nullptr) : json::Value(manifest.md5);
    hashes["computed"] = manifest.hashesComputed;
    evidence["hashes"] = std::move(hashes);

    json::Value type = json::Value::object();
    type["id"] = manifest.detectedType.typeId;
    type["description"] = manifest.detectedType.description;
    type["mime_type"] = manifest.detectedType.mimeType;
    type["source"] = manifest.detectedType.source;
    type["identified"] = manifest.detectedType.identified;
    evidence["type"] = std::move(type);

    appendStringArray(evidence["attributes"], manifest.fileAttributes);
    appendStringArray(evidence["alternate_data_streams"], manifest.alternateDataStreams);
    root["evidence"] = std::move(evidence);

    root["timeline"] = timelineToJson(manifest.timeline);

    appendStringArray(root["errors"], manifest.errors);
    appendStringArray(root["warnings"], manifest.warnings);

    json::Value disclaimer = json::Value::array();
    disclaimer.push_back("The manifest describes the evidence at the moment of the registration.");
    disclaimer.push_back("It is not a digital signature and it does not prove that the evidence was not manipulated "
                         "before the registration.");
    disclaimer.push_back("The creation time of a Windows file is the time of the creation on the volume, it is not "
                         "necessarily the creation time of the original data.");
    root["disclaimer"] = std::move(disclaimer);

    return root;
}

bool manifestFromJson(const json::Value& value, EvidenceManifest& manifest, std::string& errorMessage) {
    if (!value.is_object()) {
        errorMessage = "the manifest is not a JSON object";
        return false;
    }
    const json::Value* manifestType = json::find(value, "manifest_type");
    if (manifestType == nullptr || json::asString(*manifestType) != "meowsec-evidence-manifest") {
        errorMessage = "the document is not a MeowSec evidence manifest (manifest_type is missing or unknown)";
        return false;
    }
    const json::Value* version = json::find(value, "manifest_version");
    const std::string versionText = version != nullptr ? json::asString(*version) : std::string();
    if (versionText != "1.0") {
        errorMessage = "the manifest version '" + versionText + "' is not supported by this version of MeowSec";
        return false;
    }

    const json::Value* registration = json::find(value, "registration");
    if (registration == nullptr || !registration->is_object()) {
        errorMessage = "the manifest has no registration section";
        return false;
    }
    const json::Value* evidenceId = json::find(*registration, "evidence_id");
    if (evidenceId == nullptr || json::asString(*evidenceId).empty()) {
        errorMessage = "the manifest has no evidence identifier";
        return false;
    }

    const json::Value* evidence = json::find(value, "evidence");
    if (evidence == nullptr || !evidence->is_object()) {
        errorMessage = "the manifest has no evidence section";
        return false;
    }

    manifest = EvidenceManifest{};
    manifest.manifestVersion = versionText;
    manifest.evidenceId = json::asString(*evidenceId);
    manifest.registeredUtc = json::asString(json::at(*registration, "registered_utc"));
    manifest.actor = json::asString(json::at(*registration, "actor"));

    const json::Value* tool = json::find(*registration, "tool");
    if (tool != nullptr && tool->is_object()) {
        manifest.toolName = json::asString(json::at(*tool, "name"));
        manifest.toolVersion = json::asString(json::at(*tool, "version"));
    }

    manifest.originalPath = json::asString(json::at(*evidence, "original_path"));
    manifest.filename = json::asString(json::at(*evidence, "filename"));
    manifest.sizeBytes = static_cast<std::uint64_t>(json::asInteger(json::at(*evidence, "size_bytes")));
    manifest.fileSystem = json::asString(json::at(*evidence, "file_system"));

    const json::Value* hashes = json::find(*evidence, "hashes");
    if (hashes != nullptr && hashes->is_object()) {
        manifest.sha256 = json::asString(json::at(*hashes, "sha256"));
        manifest.md5 = json::asString(json::at(*hashes, "md5"));
        manifest.hashesComputed = json::asBoolean(json::at(*hashes, "computed"));
    }

    const json::Value* type = json::find(*evidence, "type");
    if (type != nullptr && type->is_object()) {
        manifest.detectedType.typeId = json::asString(json::at(*type, "id"));
        manifest.detectedType.description = json::asString(json::at(*type, "description"));
        manifest.detectedType.mimeType = json::asString(json::at(*type, "mime_type"));
        manifest.detectedType.source = json::asString(json::at(*type, "source"));
        manifest.detectedType.identified = json::asBoolean(json::at(*type, "identified"));
    }

    if (const json::Value* attributes = json::find(*evidence, "attributes"); attributes != nullptr &&
        attributes->is_array()) {
        for (const auto& item : *attributes) {
            manifest.fileAttributes.push_back(json::asString(item));
        }
    }
    if (const json::Value* streams = json::find(*evidence, "alternate_data_streams"); streams != nullptr &&
        streams->is_array()) {
        for (const auto& item : *streams) {
            manifest.alternateDataStreams.push_back(json::asString(item));
        }
    }
    if (const json::Value* errors = json::find(value, "errors"); errors != nullptr && errors->is_array()) {
        for (const auto& item : *errors) {
            manifest.errors.push_back(json::asString(item));
        }
    }
    if (const json::Value* warnings = json::find(value, "warnings"); warnings != nullptr && warnings->is_array()) {
        for (const auto& item : *warnings) {
            manifest.warnings.push_back(json::asString(item));
        }
    }

    if (manifest.originalPath.empty()) {
        errorMessage = "the manifest does not contain the path of the evidence";
        return false;
    }
    return true;
}

bool readManifestFile(const std::filesystem::path& path, EvidenceManifest& manifest, std::string& errorMessage) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || ec) {
        errorMessage = "the manifest file '" + text::pathToUtf8(path) + "' does not exist";
        return false;
    }
    std::FILE* file = nullptr;
    if (_wfopen_s(&file, path.c_str(), L"rb") != 0 || file == nullptr) {
        errorMessage = "the manifest file '" + text::pathToUtf8(path) + "' cannot be opened for reading";
        return false;
    }
    std::string content;
    char buffer[4096];
    std::size_t read = 0;
    while ((read = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
        content.append(buffer, read);
    }
    std::fclose(file);

    const auto parsed = json::parse(content);
    if (!parsed.has_value()) {
        errorMessage = "the manifest file is not valid JSON: " + parsed.error().message;
        return false;
    }
    return manifestFromJson(parsed.value(), manifest, errorMessage);
}

} // namespace meowsec
