// Built-in, explainable heuristic rules.
//
// Every rule records the concrete observation that triggered it (the
// "evidence" field) plus a rationale. A finding is an indicator only: it
// never proves that a file is malicious.
#include "meowsec/builtin_rules.hpp"

#include "meowsec/text.hpp"
#include "meowsec/win_utils.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <set>

namespace meowsec {

namespace {

Finding makeFinding(std::string ruleId, std::string ruleName, Severity severity, std::string category,
                    std::string description, std::string evidence, std::string rationale) {
    Finding finding;
    finding.ruleId = std::move(ruleId);
    finding.ruleName = std::move(ruleName);
    finding.severity = severity;
    finding.category = std::move(category);
    finding.description = std::move(description);
    finding.evidence = std::move(evidence);
    finding.rationale = std::move(rationale);
    finding.source = "heuristic";
    return finding;
}

double shannonEntropy(const std::string& data) {
    if (data.empty()) {
        return 0.0;
    }
    std::array<std::uint32_t, 256> frequencies{};
    for (const char raw : data) {
        ++frequencies[static_cast<unsigned char>(raw)];
    }
    const double total = static_cast<double>(data.size());
    double entropy = 0.0;
    for (const auto count : frequencies) {
        if (count == 0) {
            continue;
        }
        const double probability = static_cast<double>(count) / total;
        entropy -= probability * std::log2(probability);
    }
    return entropy;
}

bool isExecutableType(const TypeDetection& type) {
    return type.typeId == "pe" || type.typeId == "mz-dos" || type.typeId == "elf" || type.typeId == "macho" ||
           type.typeId == "java-class" || type.typeId == "dex";
}

bool isDocumentOrImageType(const TypeDetection& type) {
    static const std::set<std::string> kTypes = {
        "jpeg", "png", "gif", "bmp", "tiff", "webp", "ico", "psd", "pdf", "rtf", "ole2", "mp3", "wav",
        "avi", "mp4", "matroska", "zip", "zip-empty", "7z", "rar", "tar", "gzip", "text"};
    return kTypes.count(type.typeId) > 0;
}

std::vector<std::string> splitName(const std::string& name) {
    std::vector<std::string> parts;
    std::string current;
    for (const char c : name) {
        if (c == '.') {
            parts.push_back(current);
            current.clear();
        } else {
            current += c;
        }
    }
    parts.push_back(current);
    return parts;
}

// Typographically altered names of well known Windows binaries.
const std::set<std::string>& impersonatedNames() {
    static const std::set<std::string> names = {
        "svch0st.exe", "scvhost.exe", "svhost.exe",  "csrss.exe",  "lsass.exe",  "winlogon.exe",
        "services.exe", "explorer.exe", "smss.exe",   "wininit.exe", "taskmgr.exe", "regedit.exe"};
    return names;
}

bool looksLikeScript(const std::string& header) {
    const std::string lowered = text::toLowerAscii(header.substr(0, 256));
    return lowered.rfind("#!", 0) == 0 || lowered.rfind("@echo off", 0) == 0 || lowered.rfind("rem ", 0) == 0 ||
           lowered.rfind("set ", 0) == 0;
}

} // namespace

double computeEntropy(const std::string& data) {
    return shannonEntropy(data);
}

std::vector<Finding> evaluateBuiltinRules(const DetectionInput& input) {
    std::vector<Finding> findings;
    if (input.file == nullptr) {
        return findings;
    }
    const FileRecord& file = *input.file;
    const TypeDetection* type = input.type;

    // --- Extension / content disagreement ---------------------------------
    if (input.mismatch != nullptr && input.mismatch->mismatched) {
        findings.push_back(makeFinding(
            "MS-EXT-001", "Extension does not match file content", Severity::High, "extension-mismatch",
            "The declared file extension does not match the detected file signature.",
            "extension='" + input.mismatch->declaredExtension + "', detected='" + input.mismatch->actualTypeDescription +
                "' (" + input.mismatch->actualTypeId + ") at offset " +
                std::to_string(type != nullptr && type->magicOffset.has_value() ? *type->magicOffset : 0),
            "Renaming a payload to a trusted extension is a common way to hide content from users and "
            "scanners. The finding records the disagreement only - it does not prove malicious intent."));
    }

    // --- Double extension --------------------------------------------------
    {
        const auto parts = splitName(file.name);
        if (parts.size() >= 3) {
            const std::string secondLast = text::toLowerAscii(parts[parts.size() - 2]);
            const std::string last = text::toLowerAscii(parts[parts.size() - 2]);
            const std::string finalExtension = text::toLowerAscii(parts.back());
            static const std::set<std::string> kDecoyExtensions = {"pdf", "doc", "docx", "xls", "xlsx", "ppt",
                                                                    "pptx", "txt", "jpg", "png", "gif", "zip",
                                                                    "csv", "mp3", "mp4"};
            if (kDecoyExtensions.count(secondLast) > 0 && isExecutableExtension(finalExtension)) {
                findings.push_back(makeFinding(
                    "MS-DBL-001", "Double extension with an executable final extension", Severity::High,
                    "double-extension",
                    "The file name contains a second extension that hides an executable extension.",
                    "file name '" + file.name + "' ends with '" + parts[parts.size() - 2] + "." + parts.back() + "'",
                    "Users see the first extension while the operating system executes the last one. This pattern "
                    "is frequently used in phishing attachments."));
            }
        }
    }

    // --- Executable content behind a benign extension ---------------------
    if (type != nullptr && isExecutableType(*type)) {
        const bool executableExtension = isExecutableExtension(file.extension);
        if (!executableExtension && !file.extension.empty()) {
            findings.push_back(makeFinding(
                "MS-EXE-001", "Executable content with a non-executable extension", Severity::High,
                "content-type-masquerading",
                "The file contains an executable image but does not carry an executable extension.",
                "detected '" + type->description + "' with extension '" + file.extension + "'",
                "Executable content without a matching extension often indicates deliberate renaming to bypass "
                "user inspection or simple heuristics."));
        } else if (file.extension.empty()) {
            findings.push_back(makeFinding(
                "MS-EXE-002", "Executable image without file extension", Severity::Medium,
                "content-type-masquerading", "The file is an executable image but has no extension at all.",
                "detected '" + type->description + "', file name '" + file.name + "'",
                "Extension-less executables are unusual for legitimate software and sometimes used to hide payloads "
                "from extension based filters."));
        }
    }

    // --- Script content ----------------------------------------------------
    if (type != nullptr && type->typeId == "text" && looksLikeScript(input.header)) {
        findings.push_back(makeFinding("MS-SCR-001", "Script-like text content", Severity::Low, "script-content",
                                       "The file is a text file that starts like a script or batch command.",
                                       "first bytes: '" + text::toHex(input.header.substr(0, 16)) + "'",
                                       "Scripts are frequently used as droppers; the observation alone is benign for "
                                       "most administration scripts."));
    }

    // --- Impersonated system binary names ----------------------------------
    {
        const std::string lowered = text::toLowerAscii(file.name);
        if (impersonatedNames().count(lowered) > 0) {
            findings.push_back(makeFinding("MS-NAM-001", "File name imitates a Windows system binary",
                                           Severity::Medium, "name-impersonation",
                                           "The file name closely matches a well known Windows system binary.",
                                           "file name '" + file.name + "'",
                                           "Legitimate system binaries live in System32. A copy of that name in a user "
                                           "writable directory is a common persistence trick."));
        }
    }

    // --- Hidden + system attributes ---------------------------------------
    if (file.attributes.hidden && file.attributes.system) {
        findings.push_back(makeFinding("MS-ATT-001", "File carries the hidden and system attributes",
                                       Severity::Low, "attributes",
                                       "The file is marked both hidden and system.",
                                       "attributes: hidden, system",
                                       "The combination is frequently used to hide payloads from directory listings."));
    }

    // --- Executable in a user writable location ----------------------------
    if (type != nullptr && isExecutableType(*type)) {
        const std::string lowered = text::toLowerAscii(text::pathToUtf8(file.parent));
        static const std::array<const char*, 6> kSuspiciousDirectories = {"\\appdata\\local\\temp",
                                                                         "\\windows\\temp", "\\temp",
                                                                         "\\startup", "\\start menu\\programs\\startup",
                                                                         "\\downloads"};
        for (const auto* directory : kSuspiciousDirectories) {
            if (lowered.find(directory) != std::string::npos) {
                findings.push_back(makeFinding("MS-LOC-001", "Executable stored in a temporary or startup location",
                                               Severity::Low, "location", "The executable resides in a directory that is "
                                                                             "commonly used for temporary files or for "
                                                                             "persistence.",
                                               "directory '" + text::pathToUtf8(file.parent) + "'",
                                               "Malware frequently stages payloads in %TEMP% or copies itself into a "
                                               "startup folder. Legitimate software does this as well."));
                break;
            }
        }
    }

    // --- High entropy content ---------------------------------------------
    if (!input.header.empty()) {
        const double entropy = shannonEntropy(input.header);
        const bool unknownType = type == nullptr || type->typeId == "unknown";
        if (entropy > 7.2 && unknownType) {
            findings.push_back(makeFinding("MS-ENT-001", "High entropy content without a known file signature",
                                           Severity::Medium, "entropy",
                                           "The sampled bytes have a near maximum Shannon entropy.",
                                           "entropy=" + std::to_string(entropy).substr(0, 5) + "/8.0 over " +
                                               std::to_string(input.header.size()) + " bytes",
                                           "Compressed or encrypted payloads approach the theoretical maximum entropy. "
                                           "The sample may also be a legitimate compressed file without a matching "
                                           "signature."));
        }
    }

    // --- Mark of the web / zone identifier --------------------------------
    for (const auto& stream : file.alternateDataStreams) {
        if (text::toLowerAscii(stream) == "zone.identifier") {
            findings.push_back(makeFinding("MS-ADS-001", "File carries a Zone.Identifier stream", Severity::Info,
                                           "provenance",
                                           "The file has an NTFS alternate data stream named Zone.Identifier.",
                                           "alternate data stream: '" + stream + "'",
                                           "The stream records the download origin and is used by Windows to mark "
                                           "files that came from the internet (Mark of the Web)."));
        }
    }

    // --- Empty file --------------------------------------------------------
    if (file.sizeBytes == 0) {
        findings.push_back(makeFinding("MS-EMP-001", "Empty file", Severity::Info, "content",
                                       "The file contains no data.",
                                       "size=0 bytes",
                                       "Empty files are often placeholders, but also artefacts of interrupted "
                                       "downloads or wiped content."));
    }

    return findings;
}

} // namespace meowsec
