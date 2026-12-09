// The strings extraction: the readable text of a file.
//
// The engine is native, it has no dependency and it streams the file: the
// memory does not grow with the size of the evidence and the file is never
// loaded completely.
//
// Four encodings are recognised: ASCII, UTF-8 (validated), UTF-16LE and
// UTF-16BE. A region of the file is attributed to **exactly one** encoding,
// so the same text is never reported twice. The encoding of a region is
// decided with the structural markers of the encodings:
//
//   - a valid multi byte UTF-8 sequence marks UTF-8,
//   - the pattern of an ASCII code point followed by a zero byte marks
//     UTF-16 (the byte order is decided by the number of the matches),
//   - everything else is ASCII.
//
// The rules of the decision are documented in docs/STRINGS_AND_ENTROPY.md.
//
// The strings are an investigative indicator, never a verdict: a string
// proves nothing about the nature of a file, and the absence of strings
// proves nothing about its safety.
#pragma once

#include "meowsec/content_inspector.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace meowsec {

// The encoding of an extracted string.
enum class StringEncoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
};

// The name of an encoding in the JSON contract.
[[nodiscard]] std::string toString(StringEncoding encoding);

// One extracted string.
struct ExtractedString {
    std::uint64_t offset{0};    // the byte offset of the string in the file
    std::size_t byteLength{0};  // the number of bytes of the string in the file
    std::size_t charLength{0};  // the number of characters (code points)
    StringEncoding encoding{StringEncoding::Ascii};
    std::string text;           // the text, cut at the limit of one string
    bool truncated{false};      // the text was cut at the limit of one string
};

// The result of a scan.
struct StringsScanResult {
    // The extracted strings.
    std::vector<ExtractedString> entries;
    // The number of strings per encoding.
    std::size_t asciiCount{0};
    std::size_t utf8Count{0};
    std::size_t utf16LeCount{0};
    std::size_t utf16BeCount{0};
    bool truncated{false};            // a string was cut at the limit of one string
    std::size_t truncatedStrings{0};  // the number of the strings that were cut
    std::size_t skippedCandidates{0}; // the number of the candidates below the minimum length
    std::size_t outputBytes{0};       // the estimated size of the serialised strings
    std::uint64_t bytesScanned{0};    // the number of the bytes that were read
    bool sizeLimitExceeded{false};    // the size of the output reached its limit
    bool resultLimitExceeded{false};  // the number of the strings reached its limit
    bool inputLimitExceeded{false};   // the size of the input reached its limit
    std::string byteOrderMark;        // the byte order mark of the file, empty if there is none
    std::string errorMessage;         // the reason of a failure
};

// The strings engine.
class StringExtractor final : public IContentInspector {
public:
    [[nodiscard]] std::string name() const override { return "strings"; }
    [[nodiscard]] std::string version() const override;

    // The extraction of a file. The file is only read.
    [[nodiscard]] ContentInspectionOutcome inspect(const std::filesystem::path& file,
                                                   const ContentInspectionOptions& options) const override;

    // The extraction of a buffer. The unit tests use it.
    [[nodiscard]] StringsScanResult extract(const std::vector<char>& data,
                                            const ContentInspectionOptions& options) const;
};

// The extraction of a buffer.
[[nodiscard]] StringsScanResult extractStringsFromBuffer(const std::vector<char>& data,
                                                          const ContentInspectionOptions& options);

}  // namespace meowsec
