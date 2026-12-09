#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/file_type_detector.hpp"

#include <string>

namespace {

std::string bytes(std::initializer_list<unsigned char> values) {
    std::string out;
    for (const auto value : values) {
        out += static_cast<char>(value);
    }
    return out;
}

} // namespace

int main() {
    // PNG signature.
    const std::string png = bytes({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A});
    const auto pngDetection = meowsec::FileTypeDetector::detect(png);
    CHECK_EQ(pngDetection.typeId, std::string("png"));
    CHECK_EQ(pngDetection.source, std::string("magic"));
    CHECK_EQ(pngDetection.confidence, std::string("high"));

    // PE image.
    const std::string pe = bytes({'M', 'Z', 0x90, 0x00});
    const auto peDetection = meowsec::FileTypeDetector::detect(pe);
    CHECK_EQ(peDetection.typeId, std::string("pe"));

    // PDF.
    const std::string pdf = "%PDF-1.7\n";
    const auto pdfDetection = meowsec::FileTypeDetector::detect(pdf);
    CHECK_EQ(pdfDetection.typeId, std::string("pdf"));

    // Plain text detection.
    const std::string text = "Hello forensics, this is a plain text file.\n";
    const auto textDetection = meowsec::FileTypeDetector::detect(text);
    CHECK_EQ(textDetection.typeId, std::string("text"));
    CHECK_EQ(textDetection.source, std::string("text-heuristic"));

    // Unknown binary content.
    const std::string binary = bytes({0x01, 0x02, 0x00, 0x03, 0x00, 0x04});
    const auto binaryDetection = meowsec::FileTypeDetector::detect(binary);
    CHECK_EQ(binaryDetection.typeId, std::string("unknown"));

    // Extension agreement.
    const auto pngMismatch = meowsec::FileTypeDetector::checkExtension("png", pngDetection);
    CHECK(!pngMismatch.mismatched);

    // Extension mismatch: PNG content named as .jpg.
    const auto mismatch = meowsec::FileTypeDetector::checkExtension("jpg", pngDetection);
    CHECK(mismatch.mismatched);
    CHECK_EQ(mismatch.actualTypeId, std::string("png"));
    CHECK(!mismatch.explanation.empty());

    // A PNG named as .exe is a mismatch as well.
    const auto exeMismatch = meowsec::FileTypeDetector::checkExtension("exe", pngDetection);
    CHECK(exeMismatch.mismatched);

    // An extension without expectation does not produce a mismatch.
    const auto unknownExtension = meowsec::FileTypeDetector::checkExtension("qqq", pngDetection);
    CHECK(!unknownExtension.mismatched);

    std::filesystem::remove_all(meowtest::temporaryDirectory("filetype"));
    return meowtest::summary("file_type");
}
