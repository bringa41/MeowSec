// The PDF engine: the structural inspection of a PDF document.
//
// The engine does not parse PDFs itself. It drives the helper process
// (`meowsec_pdf_helper.exe`), which links QPDF. The separation exists for
// **security containment, not for licensing**: QPDF is Apache-2.0 and could be
// linked into MeowSec. In its own process a parser bug or an endless loop
// cannot affect the analysis, and the work can be stopped after a hard time
// limit.
//
// The engine never renders, never extracts and never modifies the document. It
// never writes a copy of the document to the disk.
#pragma once

#include "meowsec/format_inspector.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>

namespace meowsec {

// The limits of the PDF engine.
struct PdfInspectionLimits {
    // The largest document that is inspected. A larger document is reported
    // as "size-limit-exceeded" and is not sent to the helper at all.
    std::uint64_t maxInputBytes{64ull * 1024ull * 1024ull};
    // The hard time limit of the helper.
    std::chrono::milliseconds timeout{std::chrono::seconds(30)};
    // The largest output of the helper that is accepted.
    std::size_t maxHelperOutputBytes{4u * 1024u * 1024u};
};

// The PDF inspection as it is described by the helper.
struct PdfInspectionOutcome {
    FormatExtractionStatus status{FormatExtractionStatus::Failed};
    std::string engineVersion;
    json::Value details{json::Value::object()};
    std::vector<FormatExtractionError> errors;
    std::vector<std::string> notes;
};

// Inspects the document with the helper at the given path. The helper path is
// a parameter so that the tests can drive it with a substitute.
[[nodiscard]] PdfInspectionOutcome inspectPdfWithHelper(const std::filesystem::path& file,
                                                        const std::filesystem::path& helper,
                                                        const PdfInspectionLimits& limits = {});

// The helper that belongs to this installation: it lies next to the
// executable of MeowSec, never in the current working directory.
[[nodiscard]] std::filesystem::path pdfHelperPath();

// The version of QPDF that the helper was built with, empty when the engine
// was not built at all.
[[nodiscard]] std::string pdfEngineVersion();

} // namespace meowsec
