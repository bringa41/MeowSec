// The PE (Portable Executable) inspection engine (phase M12).
//
// The engine examines one PE file and reports its structure: the DOS header,
// the COFF header, the optional header, the sections, the imports, the
// exports, the data directories, the resources, the TLS directory, the debug
// directory, the security directory, the Rich header and the structural
// anomalies.
//
// The rules of the engine:
//   - the file is only read. It is never loaded as an image, never mapped
//     executable, never started and never written,
//   - every offset and every length is checked against the size of the file
//     before it is used. An offset that points outside the file is reported
//     as an anomaly, it never leads to a read beyond the buffer,
//   - the memory and the size of the document are bounded by the limits of
//     the inspection,
//   - a limit that is reached is reported, never silently applied,
//   - the anomalies are observations. They are not a verdict: a file with an
//     anomaly is not a malicious file.
//
// The deep structures (the imports, the exports, the resources, the debug
// directory and the Rich header) are read by pe-parse (MIT, 2.1.1). The
// headers, the sections, the data directories, the TLS directory and the
// structural validation are done by the native reader of the engine, so that
// the validation of the file does not depend on a third party library. When
// pe-parse is not compiled into the build, the document says so
// ("tool-unavailable") and the values of the built-in reader
// (parsePeMetadata) are reported as a fallback.
#pragma once

#include "meowsec/format_inspector.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

namespace meowsec {

// The limits of the PE inspection. The defaults are the values of the
// roadmap of the phase M12 (section 0.1.3 of
// docs/M10_IMPLEMENTATION_ROADMAP.md).
struct PeInspectionLimits {
    // The maximum number of reported imports. The true count is always
    // reported, also when the list was cut.
    std::size_t maxImports{4096};
    // The maximum number of reported exports.
    std::size_t maxExports{4096};
    // The maximum number of reported resources.
    std::size_t maxResources{1024};
    // The maximum number of reported TLS callbacks.
    std::size_t maxTlsCallbacks{256};
    // The maximum size of the analysed input. 0 means unlimited.
    //
    // The parser of pe-parse works on a buffer, so the file is read into the
    // memory once. This limit is therefore the limit of the memory of the
    // engine; it is 64 MiB by default (the value of the PDF engine).
    std::uint64_t maxInputBytes{64ull * 1024ull * 1024ull};
};

// True when the PE engine (pe-parse) is part of this build.
[[nodiscard]] bool peEngineAvailable();

// The version of the parser library ("2.1.1"), empty when the library is not
// part of this build.
[[nodiscard]] std::string peEngineVersion();

// The engine of the PE inspection. It implements the seam of the optional
// format engines (IFormatInspector), so that it reports its name, its
// version, its availability and its status like every other engine.
class PeInspector : public IFormatInspector {
public:
    // The name of the engine.
    [[nodiscard]] std::string name() const override;

    // True when the parser library (pe-parse) is part of this build.
    [[nodiscard]] bool available() const override;

    // The version of the parser library and the reason when it is missing.
    [[nodiscard]] std::string statusText() const override;

    // Inspects the file with the default limits.
    [[nodiscard]] FormatExtractionResult inspect(const std::filesystem::path& file) override;

    // Inspects the file with the given limits.
    [[nodiscard]] FormatExtractionResult inspect(const std::filesystem::path& file,
                                                 const PeInspectionLimits& limits);

    // The name of the parser library ("pe-parse").
    [[nodiscard]] static std::string parserName();

    // The version of the parser library ("2.1.1"), empty when the library is
    // not part of this build.
    [[nodiscard]] static std::string parserVersion();
};

} // namespace meowsec
