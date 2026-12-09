// A minimal reader of the import table of a PE file.
//
// M8.3 needs it for the deployment check of the PDF helper: before the helper
// is started, the engine verifies that every runtime library that the helper
// needs is present next to the executable. If a library is missing, the engine
// reports "tool-unavailable" instead of starting a process that the Windows
// loader would terminate - or that it would report with a modal dialog.
//
// The reader only ever opens files for reading and never loads anything into
// the own process.
#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace meowsec::pe {

// The names of the DLLs that the given PE file (an executable or a DLL)
// imports directly. An empty list means that the file could not be read or
// that it has no import table.
[[nodiscard]] std::vector<std::string> importedDlls(const std::filesystem::path& file);

// The runtime libraries that the given PE file needs and that are neither part
// of Windows nor an API set: the libraries that have to lie next to the
// executable. The transitive dependencies are included, as long as they lie
// next to the file. The result is sorted and free of duplicates.
//
// A library that is part of Windows (it lies in the system directory) is not
// reported: it is the responsibility of the operating system. An API set
// (api-ms-win-..., ext-ms-...) is a virtual library and exists as no file.
[[nodiscard]] std::vector<std::string> requiredRuntimeLibraries(const std::filesystem::path& file);

} // namespace meowsec::pe
