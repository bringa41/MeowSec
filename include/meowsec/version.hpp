// Version information of the MeowSec tool.
#pragma once

#ifndef MEOWSEC_VERSION
#define MEOWSEC_VERSION "0.1.0"
#endif

namespace meowsec {

[[nodiscard]] constexpr const char* version() { return MEOWSEC_VERSION; }

// The version of the analysis report ("analyze" and "batch").
//
// 1.0  the initial report
// 1.1  the report carries the optional format inspection ("format_extraction")
//
// A consumer that does not know the key ignores it: the report of version 1.1
// is a valid report of version 1.0 with one additional key.
[[nodiscard]] constexpr const char* analysisSchemaVersion() { return "1.1"; }

// The version of the other documents of the command line interface (version,
// dependencies, history). They carry no optional format inspection and keep
// their own version.
[[nodiscard]] constexpr const char* schemaVersion() { return "1.0"; }

// The version of the two document families of the content analyses (phase
// M11): "meowsec-strings" and "meowsec-entropy". They are new families, so
// they start at 1.0 and they do not change the versions of the other
// documents.
[[nodiscard]] constexpr const char* contentSchemaVersion() { return "1.0"; }

// The version of the document family of the PE analysis (phase M12):
// "meowsec-pe". It is a new family, so it starts at 1.0 and it does not
// change the versions of the other documents.
[[nodiscard]] constexpr const char* peSchemaVersion() { return "1.0"; }

// The version of the document family of the file carving (phase M15):
// "meowsec-carving". It is a new family, so it starts at 1.0 and it does not
// change the versions of the other documents.
[[nodiscard]] constexpr const char* carvingSchemaVersion() { return "1.0"; }

} // namespace meowsec
