#include "meowsec/cli_options.hpp"

#include "meowsec/carver.hpp"
#include "meowsec/text.hpp"

#include <charconv>
#include <sstream>

namespace meowsec::cli {

namespace {

bool parseSize(const std::string& value, std::size_t& result) {
    if (value.empty()) {
        return false;
    }
    std::size_t parsed = 0;
    const auto* begin = value.data();
    const auto* end = value.data() + value.size();
    const auto outcome = std::from_chars(begin, end, parsed);
    if (outcome.ec != std::errc{} || outcome.ptr != end) {
        return false;
    }
    result = parsed;
    return true;
}

bool parseSize64(const std::string& value, std::uint64_t& result) {
    if (value.empty()) {
        return false;
    }
    std::uint64_t parsed = 0;
    const auto* begin = value.data();
    const auto* end = value.data() + value.size();
    const auto outcome = std::from_chars(begin, end, parsed);
    if (outcome.ec != std::errc{} || outcome.ptr != end) {
        return false;
    }
    result = parsed;
    return true;
}

} // namespace

ParseResult parse(const std::vector<std::string>& arguments) {
    ParseResult result;
    Options& options = result.options;

    if (arguments.empty()) {
        options.command = Command::Help;
        return result;
    }

    std::size_t index = 0;
    const std::string first = text::toLowerAscii(arguments[0]);

    if (first == "help" || first == "--help" || first == "-h" || first == "/?") {
        options.command = Command::Help;
        return result;
    }
    if (first == "version" || first == "--version" || first == "-v") {
        options.command = Command::Version;
        return result;
    }
    if (first == "analyze") {
        options.command = Command::Analyze;
    } else if (first == "batch") {
        options.command = Command::Batch;
    } else if (first == "history") {
        options.command = Command::History;
    } else if (first == "deps" || first == "dependencies") {
        options.command = Command::Dependencies;
    } else if (first == "manifest") {
        options.command = Command::Manifest;
    } else if (first == "custody") {
        options.command = Command::Custody;
    } else if (first == "custody-verify" || first == "custodyverify") {
        options.command = Command::CustodyVerify;
    } else if (first == "verify") {
        options.command = Command::Verify;
    } else if (first == "timeline" || first == "macb") {
        options.command = Command::Timeline;
    } else if (first == "strings") {
        options.command = Command::Strings;
    } else if (first == "entropy") {
        options.command = Command::Entropy;
    } else if (first == "pe") {
        options.command = Command::Pe;
    } else if (first == "carve") {
        options.command = Command::Carve;
    } else if (first == "ram" || first == "memory") {
        options.command = Command::Ram;
    } else {
        result.valid = false;
        result.errorMessage = "unknown command '" + arguments[0] +
                             "'. Run 'meowsec --help' for the list of supported commands.";
        return result;
    }

    ++index;

    // The parser of pe-parse works on a buffer: the file is read into the
    // memory once. The default limit of the input of the PE inspection is
    // therefore smaller than the limit of the streaming analyses.
    if (options.command == Command::Pe) {
        options.maxFileBytes = 64ull * 1024ull * 1024ull;
    }

    for (; index < arguments.size(); ++index) {
        const std::string& argument = arguments[index];
        options.arguments.push_back(argument);

        auto requireValue = [&](std::string& out) -> bool {
            if (index + 1 >= arguments.size()) {
                result.valid = false;
                result.errorMessage = "the option '" + argument + "' requires a value";
                return false;
            }
            out = arguments[++index];
            options.arguments.push_back(out);
            return true;
        };

        if (argument == "--output" || argument == "-o") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.outputFile = std::filesystem::path(text::utf8ToWide(value));
        } else if (argument == "--history-db") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.historyDatabase = std::filesystem::path(text::utf8ToWide(value));
        } else if (argument == "--max-files") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            if (!parseSize(value, options.maxFiles)) {
                result.valid = false;
                result.errorMessage = "invalid value '" + value + "' for --max-files (expected a number)";
                return result;
            }
        } else if (argument == "--min-length" || argument == "--max-strings" ||
                   argument == "--max-string-bytes" || argument == "--block-size" ||
                   argument == "--max-blocks" || argument == "--max-file-bytes" ||
                   argument == "--max-imports" || argument == "--max-exports" ||
                   argument == "--max-resources" || argument == "--max-candidates" ||
                   argument == "--max-candidate-bytes" || argument == "--max-export-bytes" ||
                   argument == "--pid" || argument == "--max-processes" ||
                   argument == "--max-modules" || argument == "--max-regions") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            std::uint64_t parsed = 0;
            if (!parseSize64(value, parsed)) {
                result.valid = false;
                result.errorMessage = "invalid value '" + value + "' for " + argument + " (expected a number)";
                return result;
            }
            // The options of the deep-dive commands belong to one command. An
            // option of another command is a usage error: it is never
            // silently ignored.
            const bool isStringsOption = argument == "--min-length" || argument == "--max-strings" ||
                                         argument == "--max-string-bytes";
            const bool isEntropyOption = argument == "--block-size" || argument == "--max-blocks";
            const bool isPeOption = argument == "--max-imports" || argument == "--max-exports" ||
                                    argument == "--max-resources";
            const bool isCarveOption = argument == "--max-candidates" || argument == "--max-candidate-bytes" ||
                                       argument == "--max-export-bytes";
            const bool isRamOption = argument == "--pid" || argument == "--max-processes" ||
                                     argument == "--max-modules" || argument == "--max-regions";
            const bool isSharedOption = argument == "--max-file-bytes";
            if (isStringsOption && options.command != Command::Strings) {
                result.valid = false;
                result.errorMessage = "the option '" + argument + "' belongs to the 'strings' command";
                return result;
            }
            if (isEntropyOption && options.command != Command::Entropy) {
                result.valid = false;
                result.errorMessage = "the option '" + argument + "' belongs to the 'entropy' command";
                return result;
            }
            if (isPeOption && options.command != Command::Pe) {
                result.valid = false;
                result.errorMessage = "the option '" + argument + "' belongs to the 'pe' command";
                return result;
            }
            if (isCarveOption && options.command != Command::Carve) {
                result.valid = false;
                result.errorMessage = "the option '" + argument + "' belongs to the 'carve' command";
                return result;
            }
            if (isRamOption && options.command != Command::Ram) {
                result.valid = false;
                result.errorMessage = "the option '" + argument + "' belongs to the 'ram' command";
                return result;
            }
            if (isSharedOption && options.command != Command::Strings && options.command != Command::Entropy &&
                options.command != Command::Pe && options.command != Command::Carve) {
                result.valid = false;
                result.errorMessage = "the option '" + argument +
                                      "' belongs to the 'strings', 'entropy', 'pe' and 'carve' commands";
                return result;
            }
            if (argument == "--min-length") {
                if (parsed < 1 || parsed > 4096) {
                    result.valid = false;
                    result.errorMessage = "the value of --min-length must be between 1 and 4096";
                    return result;
                }
                options.minLength = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-strings") {
                if (parsed < 1 || parsed > 1000000) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-strings must be between 1 and 1000000";
                    return result;
                }
                options.maxStrings = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-string-bytes") {
                if (parsed < 64 || parsed > 1048576) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-string-bytes must be between 64 and 1048576";
                    return result;
                }
                options.maxStringBytes = static_cast<std::size_t>(parsed);
            } else if (argument == "--block-size") {
                if (parsed < 512 || parsed > 1048576 || (parsed & (parsed - 1)) != 0) {
                    result.valid = false;
                    result.errorMessage =
                        "the value of --block-size must be a power of two between 512 and 1048576";
                    return result;
                }
                options.blockSize = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-blocks") {
                if (parsed < 1 || parsed > 1048576) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-blocks must be between 1 and 1048576";
                    return result;
                }
                options.maxBlocks = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-imports" || argument == "--max-exports" ||
                       argument == "--max-resources") {
                if (parsed < 1 || parsed > 1000000) {
                    result.valid = false;
                    result.errorMessage = "the value of " + argument + " must be between 1 and 1000000";
                    return result;
                }
                if (argument == "--max-imports") {
                    options.maxImports = static_cast<std::size_t>(parsed);
                } else if (argument == "--max-exports") {
                    options.maxExports = static_cast<std::size_t>(parsed);
                } else {
                    options.maxResources = static_cast<std::size_t>(parsed);
                }
            } else if (argument == "--max-candidates") {
                if (parsed < 1 || parsed > 100000) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-candidates must be between 1 and 100000";
                    return result;
                }
                options.maxCandidates = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-candidate-bytes") {
                if (parsed < 1 || parsed > 0x7FFFFFFFFFFFFFFFull) {
                    result.valid = false;
                    result.errorMessage =
                        "the value of --max-candidate-bytes must be between 1 and 9223372036854775807";
                    return result;
                }
                options.maxCandidateBytes = parsed;
            } else if (argument == "--max-export-bytes") {
                if (parsed < 1 || parsed > 0x7FFFFFFFFFFFFFFFull) {
                    result.valid = false;
                    result.errorMessage =
                        "the value of --max-export-bytes must be between 1 and 9223372036854775807";
                    return result;
                }
                options.maxExportBytes = parsed;
            } else if (argument == "--pid") {
                if (parsed > 0xFFFFFFFFull) {
                    result.valid = false;
                    result.errorMessage = "the value of --pid must fit in a 32-bit unsigned integer";
                    return result;
                }
                options.ramPid = static_cast<std::uint32_t>(parsed);
            } else if (argument == "--max-processes") {
                if (parsed < 1 || parsed > 10000) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-processes must be between 1 and 10000";
                    return result;
                }
                options.maxProcesses = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-modules") {
                if (parsed < 1 || parsed > 10000) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-modules must be between 1 and 10000";
                    return result;
                }
                options.maxModules = static_cast<std::size_t>(parsed);
            } else if (argument == "--max-regions") {
                if (parsed < 1 || parsed > 100000) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-regions must be between 1 and 100000";
                    return result;
                }
                options.maxRegions = static_cast<std::size_t>(parsed);
            } else {
                if (parsed > 0x7FFFFFFFFFFFFFFFull) {
                    result.valid = false;
                    result.errorMessage = "the value of --max-file-bytes must be 0 or at most 9223372036854775807";
                    return result;
                }
                options.maxFileBytes = parsed;
            }
        } else if (argument == "--formats") {
            if (options.command != Command::Carve) {
                result.valid = false;
                result.errorMessage = "the option '--formats' belongs to the 'carve' command";
                return result;
            }
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            if (value.empty()) {
                result.valid = false;
                result.errorMessage = "the value of --formats must not be empty";
                return result;
            }
            std::stringstream ss(value);
            std::string item;
            while (std::getline(ss, item, ',')) {
                const std::string trimmed = text::trim(item);
                if (trimmed.empty() || !parseCarveFormat(trimmed).has_value()) {
                    result.valid = false;
                    result.errorMessage = "unknown carving format '" + trimmed +
                                          "' (supported: jpeg, png, pdf, zip, gif, bmp)";
                    return result;
                }
                options.carveFormats.push_back(toString(*parseCarveFormat(trimmed)));
            }
            if (options.carveFormats.empty()) {
                result.valid = false;
                result.errorMessage = "the value of --formats must list at least one supported format";
                return result;
            }
        } else if (argument == "--export") {
            if (options.command != Command::Carve) {
                result.valid = false;
                result.errorMessage = "the option '--export' belongs to the 'carve' command";
                return result;
            }
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            if (value.empty()) {
                result.valid = false;
                result.errorMessage = "the value of --export must be a candidate ID or 'all'";
                return result;
            }
            if (text::toLowerAscii(value) == "all") {
                options.exportAll = true;
            } else {
                options.exportIds.push_back(value);
            }
        } else if (argument == "--export-all") {
            if (options.command != Command::Carve) {
                result.valid = false;
                result.errorMessage = "the option '--export-all' belongs to the 'carve' command";
                return result;
            }
            options.exportAll = true;
        } else if (argument == "--output-dir") {
            if (options.command != Command::Carve) {
                result.valid = false;
                result.errorMessage = "the option '--output-dir' belongs to the 'carve' command";
                return result;
            }
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            if (value.empty()) {
                result.valid = false;
                result.errorMessage = "the value of --output-dir must not be empty";
                return result;
            }
            options.outputDir = std::filesystem::path(text::utf8ToWide(value));
        } else if (argument == "--limit") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            if (!parseSize(value, options.historyLimit)) {
                result.valid = false;
                result.errorMessage = "invalid value '" + value + "' for --limit (expected a number)";
                return result;
            }
        } else if (argument == "--manifest") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.manifestFile = std::filesystem::path(text::utf8ToWide(value));
        } else if (argument == "--ledger") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.ledgerFile = std::filesystem::path(text::utf8ToWide(value));
        } else if (argument == "--evidence") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            if (options.command == Command::Verify) {
                options.evidenceFile = std::filesystem::path(text::utf8ToWide(value));
            } else {
                options.evidenceIds.push_back(value);
            }
        } else if (argument == "--event") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.custodyEventType = value;
        } else if (argument == "--actor") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.actor = value;
        } else if (argument == "--operation") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.operation = value;
        } else if (argument == "--outcome") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.outcome = value;
        } else if (argument == "--note") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.note = value;
        } else if (argument == "--expect-hash") {
            std::string value;
            if (!requireValue(value)) {
                return result;
            }
            options.expectedHeadHash = value;
        } else if (argument == "--no-hashes") {
            options.computeHashes = false;
        } else if (argument == "--no-metadata") {
            options.extractMetadata = false;
        } else if (argument == "--no-detection") {
            options.runDetection = false;
        } else if (argument == "--no-recursive") {
            options.recursive = false;
        } else if (argument == "--recursive") {
            options.recursive = true;
        } else if (argument == "--skip-hidden") {
            options.skipHidden = true;
        } else if (argument == "--follow-symlinks") {
            options.followSymlinks = true;
        } else if (argument == "--owner") {
            options.collectOwner = true;
        } else if (argument == "--clear") {
            options.clearHistory = true;
        } else if (argument == "--recover") {
            options.recoverHistory = true;
        } else if (argument == "--pretty") {
            options.pretty = true;
        } else if (argument == "--compact") {
            options.pretty = false;
        } else if (argument == "--quiet" || argument == "-q") {
            options.quiet = true;
        } else if (!argument.empty() && argument[0] == '-') {
            result.valid = false;
            result.errorMessage = "unknown option '" + argument + "'. Run 'meowsec --help' for the list of options.";
            return result;
        } else if (options.target.empty() && (options.command == Command::Analyze ||
                                             options.command == Command::Batch ||
                                             options.command == Command::Manifest ||
                                             options.command == Command::Timeline ||
                                             options.command == Command::Strings ||
                                             options.command == Command::Entropy ||
                                             options.command == Command::Pe ||
                                             options.command == Command::Carve ||
                                             options.command == Command::Custody ||
                                             options.command == Command::CustodyVerify)) {
            options.target = std::filesystem::path(text::utf8ToWide(argument));
        } else {
            result.valid = false;
            result.errorMessage = "unexpected argument '" + argument + "'";
            return result;
        }
    }

    if ((options.command == Command::Analyze || options.command == Command::Batch) && options.target.empty()) {
        result.valid = false;
        result.errorMessage = options.command == Command::Analyze
                                  ? "the 'analyze' command requires a file path"
                                  : "the 'batch' command requires a directory path";
    }

    if (options.command == Command::Manifest && options.target.empty()) {
        result.valid = false;
        result.errorMessage = "the 'manifest' command requires a file path";
    }
    if (options.command == Command::Timeline && options.target.empty()) {
        result.valid = false;
        result.errorMessage = "the 'timeline' command requires a file path";
    }
    if ((options.command == Command::Strings || options.command == Command::Entropy) && options.target.empty()) {
        result.valid = false;
        result.errorMessage = options.command == Command::Strings
                                  ? "the 'strings' command requires a file path"
                                  : "the 'entropy' command requires a file path";
    }
    if (options.command == Command::Pe && options.target.empty()) {
        result.valid = false;
        result.errorMessage = "the 'pe' command requires a file path";
        return result;
    }
    if (options.command == Command::Carve) {
        if (options.target.empty()) {
            result.valid = false;
            result.errorMessage = "the 'carve' command requires a file path";
            return result;
        }
        const bool wantsExport = options.exportAll || !options.exportIds.empty();
        if (wantsExport && !options.outputDir.has_value()) {
            result.valid = false;
            result.errorMessage = "exporting carved candidates requires an explicit --output-dir <dir>";
            return result;
        }
        if (!wantsExport && options.outputDir.has_value()) {
            result.valid = false;
            result.errorMessage = "--output-dir requires --export <id> or --export-all (default mode is scan-only)";
            return result;
        }
    }
    if (options.command == Command::Custody) {
        if (options.target.empty()) {
            result.valid = false;
            result.errorMessage = "the 'custody' command requires the path of the custody ledger";
        }
        if (options.custodyEventType.empty()) {
            result.valid = false;
            result.errorMessage = "the 'custody' command requires the type of the event (--event)";
        }
    }
    if (options.command == Command::CustodyVerify && options.target.empty()) {
        result.valid = false;
        result.errorMessage = "the 'custody-verify' command requires the path of the custody ledger";
    }
    if (options.command == Command::Verify && !options.manifestFile.has_value()) {
        result.valid = false;
        result.errorMessage = "the 'verify' command requires the path of the manifest (--manifest)";
    }

    return result;
}

std::string helpText() {
    std::ostringstream help;
    help << R"(MeowSec - Digital Forensics & File Analysis
Investigating suspicious files, one meow at a time.

Usage:
  meowsec analyze <file>       Analyse a single file and print a JSON report
  meowsec batch <folder>       Analyse a folder (recursive by default)
  meowsec history              Show the stored investigation history
  meowsec deps                 Show the status of the optional external tools
  meowsec version              Show version information
  meowsec manifest <file>      Create the evidence manifest of a file
  meowsec custody <ledger>     Append an event to the chain of custody
  meowsec custody-verify <ledger>
                               Verify the chain of custody
  meowsec verify --manifest <file>
                               Verify an evidence file against its manifest
  meowsec timeline <file>      Show the MACB timeline of a file
  meowsec strings <file>       Extract the readable text of a file
  meowsec entropy <file>       Measure the entropy of a file
  meowsec pe <file>            Inspect the structure of a PE file
  meowsec carve <file>         Scan for embedded files (read-only by default)
  meowsec ram                  Inspect live system RAM and running processes (read-only)
  meowsec --help               Show this help text

Options:
  -o, --output <file>          Write the JSON report to <file> as well
      --history-db <file>      Use a specific SQLite history database
      --max-files <n>          Stop a batch scan after n files
      --limit <n>              Number of history entries to show (default 20)
      --clear                  history: delete all stored entries
      --recover                history: move a damaged database aside and
                               create a new one (the damaged file is kept)
      --no-recursive           batch: do not descend into subdirectories
      --recursive              batch: descend into subdirectories (default)
      --skip-hidden            batch: skip hidden files
      --follow-symlinks        batch: follow symbolic links
      --owner                  Resolve the owner account of every file (slower)
      --no-hashes              Skip the hashing step
      --no-metadata            Skip the metadata extraction
      --no-detection           Skip the detection rules
      --pretty                 Pretty print the JSON report (default)
      --compact                Print the JSON report on a single line
  -q, --quiet                  Do not print progress messages to stderr

Content analysis (phase M11):
      --min-length <n>         strings: the minimum length of a string (default 4)
      --max-strings <n>        strings: the maximum number of strings (default 10000)
      --max-string-bytes <n>   strings: the maximum length of one string (default 4096)
      --block-size <n>         entropy: the size of a block in bytes (default 4096)
      --max-blocks <n>         entropy: the maximum number of blocks (default 4096)
      --max-file-bytes <n>     the maximum size of the analysed input
                               (default 1073741824, 0 means unlimited)

PE inspection (phase M12):
      --max-imports <n>        pe: the maximum number of reported imports
                               (default 4096)
      --max-exports <n>        pe: the maximum number of reported exports
                               (default 4096)
      --max-resources <n>      pe: the maximum number of reported resources
                               (default 1024)

File carving (phase M15):
      --formats <csv>          carve: comma-separated formats to scan
                               (jpeg,png,pdf,zip,gif,bmp; default all)
      --max-candidates <n>     carve: maximum reported candidates (default 1000)
      --max-candidate-bytes <n>
                               carve: maximum size per candidate in bytes
                               (default 104857600 = 100 MiB)
      --max-export-bytes <n>   carve: maximum total exported bytes per run
                               (default 536870912 = 512 MiB)
      --export <id|all>        carve: export candidate ID (repeatable) or 'all'
                               (requires --output-dir; default is scan-only)
      --export-all             carve: export all valid non-overlapping candidates
                               (requires --output-dir)
      --output-dir <dir>       carve: explicit destination directory for exports
                               (existing files are never overwritten)

Live RAM inspection (read-only):
      --pid <n>                ram: inspect loaded modules and virtual memory regions of PID <n>
      --max-processes <n>      ram: maximum reported running processes (default 200)
      --max-modules <n>        ram: maximum reported modules for --pid (default 256)
      --max-regions <n>        ram: maximum reported committed regions for --pid (default 512)

Forensic integrity (phase M7):
      --manifest <file>        verify: the manifest of the evidence
      --ledger <file>          the chain of custody (a text file, one event per line)
      --evidence <id>          custody: the identifier of the evidence (repeatable)
      --event <type>           custody: the type of the event (registered, collected, ...)
      --actor <name>           the operator or the system that acts
      --operation <text>       custody: what was done
      --outcome <text>         custody: the result of the operation
      --note <text>            custody: a free text note
      --expect-hash <hash>     the expected head of the chain (a checkpoint)

Exit codes:
  0  success
  1  internal error
  2  invalid usage
  3  the target does not exist or cannot be read
  4  the analysis completed only partially (see "errors" in the report)
  5  the report or the history database could not be written
  6  the verification found a discrepancy (changed, invalid manifest, broken chain)

Notes:
  * MeowSec never modifies, executes or extracts the analysed files.
  * The verification is read only: it never writes to the evidence file.
  * The strings and the entropy are indicators: a string proves nothing about
    the nature of a file, a high entropy proves neither an encryption nor a
    maliciousness.
  * The PE inspection never loads and never executes the file. A structural
    anomaly is an observation, never a verdict: it does not prove that a file
    is malicious.
  * File carving is scan-only by default, never modifies source evidence, never
    overwrites existing files, never executes carved files, and never extracts
    carved archives.
  * The chain of custody detects changes relative to a trustworthy checkpoint.
    It is not a signature and it does not prove the authenticity of the log.
  * Missing optional tools are reported honestly in the "dependencies" section.
  * Findings are indicators that require verification; they never prove that a
    file is malicious, and the absence of findings never proves that it is safe.
)";
    return help.str();
}

std::string exitCodeDescription(ExitCode code) {
    switch (code) {
    case ExitCode::Success: return "success";
    case ExitCode::InternalError: return "internal error";
    case ExitCode::UsageError: return "invalid usage";
    case ExitCode::TargetError: return "target does not exist or cannot be read";
    case ExitCode::PartialSuccess: return "analysis completed only partially";
    case ExitCode::OutputError: return "output or history database error";
    case ExitCode::VerificationFailed: return "the verification found a discrepancy";
    }
    return "unknown";
}

} // namespace meowsec::cli
