// Command line option parsing. Kept separate from the command execution so
// that the business logic stays independent of the CLI.
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace meowsec::cli {

enum class Command {
    Analyze,
    Batch,
    History,
    Dependencies,
    Version,
    Help,
    Manifest,       // creates the evidence manifest of a file
    Custody,        // appends an event to the chain of custody
    CustodyVerify,  // verifies the chain of custody
    Verify,         // verifies an evidence file against its manifest
    Timeline,       // prints the MACB timeline of a file
    Strings,        // extracts the readable text of a file
    Entropy,        // measures the entropy of a file
    Pe,             // inspects the structure of a PE file
    Carve,          // scans for and optionally exports embedded files
    Ram             // captures a read-only live RAM and process memory snapshot
};

enum class ExitCode {
    Success = 0,
    InternalError = 1,
    UsageError = 2,
    TargetError = 3,
    PartialSuccess = 4,
    OutputError = 5,
    VerificationFailed = 6,   // the verification found a discrepancy
};

struct Options {
    Command command{Command::Help};
    std::filesystem::path target;
    std::vector<std::string> arguments;

    std::optional<std::filesystem::path> outputFile;
    std::optional<std::filesystem::path> historyDatabase;
    bool pretty{true};
    bool quiet{false};

    bool computeHashes{true};
    bool extractMetadata{true};
    bool runDetection{true};
    bool recursive{true};
    bool skipHidden{false};
    bool followSymlinks{false};
    bool collectOwner{false};
    bool clearHistory{false};
    bool recoverHistory{false};
    std::size_t maxFiles{0};
    std::size_t historyLimit{20};

    // The options of the content analyses (phase M11). They are only valid for
    // the command they belong to; an option of the other command is a usage
    // error.
    std::size_t minLength{4};             // strings: the minimum length of a string
    std::size_t maxStrings{10000};        // strings: the maximum number of strings
    std::size_t maxStringBytes{4096};     // strings: the maximum length of one string
    std::size_t blockSize{4096};          // entropy: the size of a block
    std::size_t maxBlocks{4096};          // entropy: the maximum number of blocks
    std::uint64_t maxFileBytes{1ull << 30};// the maximum size of the analysed input (0 = unlimited)

    // The options of the PE inspection (phase M12). They are only valid for
    // the command they belong to.
    std::size_t maxImports{4096};        // pe: the maximum number of reported imports
    std::size_t maxExports{4096};        // pe: the maximum number of reported exports
    std::size_t maxResources{1024};      // pe: the maximum number of reported resources

    // The options of the file carving (phase M15). They are only valid for
    // the 'carve' command.
    std::size_t maxCandidates{1000};
    std::uint64_t maxCandidateBytes{100ull * 1024ull * 1024ull};
    std::uint64_t maxExportBytes{512ull * 1024ull * 1024ull};
    std::vector<std::string> carveFormats;
    bool exportAll{false};
    std::vector<std::string> exportIds;
    std::optional<std::filesystem::path> outputDir;

    // The options of the live RAM inspection (read-only). Valid only for 'ram'.
    std::optional<std::uint32_t> ramPid;
    std::size_t maxProcesses{200};
    std::size_t maxModules{256};
    std::size_t maxRegions{512};

    // The forensic integrity options (phase M7).
    std::optional<std::filesystem::path> manifestFile;   // verify: the manifest
    std::optional<std::filesystem::path> ledgerFile;     // the chain of custody
    std::optional<std::filesystem::path> evidenceFile;   // verify: the evidence
    std::vector<std::string> evidenceIds;               // custody: the evidence
    std::string custodyEventType;                       // custody: the type of the event
    std::string actor;                                  // the operator
    std::string operation;                              // custody: what was done
    std::string outcome;                                // custody: the result
    std::string note;                                   // custody: a free text
    std::string expectedHeadHash;                       // the checkpoint of the chain
};

struct ParseResult {
    Options options;
    bool valid{true};
    std::string errorMessage;
};

[[nodiscard]] ParseResult parse(const std::vector<std::string>& arguments);
[[nodiscard]] std::string helpText();
[[nodiscard]] std::string exitCodeDescription(ExitCode code);

} // namespace meowsec::cli
