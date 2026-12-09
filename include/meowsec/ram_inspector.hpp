// Live RAM read-only inspection (Windows 11 / Win32 Toolhelp + PSAPI + VirtualQueryEx).
//
// Strictly read-only:
//   - never writes to process memory,
//   - never injects threads or DLLs,
//   - never suspends or terminates any process.
//
// All observations (working set, loaded modules, committed virtual memory
// regions, private RWX counts) are volatile point-in-time indicators, never
// verdicts. Legitimate runtimes (JIT engines such as V8, .NET, JVM) commonly
// allocate private executable/writable memory regions.
#pragma once

#include "meowsec/json.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace meowsec {

struct SystemMemorySnapshot {
    std::uint32_t memoryLoadPercent{0};
    std::uint64_t totalPhysicalBytes{0};
    std::uint64_t availablePhysicalBytes{0};
    std::uint64_t usedPhysicalBytes{0};
    std::uint64_t totalPagefileBytes{0};
    std::uint64_t availablePagefileBytes{0};
    std::uint64_t totalVirtualBytes{0};
    std::uint64_t availableVirtualBytes{0};
};

struct RamProcessEntry {
    std::uint32_t pid{0};
    std::uint32_t parentPid{0};
    std::uint32_t threadCount{0};
    std::string name;
    std::string executablePath;
    std::uint64_t workingSetBytes{0};
    std::uint64_t peakWorkingSetBytes{0};
    std::uint64_t privateBytes{0};
    std::uint64_t pagefileUsageBytes{0};
    std::uint32_t pageFaultCount{0};
    bool accessLimited{false};
};

struct RamModuleEntry {
    std::string name;
    std::string path;
    std::string baseAddressHex;
    std::uint64_t sizeBytes{0};
};

struct RamRegionEntry {
    std::string baseAddressHex;
    std::string allocationBaseHex;
    std::uint64_t sizeBytes{0};
    std::string state;
    std::string type;
    std::string protect;
    bool executable{false};
    bool writable{false};
    bool privateRwx{false};
};

struct RamProcessDetail {
    RamProcessEntry process;
    bool found{false};
    bool modulesTruncated{false};
    bool regionsTruncated{false};
    std::size_t totalModules{0};
    std::size_t totalCommittedRegions{0};
    std::size_t privateRwxRegionCount{0};
    std::uint64_t totalCommittedBytes{0};
    std::vector<RamModuleEntry> modules;
    std::vector<RamRegionEntry> regions;
    std::vector<std::string> warnings;
};

struct RamInspectionOptions {
    std::optional<std::uint32_t> pid;
    std::size_t maxProcesses{200};
    std::size_t maxModules{256};
    std::size_t maxRegions{512};
};

struct RamInspectionResult {
    bool ok{true};
    std::string status{"complete"};
    std::string capturedUtc;
    std::string hostName;
    SystemMemorySnapshot systemMemory;
    std::size_t totalProcesses{0};
    std::size_t accessLimitedProcesses{0};
    bool processesTruncated{false};
    std::vector<RamProcessEntry> processes;
    std::optional<RamProcessDetail> targetProcess;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
};

class RamInspector final {
public:
    [[nodiscard]] static std::string engineName() { return "native-win32-ram"; }
    [[nodiscard]] static std::string engineVersion() { return "1.0"; }
    [[nodiscard]] static std::string schemaVersion() { return "1.0"; }

    // Captures a strictly read-only point-in-time live RAM snapshot of the
    // current Windows host, and optionally inspects a specific PID's loaded
    // modules and virtual memory map.
    [[nodiscard]] static RamInspectionResult inspect(const RamInspectionOptions& options = {});

    // Serializes the live RAM snapshot to the standard meowsec-ram JSON schema.
    [[nodiscard]] static json::Value toJson(const RamInspectionResult& result,
                                            const std::vector<std::string>& arguments);
};

}  // namespace meowsec
