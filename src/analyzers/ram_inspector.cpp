#include "meowsec/ram_inspector.hpp"

#include "meowsec/text.hpp"
#include "meowsec/version.hpp"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace meowsec {

namespace {

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}
    ~UniqueHandle() { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

    void reset(HANDLE next = nullptr) noexcept {
        if (valid()) {
            ::CloseHandle(handle_);
        }
        handle_ = next;
    }

private:
    HANDLE handle_{nullptr};
};

std::string formatHexAddress(std::uintptr_t address) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setw(16) << std::setfill('0') << address;
    return oss.str();
}

std::string queryHostName() {
    DWORD size = 0;
    ::GetComputerNameExW(ComputerNameDnsHostname, nullptr, &size);
    if (size == 0) {
        return "localhost";
    }
    std::wstring buffer(size, L'\0');
    if (!::GetComputerNameExW(ComputerNameDnsHostname, buffer.data(), &size)) {
        return "localhost";
    }
    buffer.resize(size);
    return text::sanitizeUtf8(text::widenToUtf8(buffer));
}

std::string queryProcessImagePath(HANDLE processHandle) {
    if (processHandle == nullptr || processHandle == INVALID_HANDLE_VALUE) {
        return {};
    }
    std::wstring buffer(1024, L'\0');
    DWORD length = static_cast<DWORD>(buffer.size());
    if (::QueryFullProcessImageNameW(processHandle, 0, buffer.data(), &length) != 0) {
        buffer.resize(length);
        return text::sanitizeUtf8(text::widenToUtf8(buffer));
    }
    if (::GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        buffer.resize(32768, L'\0');
        length = static_cast<DWORD>(buffer.size());
        if (::QueryFullProcessImageNameW(processHandle, 0, buffer.data(), &length) != 0) {
            buffer.resize(length);
            return text::sanitizeUtf8(text::widenToUtf8(buffer));
        }
    }
    return {};
}

std::string stateToString(DWORD state) {
    switch (state) {
    case MEM_COMMIT: return "MEM_COMMIT";
    case MEM_RESERVE: return "MEM_RESERVE";
    case MEM_FREE: return "MEM_FREE";
    default: return "UNKNOWN";
    }
}

std::string typeToString(DWORD type) {
    switch (type) {
    case MEM_IMAGE: return "MEM_IMAGE";
    case MEM_MAPPED: return "MEM_MAPPED";
    case MEM_PRIVATE: return "MEM_PRIVATE";
    default: return "UNKNOWN";
    }
}

std::string protectToString(DWORD protect) {
    const DWORD base = protect & 0xFFu;
    std::string label;
    switch (base) {
    case PAGE_NOACCESS: label = "PAGE_NOACCESS"; break;
    case PAGE_READONLY: label = "PAGE_READONLY"; break;
    case PAGE_READWRITE: label = "PAGE_READWRITE"; break;
    case PAGE_WRITECOPY: label = "PAGE_WRITECOPY"; break;
    case PAGE_EXECUTE: label = "PAGE_EXECUTE"; break;
    case PAGE_EXECUTE_READ: label = "PAGE_EXECUTE_READ"; break;
    case PAGE_EXECUTE_READWRITE: label = "PAGE_EXECUTE_READWRITE"; break;
    case PAGE_EXECUTE_WRITECOPY: label = "PAGE_EXECUTE_WRITECOPY"; break;
    default: label = "PAGE_UNKNOWN"; break;
    }
    if ((protect & PAGE_GUARD) != 0u) {
        label += "|GUARD";
    }
    if ((protect & PAGE_NOCACHE) != 0u) {
        label += "|NOCACHE";
    }
    return label;
}

bool isExecutableProtect(DWORD protect) {
    const DWORD base = protect & 0xFFu;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

bool isWritableProtect(DWORD protect) {
    const DWORD base = protect & 0xFFu;
    return base == PAGE_READWRITE || base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

void populateProcessMetrics(RamProcessEntry& entry, HANDLE processHandle) {
    entry.executablePath = queryProcessImagePath(processHandle);

    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (::GetProcessMemoryInfo(processHandle, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc)) != 0) {
        entry.workingSetBytes = static_cast<std::uint64_t>(pmc.WorkingSetSize);
        entry.peakWorkingSetBytes = static_cast<std::uint64_t>(pmc.PeakWorkingSetSize);
        entry.privateBytes = static_cast<std::uint64_t>(pmc.PrivateUsage);
        entry.pagefileUsageBytes = static_cast<std::uint64_t>(pmc.PagefileUsage);
        entry.pageFaultCount = static_cast<std::uint32_t>(pmc.PageFaultCount);
    } else {
        entry.accessLimited = true;
    }
}

RamProcessDetail inspectTargetProcess(const RamProcessEntry& baseEntry, const RamInspectionOptions& options) {
    RamProcessDetail detail;
    detail.process = baseEntry;
    detail.found = true;

    // 1. Loaded modules via read-only Toolhelp snapshot.
    UniqueHandle modSnapshot(
        ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, baseEntry.pid));
    if (modSnapshot.valid()) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (::Module32FirstW(modSnapshot.get(), &me) != 0) {
            do {
                ++detail.totalModules;
                if (detail.modules.size() < options.maxModules) {
                    RamModuleEntry mod;
                    mod.name = text::sanitizeUtf8(text::widenToUtf8(me.szModule));
                    mod.path = text::sanitizeUtf8(text::widenToUtf8(me.szExePath));
                    mod.baseAddressHex = formatHexAddress(reinterpret_cast<std::uintptr_t>(me.modBaseAddr));
                    mod.sizeBytes = static_cast<std::uint64_t>(me.modBaseSize);
                    detail.modules.push_back(std::move(mod));
                } else {
                    detail.modulesTruncated = true;
                }
            } while (::Module32NextW(modSnapshot.get(), &me) != 0);
        }
    } else {
        detail.process.accessLimited = true;
        detail.warnings.push_back(
            "Loaded modules could not be enumerated for this PID (protected process, architecture mismatch, or insufficient privilege).");
    }

    // 2. Virtual memory map via strictly read-only VirtualQueryEx.
    UniqueHandle procHandle(
        ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, baseEntry.pid));
    if (!procHandle.valid()) {
        procHandle.reset(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, baseEntry.pid));
    }

    if (procHandle.valid()) {
        SYSTEM_INFO sysInfo{};
        ::GetSystemInfo(&sysInfo);

        auto current = reinterpret_cast<std::uintptr_t>(sysInfo.lpMinimumApplicationAddress);
        const auto maximum = reinterpret_cast<std::uintptr_t>(sysInfo.lpMaximumApplicationAddress);

        while (current < maximum) {
            MEMORY_BASIC_INFORMATION mbi{};
            const SIZE_T queried =
                ::VirtualQueryEx(procHandle.get(), reinterpret_cast<LPCVOID>(current), &mbi, sizeof(mbi));
            if (queried == 0) {
                break;
            }

            if (mbi.State == MEM_COMMIT) {
                ++detail.totalCommittedRegions;
                detail.totalCommittedBytes += static_cast<std::uint64_t>(mbi.RegionSize);

                const bool exec = isExecutableProtect(mbi.Protect);
                const bool write = isWritableProtect(mbi.Protect);
                const bool privateRwx = (mbi.Type == MEM_PRIVATE) && exec && write;
                if (privateRwx) {
                    ++detail.privateRwxRegionCount;
                }

                if (detail.regions.size() < options.maxRegions) {
                    RamRegionEntry region;
                    region.baseAddressHex = formatHexAddress(reinterpret_cast<std::uintptr_t>(mbi.BaseAddress));
                    region.allocationBaseHex =
                        formatHexAddress(reinterpret_cast<std::uintptr_t>(mbi.AllocationBase));
                    region.sizeBytes = static_cast<std::uint64_t>(mbi.RegionSize);
                    region.state = stateToString(mbi.State);
                    region.type = typeToString(mbi.Type);
                    region.protect = protectToString(mbi.Protect);
                    region.executable = exec;
                    region.writable = write;
                    region.privateRwx = privateRwx;
                    detail.regions.push_back(std::move(region));
                } else {
                    detail.regionsTruncated = true;
                }
            }

            const auto step = static_cast<std::uintptr_t>(mbi.RegionSize);
            if (step == 0 || current > maximum - step) {
                break;
            }
            current += step;
        }

        if (detail.totalCommittedRegions == 0) {
            detail.process.accessLimited = true;
            detail.warnings.push_back(
                "Committed virtual memory regions could not be queried for this PID (restricted process handle).");
        }
    } else {
        detail.process.accessLimited = true;
        detail.warnings.push_back(
            "Unable to open a read-only query handle to this PID (likely Protected Process Light or elevated privilege required).");
    }

    return detail;
}

json::Value processEntryToJson(const RamProcessEntry& entry) {
    json::Value obj = json::Value::object();
    obj["pid"] = entry.pid;
    obj["parent_pid"] = entry.parentPid;
    obj["name"] = entry.name;
    obj["executable_path"] = entry.executablePath;
    obj["threads"] = entry.threadCount;
    obj["working_set_bytes"] = entry.workingSetBytes;
    obj["peak_working_set_bytes"] = entry.peakWorkingSetBytes;
    obj["private_bytes"] = entry.privateBytes;
    obj["pagefile_usage_bytes"] = entry.pagefileUsageBytes;
    obj["page_fault_count"] = entry.pageFaultCount;
    obj["access_limited"] = entry.accessLimited;
    return obj;
}

}  // namespace

RamInspectionResult RamInspector::inspect(const RamInspectionOptions& options) {
    RamInspectionResult result;
    result.capturedUtc = text::toIso8601Utc(text::now());
    result.hostName = queryHostName();

    // 1. System-wide physical / pagefile / virtual memory counters.
    MEMORYSTATUSEX memStatus{};
    memStatus.dwLength = sizeof(memStatus);
    if (::GlobalMemoryStatusEx(&memStatus) != 0) {
        result.systemMemory.memoryLoadPercent = static_cast<std::uint32_t>(memStatus.dwMemoryLoad);
        result.systemMemory.totalPhysicalBytes = static_cast<std::uint64_t>(memStatus.ullTotalPhys);
        result.systemMemory.availablePhysicalBytes = static_cast<std::uint64_t>(memStatus.ullAvailPhys);
        result.systemMemory.usedPhysicalBytes =
            memStatus.ullTotalPhys >= memStatus.ullAvailPhys
                ? static_cast<std::uint64_t>(memStatus.ullTotalPhys - memStatus.ullAvailPhys)
                : 0ull;
        result.systemMemory.totalPagefileBytes = static_cast<std::uint64_t>(memStatus.ullTotalPageFile);
        result.systemMemory.availablePagefileBytes = static_cast<std::uint64_t>(memStatus.ullAvailPageFile);
        result.systemMemory.totalVirtualBytes = static_cast<std::uint64_t>(memStatus.ullTotalVirtual);
        result.systemMemory.availableVirtualBytes = static_cast<std::uint64_t>(memStatus.ullAvailVirtual);
    } else {
        result.warnings.push_back("GlobalMemoryStatusEx failed; system memory counters may be incomplete.");
        result.status = "partial";
    }

    // 2. Read-only snapshot of all running processes.
    UniqueHandle snapshot(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot.valid()) {
        result.ok = false;
        result.status = "failed";
        result.errors.push_back("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed.");
        return result;
    }

    std::vector<RamProcessEntry> allProcesses;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snapshot.get(), &pe) != 0) {
        do {
            RamProcessEntry entry;
            entry.pid = static_cast<std::uint32_t>(pe.th32ProcessID);
            entry.parentPid = static_cast<std::uint32_t>(pe.th32ParentProcessID);
            entry.threadCount = static_cast<std::uint32_t>(pe.cntThreads);
            entry.name = text::sanitizeUtf8(text::widenToUtf8(pe.szExeFile));

            if (entry.pid == 0 || entry.pid == 4) {
                entry.accessLimited = true;
            } else {
                UniqueHandle handle(
                    ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, entry.pid));
                if (!handle.valid()) {
                    handle.reset(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.pid));
                }
                if (handle.valid()) {
                    populateProcessMetrics(entry, handle.get());
                } else {
                    entry.accessLimited = true;
                }
            }

            if (entry.accessLimited) {
                ++result.accessLimitedProcesses;
            }
            allProcesses.push_back(std::move(entry));
        } while (::Process32NextW(snapshot.get(), &pe) != 0);
    }

    result.totalProcesses = allProcesses.size();

    // Sort by resident working set descending (highest memory consumers first).
    std::sort(allProcesses.begin(), allProcesses.end(), [](const RamProcessEntry& a, const RamProcessEntry& b) {
        if (a.workingSetBytes != b.workingSetBytes) {
            return a.workingSetBytes > b.workingSetBytes;
        }
        return a.pid < b.pid;
    });

    // Optional targeted PID deep inspection before truncating the process list.
    if (options.pid.has_value()) {
        const std::uint32_t wantedPid = *options.pid;
        const auto it = std::find_if(allProcesses.begin(), allProcesses.end(),
                                     [wantedPid](const RamProcessEntry& e) { return e.pid == wantedPid; });
        if (it != allProcesses.end()) {
            result.targetProcess = inspectTargetProcess(*it, options);
        } else {
            RamProcessDetail missing;
            missing.found = false;
            missing.process.pid = wantedPid;
            missing.warnings.push_back("PID " + std::to_string(wantedPid) +
                                       " was not found in the active process snapshot.");
            result.targetProcess = std::move(missing);
            result.status = "partial";
            result.warnings.push_back("Requested PID " + std::to_string(wantedPid) + " was not running.");
        }
    }

    if (options.maxProcesses > 0 && allProcesses.size() > options.maxProcesses) {
        result.processesTruncated = true;
        allProcesses.resize(options.maxProcesses);
    }
    result.processes = std::move(allProcesses);

    if (result.accessLimitedProcesses > 0 && result.status == "complete") {
        result.warnings.push_back(
            std::to_string(result.accessLimitedProcesses) +
            " protected or system processes had limited read-only visibility without elevation.");
    }

    return result;
}

json::Value RamInspector::toJson(const RamInspectionResult& result, const std::vector<std::string>& arguments) {
    using json::Value;

    Value report = Value::object();
    report["document_type"] = "meowsec-ram";
    report["schema_version"] = schemaVersion();

    Value tool = Value::object();
    tool["name"] = "MeowSec";
    tool["version"] = meowsec::version();
    report["tool"] = std::move(tool);

    report["generated_at"] = result.capturedUtc.empty() ? text::toIso8601Utc(text::now()) : result.capturedUtc;

    Value command = Value::object();
    command["name"] = "ram";
    Value argList = Value::array();
    for (const auto& arg : arguments) {
        argList.push_back(arg);
    }
    command["arguments"] = std::move(argList);
    report["command"] = std::move(command);

    Value engine = Value::object();
    engine["name"] = engineName();
    engine["version"] = engineVersion();
    engine["mode"] = "read-only-live-snapshot";
    report["engine"] = std::move(engine);

    report["status"] = result.status;
    report["host"] = result.hostName;

    Value sysMem = Value::object();
    sysMem["memory_load_percent"] = result.systemMemory.memoryLoadPercent;
    sysMem["total_physical_bytes"] = result.systemMemory.totalPhysicalBytes;
    sysMem["available_physical_bytes"] = result.systemMemory.availablePhysicalBytes;
    sysMem["used_physical_bytes"] = result.systemMemory.usedPhysicalBytes;
    sysMem["total_pagefile_bytes"] = result.systemMemory.totalPagefileBytes;
    sysMem["available_pagefile_bytes"] = result.systemMemory.availablePagefileBytes;
    sysMem["total_virtual_bytes"] = result.systemMemory.totalVirtualBytes;
    sysMem["available_virtual_bytes"] = result.systemMemory.availableVirtualBytes;
    report["system_memory"] = std::move(sysMem);

    Value summary = Value::object();
    summary["total_processes"] = static_cast<std::uint64_t>(result.totalProcesses);
    summary["reported_processes"] = static_cast<std::uint64_t>(result.processes.size());
    summary["access_limited_processes"] = static_cast<std::uint64_t>(result.accessLimitedProcesses);
    summary["truncated"] = result.processesTruncated;
    report["process_summary"] = std::move(summary);

    Value processesArr = Value::array();
    for (const auto& proc : result.processes) {
        processesArr.push_back(processEntryToJson(proc));
    }
    report["processes"] = std::move(processesArr);

    if (result.targetProcess.has_value()) {
        const auto& detail = *result.targetProcess;
        Value targetObj = Value::object();
        targetObj["found"] = detail.found;
        targetObj["process"] = processEntryToJson(detail.process);
        targetObj["total_modules"] = static_cast<std::uint64_t>(detail.totalModules);
        targetObj["modules_truncated"] = detail.modulesTruncated;
        targetObj["total_committed_regions"] = static_cast<std::uint64_t>(detail.totalCommittedRegions);
        targetObj["regions_truncated"] = detail.regionsTruncated;
        targetObj["total_committed_bytes"] = detail.totalCommittedBytes;
        targetObj["private_rwx_region_count"] = static_cast<std::uint64_t>(detail.privateRwxRegionCount);

        Value modulesArr = Value::array();
        for (const auto& mod : detail.modules) {
            Value m = Value::object();
            m["name"] = mod.name;
            m["path"] = mod.path;
            m["base_address"] = mod.baseAddressHex;
            m["size_bytes"] = mod.sizeBytes;
            modulesArr.push_back(std::move(m));
        }
        targetObj["modules"] = std::move(modulesArr);

        Value regionsArr = Value::array();
        for (const auto& reg : detail.regions) {
            Value r = Value::object();
            r["base_address"] = reg.baseAddressHex;
            r["allocation_base"] = reg.allocationBaseHex;
            r["size_bytes"] = reg.sizeBytes;
            r["state"] = reg.state;
            r["type"] = reg.type;
            r["protect"] = reg.protect;
            r["executable"] = reg.executable;
            r["writable"] = reg.writable;
            r["private_rwx"] = reg.privateRwx;
            regionsArr.push_back(std::move(r));
        }
        targetObj["regions"] = std::move(regionsArr);

        Value targetWarnings = Value::array();
        for (const auto& w : detail.warnings) {
            targetWarnings.push_back(w);
        }
        targetObj["warnings"] = std::move(targetWarnings);
        report["target_process"] = std::move(targetObj);
    } else {
        report["target_process"] = nullptr;
    }

    Value warningsArr = Value::array();
    for (const auto& w : result.warnings) {
        warningsArr.push_back(w);
    }
    report["warnings"] = std::move(warningsArr);

    Value errorsArr = Value::array();
    for (const auto& e : result.errors) {
        errorsArr.push_back(e);
    }
    report["errors"] = std::move(errorsArr);

    Value disclaimer = Value::array();
    disclaimer.push_back(
        "Live RAM inspection is strictly read-only: MeowSec never writes to process memory, injects code, or terminates processes.");
    disclaimer.push_back(
        "Volatile memory changes continuously; this report represents a point-in-time snapshot rather than an immutable forensic image.");
    disclaimer.push_back(
        "Structural observations (such as MEM_PRIVATE RWX regions or high working set usage) are indicators requiring analyst verification, never malware verdicts.");
    report["disclaimer"] = std::move(disclaimer);

    return report;
}

}  // namespace meowsec
