#include "pch.h"
#include "AntiWinDbg.h"
#include "logging.h"
#include <winternl.h>
#include <tlhelp32.h>
#include <vector>
#include <string>
#include <algorithm>

// ============================================================================
// NT Definitions and Structures
// ============================================================================

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

// NtGlobalFlag values set when debugging
#define FLG_HEAP_ENABLE_TAIL_CHECK   0x10
#define FLG_HEAP_ENABLE_FREE_CHECK   0x20
#define FLG_HEAP_VALIDATE_PARAMETERS 0x40
#define NT_GLOBAL_FLAG_DEBUGGED (FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS)

// Process Information Classes
#define ProcessDebugPort 7
#define ProcessDebugObjectHandle 30
#define ProcessDebugFlags 31

// Thread Information Classes  
#define ThreadHideFromDebugger 17

// System Information Classes
#define SystemKernelDebuggerInformation 35

// Object Information Classes
#define ObjectAllTypesInformation 3

// ============================================================================
// NT API Function Typedefs
// ============================================================================

typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    ULONG ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* pNtSetInformationThread)(
    HANDLE ThreadHandle,
    ULONG ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength
);

typedef NTSTATUS(NTAPI* pNtQueryObject)(
    HANDLE Handle,
    ULONG ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* pNtClose)(
    HANDLE Handle
);

// ============================================================================
// Structures
// ============================================================================

typedef struct _SYSTEM_KERNEL_DEBUGGER_INFORMATION {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
} SYSTEM_KERNEL_DEBUGGER_INFORMATION, *PSYSTEM_KERNEL_DEBUGGER_INFORMATION;

typedef struct _OBJECT_TYPE_INFORMATION {
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    // ... more fields we don't need
} OBJECT_TYPE_INFORMATION, *POBJECT_TYPE_INFORMATION;

typedef struct _OBJECT_ALL_TYPES_INFORMATION {
    ULONG NumberOfTypes;
    // Followed by OBJECT_TYPE_INFORMATION array
} OBJECT_ALL_TYPES_INFORMATION, *POBJECT_ALL_TYPES_INFORMATION;

// ============================================================================
// Helper to get NTDLL functions
// ============================================================================

static HMODULE GetNtdll() {
    static HMODULE hNtdll = nullptr;
    if (!hNtdll) {
        hNtdll = GetModuleHandleW(L"ntdll.dll");
    }
    return hNtdll;
}

template<typename T>
static T GetNtdllFunc(const char* name) {
    HMODULE hNtdll = GetNtdll();
    if (!hNtdll) return nullptr;
    return (T)GetProcAddress(hNtdll, name);
}

// ============================================================================
// Implementation
// ============================================================================

namespace AntiWinDbg {

    bool CheckNtGlobalFlag() {
        LOG_FUNCTION_START("AntiWinDbg::CheckNtGlobalFlag");
        
#ifdef _WIN64
        // In 64-bit, PEB is at gs:[0x60], NtGlobalFlag is at offset 0xBC
        PPEB pPeb = (PPEB)__readgsqword(0x60);
        DWORD ntGlobalFlag = *(DWORD*)((PBYTE)pPeb + 0xBC);
#else
        // In 32-bit, PEB is at fs:[0x30], NtGlobalFlag is at offset 0x68
        PPEB pPeb = (PPEB)__readfsdword(0x30);
        DWORD ntGlobalFlag = *(DWORD*)((PBYTE)pPeb + 0x68);
#endif

        if (ntGlobalFlag & NT_GLOBAL_FLAG_DEBUGGED) {
            LOG_INFO("NtGlobalFlag indicates debugging: 0x" + std::to_string(ntGlobalFlag));
            return true;
        }
        return false;
    }

    bool CheckHeapFlags() {
        LOG_FUNCTION_START("AntiWinDbg::CheckHeapFlags");
        
        // Get the process heap
        PVOID pHeap = GetProcessHeap();
        if (!pHeap) return false;

#ifdef _WIN64
        // 64-bit heap structure offsets
        DWORD heapFlags = *(DWORD*)((PBYTE)pHeap + 0x70);
        DWORD forceFlags = *(DWORD*)((PBYTE)pHeap + 0x74);
#else
        // 32-bit heap structure offsets (Windows Vista+)
        DWORD heapFlags = *(DWORD*)((PBYTE)pHeap + 0x40);
        DWORD forceFlags = *(DWORD*)((PBYTE)pHeap + 0x44);
#endif

        // Normal heap: Flags = 0x2 (HEAP_GROWABLE), ForceFlags = 0x0
        // Debugged heap: Flags has additional bits, ForceFlags != 0

        // Check for suspicious flags
        const DWORD NORMAL_HEAP_GROWABLE = 0x00000002;
        const DWORD DEBUG_HEAP_FLAGS = 0x50000060; // Common debug-related flags

        if ((heapFlags & DEBUG_HEAP_FLAGS) != 0 || forceFlags != 0) {
            LOG_INFO("Heap flags indicate debugging: Flags=0x" + std::to_string(heapFlags) + 
                     " ForceFlags=0x" + std::to_string(forceFlags));
            return true;
        }
        return false;
    }

    bool CheckKernelDebugger() {
        LOG_FUNCTION_START("AntiWinDbg::CheckKernelDebugger");
        
        auto NtQuerySystemInformation = GetNtdllFunc<pNtQuerySystemInformation>("NtQuerySystemInformation");
        if (!NtQuerySystemInformation) {
            LOG_ERROR("Failed to get NtQuerySystemInformation");
            return false;
        }

        SYSTEM_KERNEL_DEBUGGER_INFORMATION kdi = { 0 };
        NTSTATUS status = NtQuerySystemInformation(
            SystemKernelDebuggerInformation,
            &kdi,
            sizeof(kdi),
            nullptr
        );

        if (status == STATUS_SUCCESS) {
            if (kdi.KernelDebuggerEnabled && !kdi.KernelDebuggerNotPresent) {
                LOG_INFO("Kernel debugger detected via NtQuerySystemInformation");
                return true;
            }
        }
        return false;
    }

    bool CheckDebugPort() {
        LOG_FUNCTION_START("AntiWinDbg::CheckDebugPort");
        
        auto NtQueryInformationProcess = GetNtdllFunc<pNtQueryInformationProcess>("NtQueryInformationProcess");
        if (!NtQueryInformationProcess) {
            LOG_ERROR("Failed to get NtQueryInformationProcess");
            return false;
        }

        // Check ProcessDebugPort
        DWORD_PTR debugPort = 0;
        NTSTATUS status = NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessDebugPort,
            &debugPort,
            sizeof(debugPort),
            nullptr
        );

        if (status == STATUS_SUCCESS && debugPort != 0) {
            LOG_INFO("Debug port detected: " + std::to_string(debugPort));
            return true;
        }

        // Check ProcessDebugObjectHandle
        HANDLE debugObject = nullptr;
        status = NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessDebugObjectHandle,
            &debugObject,
            sizeof(debugObject),
            nullptr
        );

        if (status == STATUS_SUCCESS && debugObject != nullptr) {
            LOG_INFO("Debug object handle detected");
            return true;
        }

        // Check ProcessDebugFlags (NoDebugInherit flag)
        DWORD debugFlags = 0;
        status = NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessDebugFlags,
            &debugFlags,
            sizeof(debugFlags),
            nullptr
        );

        if (status == STATUS_SUCCESS && debugFlags == 0) {
            LOG_INFO("Debug flags indicate debugging (NoDebugInherit=0)");
            return true;
        }

        return false;
    }

    bool HideThreadFromDebugger() {
        LOG_FUNCTION_START("AntiWinDbg::HideThreadFromDebugger");
        
        auto NtSetInformationThread = GetNtdllFunc<pNtSetInformationThread>("NtSetInformationThread");
        if (!NtSetInformationThread) {
            LOG_ERROR("Failed to get NtSetInformationThread");
            return false;
        }

        NTSTATUS status = NtSetInformationThread(
            GetCurrentThread(),
            ThreadHideFromDebugger,
            nullptr,
            0
        );

        if (status == STATUS_SUCCESS) {
            LOG_INFO("Thread hidden from debugger successfully");
            return true;
        }

        LOG_ERROR("Failed to hide thread from debugger: " + std::to_string(status));
        return false;
    }

    bool CheckDebugObject() {
        LOG_FUNCTION_START("AntiWinDbg::CheckDebugObject");
        
        auto NtQueryObject = GetNtdllFunc<pNtQueryObject>("NtQueryObject");
        if (!NtQueryObject) {
            LOG_ERROR("Failed to get NtQueryObject");
            return false;
        }

        // First, get the required buffer size
        ULONG bufferSize = 0;
        NTSTATUS status = NtQueryObject(
            nullptr,
            ObjectAllTypesInformation,
            nullptr,
            0,
            &bufferSize
        );

        if (bufferSize == 0) {
            LOG_ERROR("NtQueryObject returned 0 buffer size");
            return false;
        }

        // Allocate buffer
        std::vector<BYTE> buffer(bufferSize);
        status = NtQueryObject(
            nullptr,
            ObjectAllTypesInformation,
            buffer.data(),
            bufferSize,
            nullptr
        );

        if (status != STATUS_SUCCESS) {
            LOG_ERROR("NtQueryObject failed: " + std::to_string(status));
            return false;
        }

        // Parse the types and look for "DebugObject"
        POBJECT_ALL_TYPES_INFORMATION pAllTypes = (POBJECT_ALL_TYPES_INFORMATION)buffer.data();
        PBYTE pCurrent = (PBYTE)(pAllTypes + 1);

        for (ULONG i = 0; i < pAllTypes->NumberOfTypes; i++) {
            POBJECT_TYPE_INFORMATION pTypeInfo = (POBJECT_TYPE_INFORMATION)pCurrent;
            
            // Check if this is a DebugObject type
            if (pTypeInfo->TypeName.Buffer && pTypeInfo->TypeName.Length > 0) {
                std::wstring typeName(pTypeInfo->TypeName.Buffer, pTypeInfo->TypeName.Length / sizeof(WCHAR));
                
                if (typeName == L"DebugObject" && pTypeInfo->TotalNumberOfObjects > 0) {
                    LOG_INFO("DebugObject found: " + std::to_string(pTypeInfo->TotalNumberOfObjects) + " objects");
                    return true;
                }
            }

            // Move to next type (aligned)
            size_t nameLength = pTypeInfo->TypeName.MaximumLength;
            pCurrent += sizeof(OBJECT_TYPE_INFORMATION) + ((nameLength + sizeof(ULONG_PTR) - 1) & ~(sizeof(ULONG_PTR) - 1));
        }

        return false;
    }

    bool CheckCloseHandle() {
        LOG_FUNCTION_START("AntiWinDbg::CheckCloseHandle");
        
        __try {
            // Create an invalid handle (not closeable)
            HANDLE hInvalid = (HANDLE)(ULONG_PTR)0xDEADBEEFULL;
            CloseHandle(hInvalid);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            // Exception raised = debugger is present (debugger catches EXCEPTION_INVALID_HANDLE)
            LOG_INFO("CloseHandle exception detected - debugger present");
            return true;
        }

        return false;
    }

    bool CheckDebugRegisters() {
        LOG_FUNCTION_START("AntiWinDbg::CheckDebugRegisters");
        
        CONTEXT ctx = { 0 };
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        if (!GetThreadContext(GetCurrentThread(), &ctx)) {
            LOG_ERROR("Failed to get thread context");
            return false;
        }

        // Check all debug registers
        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
            LOG_INFO("Hardware breakpoints detected: DR0=" + std::to_string(ctx.Dr0) +
                     " DR1=" + std::to_string(ctx.Dr1) +
                     " DR2=" + std::to_string(ctx.Dr2) +
                     " DR3=" + std::to_string(ctx.Dr3));
            return true;
        }

        return false;
    }

    bool CheckParentProcessNative() {
        LOG_FUNCTION_START("AntiWinDbg::CheckParentProcessNative");
        
        auto NtQueryInformationProcess = GetNtdllFunc<pNtQueryInformationProcess>("NtQueryInformationProcess");
        if (!NtQueryInformationProcess) return false;

        PROCESS_BASIC_INFORMATION pbi = { 0 };
        NTSTATUS status = NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessBasicInformation,
            &pbi,
            sizeof(pbi),
            nullptr
        );

        if (status != STATUS_SUCCESS) {
            LOG_ERROR("Failed to query process basic information");
            return false;
        }

        DWORD parentPid = (DWORD)(ULONG_PTR)pbi.Reserved3;
        
        // Get parent process name
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(pe32);

        bool detected = false;
        if (Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == parentPid) {
                    std::wstring parentName = pe32.szExeFile;
                    std::transform(parentName.begin(), parentName.end(), parentName.begin(), ::towlower);

                    // List of known debugger process names
                    static const std::vector<std::wstring> debuggers = {
                        L"ollydbg.exe", L"x64dbg.exe", L"x32dbg.exe", L"windbg.exe",
                        L"idaq.exe", L"idaq64.exe", L"ida.exe", L"ida64.exe",
                        L"devenv.exe", L"dbgclr.exe", L"radare2.exe", L"r2.exe"
                    };

                    for (const auto& dbg : debuggers) {
                        if (parentName == dbg) {
                            LOG_INFO("Parent process is a debugger: " + std::string(parentName.begin(), parentName.end()));
                            detected = true;
                            break;
                        }
                    }
                    break;
                }
            } while (Process32NextW(hSnapshot, &pe32));
        }

        CloseHandle(hSnapshot);
        return detected;
    }

    bool CheckPEBBeingDebugged() {
        LOG_FUNCTION_START("AntiWinDbg::CheckPEBBeingDebugged");
        
#ifdef _WIN64
        PPEB pPeb = (PPEB)__readgsqword(0x60);
#else
        PPEB pPeb = (PPEB)__readfsdword(0x30);
#endif

        if (pPeb->BeingDebugged) {
            LOG_INFO("PEB.BeingDebugged flag is set");
            return true;
        }
        return false;
    }

    bool CheckSelfDebugging() {
        LOG_FUNCTION_START("AntiWinDbg::CheckSelfDebugging");
        
        // Try to attach as a debugger to ourselves
        // This will fail if another debugger is already attached
        BOOL result = DebugActiveProcess(GetCurrentProcessId());
        
        if (result) {
            // We successfully attached - detach and return no debugger
            DebugActiveProcessStop(GetCurrentProcessId());
            return false;
        }

        // Failed to attach - might be another debugger
        DWORD error = GetLastError();
        if (error == ERROR_ACCESS_DENIED || error == ERROR_NOT_SUPPORTED) {
            LOG_INFO("Self-debugging failed - another debugger may be attached");
            return true;
        }

        return false;
    }

    bool RunAllChecks() {
        LOG_FUNCTION_START("AntiWinDbg::RunAllChecks");
        
        bool detected = false;

        // PEB checks (fast)
        if (CheckPEBBeingDebugged()) detected = true;
        if (CheckNtGlobalFlag()) detected = true;
        
        // Heap check (fast)
        if (CheckHeapFlags()) detected = true;
        
        // Debug port/object checks (medium)
        if (CheckDebugPort()) detected = true;
        
        // Kernel debugger check
        if (CheckKernelDebugger()) detected = true;
        
        // Hardware breakpoints
        if (CheckDebugRegisters()) detected = true;
        
        // Parent process check
        if (CheckParentProcessNative()) detected = true;
        
        // NOTE: The following checks can be intrusive or cause issues:
        // - CheckDebugObject: May be slow or fail on some systems
        // - CheckCloseHandle: May cause issues in release builds
        // - CheckSelfDebugging: Will fail on some systems
        // Uncomment if needed:
        // if (CheckDebugObject()) detected = true;
        // if (CheckCloseHandle()) detected = true;
        // if (CheckSelfDebugging()) detected = true;

        return detected;
    }

    void ApplyCountermeasures() {
        LOG_FUNCTION_START("AntiWinDbg::ApplyCountermeasures");
        
        // Hide the main thread from debuggers
        HideThreadFromDebugger();
        
        LOG_INFO("Anti-debug countermeasures applied");
    }
}
