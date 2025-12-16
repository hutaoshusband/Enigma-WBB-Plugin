#pragma once
#include <windows.h>

// ============================================================================
// Anti-WinDbg - Windows Syscall-based Anti-Debug Techniques
// ============================================================================
// This module implements various anti-debugging techniques that use direct
// Windows NT syscalls and undocumented structures to detect debuggers,
// particularly WinDbg and kernel debuggers.
// ============================================================================

namespace AntiWinDbg {

    // -------------------------------------------------------------------------
    // NtGlobalFlag Check
    // -------------------------------------------------------------------------
    // When a process is being debugged, the NtGlobalFlag in the PEB is set
    // with specific flags (FLG_HEAP_ENABLE_TAIL_CHECK, FLG_HEAP_ENABLE_FREE_CHECK,
    // FLG_HEAP_VALIDATE_PARAMETERS). This is a telltale sign of debugging.
    // -------------------------------------------------------------------------
    bool CheckNtGlobalFlag();

    // -------------------------------------------------------------------------
    // Heap Flags Check
    // -------------------------------------------------------------------------
    // When a process is debugged, the heap has special flags set:
    // Flags field has HEAP_GROWABLE | HEAP_TAIL_CHECKING_ENABLED | 
    // HEAP_FREE_CHECKING_ENABLED | HEAP_VALIDATE_PARAMETERS_ENABLED
    // ForceFlags field is also modified.
    // -------------------------------------------------------------------------
    bool CheckHeapFlags();

    // -------------------------------------------------------------------------
    // NtQuerySystemInformation - Kernel Debugger Check
    // -------------------------------------------------------------------------
    // Uses NtQuerySystemInformation with SystemKernelDebuggerInformation
    // class to detect if a kernel debugger is attached to the system.
    // -------------------------------------------------------------------------
    bool CheckKernelDebugger();

    // -------------------------------------------------------------------------
    // NtQueryInformationProcess - Debug Port Check
    // -------------------------------------------------------------------------
    // Uses NtQueryInformationProcess to check ProcessDebugPort, 
    // ProcessDebugObjectHandle, and ProcessDebugFlags.
    // -------------------------------------------------------------------------
    bool CheckDebugPort();

    // -------------------------------------------------------------------------
    // NtSetInformationThread - Hide From Debugger
    // -------------------------------------------------------------------------
    // Uses NtSetInformationThread with ThreadHideFromDebugger to hide the
    // current thread from debuggers. If a debugger is attached, this will
    // cause it to lose visibility of the thread.
    // -------------------------------------------------------------------------  
    bool HideThreadFromDebugger();

    // -------------------------------------------------------------------------
    // NtQueryObject - Debug Object Check
    // -------------------------------------------------------------------------
    // Queries the total number of debug objects in the system. If there are
    // any, it may indicate debugging activity.
    // -------------------------------------------------------------------------
    bool CheckDebugObject();

    // -------------------------------------------------------------------------
    // Close Handle Exception Check
    // -------------------------------------------------------------------------
    // When a debugger is attached, calling CloseHandle with an invalid handle
    // raises an EXCEPTION_INVALID_HANDLE exception that the debugger catches.
    // Without a debugger, no exception is raised.
    // -------------------------------------------------------------------------
    bool CheckCloseHandle();

    // -------------------------------------------------------------------------
    // Debug Registers via GetThreadContext
    // -------------------------------------------------------------------------
    // Checks for hardware breakpoints by examining debug registers (DR0-DR3)
    // in the thread context.
    // -------------------------------------------------------------------------
    bool CheckDebugRegisters();

    // -------------------------------------------------------------------------
    // Parent Process Check via NtQueryInformationProcess
    // -------------------------------------------------------------------------
    // Uses PROCESS_BASIC_INFORMATION to get the parent process ID and checks
    // if it's a known debugger.
    // -------------------------------------------------------------------------
    bool CheckParentProcessNative();

    // -------------------------------------------------------------------------
    // BeingDebugged Flag in PEB
    // -------------------------------------------------------------------------
    // Directly reads the BeingDebugged flag from the Process Environment Block
    // using NT structures.
    // -------------------------------------------------------------------------
    bool CheckPEBBeingDebugged();

    // -------------------------------------------------------------------------
    // Self-Debugging Check
    // -------------------------------------------------------------------------
    // Attempts to debug itself. If another debugger is already attached,
    // this will fail.
    // -------------------------------------------------------------------------
    bool CheckSelfDebugging();

    // -------------------------------------------------------------------------
    // Run All Checks
    // -------------------------------------------------------------------------
    // Runs all anti-WinDbg checks and returns true if any debugger is detected.
    // -------------------------------------------------------------------------
    bool RunAllChecks();

    // -------------------------------------------------------------------------
    // Apply All Countermeasures
    // -------------------------------------------------------------------------
    // Applies anti-debugging countermeasures like hiding threads from debugger.
    // -------------------------------------------------------------------------
    void ApplyCountermeasures();
}
