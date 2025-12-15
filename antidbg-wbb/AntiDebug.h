#pragma once
#include <vector>
#include <string>

namespace AntiDebug {
    // Checks if a debugger is attached using the Windows API
    bool IsDebuggerPresentCheck();

    // Checks for hardware breakpoints in the current thread
    bool CheckHardwareBreakpoints();

    // Checks for specific debugger processes
    bool CheckProcesses();

    // Checks the parent process for known debuggers
    bool CheckParentProcess();

    // Checks for specific debugger window titles
    bool CheckWindows();

    // Checks for timing anomalies using RDTSC
    bool CheckRDTSC();

    // Checks for Hypervisor presence using CPUID
    bool CheckCPUID();

    // Checks for Debugger interference using Vectored Exception Handling
    bool CheckVEH();

    // Checks if a remote debugger is present
    bool CheckRemoteDebuggerPresentAPI();

    // Checks process information using NtQueryInformationProcess
    bool CheckNtQueryInformationProcess();

    // Checks for debugger using OutputDebugString error handling
    bool CheckOutputDebugString();

    // Starts the runtime monitoring thread
    void StartMonitorThread();

    // Executes the detection action (VBS script + exit)
    void PerformDetectionAction(bool isEarly = false, const wchar_t* reason = L"A debugger or monitoring tool has been detected on your system. The application will now close.");
}
