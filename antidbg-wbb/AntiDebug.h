#pragma once
#include <vector>
#include <string>

namespace AntiDebug {
    /**
     * @brief Checks if a debugger is attached to the current process using the WinAPI IsDebuggerPresent function.
     * @return True if a debugger is present, false otherwise.
     */
    bool IsDebuggerPresentCheck();

    /**
     * @brief Checks for the presence of hardware breakpoints in the current thread's context.
     * @return True if hardware breakpoints are detected, false otherwise.
     */
    bool CheckHardwareBreakpoints();

    /**
     * @brief Scans for known debugger and analysis tool processes that hold a handle to this process.
     * @return True if a blacklisted process is contacting this process, false otherwise.
     */
    bool CheckProcesses();

    /**
     * @brief Checks the parent process of the current application to see if it's a known debugger.
     * @return True if the parent process is a known debugger, false otherwise.
     */
    bool CheckParentProcess();

    /**
     * @brief Uses the CPUID instruction to check for the presence of a hypervisor, which can indicate a virtualized environment often used for analysis.
     * @return True if a hypervisor is detected, false otherwise.
     */
    bool CheckCPUID();

    /**
     * @brief Sets up a Vectored Exception Handler to detect debugger interference with exceptions.
     * @return True if debugger interference is detected, false otherwise.
     */
    bool CheckVEH();

    /**
     * @brief Checks if a remote debugger is attached to the current process using the CheckRemoteDebuggerPresent API.
     * @return True if a remote debugger is present, false otherwise.
     */
    bool CheckRemoteDebuggerPresentAPI();

    /**
     * @brief Uses NtQueryInformationProcess to retrieve process information that can indicate the presence of a debugger.
     * @return True if a debugger is detected, false otherwise.
     */
    bool CheckNtQueryInformationProcess();

    /**
     * @brief Uses the OutputDebugString function and checks for errors to infer the presence of a debugger.
     * @return True if a debugger is detected, false otherwise.
     */
    bool CheckOutputDebugString();

    /**
     * @brief Starts a background thread that periodically runs all anti-debugging checks.
     */
    void StartMonitorThread();

    /**
     * @brief Displays a message box to the user and terminates the application.
     * @param isEarly Indicates if the detection happened during the early stages of process startup.
     * @param reason The message to display to the user.
     */
    void PerformDetectionAction(bool isEarly = false, const wchar_t* reason = L"A debugger or monitoring tool has been detected on your system. The application will now close.");
}
