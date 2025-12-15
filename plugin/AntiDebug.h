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

    // Checks for specific debugger window titles
    bool CheckWindows();

    // Executes the detection action (VBS script + exit)
    void PerformDetectionAction();
}
