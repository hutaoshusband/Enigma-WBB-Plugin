#pragma once
#include <vector>
#include <string>

namespace AntiDebug {
    // Checks for specific debugger processes
    bool CheckProcesses();

    // Checks for specific debugger window titles
    bool CheckWindows();

    // Executes the detection action (VBS script + exit)
    void PerformDetectionAction();
}
