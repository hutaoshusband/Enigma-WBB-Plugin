#pragma once
#include <windows.h>
#include <string>

namespace AntiSandbox {
    // Individual checks
    bool CheckLoadedModules();
    bool CheckUsernames();
    bool CheckSystemResources();
    bool CheckDevices();

    // Helper to perform action (terminate, message, etc.)
    void PerformDetectionAction(bool terminate, const wchar_t* reason);

    // Background monitor
    void StartMonitorThread();
}
