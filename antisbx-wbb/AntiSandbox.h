#pragma once
#include <windows.h>
#include <string>

namespace AntiSandbox {
    /**
     * @brief Checks for the presence of loaded modules that are commonly associated with sandbox environments.
     * @return True if a blacklisted module is found, false otherwise.
     */
    bool CheckLoadedModules();

    /**
     * @brief Checks if the current username matches any of the common usernames used in sandbox environments.
     * @return True if a common sandbox username is detected, false otherwise.
     */
    bool CheckUsernames();

    /**
     * @brief Checks for unusually low system resources (e.g., RAM, CPU cores), which can indicate a sandbox environment.
     * @return True if the system resources are below a certain threshold, false otherwise.
     */
    bool CheckSystemResources();

    /**
     * @brief Checks for the presence of device drivers and hardware IDs that are known to be used in sandboxes.
     * @return True if a blacklisted device is found, false otherwise.
     */
    bool CheckDevices();

    /**
     * @brief Displays a message box to the user and optionally terminates the application.
     * @param terminate If true, the application will be terminated.
     * @param reason The message to display to the user.
     */
    void PerformDetectionAction(bool terminate, const wchar_t* reason);

    /**
     * @brief Starts a background thread that periodically runs all anti-sandbox checks.
     */
    void StartMonitorThread();
}
