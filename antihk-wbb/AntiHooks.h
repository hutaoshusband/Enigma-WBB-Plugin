#pragma once

namespace AntiHooks {
    /**
     * @brief Performs a series of checks to detect API hooks on critical functions.
     * @return True if any hooks are detected, false otherwise.
     */
    bool Check();
    
    /**
     * @brief Checks if a specific function is hooked by examining its prologue.
     * @param funcName The name of the function to check.
     * @return True if the function is determined to be hooked, false otherwise.
     */
    bool IsHooked(const char* funcName);
}
