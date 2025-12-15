#pragma once

namespace AntiHooks {
    // Checks for hooks on critical API functions.
    bool Check();
    
    // Check if a specific function is hooked
    bool IsHooked(const char* funcName);
}
