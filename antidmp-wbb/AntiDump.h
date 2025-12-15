#pragma once

namespace AntiDump {
    /**
     * @brief Performs all anti-dumping checks.
     * @return True if a memory dumping tool or activity is detected, false otherwise.
     */
    bool Check();
    
    /**
     * @brief Scans the process memory for signatures and strings of known dumping tools.
     * @return True if a blacklisted signature is found, false otherwise.
     */
    bool CheckMemoryScans();

    /**
     * @brief Enumerates top-level windows to find any with titles matching known dumping tools.
     * @return True if a window with a blacklisted title is found, false otherwise.
     */
    bool CheckWindowTitles();

    /**
     * @brief Scans the loaded modules in the current process for modules of known dumping tools.
     * @return True if a blacklisted module is found, false otherwise.
     */
    bool CheckModules();
}
