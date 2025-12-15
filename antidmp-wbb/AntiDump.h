#pragma once

namespace AntiDump {
    // Performs all Anti-Dump checks. Returns true if a dumping tool is detected.
    bool Check();
    
    // Individual check functions
    bool CheckMemoryStrings();
    bool CheckWindowTitles();
    bool CheckModules();
}
