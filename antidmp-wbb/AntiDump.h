#pragma once

namespace AntiDump {
    // Performs all Anti-Dump checks. Returns true if a dumping tool is detected.
    bool Check();
    
    // Individual check functions
    bool CheckMemoryScans(); // Renamed from CheckMemoryStrings
    bool CheckWindowTitles();
    bool CheckModules();
}
