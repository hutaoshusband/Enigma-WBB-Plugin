#pragma once

namespace AntiVM {
    // Performs all Anti-VM checks. Returns true if a VM is detected.
    bool Check();
    
    // Individual check functions
    bool CheckFiles();
    bool CheckRegistry();
    bool CheckMAC();
    bool CheckCPUID();
}
