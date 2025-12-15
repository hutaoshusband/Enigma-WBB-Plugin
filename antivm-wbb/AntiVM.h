#pragma once

namespace AntiVM {
    /**
     * @brief Performs all anti-VM checks.
     * @return True if a virtual machine is detected, false otherwise.
     */
    bool Check();
    
    /**
     * @brief Checks for the presence of files and directories that are commonly found in virtual machines.
     * @return True if any VM-related files are found, false otherwise.
     */
    bool CheckFiles();

    /**
     * @brief Checks for registry keys and values that indicate the presence of a virtual machine.
     * @return True if any VM-related registry entries are found, false otherwise.
     */
    bool CheckRegistry();

    /**
     * @brief Checks the MAC address of the network adapter to see if it matches the vendor prefixes of known VM providers.
     * @return True if the MAC address belongs to a known VM provider, false otherwise.
     */
    bool CheckMAC();

    /**
     * @brief Uses the CPUID instruction to check for hypervisor-specific information.
     * @return True if a hypervisor is detected, false otherwise.
     */
    bool CheckCPUID();
}
