# Enigma Protector Anti-Analysis Plugins

This project provides a suite of open-source plugins for The Enigma Protector, designed to offer robust protection against reverse engineering, debugging, and analysis. These plugins are written in C++ and are intended to be used with the x64 version of The Enigma Protector.

## Features

This suite includes the following plugins:

*   **Anti-Debug:** Detects and mitigates debugging attempts.
*   **Anti-Dump:** Prevents memory dumping and extraction of the protected application.
*   **Anti-Hook:** Detects and prevents API hooking by analysis tools.
*   **Anti-VM:** Detects execution within a virtual machine.
*   **Anti-Sandbox:** Detects execution within a sandbox environment.

### Anti-Debug (`antidbg-wbb`)

The Anti-Debug plugin provides a comprehensive set of techniques to detect and respond to debugging attempts.

**Features:**

*   **Debugger Presence:** Checks for the presence of a debugger using various methods, including:
    *   `IsDebuggerPresent()` WinAPI function.
    *   Hardware breakpoints.
    *   Running processes known to be debuggers.
    *   Parent process analysis.
    *   Window titles of known debuggers.
    *   `NtQueryInformationProcess` for debugger handles.
    *   `OutputDebugString` trick.
    *   Remote debugger checks.
*   **Timing Attacks:** Utilizes `RDTSC` to detect timing anomalies introduced by debuggers.
*   **CPU Features:** Checks `CPUID` for hypervisor presence flags.
*   **Exception Handling:** Uses Vectored Exception Handling (VEH) to detect debugger interference.
*   **Monitoring:** A background thread continuously monitors for debugging activity.

### Anti-Dump (`antidmp-wbb`)

The Anti-Dump plugin is designed to prevent memory dumping of the protected application.

**Features:**

*   **Memory Scanning:** Scans for memory patterns and strings associated with common dumping tools.
*   **Window Title Detection:** Checks for window titles of known memory dumpers.
*   **Module Scanning:** Scans for loaded modules of known dumping tools.

### Anti-Hook (`antihk-wbb`)

The Anti-Hook plugin protects against API hooking, a common technique used by reverse engineers to intercept and analyze application behavior.

**Features:**

*   **Hook Detection:** Verifies the integrity of critical API functions to detect hooks.
*   **Specific Function Checks:** Allows for checking specific functions for hooks.

### Anti-VM (`antivm-wbb`)

The Anti-VM plugin detects if the application is running within a virtual machine (VM).

**Features:**

*   **File System Artifacts:** Checks for files and directories commonly found in VMs.
*   **Registry Keys:** Scans for registry keys that indicate a VM environment.
*   **MAC Address:** Checks the MAC address for vendor prefixes of known VM providers.
*   **CPUID:** Uses `CPUID` to check for hypervisor-specific information.

### Anti-Sandbox (`antisbx-wbb`)

The Anti-Sandbox plugin detects if the application is running in an automated analysis sandbox.

**Features:**

*   **Module Detection:** Checks for loaded modules associated with sandboxes.
*   **User and System Artifacts:** Checks for common sandbox usernames and system configurations.
*   **Resource Checks:** Measures system resources (RAM, CPU) to detect sandbox environments.
*   **Device Checks:** Looks for known sandbox device drivers.
*   **Monitoring:** A background thread continuously monitors for sandbox activity.

## Getting Started

### Prerequisites

*   [The Enigma Protector](https://www.enigmaprotector.com/) (x64 version)
*   Microsoft Visual Studio 2022 or later
*   Windows SDK

### Building the Plugins

1.  Open the `plugin.slnx` solution file in Visual Studio.
2.  Select the desired build configuration (e.g., `Release`).
3.  Build the solution.

The compiled DLLs will be located in the `bin` folder (you may need to create this folder).

### Usage

1.  Open The Enigma Protector.
2.  Go to the "Plugins" tab.
3.  Click "Add" and select the desired plugin DLL.
4.  Configure the plugin settings as needed.
5.  Protect your application.

## Contributing

Contributions are welcome! If you have any ideas, suggestions, or bug reports, please open an issue or submit a pull request.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
