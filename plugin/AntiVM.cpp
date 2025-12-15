#include "pch.h"
#include "AntiVM.h"
#include <windows.h>
#include <vector>
#include <string>
#include <filesystem>
#include <intrin.h>
#include <iphlpapi.h>
#include "logging.h"


#pragma comment(lib, "iphlpapi.lib")

namespace AntiVM {

    bool CheckFiles() {
        LOG_FUNCTION_START("AntiVM::CheckFiles");
        const std::vector<std::wstring> vmFiles = {
            L"C:\\windows\\system32\\drivers\\vmmouse.sys",
            L"C:\\windows\\system32\\drivers\\vm3dmp.sys",
            L"C:\\windows\\system32\\drivers\\vboxmouse.sys",
            L"C:\\windows\\system32\\drivers\\vboxguest.sys",
            L"C:\\windows\\system32\\drivers\\vboxsf.sys",
            L"C:\\windows\\system32\\drivers\\vboxvideo.sys",
            L"C:\\windows\\system32\\vboxcontrol.exe",
            L"C:\\windows\\system32\\vboxservice.exe"
        };

        for (const auto& file : vmFiles) {
            if (std::filesystem::exists(file)) {
                std::string fileStr(file.begin(), file.end());
                LOG_INFO("VM File detected: " + fileStr);
                return true;
            }
        }
        return false;
    }

    bool CheckRegistry() {
        LOG_FUNCTION_START("AntiVM::CheckRegistry");
        const std::vector<std::wstring> regKeys = {
            L"SOFTWARE\\VMware, Inc.\\VMware Tools",
            L"SOFTWARE\\Oracle\\VirtualBox Guest Additions",
            L"HARDWARE\\ACPI\\DSDT\\VBOX__",
            L"HARDWARE\\ACPI\\FADT\\VBOX__",
            L"SYSTEM\\ControlSet001\\Services\\VBoxGuest"
        };

        for (const auto& key : regKeys) {
            HKEY hKey;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                RegCloseKey(hKey);
                std::string keyStr(key.begin(), key.end());
                LOG_INFO("VM Registry Key detected: " + keyStr);
                return true;
            }
        }
        return false;
    }

    bool CheckMAC() {
        LOG_FUNCTION_START("AntiVM::CheckMAC");
        ULONG outBufLen = 15000;
        PIP_ADAPTER_INFO pAdapterInfo = (PIP_ADAPTER_INFO)HeapAlloc(GetProcessHeap(), 0, outBufLen);
        if (pAdapterInfo == NULL) return false;

        if (GetAdaptersInfo(pAdapterInfo, &outBufLen) == ERROR_BUFFER_OVERFLOW) {
            HeapFree(GetProcessHeap(), 0, pAdapterInfo);
            pAdapterInfo = (PIP_ADAPTER_INFO)HeapAlloc(GetProcessHeap(), 0, outBufLen);
        }

        if (pAdapterInfo == NULL) return false;

        bool detected = false;
        if (GetAdaptersInfo(pAdapterInfo, &outBufLen) == NO_ERROR) {
            PIP_ADAPTER_INFO pAdapter = pAdapterInfo;
            while (pAdapter) {
                // VMware: 00:05:69, 00:0C:29, 00:1C:14, 00:50:56
                // VirtualBox: 08:00:27
                if (pAdapter->AddressLength >= 3) {
                    char macStr[18];
                    sprintf_s(macStr, "%02X:%02X:%02X", pAdapter->Address[0], pAdapter->Address[1], pAdapter->Address[2]);
                    // LOG_DEBUG("Checking MAC: " + std::string(macStr));

                    if (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x05 && pAdapter->Address[2] == 0x69) detected = true;
                    if (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x0C && pAdapter->Address[2] == 0x29) detected = true;
                    if (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x1C && pAdapter->Address[2] == 0x14) detected = true;
                    if (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x50 && pAdapter->Address[2] == 0x56) detected = true;
                    if (pAdapter->Address[0] == 0x08 && pAdapter->Address[1] == 0x00 && pAdapter->Address[2] == 0x27) detected = true;
                
                    if (detected) {
                        LOG_INFO("VM MAC Address detected: " + std::string(macStr));
                    }
                }
                if (detected) break;
                pAdapter = pAdapter->Next;
            }
        }

        HeapFree(GetProcessHeap(), 0, pAdapterInfo);
        return detected;
    }
    
    // Checks for CPUID Hypervisor bit and Vendor strings
    // (Partially redundant with AntiDebug but harmless to double check)
    bool CheckCPUID() {
        LOG_FUNCTION_START("AntiVM::CheckCPUID");
        int cpuInfo[4];
        __cpuid(cpuInfo, 1);
        // Hypervisor present bit
        if (!(cpuInfo[2] & (1 << 31))) return false;

        __cpuid(cpuInfo, 0x40000000);
        char vendor[13];
        memcpy(vendor, &cpuInfo[1], 4);
        memcpy(vendor + 4, &cpuInfo[2], 4);
        memcpy(vendor + 8, &cpuInfo[3], 4);
        vendor[12] = '\0';

        if (strstr(vendor, "VMware") || strstr(vendor, "VBox") || strstr(vendor, "Microsoft Hv") || strstr(vendor, "KVM")) {
            LOG_INFO("VM CPUID Vendor detected: " + std::string(vendor));
            return true;
        }
        return false;
    }

    bool Check() {
        if (CheckFiles()) return true;
        if (CheckRegistry()) return true;
        if (CheckMAC()) return true;
        if (CheckCPUID()) return true;
        return false;
    }
}
