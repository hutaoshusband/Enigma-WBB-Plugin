#include "pch.h"
#include "AntiDump.h"
#include <windows.h>
#include <vector>
#include <string>
#include <algorithm>
#include <psapi.h>
#include <cwctype> 
#include <tlhelp32.h>
#include "logging.h"
#include <sstream>
#include <iomanip>

namespace AntiDump {

    // -------------------------------------------------------------------------
    // Known Dump Tool Detection Lists  
    // -------------------------------------------------------------------------
    
    // Exact process names (lowercase) - only the most specific dump tools
    const std::vector<std::wstring> dumpToolProcessNames = {
        L"scylla.exe",
        L"scylla_x64.exe", 
        L"scylla_x86.exe",
        L"megadumper.exe",
        L"dumpit.exe",
        L"procdump.exe",
        L"procdump64.exe",
        L"petools.exe",
        L"importrec.exe",
        L"lordpe.exe",
        L"pe-sieve.exe",
        L"pe-sieve32.exe",
        L"pe-sieve64.exe",
        L"hollows_hunter.exe",
        L"hollows_hunter32.exe",
        L"hollows_hunter64.exe",
        L"ksdumper.exe",
        L"ksdumperclient.exe"
    };

    // Window title substrings to look for (case-insensitive)
    const std::vector<std::wstring> dumpToolWindowTitles = {
        L"scylla",
        L"megadumper", 
        L"pe-sieve",
        L"hollows hunter",
        L"lordpe",
        L"import reconstructor",
        L"ksdumper"
    };

    // -------------------------------------------------------------------------
    // Process Enumeration Check - Most reliable method
    // -------------------------------------------------------------------------
    
    bool CheckDumpProcesses() {
        LOG_FUNCTION_START("AntiDump::CheckDumpProcesses");
        
        HANDLE hSnapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            LOG_ERROR("Failed to create process snapshot");
            return false;
        }

        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);

        if (!::Process32FirstW(hSnapshot, &pe32)) {
            ::CloseHandle(hSnapshot);
            return false;
        }

        do {
            std::wstring currentProcessName = pe32.szExeFile;
            std::transform(currentProcessName.begin(), currentProcessName.end(), 
                          currentProcessName.begin(), ::towlower);

            for (const auto& dumpToolName : dumpToolProcessNames) {
                if (currentProcessName == dumpToolName) {
                    std::string detectedName(currentProcessName.begin(), currentProcessName.end());
                    LOG_INFO("Dump tool process detected: " + detectedName);
                    ::CloseHandle(hSnapshot);
                    return true;
                }
            }
        } while (::Process32NextW(hSnapshot, &pe32));

        ::CloseHandle(hSnapshot);
        return false;
    }

    // -------------------------------------------------------------------------
    // Window Title Check - Check for visible dump tool windows
    // -------------------------------------------------------------------------
    
    bool CheckWindowTitles() {
        LOG_FUNCTION_START("AntiDump::CheckWindowTitles");
        
        bool detected = false;
        
        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
            // Only check visible windows
            if (!::IsWindowVisible(hwnd)) return TRUE;
            
            bool* pDet = (bool*)lParam;
            wchar_t title[512];
            
            if (GetWindowTextW(hwnd, title, 512) > 0) {
                std::wstring wTitle(title);
                std::transform(wTitle.begin(), wTitle.end(), wTitle.begin(), ::towlower);
                
                for (const auto& dumpTitle : dumpToolWindowTitles) {
                    if (wTitle.find(dumpTitle) != std::wstring::npos) {
                        *pDet = true;
                        return FALSE; // Stop enumeration
                    }
                }
            }
            return TRUE;
        }, (LPARAM)&detected);

        if (detected) {
            LOG_INFO("Dump tool window title detected");
        }
        return detected;
    }

    // -------------------------------------------------------------------------
    // Module Check - Check for injected dump tool DLLs
    // -------------------------------------------------------------------------
    
    bool CheckModules() {
        LOG_FUNCTION_START("AntiDump::CheckModules");
        
        HMODULE hMods[1024];
        DWORD cbNeeded;
        
        if (EnumProcessModules(GetCurrentProcess(), hMods, sizeof(hMods), &cbNeeded)) {
            for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
                wchar_t szModName[MAX_PATH];
                if (GetModuleBaseNameW(GetCurrentProcess(), hMods[i], szModName, 
                                       sizeof(szModName) / sizeof(wchar_t))) {
                    std::wstring name(szModName);
                    std::transform(name.begin(), name.end(), name.begin(), ::towlower);
                    
                    // Check for known injected dump tool DLLs
                    if (name.find(L"scylla") != std::wstring::npos ||
                        name.find(L"megadumper") != std::wstring::npos ||
                        name.find(L"pe-sieve") != std::wstring::npos) {
                        LOG_INFO("Dump tool module detected: " + std::string(name.begin(), name.end()));
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Main Check Function
    // -------------------------------------------------------------------------
    
    bool Check() {
        LOG_FUNCTION_START("AntiDump::Check");
        
        // Check for dump tool processes first (most reliable)
        if (CheckDumpProcesses()) {
            LOG_INFO("AntiDump: Dump tool process detected");
            return true;
        }
        
        // Check for dump tool windows
        if (CheckWindowTitles()) {
            LOG_INFO("AntiDump: Dump tool window detected");
            return true;
        }
        
        // Check for injected dump tool modules
        if (CheckModules()) {
            LOG_INFO("AntiDump: Dump tool module detected");
            return true;
        }
        
        // NOTE: Memory scanning removed to prevent false positives
        // The strings "Scylla", "MegaDumper", etc. can appear in our own 
        // plugin's memory or in random data, causing false detections.
        // Process/window/module checks are sufficient and reliable.
        
        return false;
    }
}
