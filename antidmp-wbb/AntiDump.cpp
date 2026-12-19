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
#include "process_contact.h"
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
            if (pe32.th32ProcessID == ::GetCurrentProcessId()) continue;

            std::wstring currentProcessName = pe32.szExeFile;
            std::transform(currentProcessName.begin(), currentProcessName.end(), 
                          currentProcessName.begin(), ::towlower);

            for (const auto& dumpToolName : dumpToolProcessNames) {
                if (currentProcessName == dumpToolName &&
                    ProcessContact::HasOpenHandleToProcess(pe32.th32ProcessID, ::GetCurrentProcessId())) {
                    std::string detectedName(currentProcessName.begin(), currentProcessName.end());
                    LOG_INFO("Dump tool with a handle to this process detected: " + detectedName);
                    ::CloseHandle(hSnapshot);
                    return true;
                }
            }
        } while (::Process32NextW(hSnapshot, &pe32));

        ::CloseHandle(hSnapshot);
        return false;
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
        
        // Check for injected dump tool modules
        if (CheckModules()) {
            LOG_INFO("AntiDump: Dump tool module detected");
            return true;
        }
        
        // NOTE: Memory scanning removed to prevent false positives
        // The strings "Scylla", "MegaDumper", etc. can appear in our own 
        // plugin's memory or in random data, causing false detections.
        // Contact-gated process checks and in-process module checks are sufficient.
        
        return false;
    }
}
