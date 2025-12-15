#include "pch.h"
#include "AntiSandbox.h"
#include "logging.h"
#include <vector>
#include <string>
#include <algorithm>
#include <psapi.h>
#include <thread>
#include <chrono>

namespace AntiSandbox {

    // Helper to run VBScript MsgBox via mshta
    void ShowMsgBox(const std::wstring& message) {
        std::wstring cmd = L"mshta vbscript:Execute(\"MsgBox \"\"" + message + L"\"\", 16, \"\"Security Alert\"\":close\")";
        _wsystem(cmd.c_str());
    }

    void PerformDetectionAction(bool terminate, const wchar_t* reason) {
        LOG_INFO("AntiSandbox Detection: " + std::string(reason, reason + wcslen(reason)));
        
        ShowMsgBox(reason);

        if (terminate) {
            LOG_INFO("Terminating process due to sandbox detection.");
            TerminateProcess(GetCurrentProcess(), 1);
        }
    }

    bool CheckLoadedModules() {
        HMODULE hMods[1024];
        DWORD cbNeeded;
        if (EnumProcessModules(GetCurrentProcess(), hMods, sizeof(hMods), &cbNeeded)) {
            for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
                wchar_t szModName[MAX_PATH];
                if (GetModuleBaseNameW(GetCurrentProcess(), hMods[i], szModName, sizeof(szModName) / sizeof(wchar_t))) {
                    std::wstring name(szModName);
                    std::transform(name.begin(), name.end(), name.begin(), ::towlower);
                    
                    if (name.find(L"sbiedll.dll") != std::wstring::npos || // Sandboxie
                        name.find(L"dbghelp.dll") != std::wstring::npos || // Often injected by analysis tools
                        name.find(L"api_log.dll") != std::wstring::npos || // iDefense Lab
                        name.find(L"dir_watch.dll") != std::wstring::npos || // iDefense Lab
                        name.find(L"pstorec.dll") != std::wstring::npos || // SunBelt Sandbox
                        name.find(L"vmcheck.dll") != std::wstring::npos || // Virtual PC
                        name.find(L"wpespy.dll") != std::wstring::npos) { // WPE Pro
                        
                        LOG_INFO("Sandbox DLL detected: " + std::string(name.begin(), name.end()));
                        return true;
                    }
                }
            }
        }
        return false;
    }

    bool CheckUsernames() {
        wchar_t username[256];
        DWORD len = 256;
        if (GetUserNameW(username, &len)) {
            std::wstring user(username);
            std::transform(user.begin(), user.end(), user.begin(), ::towlower);

            const std::vector<std::wstring> badUsers = {
                L"sandbox", L"virus", L"malware", L"current user", L"john doe", L"test"
            };

            for (const auto& bad : badUsers) {
                if (user == bad) {
                    LOG_INFO("Suspicious username detected: " + std::string(user.begin(), user.end()));
                    return true;
                }
            }
        }
        return false;
    }

    bool CheckSystemResources() {
        // Check number of processors
        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);
        if (sysInfo.dwNumberOfProcessors < 2) {
             LOG_INFO("Low processor count detected (Sandbox/VM)");
             return true;
        }

        // Check RAM
        MEMORYSTATUSEX memInfo;
        memInfo.dwLength = sizeof(MEMORYSTATUSEX);
        GlobalMemoryStatusEx(&memInfo);
        DWORDLONG totalPhysBytes = memInfo.ullTotalPhys;
        // Check if less than 2GB (sandboxes often allocate minimal RAM)
        if (totalPhysBytes < 2ULL * 1024 * 1024 * 1024) {
             LOG_INFO("Low memory detected (Sandbox/VM)");
             return true;
        }

        return false;
    }

    bool CheckDevices() {
        // Simplified check for now.
        // In a real scenario, we might iterate hard drives or display adapters.
        return false;
    }

    void StartMonitorThread() {
        std::thread monitor([]() {
            while (true) {
                if (CheckLoadedModules()) {
                    PerformDetectionAction(true, L"Sandbox detected via loaded modules (Runtime).");
                }
                
                // Sleep for a while
                std::this_thread::sleep_for(std::chrono::seconds(5));
            }
        });
        monitor.detach();
    }
}
