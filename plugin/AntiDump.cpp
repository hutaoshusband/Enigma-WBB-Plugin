#include "pch.h"
#include "AntiDump.h"
#include <windows.h>
#include <vector>
#include <string>
#include <algorithm>
#include <psapi.h>
#include <cwctype> 
#include "logging.h"

namespace AntiDump {

    // Scans committed memory in the current process for specific strings
    bool CheckMemoryStrings() {
        // Refined list
        const std::vector<std::string> targetStrings = {
            "Scylla", "MegaDumper", "X64DBG", "OLLYDBG"
        };

        // Get system info to know page size and address range
        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);

        LPVOID currentAddr = sysInfo.lpMinimumApplicationAddress;
        LPVOID maxAddr = sysInfo.lpMaximumApplicationAddress;

        while (currentAddr < maxAddr) {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery(currentAddr, &mbi, sizeof(mbi)) == 0) {
                break;
            }

            // Only check committed, readable/writable memory.
            // We avoid EXECUTE pages to reduce false positives in code sections? 
            // Or maybe dumpers inject code (EXECUTE).
            // Dumpers often inject DLLs (Image) or allocate heap (Private).
            // "Scylla" string might be in data section of injected DLL or heap.
            if ((mbi.State == MEM_COMMIT) && 
                ((mbi.Protect & PAGE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_READONLY) || (mbi.Protect & PAGE_EXECUTE_READ))) {
                
                // Read the memory
                std::vector<char> buffer;
                SIZE_T bytesRead;
                
                // Limit chunk size to avoid huge allocations
                // If region is huge, we might skip or chunk it. 
                // For safety/perf, let's just scan the first 1MB of large regions or chunk it.
                // But simplified: just read it if it's reasonable size (< 10MB?).
                if (mbi.RegionSize < 10 * 1024 * 1024) { 
                    buffer.resize(mbi.RegionSize);
                    if (ReadProcessMemory(GetCurrentProcess(), mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead)) {
                        std::string data(buffer.begin(), buffer.begin() + bytesRead);
                        for (const auto& s : targetStrings) {
                            if (data.find(s) != std::string::npos) {
                                return true;
                            }
                        }
                    }
                }
            }

            currentAddr = (LPBYTE)mbi.BaseAddress + mbi.RegionSize;
        }

        return false;
    }

    bool CheckWindowTitles() {
        // Specific checks for Dumper windows
        const std::vector<std::wstring> titles = {
            L"Scylla", L"MegaDumper", L"Dump"
        };
        
        bool detected = false;
        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
            bool* pDet = (bool*)lParam;
            wchar_t title[256];
            if (GetWindowTextW(hwnd, title, 256) > 0) {
                std::wstring wTitle(title);
                std::transform(wTitle.begin(), wTitle.end(), wTitle.begin(), ::towlower);
                if (wTitle.find(L"scylla") != std::wstring::npos || 
                    wTitle.find(L"megadumper") != std::wstring::npos) {
                    *pDet = true;
                    // Logging from lambda might be tricky if not set up, but let's try
                    return FALSE; 
                }
            }
            return TRUE;
        }, (LPARAM)&detected);

        if (detected) {
            LOG_INFO("Dump tool window title detected");
        }
        return detected;
    }

    bool CheckModules() {
        HMODULE hMods[1024];
        DWORD cbNeeded;
        if (EnumProcessModules(GetCurrentProcess(), hMods, sizeof(hMods), &cbNeeded)) {
            for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
                wchar_t szModName[MAX_PATH];
                if (GetModuleBaseNameW(GetCurrentProcess(), hMods[i], szModName, sizeof(szModName) / sizeof(wchar_t))) {
                    std::wstring name(szModName);
                    std::transform(name.begin(), name.end(), name.begin(), ::towlower);
                    if (name.find(L"scylla") != std::wstring::npos || 
                        name.find(L"dump") != std::wstring::npos) { 
                        LOG_INFO("Dump tool module detected: " + std::string(name.begin(), name.end()));
                        return true;
                    }
                }
            }
        }
        return false;
    }

    bool Check() {
        LOG_FUNCTION_START("AntiDump::Check");
        if (CheckWindowTitles()) return true;
        if (CheckModules()) return true;
        // Memory string check is heavy, maybe run it? 
        // User requested "memory strings".
        if (CheckMemoryStrings()) {
            LOG_INFO("Dump tool strings detected in memory");
            return true; 
        }
        return false;
    }
}
