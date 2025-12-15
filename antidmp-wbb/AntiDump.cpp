#include "pch.h"
#include "AntiDump.h"
#include <windows.h>
#include <vector>
#include <string>
#include <algorithm>
#include <psapi.h>
#include <cwctype> 
#include "logging.h"
#include <sstream>
#include <iomanip>

namespace AntiDump {

    struct Signature {
        std::vector<int> bytes; // -1 for wildcard
        std::string name;
    };

    // Helper to parse space-separated hex signature with ? or ?? as wildcards
    Signature ParseSignature(const std::string& name, const std::string& pattern) {
        Signature sig;
        sig.name = name;
        std::stringstream ss(pattern);
        std::string token;
        while (ss >> token) {
            if (token == "?" || token == "??") {
                sig.bytes.push_back(-1);
            } else {
                sig.bytes.push_back(std::stoi(token, nullptr, 16));
            }
        }
        return sig;
    }

    bool PatternMatch(const BYTE* data, size_t dataSize, const Signature& sig) {
        if (dataSize < sig.bytes.size()) return false;

        for (size_t i = 0; i <= dataSize - sig.bytes.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < sig.bytes.size(); ++j) {
                if (sig.bytes[j] != -1 && sig.bytes[j] != data[i + j]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    // Scans committed memory in the current process for specific strings and signatures
    bool CheckMemoryScans() {
        // Refined list of strings
        const std::vector<std::string> targetStrings = {
            "Scylla", "MegaDumper", "X64DBG", "OLLYDBG"
        };

        // Signatures
        std::vector<Signature> signatures;
        // User provided signature for MegaDumper
        signatures.push_back(ParseSignature("MegaDumper", "15 28 1D 00 00 0A 0A ? ? FE 15 17 00 00 01 73 1E 00 00 0A 0C 00"));
        
        // Add more signatures if needed
        // signatures.push_back(ParseSignature("AnotherDump", "AA BB ? CC"));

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
            if ((mbi.State == MEM_COMMIT) && 
                ((mbi.Protect & PAGE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_READONLY) || (mbi.Protect & PAGE_EXECUTE_READ))) {
                
                // Limit chunk size to avoid huge allocations
                if (mbi.RegionSize < 10 * 1024 * 1024) { 
                    std::vector<BYTE> buffer;
                    buffer.resize(mbi.RegionSize);
                    SIZE_T bytesRead;
                    if (ReadProcessMemory(GetCurrentProcess(), mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead)) {
                        // Scan for strings
                        std::string data((char*)buffer.data(), bytesRead);
                        for (const auto& s : targetStrings) {
                            if (data.find(s) != std::string::npos) {
                                LOG_INFO("Dump tool string detected in memory: " + s);
                                return true;
                            }
                        }

                        // Scan for signatures
                        for (const auto& sig : signatures) {
                            if (PatternMatch(buffer.data(), bytesRead, sig)) {
                                LOG_INFO("Dump tool signature detected in memory: " + sig.name);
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
            L"Scylla", L"MegaDumper"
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
                        name.find(L"IOJHNSDGBFIHOJBFDGHIBJGFDIHBJFGDHIB") != std::wstring::npos) { 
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
        // Combined string and signature scan
        if (CheckMemoryScans()) {
            return true; 
        }
        return false;
    }
}
