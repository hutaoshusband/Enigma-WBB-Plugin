#include <windows.h>
#include "pch.h"
#include <tlhelp32.h>
#include <shellapi.h>
#include <shlobj.h>
#include <fstream>
#include <algorithm>
#include <filesystem>
#include <vector>
#include <intrin.h>
#include "ApiResolve.h"
#include "AntiDebug.h"
#include <atomic>
#include <string>

namespace AntiDebug {

    // -------------------------------------------------------------------------
    // Function Pointer Typedefs
    // -------------------------------------------------------------------------

    // Kernel32
    typedef BOOL (WINAPI *pIsDebuggerPresent)();
    typedef HANDLE (WINAPI *pCreateToolhelp32Snapshot)(DWORD, DWORD);
    typedef BOOL (WINAPI *pProcess32FirstW)(HANDLE, LPPROCESSENTRY32W);
    typedef BOOL (WINAPI *pProcess32NextW)(HANDLE, LPPROCESSENTRY32W);
    typedef BOOL (WINAPI *pCloseHandle)(HANDLE);
    typedef void (WINAPI *pGetTempPathW)(DWORD, LPWSTR);
    typedef BOOL (WINAPI *pTerminateProcess)(HANDLE, UINT);
    typedef HANDLE (WINAPI *pGetCurrentProcess)();
    typedef HANDLE (WINAPI *pGetCurrentThread)();
    typedef BOOL (WINAPI *pGetThreadContext)(HANDLE, LPCONTEXT);
    typedef void (WINAPI *pSleep)(DWORD);
    
    // User32
    typedef BOOL (WINAPI *pEnumWindows)(WNDENUMPROC, LPARAM);
    typedef int (WINAPI *pGetWindowTextW)(HWND, LPWSTR, int);
    typedef int (WINAPI *pGetWindowTextLengthW)(HWND);
    typedef BOOL (WINAPI *pIsWindowVisible)(HWND);

    // Kernel32 (Additional)
    typedef HMODULE (WINAPI *pLoadLibraryW)(LPCWSTR);

    // Shell32
    typedef HINSTANCE (WINAPI *pShellExecuteW)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);

    // Vectored Exception Handling
    typedef PVOID (WINAPI *pAddVectoredExceptionHandler)(ULONG, PVECTORED_EXCEPTION_HANDLER);
    typedef ULONG (WINAPI *pRemoveVectoredExceptionHandler)(PVOID);
    
    // -------------------------------------------------------------------------
    // Constants & Hashes
    // -------------------------------------------------------------------------

    constexpr uint64_t HASH_IsDebuggerPresent = ApiResolve::Hash("IsDebuggerPresent");
    constexpr uint64_t HASH_CreateToolhelp32Snapshot = ApiResolve::Hash("CreateToolhelp32Snapshot");
    constexpr uint64_t HASH_Process32FirstW = ApiResolve::Hash("Process32FirstW");
    constexpr uint64_t HASH_Process32NextW = ApiResolve::Hash("Process32NextW");
    constexpr uint64_t HASH_CloseHandle = ApiResolve::Hash("CloseHandle");
    constexpr uint64_t HASH_GetTempPathW = ApiResolve::Hash("GetTempPathW");
    constexpr uint64_t HASH_TerminateProcess = ApiResolve::Hash("TerminateProcess");
    constexpr uint64_t HASH_GetCurrentProcess = ApiResolve::Hash("GetCurrentProcess");
    constexpr uint64_t HASH_GetCurrentThread = ApiResolve::Hash("GetCurrentThread");
    constexpr uint64_t HASH_GetThreadContext = ApiResolve::Hash("GetThreadContext");
    constexpr uint64_t HASH_Sleep = ApiResolve::Hash("Sleep");
    constexpr uint64_t HASH_EnumWindows = ApiResolve::Hash("EnumWindows");
    constexpr uint64_t HASH_GetWindowTextW = ApiResolve::Hash("GetWindowTextW");
    constexpr uint64_t HASH_GetWindowTextLengthW = ApiResolve::Hash("GetWindowTextLengthW");
    constexpr uint64_t HASH_IsWindowVisible = ApiResolve::Hash("IsWindowVisible");
    constexpr uint64_t HASH_LoadLibraryW = ApiResolve::Hash("LoadLibraryW");
    constexpr uint64_t HASH_ShellExecuteW = ApiResolve::Hash("ShellExecuteW");
    constexpr uint64_t HASH_AddVectoredExceptionHandler = ApiResolve::Hash("AddVectoredExceptionHandler");
    constexpr uint64_t HASH_RemoveVectoredExceptionHandler = ApiResolve::Hash("RemoveVectoredExceptionHandler");

    // List of 200+ process names (lowercase for comparison)
    const std::vector<std::wstring> processNames = {
        L"ollydbg.exe", L"x64dbg.exe", L"x32dbg.exe", L"cheatengine.exe", L"cheatengine-x86_64.exe",
        L"cheatengine-i386.exe", L"ida.exe", L"ida64.exe", L"idag.exe", L"idag64.exe",
        L"idaq.exe", L"idaq64.exe", L"idaw.exe", L"idaw64.exe", L"wireshark.exe",
        L"procmon.exe", L"procmon64.exe", L"procexp.exe", L"procexp64.exe", L"fiddler.exe",
        L"httpdebugger.exe", L"dnspy.exe", L"dnspy-x86.exe", L"ilspy.exe", L"de4dot.exe",
        L"dotpeek.exe", L"processhacker.exe", L"scylla.exe", L"scylla_x64.exe", L"scylla_x86.exe",
        L"lordpe.exe", L"petools.exe", L"importrec.exe", L"reshacker.exe", L"windbg.exe",
        L"immunitydebugger.exe", L"softice.exe", L"syser.exe", L"hiew32.exe", L"charles.exe",
        L"burpsuite.exe", L"owasp.exe", L"wpepro.exe", L"packeteditor.exe", L"artmoney.exe",
        L"tsurch.exe", L"gameguardian.exe", L"sbman.exe", L"kmonitor.exe", L"apimonitor.exe",
        L"apimonitor-x86.exe", L"spyxx.exe", L"spyxx_amd64.exe", L"tcpview.exe", L"autoruns.exe",
        L"autorunsc.exe", L"filemon.exe", L"regmon.exe", L"cain.exe", L"abel.exe",
        L"x96dbg.exe", L"pe-sieve.exe", L"pe-sieve32.exe", L"pe-sieve64.exe", L"hollows_hunter.exe",
        L"hollows_hunter32.exe", L"hollows_hunter64.exe", L"dumpcap.exe", L"hookshark.exe", L"joeboxserver.exe",
        L"joeboxcontrol.exe", L"fiddler4.exe", L"charles_proxy.exe", L"megadumper.exe", L"reclass.exe",
        L"reclass.net.exe", L"reclass64.exe", L"cosmos.exe", L"squalr.exe", L"uuu.exe",
        L"cheat engine.exe", L"cheat engine i386.exe", L"cheat engine x86_64.exe", L"processhacker2.exe", L"process hacker.exe",
        L"kprocesshacker.exe", L"ks.exe", L"ksdumper.exe", L"ksdumperclient.exe", L"x64_dbg.exe",
        L"x32_dbg.exe", L"ollydbg2.exe", L"cdb.exe", L"kd.exe", L"ntsd.exe",
        L"power tool.exe", L"powertool.exe", L"pchunter.exe", L"pchunter32.exe", L"pchunter64.exe",
        L"gmer.exe", L"ark.exe", L"wsyscheck.exe", L"sniff_hit.exe", L"sysinspector.exe",
        L"proc_analyzer.exe", L"sysanalyzer.exe", L"vboxtray.exe", L"vboxservice.exe", L"vmtoolsd.exe",
        L"vmwaretray.exe", L"vmwareuser.exe", L"vmacthlp.exe", L"vmsrvc.exe", L"vmusrvc.exe",
        L"prl_cc.exe", L"prl_tools.exe", L"xenservice.exe", L"qemu-ga.exe", L"pestudio.exe",
        L"die.exe", L"die64.exe", L"exeinfope.exe", L"protection_id.exe", L"pid.exe",
        L"universal_fixer.exe", L"peid.exe", L"peditor.exe", L"stud_pe.exe", L"cff explorer.exe",
        L"cff_explorer.exe", L"explorer suite.exe", L"resource_hacker.exe", L"x-netstat.exe", L"netlimiter.exe",
        L"netbalancer.exe", L"smsniff.exe", L"smartsniff.exe", L"networkminer.exe", L"colasoft.exe",
        L"capsam.exe", L"commview.exe", L"omnipeek.exe", L"observer.exe", L"iris.exe",
        L"etherdetect.exe", L"dude.exe", L"prtg.exe", L"nagios.exe", L"zabbix_agentd.exe",
        L"sice.exe", L"siw.exe", L"siw64.exe", L"aida64.exe", L"speccy.exe",
        L"speccy64.exe", L"hwmonitor.exe", L"hwmonitor_x64.exe", L"cpu-z.exe", L"gpuz.exe",
        L"perfmon.exe", L"resmon.exe", L"mdbg.exe", L"cordbg.exe", L"dbgview.exe",
        L"dbgview64.exe", L"diskmon.exe", L"portmon.exe", L"handle.exe", L"listdlls.exe",
        L"streams.exe", L"sdelete.exe", L"accesschk.exe", L"accessenum.exe", L"shareenum.exe",
        L"shellbag_analyzer.exe", L"usblogview.exe", L"usbdeview.exe", L"lastactivityview.exe", L"openedfilesview.exe",
        L"sandboxie.exe", L"sandboxie-plus.exe", L"sbiectrl.exe", L"sbiesvc.exe", L"buster.exe",
        L"folderchangesview.exe", L"regfromapp.exe", L"procexp.exe", L"procmon.exe", L"wireshark.exe",
        L"vmmem.exe", L"vmwp.exe", L"vmcompute.exe", L"vmswitch.exe", L"qemu-system-x86_64.exe",
        L"qemu-system-i386.exe", L"bochs.exe", L"vboxheadless.exe", L"vboxmanage.exe", L"fakenet.exe",
        L"simul.exe", L"mitmproxy.exe", L"burp.exe", L"zap.exe", L"graywolf.exe",
        L"simpleassemblyexplorer.exe", L"megadumper.exe", L"confuserex.exe", L"deobfuscator.exe"
    };

    // List of 50+ window titles (exact or significant substrings)
    const std::vector<std::wstring> windowTitles = {
        L"OLLYDBG", L"x64dbg", L"x32dbg", L"Cheat Engine", L"IDA v",
        L"Wireshark", L"Process Monitor", L"Process Hacker", L"Fiddler", L"dnSpy",
        L"ILSpy", L"Scylla", L"LordPE", L"PE Tools", L"Import REConstructor",
        L"Resource Hacker", L"WinDbg", L"Immunity Debugger", L"Hiew", L"Charles Proxy",
        L"Burp Suite", L"ArtMoney", L"API Monitor", L"Spy++", L"MegaDumper",
        L"ReClass", L"CoSMOS", L"Squalr", L"Universal Unreal Engine Unlocker", L"PC Hunter",
        L"GMER", L"RegMon", L"FileMon", L"TCPView", L"AutoRuns",
        L"PEStudio", L"Detect It Easy", L"ExeInfo PE", L"CFF Explorer", L"SmartSniff",
        L"SMSniff", L"NetworkMiner", L"CommView", L"OmniPeek", L"Sandboxie",
        L"DebugView", L"PortMon", L"DiskMon", L"RegFromApp", L"FolderChangesView",
        L"WPE PRO", L"Packet Editor"
    };

    // -------------------------------------------------------------------------
    // Implementation of Checks
    // -------------------------------------------------------------------------

    bool IsDebuggerPresentCheck() {
        auto func = (pIsDebuggerPresent)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_IsDebuggerPresent);
        if (func) return func();
        return false;
    }

    bool CheckHardwareBreakpoints() {
        auto getCurrentThreadFunc = (pGetCurrentThread)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_GetCurrentThread);
        auto getThreadContextFunc = (pGetThreadContext)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_GetThreadContext);

        if (!getCurrentThreadFunc || !getThreadContextFunc) return false;

        CONTEXT ctx = {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        HANDLE hThread = getCurrentThreadFunc();

        if (getThreadContextFunc(hThread, &ctx)) {
            if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                return true;
            }
        }
        return false;
    }

    bool CheckProcesses() {
        auto createSnapshotFunc = (pCreateToolhelp32Snapshot)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_CreateToolhelp32Snapshot);
        auto processFirstFunc = (pProcess32FirstW)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_Process32FirstW);
        auto processNextFunc = (pProcess32NextW)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_Process32NextW);
        auto closeHandleFunc = (pCloseHandle)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_CloseHandle);

        if (!createSnapshotFunc || !processFirstFunc || !processNextFunc || !closeHandleFunc) return false;

        HANDLE hSnapshot = createSnapshotFunc(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);

        if (!processFirstFunc(hSnapshot, &pe32)) {
            closeHandleFunc(hSnapshot);
            return false;
        }

        do {
            std::wstring currentProcessName = pe32.szExeFile;
            std::transform(currentProcessName.begin(), currentProcessName.end(), currentProcessName.begin(), ::towlower);

            for (const auto& blockedName : processNames) {
                if (currentProcessName == blockedName) {
                    closeHandleFunc(hSnapshot);
                    return true;
                }
            }
        } while (processNextFunc(hSnapshot, &pe32));

        closeHandleFunc(hSnapshot);
        return false;
    }

    BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lParam) {
        auto isWindowVisibleFunc = (pIsWindowVisible)ApiResolve::GetProcAddressByHash(ApiResolve::USER32_DLL, HASH_IsWindowVisible);
        auto getWindowTextLengthFunc = (pGetWindowTextLengthW)ApiResolve::GetProcAddressByHash(ApiResolve::USER32_DLL, HASH_GetWindowTextLengthW);
        auto getWindowTextFunc = (pGetWindowTextW)ApiResolve::GetProcAddressByHash(ApiResolve::USER32_DLL, HASH_GetWindowTextW);

        if (!isWindowVisibleFunc || !getWindowTextLengthFunc || !getWindowTextFunc) return TRUE;

        if (!isWindowVisibleFunc(hwnd)) return TRUE;

        int length = getWindowTextLengthFunc(hwnd);
        if (length == 0) return TRUE;

        std::vector<wchar_t> buffer(length + 1);
        getWindowTextFunc(hwnd, buffer.data(), length + 1);
        std::wstring windowTitle(buffer.data());

        std::wstring lowerTitle = windowTitle;
        std::transform(lowerTitle.begin(), lowerTitle.end(), lowerTitle.begin(), ::towlower);

        for (const auto& blockedTitle : windowTitles) {
            std::wstring lowerBlocked = blockedTitle;
            std::transform(lowerBlocked.begin(), lowerBlocked.end(), lowerBlocked.begin(), ::towlower);

            if (lowerTitle.find(lowerBlocked) != std::wstring::npos) {
                bool* detected = reinterpret_cast<bool*>(lParam);
                *detected = true;
                return FALSE;
            }
        }
        return TRUE;
    }

    bool CheckWindows() {
        auto enumWindowsFunc = (pEnumWindows)ApiResolve::GetProcAddressByHash(ApiResolve::USER32_DLL, HASH_EnumWindows);
        if (!enumWindowsFunc) return false;

        bool detected = false;
        enumWindowsFunc(EnumWindowsProc, reinterpret_cast<LPARAM>(&detected));
        return detected;
    }

    // -------------------------------------------------------------------------
    // NEW CHECKS: Timing, Hypervisor, VEH
    // -------------------------------------------------------------------------

    bool CheckRDTSC() {
        uint64_t start, end;
        int cpuInfo[4];

        // Warm up
        __cpuid(cpuInfo, 0); 
        
        start = __rdtsc();
        // Operation to measure
        __cpuid(cpuInfo, 0);
        end = __rdtsc();
        
        // Threshold
        if ((end - start) > 5000) { 
            return true;
        }

        return false;
    }

    bool CheckCPUID() {
        int cpuInfo[4];
        
        // Check for Hypervisor Present Bit (ECX bit 31) when EAX=1
        __cpuid(cpuInfo, 1);
        if (cpuInfo[2] & (1 << 31)) {
            return true;
        }

        // Check for specific Hypervisor Vendor Strings
        __cpuid(cpuInfo, 0x40000000);
        
        char vendor[13];
        memcpy(vendor, &cpuInfo[1], 4);     // EBX
        memcpy(vendor + 4, &cpuInfo[2], 4); // ECX
        memcpy(vendor + 8, &cpuInfo[3], 4); // EDX
        vendor[12] = '\0';

        std::vector<std::string> blacklist = {
            "Microsoft Hv", "VMwareVMware", "VBoxVBoxVBox", "KVMKVMKVM", "XenVMMXenVMM", "prl hyperv  "
        };
        
        for (const auto& bl : blacklist) {
             if (std::string(vendor) == bl) return true;
        }

        return false;
    }

    static volatile bool g_vehCaught = false;
    static std::atomic<bool> g_detectionHandled{ false };

    LONG CALLBACK VectoredHandler(PEXCEPTION_POINTERS ExceptionInfo) {
        if (ExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT) {
            g_vehCaught = true;
            ExceptionInfo->ContextRecord->Rip += 1; 
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    bool CheckVEH() {
        auto addVectoredExceptionHandlerFunc = (pAddVectoredExceptionHandler)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_AddVectoredExceptionHandler);
        auto removeVectoredExceptionHandlerFunc = (pRemoveVectoredExceptionHandler)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_RemoveVectoredExceptionHandler);

        if (!addVectoredExceptionHandlerFunc || !removeVectoredExceptionHandlerFunc) return false;

        PVOID handler = addVectoredExceptionHandlerFunc(1, VectoredHandler);
        if (!handler) return false;

        g_vehCaught = false;
        
        DebugBreak();

        if (removeVectoredExceptionHandlerFunc) {
            removeVectoredExceptionHandlerFunc(handler);
        }

        // If g_vehCaught is true, our handler ran -> No debugger intercepted it (or at least passed it on)
        // If g_vehCaught is false, debugger intercepted and swallowed it -> Detected
        return !g_vehCaught; 
    }

    // -------------------------------------------------------------------------
    // Monitoring Thread
    // -------------------------------------------------------------------------

    typedef HANDLE (WINAPI *pCreateThread)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
    constexpr uint64_t HASH_CreateThread = ApiResolve::Hash("CreateThread");

    DWORD WINAPI MonitorThreadProc(LPVOID lpParam) {
        auto sleepFunc = (pSleep)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_Sleep);

        while (true) {
            // Random sleep between 1-5 seconds (approx)
            if (sleepFunc) sleepFunc(2000); 

            if (CheckHardwareBreakpoints() || CheckProcesses() || CheckWindows() || CheckRDTSC()) {
                PerformDetectionAction();
            }
        }
        return 0;
    }

    void StartMonitorThread() {
        auto createThreadFunc = (pCreateThread)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_CreateThread);
        if (createThreadFunc) {
            createThreadFunc(NULL, 0, MonitorThreadProc, NULL, 0, NULL);
        }
    }

    // -------------------------------------------------------------------------
    // Remediation
    // -------------------------------------------------------------------------

    void PerformDetectionAction() {
        bool expected = false;
        if (!g_detectionHandled.compare_exchange_strong(expected, true)) {
            return;
        }

        const wchar_t* message = L"A debugger or monitoring tool has been detected on your system. The application will now close.";

        auto loadLibraryFunc = (pLoadLibraryW)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_LoadLibraryW);
        auto shellExecuteFunc = (pShellExecuteW)ApiResolve::GetProcAddressByHash(ApiResolve::Hash("SHELL32.DLL"), HASH_ShellExecuteW);
        auto terminateProcessFunc = (pTerminateProcess)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_TerminateProcess);
        auto getCurrentProcessFunc = (pGetCurrentProcess)ApiResolve::GetProcAddressByHash(ApiResolve::KERNEL32_DLL, HASH_GetCurrentProcess);

        if (loadLibraryFunc) {
            loadLibraryFunc(L"SHELL32.DLL");
        }

        if (shellExecuteFunc) {
            std::wstring mshtaArgs = L"javascript:var sh=new ActiveXObject('WScript.Shell'); sh.Popup('";
            mshtaArgs += message;
            mshtaArgs += L"', 0, 'WBB-Enigma-Plugin', 0x10); close();";
            shellExecuteFunc(NULL, L"open", L"mshta.exe", mshtaArgs.c_str(), NULL, SW_SHOWNORMAL);
        } else {
            MessageBoxW(NULL, message, L"WBB-Enigma-Plugin", MB_ICONEXCLAMATION | MB_OK);
        }

        if (terminateProcessFunc && getCurrentProcessFunc) {
            terminateProcessFunc(getCurrentProcessFunc(), 0);
        } else {
            TerminateProcess(GetCurrentProcess(), 0);
        }
    }
}
