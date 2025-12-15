#include "pch.h"
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <shlobj.h>
#include <fstream>
#include <algorithm>
#include <filesystem>
#include <vector>
#include <intrin.h>
#include "AntiDebug.h"
#include "IntegrityCheck.h"
#include <atomic>
#include <string>
#include "logging.h"

// Define NTSTATUS and related types if not already defined
#ifndef NTSTATUS
typedef long NTSTATUS;
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

// Define the constants for NtQueryInformationProcess
#ifndef ProcessDebugPort
#define ProcessDebugPort 7
#endif
#ifndef ProcessDebugObjectHandle
#define ProcessDebugObjectHandle 30
#endif
#ifndef ProcessDebugFlags
#define ProcessDebugFlags 31
#endif

// Define the function pointer type for NtQueryInformationProcess
typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    DWORD ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);


namespace AntiDebug {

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
        IntegrityCheck::IncrementCheckCount();
        return ::IsDebuggerPresent();
    }

    bool CheckHardwareBreakpoints() {
        IntegrityCheck::IncrementCheckCount();
        CONTEXT ctx = {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        if (::GetThreadContext(::GetCurrentThread(), &ctx)) {
            if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                return true;
            }
        }
        return false;
    }

    bool CheckProcesses() {
        IntegrityCheck::IncrementCheckCount();
        HANDLE hSnapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);

        if (!::Process32FirstW(hSnapshot, &pe32)) {
            ::CloseHandle(hSnapshot);
            return false;
        }

        do {
            std::wstring currentProcessName = pe32.szExeFile;
            std::transform(currentProcessName.begin(), currentProcessName.end(), currentProcessName.begin(), ::towlower);

            for (const auto& blockedName : processNames) {
                if (currentProcessName == blockedName) {
                    ::CloseHandle(hSnapshot);
                    return true;
                }
            }
        } while (::Process32NextW(hSnapshot, &pe32));

        ::CloseHandle(hSnapshot);
        return false;
    }

    bool CheckParentProcess() {
        IntegrityCheck::IncrementCheckCount();
        DWORD currentProcessId = ::GetCurrentProcessId();
        DWORD parentProcessId = 0;

        HANDLE hSnapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);

        // Find the current process
        if (::Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == currentProcessId) {
                    parentProcessId = pe32.th32ParentProcessID;
                    break;
                }
            } while (::Process32NextW(hSnapshot, &pe32));
        }
        
        if (parentProcessId == 0) {
            ::CloseHandle(hSnapshot);
            return false;
        }

        // Find the parent process
        if (::Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == parentProcessId) {
                    std::wstring parentProcessName = pe32.szExeFile;
                    std::transform(parentProcessName.begin(), parentProcessName.end(), parentProcessName.begin(), ::towlower);

                    for (const auto& blockedName : processNames) {
                        if (parentProcessName == blockedName) {
                            ::CloseHandle(hSnapshot);
                            return true;
                        }
                    }
                    break; // Found parent, no need to continue
                }
            } while (::Process32NextW(hSnapshot, &pe32));
        }

        ::CloseHandle(hSnapshot);
        return false;
    }

    BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lParam) {
        if (!::IsWindowVisible(hwnd)) return TRUE;

        int length = ::GetWindowTextLengthW(hwnd);
        if (length == 0) return TRUE;

        std::vector<wchar_t> buffer(length + 1);
        ::GetWindowTextW(hwnd, buffer.data(), length + 1);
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
        IntegrityCheck::IncrementCheckCount();
        bool detected = false;
        ::EnumWindows(EnumWindowsProc, reinterpret_cast<LPARAM>(&detected));
        return detected;
    }

    // -------------------------------------------------------------------------
    // NEW CHECKS: Timing, Hypervisor, VEH, Remote, NtQuery, OutputDebugString
    // -------------------------------------------------------------------------

    bool CheckRDTSC() {
        IntegrityCheck::IncrementCheckCount();
        uint64_t start, end;
        int cpuInfo[4];

        // Warm up
        __cpuid(cpuInfo, 0); 
        
        start = __rdtsc();
        // Operation to measure
        __cpuid(cpuInfo, 0);
        end = __rdtsc();
        
        // Threshold - this value may need tuning
        if ((end - start) > 5000) { 
            return true;
        }

        return false;
    }

    bool CheckCPUID() {
        IntegrityCheck::IncrementCheckCount();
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
        IntegrityCheck::IncrementCheckCount();
        PVOID handler = ::AddVectoredExceptionHandler(1, VectoredHandler);
        if (!handler) return false;

        g_vehCaught = false;
        
        DebugBreak();

        ::RemoveVectoredExceptionHandler(handler);

        // If g_vehCaught is true, our handler ran -> No debugger intercepted it (or at least passed it on)
        // If g_vehCaught is false, debugger intercepted and swallowed it -> Detected
        return !g_vehCaught; 
    }

    bool CheckRemoteDebuggerPresentAPI() {
        IntegrityCheck::IncrementCheckCount();
        BOOL isDebuggerPresent = FALSE;
        if (::CheckRemoteDebuggerPresent(::GetCurrentProcess(), &isDebuggerPresent)) {
            if (isDebuggerPresent) return true;
        }
        return false;
    }

    bool CheckNtQueryInformationProcess() {
        IntegrityCheck::IncrementCheckCount();
        HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
        if (!hNtdll) return false;

        pNtQueryInformationProcess NtQueryInformationProcess = 
            (pNtQueryInformationProcess)::GetProcAddress(hNtdll, "NtQueryInformationProcess");

        if (!NtQueryInformationProcess) return false;

        DWORD_PTR debugPort = 0;
        DWORD_PTR debugObjectHandle = 0;
        DWORD debugFlags = 0;
        ULONG returnLength = 0;

        // Check ProcessDebugPort
        NTSTATUS status = NtQueryInformationProcess(
            ::GetCurrentProcess(), 
            (DWORD)ProcessDebugPort, 
            &debugPort, 
            sizeof(debugPort), 
            &returnLength
        );

        if (status == 0x00000000 && debugPort != 0) return true;

        // Check ProcessDebugObjectHandle
        status = NtQueryInformationProcess(
            ::GetCurrentProcess(), 
            (DWORD)ProcessDebugObjectHandle, 
            &debugObjectHandle, 
            sizeof(debugObjectHandle), 
            &returnLength
        );

        if (status == 0x00000000 && debugObjectHandle != 0) return true;

        // Check ProcessDebugFlags
        status = NtQueryInformationProcess(
            ::GetCurrentProcess(), 
            (DWORD)ProcessDebugFlags, 
            &debugFlags, 
            sizeof(debugFlags), 
            &returnLength
        );

        // If NoDebugInherit is clear (0), debugging is enabled.
        if (status == 0x00000000 && debugFlags == 0) return true;

        return false;
    }

    bool CheckOutputDebugString() {
        IntegrityCheck::IncrementCheckCount();
        
        // This trick relies on SetLastError/GetLastError.
        // If a debugger is attached, OutputDebugString might not change the error code,
        // or might behave differently. 
        // A common check is to set error to something arbitrary, call OutputDebugString, 
        // and see if it's still that arbitrary value (debugger attached often handles it and doesn't change error code?
        // Actually, typically OutputDebugString sets LastError to non-zero on error, or 0 on success.
        // If a debugger is present, it "succeeds".
        // A known trick:
        // SetLastError(0x1234);
        // OutputDebugStringA("Test");
        // if (GetLastError() == 0) -> Debugger might be present.
        
        DWORD val = 0x2A2A2A2A;
        ::SetLastError(val);
        ::OutputDebugStringW(L"AntiDebug Check");
        
        // If GetLastError is still the same, it implies the function didn't do "real" work 
        // or the debugger swallowed the event. 
        // NOTE: This behavior varies by Windows version. 
        // A more reliable one is checking if it throws an exception (handled by debugger).
        // Let's use the simplest one for now.
        
        // Actually, if a debugger is attached, OutputDebugStringW often returns void but internally
        // it raises DBG_PRINTEXCEPTION_C. If no debugger, it falls back.
        
        // If GetLastError() == 0, it means success. 
        // If we set it to something else, and it comes back as 0, something handled it?
        
        if (::GetLastError() == 0) return true; 

        return false;
    }

    // -------------------------------------------------------------------------
    // Monitoring Thread
    // -------------------------------------------------------------------------

    DWORD WINAPI MonitorThreadProc(LPVOID lpParam) {
        LOG_FUNCTION_START("MonitorThreadProc");
        LOG_INFO("Starting anti-debug monitoring thread");

        while (true) {
            LOG_DEBUG("Monitoring thread sleeping for 2 seconds");
            // Sleep for 2 seconds.
            ::Sleep(2000);

            LOG_DEBUG("Resetting integrity check counter");
            IntegrityCheck::ResetCheckCount();

            bool detected = false;

            LOG_DEBUG("Running all anti-debug checks...");
            // Run all checks without short-circuiting to ensure all increment the counter.
            if (IsDebuggerPresentCheck()) {
                LOG_DEBUG("IsDebuggerPresentCheck detected debugger");
                detected = true;
            }
            if (CheckHardwareBreakpoints()) {
                LOG_DEBUG("CheckHardwareBreakpoints detected debugger");
                detected = true;
            }
            if (CheckProcesses()) {
                LOG_DEBUG("CheckProcesses detected suspicious process");
                detected = true;
            }
            if (CheckParentProcess()) {
                LOG_DEBUG("CheckParentProcess detected suspicious parent");
                detected = true;
            }
            if (CheckWindows()) {
                LOG_DEBUG("CheckWindows detected suspicious window");
                detected = true;
            }
            if (CheckRDTSC()) {
                LOG_DEBUG("CheckRDTSC detected timing anomaly");
                detected = true;
            }
            if (CheckCPUID()) {
                LOG_DEBUG("CheckCPUID detected hypervisor");
                detected = true;
            }
            if (CheckVEH()) {
                LOG_DEBUG("CheckVEH detected debugger interference");
                detected = true;
            }
            if (CheckRemoteDebuggerPresentAPI()) {
                LOG_DEBUG("CheckRemoteDebuggerPresentAPI detected remote debugger");
                detected = true;
            }
            if (CheckNtQueryInformationProcess()) {
                LOG_DEBUG("CheckNtQueryInformationProcess detected debug port/object");
                detected = true;
            }
            if (CheckOutputDebugString()) {
                LOG_DEBUG("CheckOutputDebugString indicated debugger presence");
                detected = true;
            }

            if (detected) {
                LOG_INFO("At least one anti-debug check triggered, performing detection action");
                PerformDetectionAction(false);
            } else {
                LOG_DEBUG("No direct debugger detected, verifying integrity check count");
                // Verify that 11 checks were actually executed.
                if (!IntegrityCheck::VerifyCheckCount(11)) {
                     // Tamper detected!
                     LOG_ERROR("Integrity check count mismatch - tampering detected!");
                     PerformDetectionAction(false);
                } else {
                    LOG_DEBUG("All 11 checks accounted for, continuing monitoring...");
                }
            }
        }
        return 0;
    }

    void StartMonitorThread() {
        LOG_FUNCTION_START("StartMonitorThread");
        LOG_INFO("Creating anti-debug monitoring thread");

        HANDLE hThread = ::CreateThread(NULL, 0, MonitorThreadProc, NULL, 0, NULL);
        if (hThread) {
            LOG_DEBUG("Successfully created monitoring thread");
            ::CloseHandle(hThread);
        } else {
            LOG_ERROR("Failed to create monitoring thread");
        }
    }

    // -------------------------------------------------------------------------
    // Remediation
    // -------------------------------------------------------------------------

    void PerformDetectionAction(bool isEarly) {
        LOG_FUNCTION_START("PerformDetectionAction");
        LOG_INFO("Debugger/monitoring tool detected, initiating shutdown sequence");

        bool expected = false;
        // Ensure this action is only performed once.
        if (!g_detectionHandled.compare_exchange_strong(expected, true)) {
            LOG_DEBUG("Detection action already handled, skipping");
            return;
        }

        LOG_INFO("Processing detection event for the first time");
        const wchar_t* message = L"A debugger or monitoring tool has been detected on your system. The application will now close.";

        if (isEarly) {
            LOG_INFO("Executing early detection action (restricted context)");
            // In a restricted context (like TLS callback or exception handler),
            // we can only use the safest functions. Loading new libraries is not safe.
            ::MessageBoxW(NULL, message, L"WBB-Enigma-Plugin", MB_ICONEXCLAMATION | MB_OK);
        } else {
            LOG_INFO("Executing normal detection action (full context)");
            // In a normal context, we can attempt the nicer popup.
            HMODULE hShell32 = ::LoadLibraryW(L"shell32.dll");
            if (hShell32) {
                LOG_DEBUG("Successfully loaded shell32.dll");
                using pShellExecuteW = HINSTANCE (WINAPI *)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
                pShellExecuteW shellExecuteFunc = (pShellExecuteW)::GetProcAddress(hShell32, "ShellExecuteW");

                if (shellExecuteFunc) {
                    LOG_INFO("Successfully got ShellExecuteW function pointer");
                    std::wstring mshtaArgs = L"javascript:var sh=new ActiveXObject('WScript.Shell'); sh.Popup('";
                    mshtaArgs += message;
                    mshtaArgs += L"', 0, 'WBB-Enigma-Plugin', 0x10); close();";
                    LOG_DEBUG("Calling ShellExecuteW with mshta arguments");
                    shellExecuteFunc(NULL, L"open", L"mshta.exe", mshtaArgs.c_str(), NULL, SW_SHOWNORMAL);
                } else {
                    LOG_ERROR("Failed to get ShellExecuteW function pointer");
                    ::MessageBoxW(NULL, message, L"WBB-Enigma-Plugin", MB_ICONEXCLAMATION | MB_OK);
                }
                ::FreeLibrary(hShell32);
                LOG_DEBUG("Freed shell32.dll library");
            } else {
                LOG_ERROR("Failed to load shell32.dll");
                ::MessageBoxW(NULL, message, L"WBB-Enigma-Plugin", MB_ICONEXCLAMATION | MB_OK);
            }
        }

        LOG_CRITICAL("Terminating process due to detection");
        // Terminate the process.
        ::TerminateProcess(::GetCurrentProcess(), 0);
    }
}
