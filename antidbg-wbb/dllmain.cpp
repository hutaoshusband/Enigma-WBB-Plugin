// dllmain.cpp : Defines the entry point for the antidbg-wbb.dll plugin.
#include "pch.h"
#include "AntiDebug.h"
#include "AntiWinDbg.h"
#include "logging.h"

// ------------------------------------------------------------------------------------------------
// TLS Callback for Early Anti-Debug Checks
// ------------------------------------------------------------------------------------------------

VOID NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
{
    if (Reason == DLL_PROCESS_ATTACH)
    {
        // These checks are performed before the main application entry point.
        if (AntiDebug::IsDebuggerPresentCheck()) {
             AntiDebug::PerformDetectionAction(true, L"Debugger detected during early startup (IsDebuggerPresent).");
        }
        if (AntiDebug::CheckParentProcess()) {
             AntiDebug::PerformDetectionAction(true, L"Suspicious parent process detected during early startup.");
        }
        
        // Syscall-based checks from AntiWinDbg
        if (AntiWinDbg::CheckPEBBeingDebugged()) {
             AntiDebug::PerformDetectionAction(true, L"Debugger detected during early startup (PEB).");
        }
        if (AntiWinDbg::CheckNtGlobalFlag()) {
             AntiDebug::PerformDetectionAction(true, L"Debug flags detected during early startup (NtGlobalFlag).");
        }
    }
}

// Linker directives to register the TLS callback.
#pragma comment (linker, "/INCLUDE:_tls_used")
#pragma comment (linker, "/INCLUDE:p_tls_callback")
#pragma data_seg(push, old_seg)
#pragma data_seg(".CRT$XLC") // Use XLC to run after C runtime initialization
EXTERN_C PIMAGE_TLS_CALLBACK p_tls_callback = TlsCallback;
#pragma data_seg(pop, old_seg)

//-----------------------------------------------------------------------------------------------------------------------------------------

// This define/pragma is used to export the function from the DLL, otherwise GetProcAddress() cannot find it. 
// Using __pragma allows expansion within the macro.
#define EXPORT __pragma(comment(linker, "/EXPORT:" __FUNCTION__ "=" __FUNCDNAME__ ))

//-----------------------------------------------------------------------------------------------------------------------------------------

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// Function returns a wide string that will be shown in about column in Enigma Miscellaneous - Plugins

extern "C" wchar_t* __stdcall Enigma_Plugin_About()
{
    EXPORT;

    return (wchar_t*)L"Anti-Debug Enigma Plugin (WBB)";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// Function returns a wide string that will be shown after user clicks on the plugin in Enigma Miscellaneous - Plugins

extern "C" wchar_t* __stdcall Enigma_Plugin_Description()
{
    EXPORT;

    return (wchar_t*)L"Performs comprehensive Anti-Debug checks on startup and continuously monitors for debuggers.";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is being initialized
// when main program is not initialized yet

extern "C" void __stdcall Enigma_Plugin_OnInit()
{
    EXPORT;

    LOG_INFO("antidbg-wbb: Enigma_Plugin_OnInit called");

    // Intensive anti-debug checks during initialization.
    if (AntiDebug::CheckHardwareBreakpoints()) {
        AntiDebug::PerformDetectionAction(false, L"Hardware breakpoints detected during initialization.");
    }
    if (AntiDebug::CheckVEH()) {
        AntiDebug::PerformDetectionAction(false, L"Debugger interference (VEH) detected during initialization.");
    }
    if (AntiDebug::CheckRDTSC()) {
        // Disabled RDTSC action to prevent false positives as per user feedback/logs
        LOG_INFO("RDTSC check triggered but action disabled to prevent false positives.");
    }
    
    // Additional syscall-based checks from AntiWinDbg
    if (AntiWinDbg::CheckHeapFlags()) {
        AntiDebug::PerformDetectionAction(false, L"Debug heap flags detected during initialization.");
    }
    if (AntiWinDbg::CheckDebugPort()) {
        AntiDebug::PerformDetectionAction(false, L"Debug port detected during initialization.");
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnInitEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    // No configuration needed for this standalone plugin
    LOG_INFO("antidbg-wbb: Enigma_Plugin_OnInitEx called");
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is initilized,
// main program decrypted and ready for execution

extern "C" void __stdcall Enigma_Plugin_OnFinal()
{
    EXPORT;

    LOG_INFO("antidbg-wbb: Enigma_Plugin_OnFinal called");

    // Final checks before passing control to the main application
    if (AntiDebug::CheckCPUID()) {
        AntiDebug::PerformDetectionAction(false, L"Hypervisor detected (CPUID) before final execution.");
    }
    if (AntiDebug::CheckProcesses()) {
        AntiDebug::PerformDetectionAction(false, L"Prohibited process detected before final execution.");
    }
    if (AntiDebug::CheckWindows()) {
        AntiDebug::PerformDetectionAction(false, L"Prohibited window detected before final execution.");
    }
    
    // Kernel debugger check from AntiWinDbg
    if (AntiWinDbg::CheckKernelDebugger()) {
        AntiDebug::PerformDetectionAction(false, L"Kernel debugger detected before final execution.");
    }
    
    // Apply anti-debug countermeasures (hide thread from debugger)
    AntiWinDbg::ApplyCountermeasures();

    // Start background monitoring
    AntiDebug::StartMonitorThread();
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnFinalEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    LOG_INFO("antidbg-wbb: Enigma_Plugin_OnFinalEx called");
}

extern "C" BOOL __stdcall Enigma_Plugin_OnSaveKey(BYTE* ARegName, int ARegNameLen, BYTE* ARegKey, int ARegKeyLen)
{
    EXPORT;
    return FALSE;
}

extern "C" BOOL __stdcall Enigma_Plugin_OnLoadKey(BYTE** ARegName, int* ARegNameLen, BYTE** ARegKey, int* ARegKeyLen)
{
    EXPORT;
    return FALSE;
}

extern "C" BOOL Enigma_Plugin_OnDeleteKey()
{
    EXPORT;
    return FALSE;
}

extern "C" BOOL __stdcall Enigma_Plugin_OnShowActivationDialog()
{
    EXPORT;
    return FALSE;
}

extern "C" BOOL __stdcall Enigma_Plugin_OnShowRegistrationDialog()
{
    EXPORT;
    return FALSE;
}

extern "C" BOOL __stdcall Enigma_Plugin_OnShowSplashScreen()
{
    EXPORT;
    return FALSE;
}

extern "C" BOOL __stdcall Enigma_Plugin_OnShowMessage(int AMessageID)
{
    EXPORT;
    return FALSE;
}
