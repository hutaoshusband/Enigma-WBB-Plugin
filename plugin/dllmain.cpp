// dllmain.cpp : Defines the entry point for the DLL application.
#include "pch.h"
#include "AntiDebug.h"
#include "AntiVM.h"
#include "AntiDump.h"
#include "AntiHooks.h"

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

    return (wchar_t*)L"Anti-Debug Enigma Plugin";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// Function returns a wide string that will be shown after user clicks on the plugin in Enigma Miscellaneous - Plugins

extern "C" wchar_t* __stdcall Enigma_Plugin_Description()
{
    EXPORT;

    return (wchar_t*)L"Performs Anti-Debug checks on startup.";
}

#include "Config.h"

// ...

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is being initialized
// when main program is not initialized yet

extern "C" void __stdcall Enigma_Plugin_OnInit()
{
    EXPORT;

    __try {
        // More intensive checks during initialization.
        // Controlled by Config.
        
        if (Config::EnableAntiDebug) {
            if (AntiDebug::CheckHardwareBreakpoints()) {
                AntiDebug::PerformDetectionAction(false, L"Hardware breakpoints detected during initialization.");
            }
            if (AntiDebug::CheckVEH()) {
                AntiDebug::PerformDetectionAction(false, L"Debugger interference (VEH) detected during initialization.");
            }
            if (AntiDebug::CheckRDTSC()) {
                // Disabled RDTSC action to prevent false positives as per user feedback/logs
            }
        }
        
        if (Config::EnableAntiVM) {
            if (AntiVM::Check()) {
                AntiDebug::PerformDetectionAction(false, L"Virtual Machine environment detected. Execution is not permitted.");
            }
        }
        
        if (Config::EnableAntiDump) {
            if (AntiDump::Check()) {
                AntiDebug::PerformDetectionAction(false, L"Memory dumping tool detected during initialization.");
            }
        }
        
        if (Config::EnableAntiHooks) {
            if (AntiHooks::Check()) {
                AntiDebug::PerformDetectionAction(false, L"Critical API hooks detected during initialization.");
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // A critical, unhandled exception occurred. Terminate safely.
        AntiDebug::PerformDetectionAction(true, L"Critical exception occurred during security initialization.");
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnInitEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    // Parse configuration provided from Enigma GUI
    if (AData && ADataSize > 0) {
        Config::Parse((const char*)AData, ADataSize);
    }
}

// Global buffer for configuration string
static std::string g_ConfigBuffer;

extern "C" void __stdcall Enigma_Plugin_Configure(HWND hParent, BYTE** AData, int* ADataSize)
{
    EXPORT;

    // Simple configuration using MessageBoxes since we don't have a dialog resource
    std::string config;

    int debug = MessageBoxW(hParent, L"Enable Anti-Debug Protection?", L"Plugin Configuration", MB_YESNO | MB_ICONQUESTION);
    config += "AntiDebug=";
    config += (debug == IDYES ? "1" : "0");
    config += ";";

    int vm = MessageBoxW(hParent, L"Enable Anti-VM Protection?", L"Plugin Configuration", MB_YESNO | MB_ICONQUESTION);
    config += "AntiVM=";
    config += (vm == IDYES ? "1" : "0");
    config += ";";

    int dump = MessageBoxW(hParent, L"Enable Anti-Memory-Dump Protection?", L"Plugin Configuration", MB_YESNO | MB_ICONQUESTION);
    config += "AntiDump=";
    config += (dump == IDYES ? "1" : "0");
    config += ";";

    int hooks = MessageBoxW(hParent, L"Enable Anti-Hook Protection?", L"Plugin Configuration", MB_YESNO | MB_ICONQUESTION);
    config += "AntiHooks=";
    config += (hooks == IDYES ? "1" : "0");
    config += ";";

    // Store in global buffer
    g_ConfigBuffer = config;

    if (AData) *AData = (BYTE*)g_ConfigBuffer.data();
    if (ADataSize) *ADataSize = (int)g_ConfigBuffer.size();
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is initilized,
// main program decrypted and ready for execution

extern "C" void __stdcall Enigma_Plugin_OnFinal()
{
    EXPORT;

    __try {
        // Final checks before passing control to the main application
        if (Config::EnableAntiDebug) {
            if (AntiDebug::CheckCPUID()) {
                AntiDebug::PerformDetectionAction(false, L"Hypervisor detected (CPUID) before final execution.");
            }
            if (AntiDebug::CheckProcesses()) {
                AntiDebug::PerformDetectionAction(false, L"Prohibited process detected before final execution.");
            }
            if (AntiDebug::CheckWindows()) {
                AntiDebug::PerformDetectionAction(false, L"Prohibited window detected before final execution.");
            }
        }

        // Start background monitoring
        AntiDebug::StartMonitorThread();
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // A critical, unhandled exception occurred. Terminate safely.
        AntiDebug::PerformDetectionAction(true, L"Critical exception occurred during final security checks.");
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnFinalEx(BYTE* AData, int ADataSize)
{
    EXPORT;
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