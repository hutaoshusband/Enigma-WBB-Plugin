// dllmain.cpp : Defines the entry point for the DLL application.
#include "pch.h"
#include "AntiDebug.h"

// ------------------------------------------------------------------------------------------------
// TLS Callback for Early Anti-Debug Checks
// ------------------------------------------------------------------------------------------------

VOID NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
{
    if (Reason == DLL_PROCESS_ATTACH)
    {
        // These checks are performed before the main application entry point.
        if (AntiDebug::IsDebuggerPresentCheck() || AntiDebug::CheckParentProcess())
        {
            AntiDebug::PerformDetectionAction(true);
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

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is being initialized
// when main program is not initialized yet

extern "C" void __stdcall Enigma_Plugin_OnInit()
{
    EXPORT;

    __try {
        // More intensive checks during initialization.
        // IsDebuggerPresentCheck and CheckParentProcess are now in the TLS callback.
        if (AntiDebug::CheckHardwareBreakpoints() || 
            AntiDebug::CheckVEH() || 
            AntiDebug::CheckRDTSC()) {
        
            AntiDebug::PerformDetectionAction(false);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // A critical, unhandled exception occurred. Terminate safely.
        AntiDebug::PerformDetectionAction(true);
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnInitEx(BYTE* AData, int ADataSize)
{
    EXPORT;
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is initilized,
// main program decrypted and ready for execution

extern "C" void __stdcall Enigma_Plugin_OnFinal()
{
    EXPORT;

    __try {
        // Final checks before passing control to the main application
        if (AntiDebug::CheckCPUID() || AntiDebug::CheckProcesses() || AntiDebug::CheckWindows()) {
            AntiDebug::PerformDetectionAction(false);
        }

        // Start background monitoring
        AntiDebug::StartMonitorThread();
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // A critical, unhandled exception occurred. Terminate safely.
        AntiDebug::PerformDetectionAction(true);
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