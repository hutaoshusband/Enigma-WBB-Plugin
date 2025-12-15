// dllmain.cpp : Defines the entry point for the antisbx-wbb.dll plugin.
#include "pch.h"
#include "AntiSandbox.h"
#include "logging.h"

// ------------------------------------------------------------------------------------------------
// TLS Callback for Early Anti-Sandbox Checks
// ------------------------------------------------------------------------------------------------

VOID NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
{
    if (Reason == DLL_PROCESS_ATTACH)
    {
        // These checks are performed before the main application entry point.
        if (AntiSandbox::CheckLoadedModules()) {
             AntiSandbox::PerformDetectionAction(true, L"Sandbox detected via loaded modules during early startup.");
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

    return (wchar_t*)L"Anti-Sandbox Enigma Plugin (WBB)";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// Function returns a wide string that will be shown after user clicks on the plugin in Enigma Miscellaneous - Plugins

extern "C" wchar_t* __stdcall Enigma_Plugin_Description()
{
    EXPORT;

    return (wchar_t*)L"Performs comprehensive Anti-Sandbox checks on startup and continuously monitors for sandbox environments.";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is being initialized
// when main program is not initialized yet

extern "C" void __stdcall Enigma_Plugin_OnInit()
{
    EXPORT;

    LOG_INFO("antisbx-wbb: Enigma_Plugin_OnInit called");

    // Intensive anti-sandbox checks during initialization.
    if (AntiSandbox::CheckUsernames()) {
        AntiSandbox::PerformDetectionAction(false, L"Sandbox detected via username during initialization.");
    }
    if (AntiSandbox::CheckSystemResources()) {
        AntiSandbox::PerformDetectionAction(false, L"Sandbox detected via system resources during initialization.");
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnInitEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    // No configuration needed for this standalone plugin
    LOG_INFO("antisbx-wbb: Enigma_Plugin_OnInitEx called");
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is initilized,
// main program decrypted and ready for execution

extern "C" void __stdcall Enigma_Plugin_OnFinal()
{
    EXPORT;

    LOG_INFO("antisbx-wbb: Enigma_Plugin_OnFinal called");

    // Final checks before passing control to the main application
    if (AntiSandbox::CheckDevices()) {
        AntiSandbox::PerformDetectionAction(false, L"Sandbox detected via device names before final execution.");
    }

    // Start background monitoring
    AntiSandbox::StartMonitorThread();
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnFinalEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    LOG_INFO("antisbx-wbb: Enigma_Plugin_OnFinalEx called");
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
