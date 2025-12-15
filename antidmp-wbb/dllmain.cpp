// dllmain.cpp : Defines the entry point for the antidmp-wbb.dll plugin.
#include "pch.h"
#include "AntiDump.h"
#include "logging.h"
#include <shellapi.h>
#include <atomic>

//-----------------------------------------------------------------------------------------------------------------------------------------

// This define/pragma is used to export the function from the DLL, otherwise GetProcAddress() cannot find it. 
// Using __pragma allows expansion within the macro.
#define EXPORT __pragma(comment(linker, "/EXPORT:" __FUNCTION__ "=" __FUNCDNAME__ ))

//-----------------------------------------------------------------------------------------------------------------------------------------

static std::atomic<bool> g_detectionHandled{ false };

void PerformDetectionAction(bool isEarly, const wchar_t* reason) {
    LOG_FUNCTION_START("PerformDetectionAction");
    LOG_INFO("Dump tool detected, initiating shutdown sequence");

    bool expected = false;
    if (!g_detectionHandled.compare_exchange_strong(expected, true)) {
        LOG_DEBUG("Detection action already handled, skipping");
        return;
    }

    LOG_INFO("Processing detection event for the first time");
    const wchar_t* message = reason;

    if (isEarly) {
        LOG_INFO("Executing early detection action (restricted context)");
        ::MessageBoxW(NULL, message, L"WBB-AntiDump-Plugin", MB_ICONEXCLAMATION | MB_OK);
    } else {
        LOG_INFO("Executing normal detection action (full context)");
        HMODULE hShell32 = ::LoadLibraryW(L"shell32.dll");
        if (hShell32) {
            LOG_DEBUG("Successfully loaded shell32.dll");
            using pShellExecuteW = HINSTANCE (WINAPI *)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
            pShellExecuteW shellExecuteFunc = (pShellExecuteW)::GetProcAddress(hShell32, "ShellExecuteW");

            if (shellExecuteFunc) {
                LOG_INFO("Successfully got ShellExecuteW function pointer");
                std::wstring mshtaArgs = L"vbscript:Execute(\"MsgBox \"\"";
                mshtaArgs += message;
                mshtaArgs += L"\"\", 16, \"\"WBB-AntiDump-Plugin\"\":close\")";
                
                LOG_DEBUG("Calling ShellExecuteW with mshta arguments");
                shellExecuteFunc(NULL, L"open", L"mshta.exe", mshtaArgs.c_str(), NULL, SW_SHOWNORMAL);
            } else {
                LOG_ERROR("Failed to get ShellExecuteW function pointer");
                ::MessageBoxW(NULL, message, L"WBB-AntiDump-Plugin", MB_ICONEXCLAMATION | MB_OK);
            }
            ::FreeLibrary(hShell32);
            LOG_DEBUG("Freed shell32.dll library");
        } else {
            LOG_ERROR("Failed to load shell32.dll");
            ::MessageBoxW(NULL, message, L"WBB-AntiDump-Plugin", MB_ICONEXCLAMATION | MB_OK);
        }
    }

    LOG_CRITICAL("Terminating process due to dump tool detection");
    ::TerminateProcess(::GetCurrentProcess(), 0);
}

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

    return (wchar_t*)L"Anti-Dump Enigma Plugin (WBB)";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// Function returns a wide string that will be shown after user clicks on the plugin in Enigma Miscellaneous - Plugins

extern "C" wchar_t* __stdcall Enigma_Plugin_Description()
{
    EXPORT;

    return (wchar_t*)L"Detects memory dumping tools (Scylla, MegaDumper, etc.) and prevents execution.";
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is being initialized
// when main program is not initialized yet

extern "C" void __stdcall Enigma_Plugin_OnInit()
{
    EXPORT;

    LOG_INFO("antidmp-wbb: Enigma_Plugin_OnInit called");

    if (AntiDump::Check()) {
        PerformDetectionAction(false, L"Memory dumping tool detected. Execution is not permitted.");
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnInitEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    LOG_INFO("antidmp-wbb: Enigma_Plugin_OnInitEx called");
}

//-----------------------------------------------------------------------------------------------------------------------------------------
// This function is calling when the protected file is initilized,
// main program decrypted and ready for execution

extern "C" void __stdcall Enigma_Plugin_OnFinal()
{
    EXPORT;

    LOG_INFO("antidmp-wbb: Enigma_Plugin_OnFinal called");

    // Double-check dump tool detection before final execution
    if (AntiDump::Check()) {
        PerformDetectionAction(false, L"Memory dumping tool detected before final execution.");
    }
}

// AData - pointer to the buffer that contains a data passed by GUI plugin
// ADataSize - size of the AData buffer

extern "C" void __stdcall Enigma_Plugin_OnFinalEx(BYTE* AData, int ADataSize)
{
    EXPORT;
    LOG_INFO("antidmp-wbb: Enigma_Plugin_OnFinalEx called");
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
