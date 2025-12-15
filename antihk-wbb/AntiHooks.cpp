#include "pch.h"
#include "AntiHooks.h"
#include <windows.h>
#include <vector>
#include <string>
#include <filesystem>
#include <intrin.h>
#include "logging.h"


namespace AntiHooks {

    bool IsHooked(const char* funcName) {
        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (!hNtdll) return false;

        FARPROC pFunc = GetProcAddress(hNtdll, funcName);
        if (!pFunc) return false;

        unsigned char* bytes = (unsigned char*)pFunc;

        // Check for common hooking instructions at the start of the function
        // 0xE9: JMP rel32
        // 0xEB: JMP rel8
        // 0xCC: INT 3 (Breakpoint)
        // 0xC3: RET (Early return)
        if (bytes[0] == 0xE9 || bytes[0] == 0xEB || bytes[0] == 0xCC || bytes[0] == 0xC3) {
            return true;
        }

        // Check for "JMP [RIP+offset]" (FF 25) often used in x64 hooks
        if (bytes[0] == 0xFF && bytes[1] == 0x25) {
            return true;
        }

        // Check for "MOV RAX, imm64; JMP RAX" pattern (48 B8 ... FF E0)
        if (bytes[0] == 0x48 && bytes[1] == 0xB8 && bytes[10] == 0xFF && bytes[11] == 0xE0) {
            return true;
        }
        
        // Standard x64 syscall stub prologue usually starts with:
        // 4C 8B D1 (mov r10, rcx)
        // If it's something else, it *might* be hooked or just a different version/impl.
        // Nt functions usually match this.
        if (bytes[0] != 0x4C || bytes[1] != 0x8B || bytes[2] != 0xD1) {
            // Check if it is a Zw function alias which might just be a jmp to Nt?
            // Actually GetProcAddress("Nt...") points to the stub.
            // Be careful with false positives here. Some security software hooks this legally? 
            // User said "without regressions or false positive".
            // If I detect a hook, it's a hook. Whether it's malicious is another story.
            // But usually Enigma plugin wants to detect *any* tampering.
            // I'll stick to the unconditional jumps as they are 100% hooks.
            // The "4C 8B D1" check is safer to skip if we want 0 false positives on weird systems (e.g. Wine? Emulators?).
            // But real Windows 10/11 x64 Nt stubs are consistent.
            // I will enable it but maybe comment it out if user worries about FP, but request implies "Detect hooked".
            // I'll leave strict check for known bad opcodes.
            
            // If it's not the standard prologue, check if it's a short jump or something weird.
            // If it's 0xE9 (JMP) it's caught above.
            
            // Let's assume for now that if it doesn't start with 4C 8B D1, it is suspicious,
            // UNLESS it is valid code that just looks different.
            // But NtReadVirtualMemory is a syscall. It MUST load eax and do syscall.
            // If it does `jmp` immediately, it's hooked.
            
            // I'll stick to the JMP/INT3 detection which is robust.
            return false;
        }

        return false;
    }

    bool Check() {
        LOG_FUNCTION_START("AntiHooks::Check");
        if (IsHooked("NtReadVirtualMemory")) {
            LOG_INFO("Hook detected in NtReadVirtualMemory");
            return true;
        }
        if (IsHooked("NtProtectVirtualMemory")) {
            LOG_INFO("Hook detected in NtProtectVirtualMemory");
            return true;
        }
        // Additional critical functions to check
        if (IsHooked("NtWriteVirtualMemory")) {
            LOG_INFO("Hook detected in NtWriteVirtualMemory");
            return true;
        }
        if (IsHooked("NtQueryInformationProcess")) {
            LOG_INFO("Hook detected in NtQueryInformationProcess");
            return true;
        }
        return false;
    }
}
