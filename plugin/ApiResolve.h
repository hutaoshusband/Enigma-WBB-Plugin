#pragma once
#include <windows.h>
#include <cstdint>

namespace ApiResolve {

    // FNV-1a constants
    constexpr uint64_t FNV_OFFSET_BASIS = 0xcbf29ce484222325;
    constexpr uint64_t FNV_PRIME = 0x1099511628211;

    // Compile-time FNV-1a hash
    consteval uint64_t Hash(const char* str) {
        uint64_t hash = FNV_OFFSET_BASIS;
        for (; *str; ++str) {
            hash ^= static_cast<uint64_t>(*str);
            hash *= FNV_PRIME;
        }
        return hash;
    }
    
    // Runtime FNV-1a hash
    inline uint64_t HashRuntime(const char* str) {
        uint64_t hash = FNV_OFFSET_BASIS;
        for (; *str; ++str) {
            hash ^= static_cast<uint64_t>(*str);
            hash *= FNV_PRIME;
        }
        return hash;
    }

    // Function to get function address by hash
    void* GetProcAddressByHash(uint64_t moduleHash, uint64_t funcHash);
    
    // Helper to get module base by hash
    HMODULE GetModuleHandleByHash(uint64_t moduleHash);

    // Common Module Hashes
    constexpr uint64_t KERNEL32_DLL = Hash("KERNEL32.DLL");
    constexpr uint64_t NTDLL_DLL = Hash("NTDLL.DLL");
    constexpr uint64_t USER32_DLL = Hash("USER32.DLL");

}
