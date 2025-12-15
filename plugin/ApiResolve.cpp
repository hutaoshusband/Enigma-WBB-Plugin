#include "pch.h"
#include "ApiResolve.h"
#include <winternl.h>

// Redefine PEB/LDR structures if strictly necessary, but <winternl.h> often suffices for basic PEB access.
// However, standard winternl.h definitions can be incomplete for PEB walking.
// Defining minimal required structures for x64 PEB walking.

typedef struct _PEB_LDR_DATA_FULL {
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
    PVOID EntryInProgress;
    BOOLEAN ShutdownInProgress;
    HANDLE ShutdownThreadId;
} PEB_LDR_DATA_FULL, * PPEB_LDR_DATA_FULL;

typedef struct _LDR_DATA_TABLE_ENTRY_FULL {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY_FULL, * PLDR_DATA_TABLE_ENTRY_FULL;

namespace ApiResolve {

    // Helper to convert wstring to hash for module names (case insensitive)
    uint64_t HashModule(const wchar_t* str) {
        uint64_t hash = FNV_OFFSET_BASIS;
        for (; *str; ++str) {
            wchar_t c = *str;
            if (c >= L'a' && c <= L'z') {
                c -= 32; // ToUpper
            }
            hash ^= static_cast<uint64_t>(c);
            hash *= FNV_PRIME;
        }
        return hash;
    }

    HMODULE GetModuleHandleByHash(uint64_t moduleHash) {
        PEB* peb = (PEB*)__readgsqword(0x60); // x64 PEB
        PEB_LDR_DATA_FULL* ldr = (PEB_LDR_DATA_FULL*)peb->Ldr;
        LIST_ENTRY* head = &ldr->InLoadOrderModuleList;
        LIST_ENTRY* curr = head->Flink;

        while (curr != head) {
            LDR_DATA_TABLE_ENTRY_FULL* entry = CONTAINING_RECORD(curr, LDR_DATA_TABLE_ENTRY_FULL, InLoadOrderLinks);
            
            if (entry->BaseDllName.Buffer) {
                 if (HashModule(entry->BaseDllName.Buffer) == moduleHash) {
                     return (HMODULE)entry->DllBase;
                 }
            }
            curr = curr->Flink;
        }
        return NULL;
    }

    void* GetProcAddressByHash(uint64_t moduleHash, uint64_t funcHash) {
        HMODULE hModule = GetModuleHandleByHash(moduleHash);
        if (!hModule) return NULL;

        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)hModule;
        PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)hModule + dosHeader->e_lfanew);
        
        DWORD exportDirRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        if (exportDirRVA == 0) return NULL;

        PIMAGE_EXPORT_DIRECTORY exportDir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)hModule + exportDirRVA);
        
        DWORD* names = (DWORD*)((BYTE*)hModule + exportDir->AddressOfNames);
        WORD* ordinals = (WORD*)((BYTE*)hModule + exportDir->AddressOfNameOrdinals);
        DWORD* functions = (DWORD*)((BYTE*)hModule + exportDir->AddressOfFunctions);

        for (DWORD i = 0; i < exportDir->NumberOfNames; ++i) {
            const char* name = (const char*)((BYTE*)hModule + names[i]);
            if (HashRuntime(name) == funcHash) {
                return (void*)((BYTE*)hModule + functions[ordinals[i]]);
            }
        }
        
        return NULL;
    }
}
