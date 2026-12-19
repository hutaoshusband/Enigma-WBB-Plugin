#include "pch.h"
#include "process_contact.h"
#include <vector>

namespace {
    typedef LONG(NTAPI* pNtQuerySystemInformation)(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength
    );

    constexpr ULONG SystemExtendedHandleInformation = 64;
    constexpr LONG STATUS_INFO_LENGTH_MISMATCH = static_cast<LONG>(0xC0000004UL);

    typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    } SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX, *PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

    typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
    } SYSTEM_HANDLE_INFORMATION_EX, *PSYSTEM_HANDLE_INFORMATION_EX;

#ifdef _WIN64
    static_assert(sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX) == 0x28, "Unexpected handle entry layout");
#else
    static_assert(sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX) == 0x1C, "Unexpected handle entry layout");
#endif

    bool QuerySystemHandles(std::vector<BYTE>& buffer) {
        HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
        if (!hNtdll) return false;

        auto NtQuerySystemInformation = reinterpret_cast<pNtQuerySystemInformation>(
            ::GetProcAddress(hNtdll, "NtQuerySystemInformation"));
        if (!NtQuerySystemInformation) return false;

        ULONG bufferSize = 1024 * 1024;
        for (int attempt = 0; attempt < 8; attempt++) {
            buffer.resize(bufferSize);

            ULONG returnLength = 0;
            LONG status = NtQuerySystemInformation(
                SystemExtendedHandleInformation,
                buffer.data(),
                bufferSize,
                &returnLength);

            if (status >= 0) return true;
            if (status != STATUS_INFO_LENGTH_MISMATCH) return false;

            bufferSize = returnLength > bufferSize ? returnLength + 4096 : bufferSize * 2;
        }

        return false;
    }
}

namespace ProcessContact {
    bool HasOpenHandleToProcess(DWORD sourceProcessId, DWORD targetProcessId) {
        if (sourceProcessId == 0 || targetProcessId == 0 || sourceProcessId == targetProcessId) return false;

        HANDLE sourceProcess = ::OpenProcess(PROCESS_DUP_HANDLE, FALSE, sourceProcessId);
        if (!sourceProcess) return false;

        HANDLE targetHandle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, targetProcessId);
        if (!targetHandle) {
            ::CloseHandle(sourceProcess);
            return false;
        }

        std::vector<BYTE> buffer;
        if (!QuerySystemHandles(buffer)) {
            ::CloseHandle(targetHandle);
            ::CloseHandle(sourceProcess);
            return false;
        }

        const auto* handleInfo = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX*>(buffer.data());
        const ULONG_PTR targetHandleValue = reinterpret_cast<ULONG_PTR>(targetHandle);
        const DWORD currentProcessId = ::GetCurrentProcessId();
        USHORT processObjectType = 0;
        bool foundProcessObjectType = false;

        for (ULONG_PTR i = 0; i < handleInfo->NumberOfHandles; i++) {
            const auto& entry = handleInfo->Handles[i];
            if (entry.UniqueProcessId == currentProcessId && entry.HandleValue == targetHandleValue) {
                processObjectType = entry.ObjectTypeIndex;
                foundProcessObjectType = true;
                break;
            }
        }

        ::CloseHandle(targetHandle);
        if (!foundProcessObjectType) {
            ::CloseHandle(sourceProcess);
            return false;
        }

        const HANDLE currentProcess = ::GetCurrentProcess();
        bool detected = false;

        for (ULONG_PTR i = 0; i < handleInfo->NumberOfHandles && !detected; i++) {
            const auto& entry = handleInfo->Handles[i];
            if (entry.UniqueProcessId != sourceProcessId || entry.ObjectTypeIndex != processObjectType) continue;

            HANDLE duplicatedHandle = nullptr;
            HANDLE remoteHandle = reinterpret_cast<HANDLE>(entry.HandleValue);
            if (!::DuplicateHandle(
                    sourceProcess,
                    remoteHandle,
                    currentProcess,
                    &duplicatedHandle,
                    0,
                    FALSE,
                    DUPLICATE_SAME_ACCESS)) {
                continue;
            }

            if (::GetProcessId(duplicatedHandle) == targetProcessId) {
                detected = true;
            }
            ::CloseHandle(duplicatedHandle);
        }

        ::CloseHandle(sourceProcess);
        return detected;
    }
}
