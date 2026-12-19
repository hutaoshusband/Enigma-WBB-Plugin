#pragma once
#include <windows.h>

namespace ProcessContact {
    /**
     * @brief Checks whether one process currently holds a handle to another process.
     * @return True when sourceProcessId has an open handle to targetProcessId.
     */
    bool HasOpenHandleToProcess(DWORD sourceProcessId, DWORD targetProcessId);
}
