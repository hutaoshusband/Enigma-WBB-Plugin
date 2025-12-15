#include "pch.h"
#include "IntegrityCheck.h"
#include <atomic>

namespace IntegrityCheck {

    // Using atomic to ensure thread safety, although the monitor thread is likely single-threaded for this logic.
    static std::atomic<int> g_checkCount(0);

    void ResetCheckCount() {
        g_checkCount.store(0);
    }

    void IncrementCheckCount() {
        g_checkCount.fetch_add(1);
    }

    bool VerifyCheckCount(int expected) {
        // Simple comparison as the "math function". 
        // We could make this more complex (e.g. hash based) but the requirement was "increases a count".
        return g_checkCount.load() == expected;
    }
}
