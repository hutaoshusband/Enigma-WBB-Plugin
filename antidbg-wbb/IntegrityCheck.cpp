#include "pch.h"
#include "IntegrityCheck.h"
#include <atomic>
#include "logging.h"

namespace IntegrityCheck {

    // Using atomic to ensure thread safety, although the monitor thread is likely single-threaded for this logic.
    static std::atomic<int> g_checkCount(0);

    void ResetCheckCount() {
        LOG_FUNCTION_START("IntegrityCheck::ResetCheckCount");
        LOG_DEBUG("Resetting integrity check counter to 0");
        g_checkCount.store(0);
        LOG_DEBUG("Integrity check counter reset to: " + std::to_string(g_checkCount.load()));
    }

    void IncrementCheckCount() {
        LOG_FUNCTION_START("IntegrityCheck::IncrementCheckCount");
        int currentValue = g_checkCount.load();
        g_checkCount.fetch_add(1);
        LOG_DEBUG("Integrity check counter incremented from " + std::to_string(currentValue) +
                  " to " + std::to_string(g_checkCount.load()));
    }

    bool VerifyCheckCount(int expected) {
        LOG_FUNCTION_START("IntegrityCheck::VerifyCheckCount");
        int actual = g_checkCount.load();
        LOG_DEBUG("Verifying check count - expected: " + std::to_string(expected) +
                  ", actual: " + std::to_string(actual));

        bool result = (actual == expected);
        if (!result) {
            LOG_ERROR("Integrity check failed - count mismatch! Expected: " +
                      std::to_string(expected) + ", Actual: " + std::to_string(actual));
        } else {
            LOG_DEBUG("Integrity check passed - counts match");
        }

        // Simple comparison as the "math function".
        // We could make this more complex (e.g. hash based) but the requirement was "increases a count".
        return result;
    }
}
