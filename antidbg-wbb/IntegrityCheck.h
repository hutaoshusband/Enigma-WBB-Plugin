#pragma once

namespace IntegrityCheck {
    // Resets the internal check counter to zero.
    void ResetCheckCount();

    // Increments the internal check counter.
    void IncrementCheckCount();

    // Verifies if the internal check counter matches the expected value.
    bool VerifyCheckCount(int expected);
}
