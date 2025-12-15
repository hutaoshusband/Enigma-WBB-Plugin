#pragma once
#include <string>

namespace Config {
    // Configuration flags
    extern bool EnableAntiDebug;
    extern bool EnableAntiVM;
    extern bool EnableAntiDump;
    extern bool EnableAntiHooks;

    // Parse configuration from a raw byte buffer (assumed string)
    void Parse(const char* data, int size);
}
