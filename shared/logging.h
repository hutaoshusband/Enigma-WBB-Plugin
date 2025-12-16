#pragma once
#include <string>

// ============================================================================
// LOGGING CONFIGURATION
// ============================================================================
// Set to 1 to enable logging to file, 0 to disable all logging
// This is the MASTER SWITCH for all plugins
#define ENABLE_LOGGING 0
// ============================================================================

#if ENABLE_LOGGING
    #define LOG_INFO(msg) Logging::LogMessage("[INFO] " + std::string(msg))
    #define LOG_ERROR(msg) Logging::LogMessage("[ERROR] " + std::string(msg))
    #define LOG_DEBUG(msg) Logging::LogMessage("[DEBUG] " + std::string(msg))
    #define LOG_FUNCTION_START(func_name) Logging::LogMessage("[FUNCTION] Entering " + std::string(func_name))
    #define LOG_CRITICAL(msg) Logging::LogMessage("[CRITICAL] " + std::string(msg))
#else
    #define LOG_INFO(msg)
    #define LOG_ERROR(msg)
    #define LOG_DEBUG(msg)
    #define LOG_FUNCTION_START(func_name)
    #define LOG_CRITICAL(msg)
#endif

namespace Logging {
    // Initialize the logger
    void InitializeLogger();
    
    // Log a message to file
    void LogMessage(const std::string& message);
    
    // Flush the log buffer to ensure all messages are written
    void FlushLog();
    
    // Cleanup resources used by the logger
    void CleanupLogger();
}
