#include "pch.h"
#include "logging.h"
#include <fstream>
#include <iostream>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <mutex>

namespace Logging {
    static std::ofstream logFile;
    static std::mutex logMutex;
    static bool isInitialized = false;

    void InitializeLogger() {
        if (isInitialized) return;
        
        // Create/open log file with append mode
        logFile.open("enigma_debug.log", std::ios::out | std::ios::app);
        if (logFile.is_open()) {
            isInitialized = true;
            
            // Write a separator to distinguish new session
            auto now = std::chrono::system_clock::now();
            auto time_t = std::chrono::system_clock::to_time_t(now);
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()) % 1000;

            // Use localtime_s for secure localtime access
            std::tm tm_buf;
            localtime_s(&tm_buf, &time_t);
            std::stringstream ss;
            ss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S");
            ss << '.' << std::setfill('0') << std::setw(3) << ms.count();
            
            logFile << "\n=========================================\n";
            logFile << "Log Session Started: " << ss.str() << "\n";
            logFile << "=========================================\n";
            logFile.flush();
        }
    }

    void LogMessage(const std::string& message) {
        // Ensure initialization happens before logging
        if (!isInitialized) {
            InitializeLogger();
        }

        if (!isInitialized) {
            // If we still can't initialize, output to console as fallback
            std::cout << "[LOGGER] Failed to initialize log file. Message: " << message << std::endl;
            return;
        }

        std::lock_guard<std::mutex> lock(logMutex);

        // Generate timestamp
        auto now = std::chrono::system_clock::now();
        auto time_t = std::chrono::system_clock::to_time_t(now);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now.time_since_epoch()) % 1000;

        // Use localtime_s for secure localtime access
        std::tm tm_buf;
        localtime_s(&tm_buf, &time_t);
        std::stringstream ss;
        ss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S");
        ss << '.' << std::setfill('0') << std::setw(3) << ms.count();

        logFile << "[" << ss.str() << "] " << message << std::endl;
        logFile.flush(); // Ensure the message is written immediately
    }

    void FlushLog() {
        if (isInitialized && logFile.is_open()) {
            logFile.flush();
        }
    }

    void CleanupLogger() {
        if (isInitialized && logFile.is_open()) {
            logFile << "=========================================\n";
            logFile << "Log Session Ended\n";
            logFile << "=========================================\n\n";
            logFile.flush();
            logFile.close();
            isInitialized = false;
        }
    }
}
