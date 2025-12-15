#include "pch.h"
#include "Config.h"
#include "logging.h"
#include <sstream>
#include <vector>
#include <algorithm>

namespace Config {
    // Default settings (all enabled by default for security)
    bool EnableAntiDebug = true;
    bool EnableAntiVM = true;
    bool EnableAntiDump = true;
    bool EnableAntiHooks = true;

    // Helper to trim whitespace
    std::string trim(const std::string& str) {
        size_t first = str.find_first_not_of(' ');
        if (std::string::npos == first) {
            return str;
        }
        size_t last = str.find_last_not_of(' ');
        return str.substr(first, (last - first + 1));
    }

    void Parse(const char* data, int size) {
        LOG_FUNCTION_START("Config::Parse");
        
        if (!data || size <= 0) {
            LOG_INFO("No configuration data provided, using defaults");
            return;
        }

        // Create string from buffer (handle null termination safety)
        std::string configStr;
        if (data[size - 1] == '\0') {
            configStr = std::string(data);
        } else {
            configStr = std::string(data, size);
        }

        LOG_INFO("Parsing config string: " + configStr);

        std::stringstream ss(configStr);
        std::string segment;

        // Expect format: AntiDebug=1;AntiVM=0;...
        while (std::getline(ss, segment, ';')) {
            size_t eqPos = segment.find('=');
            if (eqPos != std::string::npos) {
                std::string key = trim(segment.substr(0, eqPos));
                std::string value = trim(segment.substr(eqPos + 1));
                
                // Case-insensitive key comparison could be added, strict for now
                bool isEnabled = (value == "1" || value == "true" || value == "True");

                if (key == "AntiDebug") {
                    EnableAntiDebug = isEnabled;
                    LOG_INFO("Config: AntiDebug = " + std::to_string(EnableAntiDebug));
                }
                else if (key == "AntiVM") {
                    EnableAntiVM = isEnabled;
                    LOG_INFO("Config: AntiVM = " + std::to_string(EnableAntiVM));
                }
                else if (key == "AntiDump") {
                    EnableAntiDump = isEnabled;
                    LOG_INFO("Config: AntiDump = " + std::to_string(EnableAntiDump));
                }
                else if (key == "AntiHooks") {
                    EnableAntiHooks = isEnabled;
                    LOG_INFO("Config: AntiHooks = " + std::to_string(EnableAntiHooks));
                }
            }
        }
    }
}
