#include "SignatureMatcher.hpp"
#include <iostream>
#include <fstream>
#include <algorithm>
#include <CaptureEngine.hpp>

std::vector<Rule> SignatureMatcher::rules;

void SignatureMatcher::loadSignatures(const std::string& filename) {
    std::ifstream file(filename);
    std::string line;
    
    // Simple logic: File mein se "pattern" aur "msg" ke beech ka text nikaalna
    // (Actual JSON parser complex ho sakta hai, toh hum manual parsing kar rahe hain)
    while (std::getline(file, line)) {
        if (line.find("\"pattern\":") != std::string::npos) {
            Rule r;
            size_t p_start = line.find("\"pattern\": \"") + 12;
            size_t p_end = line.find("\"", p_start);
            r.pattern = line.substr(p_start, p_end - p_start);

            size_t m_start = line.find("\"msg\": \"") + 8;
            size_t m_end = line.find("\"", m_start);
            r.msg = line.substr(m_start, m_end - m_start);
            
            rules.push_back(r);
        }
    }
    std::cout << "[System] Loaded " << rules.size() << " signatures from JSON." << std::endl;
}

bool SignatureMatcher::checkPayload(const u_char* payload, int len) {
    std::string data = "";
    for (int i = 0; i < len; i++) {
        if (isprint(payload[i])) data += (char)payload[i];
    }

    bool found = false;
    for (const auto& rule : rules) {
        if (data.find(rule.pattern) != std::string::npos) {
            CaptureEngine::securityAlerts++;
            std::cout << "   >>> [ALERT] " << rule.msg << " (Pattern: " << rule.pattern << ")" << std::endl;
            found = true;
        }
    }
    return found;
}