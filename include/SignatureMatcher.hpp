#pragma once
#include <pcap.h>
#include <string>
#include <vector>

struct Rule {
    int id;
    std::string pattern;
    std::string severity;
    std::string msg;
};

class SignatureMatcher {
public:
    static std::vector<Rule> rules;
    static void loadSignatures(const std::string& filename);
    static bool checkPayload(const u_char* payload, int len);
};