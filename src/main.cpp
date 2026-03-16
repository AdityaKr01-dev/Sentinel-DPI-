#include "CaptureEngine.hpp"
#include "SignatureMatcher.hpp"
#include <iostream>

int main() {
    // 1. Signatures load karein
    SignatureMatcher::loadSignatures("rules/signatures.json");

    CaptureEngine engine;
    if (!engine.listDevices()) return -1;

    int choice;
    std::cout << "\nEnter device number: ";
    std::cin >> choice;

    if (engine.selectDevice(choice)) {
        std::cout << "Monitoring traffic..." << std::endl;
        engine.startSniffing(500); // Jyada packets tak monitor karein
    }

    return 0;
}