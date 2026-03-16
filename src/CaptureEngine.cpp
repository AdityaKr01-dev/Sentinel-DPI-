#include "CaptureEngine.hpp"
#include "PacketParser.hpp"
#include <iostream>

// Static variables initialization
int CaptureEngine::totalPackets = 0;
int CaptureEngine::tcpPackets = 0;
int CaptureEngine::udpPackets = 0;
int CaptureEngine::securityAlerts = 0;

CaptureEngine::CaptureEngine() : adhandle(nullptr), alldevs(nullptr) {}

CaptureEngine::~CaptureEngine() {
    if (alldevs) pcap_freealldevs(alldevs);
    if (adhandle) pcap_close(adhandle);
}

bool CaptureEngine::listDevices() {
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::cerr << "Error in pcap_findalldevs: " << errbuf << std::endl;
        return false;
    }

    int i = 0;
    for (pcap_if_t* d = alldevs; d; d = d->next) {
        std::cout << ++i << ". " << d->name;
        if (d->description)
            std::cout << " (" << d->description << ")" << std::endl;
        else
            std::cout << " (No description available)" << std::endl;
    }
    return i > 0;
}

bool CaptureEngine::selectDevice(int index) {
    pcap_if_t* d = alldevs;
    for (int i = 0; i < index - 1; i++) d = d->next;

    adhandle = pcap_open_live(d->name, 65536, 1, 1000, errbuf);
    if (adhandle == nullptr) {
        std::cerr << "Unable to open the adapter: " << d->name << std::endl;
        return false;
    }
    return true;
}

// Global callback function
void packet_handler(u_char* param, const struct pcap_pkthdr* header, const u_char* pkt_data) {
    PacketParser::handlePacket(param, header, pkt_data);
}

void CaptureEngine::startSniffing(int packetCount) {
    std::cout << "\n--- Starting Packet Capture ---" << std::endl;
    
    // Yahan hum adhandle use kar rahe hain jo class mein defined hai
    pcap_loop(adhandle, packetCount, packet_handler, NULL);

    // Final Professional Report
    std::cout << "\n=========================================" << std::endl;
    std::cout << "      SENTINEL-DPI FINAL REPORT          " << std::endl;
    std::cout << "=========================================" << std::endl;
    std::cout << "Total Packets Scanned : " << totalPackets << std::endl;
    std::cout << "TCP Packets Found     : " << tcpPackets << std::endl;
    std::cout << "UDP Packets Found     : " << udpPackets << std::endl;
    std::cout << "Security Alerts       : " << securityAlerts << std::endl;
    std::cout << "-----------------------------------------" << std::endl;
    std::cout << "Status: Scan Completed Successfully" << std::endl;
    std::cout << "=========================================\n" << std::endl;
}