#pragma once
#include <pcap.h>
#include <string>
#include <vector>

class CaptureEngine {
public:
    static int totalPackets;
    static int tcpPackets;
    static int udpPackets;
    static int securityAlerts;
    CaptureEngine();
    ~CaptureEngine();

    bool listDevices();
    bool selectDevice(int index);
    void startSniffing(int packetCount);

private:
    pcap_t* adhandle;
    pcap_if_t* alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];
};