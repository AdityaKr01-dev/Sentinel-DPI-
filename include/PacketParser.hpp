#pragma once
#include <pcap.h>

class PacketParser {
public:
    static void handlePacket(u_char* args, const struct pcap_pkthdr* header, const u_char* pkt_data);
};