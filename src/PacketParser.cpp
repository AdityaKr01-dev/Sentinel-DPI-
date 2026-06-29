#include "PacketParser.hpp"
#include "SignatureMatcher.hpp"
#include "Utils.hpp"
#include <iostream>
#include <winsock2.h>
#include <CaptureEngine.hpp>

void PacketParser::handlePacket(u_char* args, const struct pcap_pkthdr* header, const u_char* pkt_data) {
    CaptureEngine::totalPackets++;
    EthernetHeader* eth = (EthernetHeader*)pkt_data;

    if (ntohs(eth->type) == 0x0800) { // IPv4
        IPv4Header* ip = (IPv4Header*)(pkt_data + 14);
        int ip_len = ip->ihl * 4;

        struct in_addr src, dest;
        src.s_addr = ip->saddr;
        dest.s_addr = ip->daddr;

        std::cout << "[IP] " << inet_ntoa(src) << " -> " << inet_ntoa(dest);

        int payload_offset = 0;

        if (ip->protocol == 6) { // TCP
            CaptureEngine::tcpPackets++;
            TCPHeader* tcp = (TCPHeader*)(pkt_data + 14 + ip_len);
            std::cout << " | [TCP] Port: " << ntohs(tcp->source) << " -> " << ntohs(tcp->dest) << std::endl;
            payload_offset = 14 + ip_len + (tcp->doff * 4);
        } 
        else if (ip->protocol == 17) { // UDP
            CaptureEngine::udpPackets++;
            std::cout << " | [UDP] Traffic" << std::endl;
            payload_offset = 14 + ip_len + 8; // UDP header is 8 bytes
        }

        if (payload_offset > 0 && payload_offset < (int)header->len) {
            SignatureMatcher::checkPayload(pkt_data + payload_offset, header->len - payload_offset);
        }
    }
}