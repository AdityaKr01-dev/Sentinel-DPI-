#pragma once
#include <winsock2.h>
#include <cstdint>

// Ethernet Header (14 bytes)
struct EthernetHeader {
    uint8_t dest_mac[6];
    uint8_t src_mac[6];
    uint16_t type;
};

// IPv4 Header (Minimum 20 bytes)
struct IPv4Header {
    uint8_t ihl : 4;      // Internet Header Length
    uint8_t version : 4;  // Version
    uint8_t tos;          // Type of Service
    uint16_t tot_len;     // Total Length
    uint16_t id;          // Identification
    uint16_t frag_off;    // Fragment Offset
    uint8_t ttl;          // Time to Live
    uint8_t protocol;     // Protocol (6 for TCP, 17 for UDP)
    uint16_t check;       // Checksum
    uint32_t saddr;       // Source Address
    uint32_t daddr;       // Destination Address
};

// TCP Header
struct TCPHeader {
    uint16_t source;
    uint16_t dest;
    uint32_t seq;
    uint32_t ack_seq;
    uint16_t res1 : 4;
    uint16_t doff : 4;
    uint16_t fin : 1, syn : 1, rst : 1, psh : 1, ack : 1, urg : 1, ece : 1, cwr : 1;
    uint16_t window;
    uint16_t check;
    uint16_t urg_ptr;
};