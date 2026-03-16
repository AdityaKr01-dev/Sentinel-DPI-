# Sentinel-DPI 
**High-Performance Network Intrusion Detection System (IDS)**

Sentinel- DPI  is a real-time network monitoring and security tool built using C++ and the Npcap SDK. The system captures raw network traffic and utilizes **Deep Packet Inspection (DPI)** to detect security threats based on predefined signatures.

##  Key Features
* **Real-time Packet Sniffing**: Captures live Ethernet, IPv4, TCP, and UDP traffic directly from the network interface.
* **Deep Packet Inspection**: Analyzes packet data payloads beyond just headers to identify malicious patterns.
* **Dynamic Rule Engine**: Loads security signatures from a `rules/signatures.json` file, allowing for rule updates without re-compilation.
* **Traffic Analytics**: Generates a final session report displaying packet distribution (TCP/UDP) and detected security alerts.

##  Tech Stack
* **Language**: C++
* **SDK**: Npcap (WinPcap compatible)
* **Data Format**: JSON (for security signatures)
* **Concepts**: Network Protocols (TCP/IP), Packet Parsing, Pointer Arithmetic, and Memory Management.

##  Project Structure
* `src/`: Implementation files (`.cpp`)
* `include/`: Header files (`.hpp`)
* `rules/`: Security signatures (`signatures.json`)

##  How to Setup & Run
1.  **Install Npcap**: Download and install the [Npcap driver](https://npcap.com/#download) with "WinPcap API-compatible mode" enabled.
2.  **Compile**: Run the following command in your terminal:
    ```bash
    g++ src/*.cpp -o NetGuard.exe -I"./include" -I"./npcap/Include" -L"./npcap/Lib/x64" -lwpcap -lws2_32
    ```
3.  **Run**: Open your terminal as **Administrator** and execute:
    ```bash
    ./NetGuard.exe
    ```