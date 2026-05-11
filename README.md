# Network Packet Analysis for Threat Detection 🛡️

A professional-grade Network Intrusion Detection System (NIDS) built on Kali Linux using Python, Bash, and Tshark. This project simulates, captures, and analyzes real-time network traffic to detect malicious patterns such as Port Scanning, ARP Spoofing, and DNS Anomalies.

## 🚀 Features
- **Real-time Monitoring:** Bash-based SYN scan detection using Tshark.
- **Advanced Python Analysis:** Deep packet inspection (DPI) using Scapy to identify MITM attacks and DNS tunneling.
- **Visual Analytics:** Automatic generation of protocol distribution charts and top-talker bar graphs using Matplotlib.
- **Automated Capture:** One-click script to capture and rotate network traffic logs.

## 📂 Project Structure
- `scripts/`: Detection and analysis engines.
- `captures/`: Store for .pcap files.
- `logs/`: Security alert logs.
- `screenshots/`: Visual traffic reports.
- `project_guide.md`: Complete implementation and technical documentation.

## 🛠️ Requirements
- Kali Linux
- Tshark / Wireshark
- Python 3
- Scapy, Matplotlib, Pandas (`sudo apt install python3-scapy python3-matplotlib python3-pandas`)

## 🚦 Quick Start
1. **Capture Traffic:** `sudo ./scripts/automate_capture.sh`
2. **Analyze Threats:** `sudo ./scripts/analyze_pcap.py ../captures/your_file.pcap`
3. **Generate Charts:** `./scripts/visual_analyzer.py ../captures/your_file.pcap`

## 📊 Sample Output
The system generates visual reports including:
- **Protocol Distribution Pie Charts**
- **Top 5 Source IP Bar Graphs**

---
*Developed as a Cyber Security Minor Project.*
