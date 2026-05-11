#!/usr/bin/env python3
import sys
import os
from collections import Counter
try:
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP
    import matplotlib.pyplot as plt
    import pandas as pd
except ImportError as e:
    print(f"[!] Missing dependency: {e}")
    print("[*] Please run: sudo apt update && sudo apt install python3-matplotlib python3-pandas -y")
    sys.exit(1)

def generate_visuals(pcap_path):
    print(f"[*] Analyzing {pcap_path} for visual report...")
    
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"[!] Error reading pcap: {e}")
        return

    protocols = []
    src_ips = []

    for pkt in packets:
        if IP in pkt:
            src_ips.append(pkt[IP].src)
            if TCP in pkt:
                protocols.append('TCP')
            elif UDP in pkt:
                protocols.append('UDP')
            elif ICMP in pkt:
                protocols.append('ICMP')
            else:
                protocols.append('Other IP')

    # Ensure the screenshots directory exists
    output_dir = "../screenshots"
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    # 1. Protocol Distribution (Pie Chart)
    proto_counts = Counter(protocols)
    if proto_counts:
        plt.figure(figsize=(8, 6))
        plt.pie(proto_counts.values(), labels=proto_counts.keys(), autopct='%1.1f%%', startangle=140, colors=['#ff9999','#66b3ff','#99ff99','#ffcc99'])
        plt.title('Network Protocol Distribution')
        plt.axis('equal')
        plt.savefig(f"{output_dir}/protocol_distribution.png")
        print(f"[+] Saved: {output_dir}/protocol_distribution.png")
        plt.close()

    # 2. Top Source IPs (Bar Chart)
    ip_counts = Counter(src_ips).most_common(5)
    if ip_counts:
        ips, counts = zip(*ip_counts)
        plt.figure(figsize=(10, 6))
        plt.bar(ips, counts, color='skyblue')
        plt.xlabel('Source IP Address')
        plt.ylabel('Packet Count')
        plt.title('Top 5 Source IP Addresses')
        plt.xticks(rotation=45)
        plt.tight_layout()
        plt.savefig(f"{output_dir}/top_ips.png")
        print(f"[+] Saved: {output_dir}/top_ips.png")
        plt.close()

    print("\n[***] Visual analysis complete! Check the 'screenshots' folder for results. [***]")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 visual_analyzer.py <path_to_pcap>")
        sys.exit(1)
    
    generate_visuals(sys.argv[1])
