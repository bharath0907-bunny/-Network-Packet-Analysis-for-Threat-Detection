#!/usr/bin/env python3
"""
Advanced PCAP Analysis Tool
Requires Scapy: sudo apt install python3-scapy
"""
import sys

try:
    from scapy.all import rdpcap, TCP, IP
except ImportError:
    print("[!] Scapy library is not installed.")
    print("[*] Please run: sudo apt install python3-scapy")
    sys.exit(1)

def analyze_pcap(file_path):
    print(f"[*] Loading and analyzing {file_path}...")
    try:
        packets = rdpcap(file_path)
    except FileNotFoundError:
        print(f"[!] Error: File '{file_path}' not found.")
        return

    print(f"[+] Total packets captured: {len(packets)}")
    
    syn_counts = {}
    arp_table = {}
    dns_queries = []
    tcp_count = 0
    udp_count = 0
    icmp_count = 0
    arp_count = 0
    
    for pkt in packets:
        # 1. ARP Spoofing Detection
        if 'ARP' in pkt and pkt['ARP'].op == 2: # ARP Reply
            arp_count += 1
            ip_src = pkt['ARP'].psrc
            mac_src = pkt['ARP'].hwsrc
            if ip_src in arp_table and arp_table[ip_src] != mac_src:
                print(f"[!] ALERT: Potential ARP Spoofing! IP {ip_src} is claimed by {mac_src} and {arp_table[ip_src]}")
            arp_table[ip_src] = mac_src

        if IP in pkt:
            # 2. Protocol Breakdown
            proto = pkt[IP].proto
            if proto == 6: # TCP
                tcp_count += 1
                if TCP in pkt and pkt[TCP].flags == 'S':
                    src_ip = pkt[IP].src
                    syn_counts[src_ip] = syn_counts.get(src_ip, 0) + 1
            elif proto == 17: # UDP
                udp_count += 1
                # 3. DNS Anomaly Detection
                if 'DNS' in pkt and pkt['DNS'].qr == 0: # DNS Query
                    query_name = pkt['DNS'].qd.qname.decode()
                    dns_queries.append(query_name)
                    if len(query_name) > 50:
                        print(f"[!] ALERT: Unusual DNS Query length ({len(query_name)} chars): {query_name}")
            elif proto == 1: # ICMP
                icmp_count += 1

    print("\n[*] Protocol Breakdown:")
    print("------------------------")
    print(f"TCP Packets:  {tcp_count}")
    print(f"UDP Packets:  {udp_count}")
    print(f"ICMP Packets: {icmp_count}")
    print(f"ARP Packets:  {arp_count}")

    print("\n[*] Threat Detection Results:")
    print("-------------------------------")
    
    # Port Scan Summary
    if syn_counts:
        found_scan = False
        for ip, count in syn_counts.items():
            if count > 50:
                print(f"[!] ALERT: Port Scan detected from {ip} ({count} SYN packets)")
                found_scan = True
        if not found_scan:
            print("[+] No Port Scanning patterns found.")
    
    # DNS Summary
    if dns_queries:
        print(f"[+] Total DNS Queries analyzed: {len(dns_queries)}")
    
    print("\n[***] Security Audit Complete [***]")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 analyze_pcap.py <path_to_pcap_file>")
        sys.exit(1)
    
    analyze_pcap(sys.argv[1])
