#!/bin/bash
# Simple script to detect potential SYN floods/Scans in real-time
INTERFACE="eth0"
THRESHOLD=100

echo "[*] Monitoring interface $INTERFACE for SYN Scans..."

# Run tshark to capture SYN packets for 10 seconds and log the source IPs
sudo tshark -i $INTERFACE -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src -a duration:10 > /tmp/syn_log.txt 2>/dev/null

# Count the number of SYN packets from each IP
SCANNER=$(sort /tmp/syn_log.txt | uniq -c | sort -nr | head -n 1)
COUNT=$(echo $SCANNER | awk '{print $1}')
IP=$(echo $SCANNER | awk '{print $2}')

# Check if the threshold is exceeded
if [ ! -z "$COUNT" ] && [ "$COUNT" -gt "$THRESHOLD" ]; then
    echo "[!] ALERT: Potential Port Scan Detected from $IP ($COUNT SYN packets in 10s)"
    echo "$(date): Scan from $IP" >> ../logs/alerts.log
else
    echo "[+] Traffic normal. No scans detected."
fi
