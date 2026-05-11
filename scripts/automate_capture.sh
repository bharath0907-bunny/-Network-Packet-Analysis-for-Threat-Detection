#!/bin/bash
# Script to automate packet capture
INTERFACE="eth0"
DURATION=60
OUTPUT="../captures/automated_capture_$(date +%Y%m%d_%H%M%S).pcap"

echo "[*] Starting automated packet capture on $INTERFACE for $DURATION seconds..."

# Run tshark to capture packets
sudo tshark -i $INTERFACE -a duration:$DURATION -w $OUTPUT

echo "[+] Capture complete. Saved to $OUTPUT"
