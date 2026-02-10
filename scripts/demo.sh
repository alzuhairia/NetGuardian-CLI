#!/usr/bin/env bash
# demo.sh - Simulated NetGuardian-CLI usage session.

set -euo pipefail

CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}--- Starting NetGuardian-CLI demo ---${NC}"
sleep 1

echo -e "\n${CYAN}1) Quick connectivity check (google.com)...${NC}"
netguardian quick-scan google.com || true

echo -e "\n${CYAN}2) Offline PCAP analysis demo...${NC}"
if command -v python3 >/dev/null 2>&1; then
  python3 -c "from scapy.all import wrpcap, IP, ICMP; wrpcap('sample.pcap', [IP(dst='8.8.8.8')/ICMP()]*50)"
elif command -v python >/dev/null 2>&1; then
  python -c "from scapy.all import wrpcap, IP, ICMP; wrpcap('sample.pcap', [IP(dst='8.8.8.8')/ICMP()]*50)"
else
  echo "Python is not available; skipping pcap generation."
fi

if [[ -f sample.pcap ]]; then
  netguardian pcap-analyze sample.pcap --top 3 || true
fi

echo -e "\n${CYAN}3) Short interface monitoring (5 iterations)...${NC}"
netguardian interface-monitor --iterations 5 || true

echo -e "\n${CYAN}--- Demo complete ---${NC}"
rm -f sample.pcap
