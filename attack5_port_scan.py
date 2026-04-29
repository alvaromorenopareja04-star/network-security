#!/usr/bin/env python3
"""
Attack 5: TCP SYN Port Scan (Reconnaissance)
=============================================
Half-open SYN scan — discovers open ports without completing the handshake.
Implemented with Scapy, no nmap.

Topology context:
  Attacker : internet (10.2.0.2)  OR  ws2/ws3
  Targets  : http 10.12.0.10, dns 10.12.0.20, ntp 10.12.0.30, ftp 10.12.0.40

Usage:
  sudo python3 attack5_port_scan.py --target 10.12.0.10
  sudo python3 attack5_port_scan.py --target 10.12.0.40 --ports 1-1024
  sudo python3 attack5_port_scan.py --target 10.12.0.20 --ports 22,53,80,443
"""

import argparse
from scapy.all import IP, TCP, sr1, conf, RandShort

conf.verb = 0

WELL_KNOWN = {21:"ftp",22:"ssh",25:"smtp",53:"dns",80:"http",
              110:"pop3",123:"ntp",143:"imap",443:"https",
              3306:"mysql",5432:"postgres",8080:"http-alt"}

def parse_ports(s):
    ports = []
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))

def scan(target, ports, timeout):
    results = {}
    sp = int(RandShort())
    for port in ports:
        r = sr1(IP(dst=target)/TCP(sport=sp, dport=port, flags="S"),
                timeout=timeout, verbose=False)
        if r is None:
            results[port] = "filtered"
        elif r.haslayer(TCP):
            if r[TCP].flags & 0x12 == 0x12:   # SYN-ACK
                sr1(IP(dst=target)/TCP(sport=sp, dport=port, flags="R"),
                    timeout=0.1, verbose=False)
                results[port] = "open"
            elif r[TCP].flags & 0x04:           # RST
                results[port] = "closed"
            else:
                results[port] = "filtered"
        else:
            results[port] = "filtered"
    return results

def main():
    ap = argparse.ArgumentParser(description="TCP SYN Port Scanner (Scapy, no nmap)")
    ap.add_argument("--target",  default="10.12.0.10",  help="Target IP (default: http server)")
    ap.add_argument("--ports",   default="1-1024",       help="Port range or list (default: 1-1024)")
    ap.add_argument("--timeout", type=float, default=0.5,help="Per-port timeout (default: 0.5s)")
    args = ap.parse_args()

    ports = parse_ports(args.ports)
    print(f"[*] Scanning {args.target} — {len(ports)} ports…")
    results = scan(args.target, ports, args.timeout)

    open_ports = [(p, s) for p, s in results.items() if s == "open"]
    print(f"\n{'PORT':<8} {'STATE':<10} SERVICE")
    print("-" * 32)
    for port, _ in sorted(open_ports):
        print(f"{port:<8} {'open':<10} {WELL_KNOWN.get(port, '?')}")

    counts = {s: sum(1 for v in results.values() if v == s) for s in ("open","closed","filtered")}
    print(f"\nSummary: {counts['open']} open, {counts['closed']} closed, {counts['filtered']} filtered")

if __name__ == "__main__":
    main()
