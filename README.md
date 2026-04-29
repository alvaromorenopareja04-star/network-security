# Enterprise Network Security Project

## Topology

```
  internet (10.2.0.2)
       |
   [r2-eth0: 10.2.0.1]
       r2
   [r2-eth12: 10.12.0.2]
       |
      [s2] ──── http  (10.12.0.10)
       |    ──── dns   (10.12.0.20)
       |    ──── ntp   (10.12.0.30)
       |    ──── ftp   (10.12.0.40)
   [r1-eth12: 10.12.0.1]
       r1
   [r1-eth0: 10.1.0.1]
       |
      [s1] ──── ws2 (10.1.0.2)
            ──── ws3 (10.1.0.3)
```

| Zone         | Subnet         | Hosts                              |
|--------------|----------------|------------------------------------|
| LAN          | 10.1.0.0/24    | ws2 (10.1.0.2), ws3 (10.1.0.3)    |
| DMZ          | 10.12.0.0/24   | http/dns/ntp/ftp (10.12.0.10–40)  |
| Internet     | 10.2.0.0/24    | internet (10.2.0.2)                |

---

## 1 — Start the topology

```bash
sudo python3 topo.py          # opens Mininet CLI
sudo python3 topo.py -p       # pingall test then exit
```

---

## 2 — Basic Enterprise Firewall

**Policy:**

| Source       | Destination  | Allowed?                              |
|--------------|--------------|---------------------------------------|
| Workstations | Anywhere     | ✅ Full (ping + new connections)       |
| DMZ servers  | Anywhere new | ❌ Reply-only (ct state established)  |
| Internet     | DMZ servers  | ✅ Ping + new connections              |
| Internet     | Workstations | ❌ Blocked                            |

**Deployment — run in Mininet CLI:**

```
mininet> r1 bash firewall/firewall_r1.sh
mininet> r2 bash firewall/firewall_r2.sh
mininet> http bash firewall/firewall_dmz.sh
mininet> dns  bash firewall/firewall_dmz.sh
mininet> ntp  bash firewall/firewall_dmz.sh
mininet> ftp  bash firewall/firewall_dmz.sh
```

Or use the dispatcher (auto-detects hostname):
```
mininet> r1   bash firewall/basic_protection.sh
mininet> r2   bash firewall/basic_protection.sh
mininet> http bash firewall/basic_protection.sh
```

**After activation `pingall` will NOT fully succeed — that is expected.**

Verify correct policy:
```
mininet> ws2 ping -c2 10.12.0.10    # ✅ workstation → DMZ
mininet> ws2 ping -c2 10.2.0.2     # ✅ workstation → internet
mininet> internet ping -c2 10.12.0.10  # ✅ internet → DMZ
mininet> internet ping -c2 10.1.0.2   # ❌ internet → LAN (blocked)
mininet> http curl http://10.1.0.2    # ❌ DMZ initiating (blocked)
```

---

## 3 — Attacks & Protections

> **Testing order:** run the attack first (observe effect), then apply protection and re-run.

---

### Attack 1 — SYN Flood DoS

| | |
|---|---|
| **Script** | `attacks/attack1_syn_flood.py` |
| **Protection** | `protection/protect1_syn_flood.sh` |
| **Attacker** | `internet` (10.2.0.2) |
| **Target** | `http` (10.12.0.10:80) |

**How it works:** Floods the target with TCP SYN packets from spoofed random source IPs, exhausting the half-open connection table. Legitimate clients get no response.

```bash
# Attack
mininet> internet sudo python3 attacks/attack1_syn_flood.py \
           --target 10.12.0.10 --port 80 --count 10000 --verbose

# Protection (on the http server or r2)
mininet> http sudo bash protection/protect1_syn_flood.sh
```

**Protection mechanism:** Rate-limits new TCP connections per source IP (>5/s → drop), enforces a global cap on port 80, and drops packets with bogus TCP flag combinations.

---

### Attack 2 — ARP Cache Poisoning (MitM)

| | |
|---|---|
| **Script** | `attacks/attack2_arp_poison.py` |
| **Protection** | `protection/protect2_arp_poison.sh` |
| **Attacker** | `ws2` (10.1.0.2) |
| **Victims** | `ws3` (10.1.0.3) ↔ `r1` gateway (10.1.0.1) |

**How it works:** Continuously sends unsolicited ARP replies to two victims, associating the attacker's MAC with the other's IP. All traffic between them is redirected through the attacker (Man-in-the-Middle).

```bash
# Attack (from ws2, poisons ws3 ↔ r1)
mininet> ws2 sudo python3 attacks/attack2_arp_poison.py \
           --victim1 10.1.0.3 --victim2 10.1.0.1 --iface ws2-eth0
# Ctrl+C restores ARP tables automatically

# Protection (on ws3 and r1)
mininet> ws3 sudo bash protection/protect2_arp_poison.sh
mininet> r1  sudo bash protection/protect2_arp_poison.sh
```

**Protection mechanism:** Installs static ARP entries for critical hosts (immune to dynamic updates) and adds a netdev ingress rule that drops ARP replies whose sender MAC ≠ Ethernet source MAC.

---

### Attack 3 — SSH Brute-Force

| | |
|---|---|
| **Script** | `attacks/attack3_ssh_bruteforce.py` |
| **Protection** | `protection/protect3_ssh_bruteforce.sh` |
| **Attacker** | `internet` (10.2.0.2) or `ws2` |
| **Targets** | `http` (10.12.0.10), `ntp` (10.12.0.30), `ftp` (10.12.0.40) |

**How it works:** Uses Paramiko (Python SSH library) to iterate over a password wordlist. No external tools (Hydra, Medusa) used.

```bash
# Attack
mininet> internet sudo python3 attacks/attack3_ssh_bruteforce.py \
           --target 10.12.0.10 --user root --wordlist passwords.txt

# Protection (on the target server)
mininet> http sudo bash protection/protect3_ssh_bruteforce.sh

# Monitor blocked IPs live
mininet> http nft list set inet ssh_protect blocklist
```

**Protection mechanism:** Pure-nftables "jail" using dynamic named sets with TTL. IPs exceeding 3 new SSH connections/minute are auto-blocked for 5 minutes, then automatically released.

---

### Attack 4 — Smurf (Reflected Amplification DDoS)

| | |
|---|---|
| **Script** | `attacks/attack4_smurf.py` |
| **Protection** | `protection/protect4_smurf.sh` |
| **Attacker** | `internet` (10.2.0.2) |
| **Victim** | `ws2` (10.1.0.2) |
| **Amplifier** | broadcast 10.12.0.255 (all DMZ hosts reply) |

**How it works:** Sends ICMP echo-requests to the DMZ broadcast address with the source IP spoofed to the victim's address. Every DMZ host replies to the victim → amplified flood.

```bash
# Attack
mininet> internet sudo python3 attacks/attack4_smurf.py \
           --victim 10.1.0.2 --broadcast 10.12.0.255 --count 500 --verbose

# Protection (on r2 to block amplification; on ws2 to rate-limit flood)
mininet> r2  sudo bash protection/protect4_smurf.sh
mininet> ws2 sudo bash protection/protect4_smurf.sh
```

**Protection mechanism:** r2 blocks ICMP echo-requests destined for broadcast addresses (stops amplification). Victim-side rate-limits inbound ICMP echo-replies to 10 pps.

---

### Attack 5 — TCP SYN Port Scan (Reconnaissance)

| | |
|---|---|
| **Script** | `attacks/attack5_port_scan.py` |
| **Protection** | `protection/protect5_port_scan.sh` |
| **Attacker** | `internet` (10.2.0.2) |
| **Targets** | Any DMZ server |

**How it works:** Half-open SYN scan — sends SYN, detects open ports from SYN-ACK replies, immediately sends RST without completing the handshake. Implemented from scratch with Scapy (no nmap).

```bash
# Attack — scan http server ports 1-1024
mininet> internet sudo python3 attacks/attack5_port_scan.py \
           --target 10.12.0.10 --ports 1-1024

# Protection (on target server or r2)
mininet> http sudo bash protection/protect5_port_scan.sh

# Monitor detected scanners
mininet> http nft list set inet portscan_protect scanners
```

**Protection mechanism:** Drops packets with invalid TCP flag combinations (NULL, FIN, XMAS, SYN+FIN scans) and auto-blocks IPs that initiate >20 new TCP connections/second for 10 minutes.

---

## File Index

```
network-security/
├── topo.py                            # Mininet topology (provided)
├── README.md                          # This file
├── firewall/
│   ├── basic_protection.sh            # Entry point (auto-detects host)
│   ├── firewall_r1.sh                 # Rules for r1 (LAN router)
│   ├── firewall_r2.sh                 # Rules for r2 (Internet router)
│   └── firewall_dmz.sh                # Rules for DMZ servers
├── attacks/
│   ├── attack1_syn_flood.py           # SYN Flood DoS
│   ├── attack2_arp_poison.py          # ARP Cache Poisoning MitM
│   ├── attack3_ssh_bruteforce.py      # SSH Brute-Force (Paramiko)
│   ├── attack4_smurf.py               # Smurf Reflected DDoS
│   └── attack5_port_scan.py           # TCP SYN Port Scan
└── protection/
    ├── protect1_syn_flood.sh          # Rate-limit + flag checks
    ├── protect2_arp_poison.sh         # Static ARP + netdev rules
    ├── protect3_ssh_bruteforce.sh     # Dynamic blocklist with TTL
    ├── protect4_smurf.sh              # Block broadcast + rate-limit
    └── protect5_port_scan.sh          # Flag anomaly + rate detection
```

## Dependencies

```bash
pip install scapy paramiko
```
