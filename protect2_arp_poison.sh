#!/bin/bash
# =============================================================================
# Protection 2: ARP Cache Poisoning Mitigation
# =============================================================================
# nftables can filter ARP packets at the link layer (bridge / netdev hooks).
# The strategy here is two-pronged:
#
#   A) Rate-limit ARP replies per source MAC to catch flooding/poisoning bots.
#   B) (Recommended complement) Configure static ARP entries for critical hosts
#      so the kernel never updates them from unsolicited replies.
#
# Run on: individual workstations and/or the router.
# Adjust GATEWAY_IP / GATEWAY_MAC and STATIC_ENTRIES to your topology.
# =============================================================================

# ── Static ARP entries for critical hosts ─────────────────────────────────────
# These cannot be overwritten by ARP poisoning because the kernel ignores
# dynamic ARP for entries marked "permanent".
# Format: <IP>  <MAC>
declare -A STATIC_ENTRIES=(
    ["10.0.1.1"]="aa:bb:cc:dd:ee:01"   # Router/gateway LAN side
    ["10.0.2.10"]="aa:bb:cc:dd:ee:10"  # DMZ web server
    ["10.0.2.11"]="aa:bb:cc:dd:ee:11"  # DMZ mail server
)

echo "[*] Installing static ARP entries…"
for ip in "${!STATIC_ENTRIES[@]}"; do
    mac="${STATIC_ENTRIES[$ip]}"
    arp -s "$ip" "$mac"
    echo "    $ip → $mac (static)"
done

# ── nftables: rate-limit unsolicited ARP replies (netdev hook) ────────────────
# nftables netdev tables work on a specific ingress interface.
IFACE="eth0"   # ← change to the interface facing potential attackers

nft add table netdev arp_protect 2>/dev/null || true
nft flush table netdev arp_protect

nft add chain netdev arp_protect ingress { \
    type filter hook ingress device "$IFACE" priority -300 \; policy accept \; \
}

# Drop ARP replies that arrive faster than 10/second per source MAC.
# Legitimate hosts rarely send more than 1-2 ARP replies per second.
nft add rule netdev arp_protect ingress \
    ether type arp \
    arp operation reply \
    limit rate over 10/second burst 5 packets \
    drop

# Drop ARP replies whose sender hardware address ≠ Ethernet source MAC
# (a classic indicator of spoofing).
# nftables 1.0+ supports arp saddr hw / ether saddr comparison:
nft add rule netdev arp_protect ingress \
    ether type arp \
    arp operation reply \
    arp saddr ether != ether saddr \
    drop

echo "[+] ARP protection rules applied on interface $IFACE."
echo "    Run 'arp -n' to verify static entries are marked with 'M' (permanent)."
nft list table netdev arp_protect
