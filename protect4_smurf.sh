#!/bin/bash
# =============================================================================
# Protection 4: Smurf / ICMP Reflected Amplification Mitigation (nftables)
# =============================================================================
# Two complementary rules:
#
#   A) On the ROUTER: block outgoing ICMP echo-requests that are directed to
#      broadcast addresses (prevents the amplification network from being used).
#
#   B) On the VICTIM (or router facing the victim): rate-limit incoming ICMP
#      echo-replies to absorb/drop the flood before it saturates the host.
#
# Run BOTH sections for full coverage.
# =============================================================================

# ──────────────────────────────────────────────────────────────────────────────
# SECTION A — Router: block directed broadcast ICMP (stop being an amplifier)
# ──────────────────────────────────────────────────────────────────────────────
# Deploy on the ROUTER between Internet and DMZ/LAN.

echo "[*] Applying Section A: block directed-broadcast ICMP on router…"

nft add table inet smurf_router 2>/dev/null || true
nft flush table inet smurf_router

nft add chain inet smurf_router forward { \
    type filter hook forward priority -5 \; policy accept \; \
}

# Drop ICMP echo-requests destined for broadcast addresses (x.x.x.255 / x.x.x.0)
nft add rule inet smurf_router forward \
    ip protocol icmp \
    icmp type echo-request \
    ip daddr & 0.0.0.255 == 0.0.0.255 \
    drop

nft add rule inet smurf_router forward \
    ip protocol icmp \
    icmp type echo-request \
    ip daddr & 0.0.0.255 == 0.0.0.0 \
    drop

# Kernel-level: disable processing of directed broadcasts on all interfaces
# (belt-and-suspenders — nftables rule above is the primary control)
for iface in /proc/sys/net/ipv4/conf/*/bc_forwarding; do
    echo 0 > "$iface" 2>/dev/null
done
sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1 > /dev/null

echo "    ✓ Directed broadcast ICMP blocked."

# ──────────────────────────────────────────────────────────────────────────────
# SECTION B — Victim / edge router: rate-limit incoming ICMP echo-replies
# ──────────────────────────────────────────────────────────────────────────────
echo "[*] Applying Section B: rate-limit inbound ICMP echo-replies (victim side)…"

nft add table inet smurf_victim 2>/dev/null || true
nft flush table inet smurf_victim

nft add chain inet smurf_victim input { \
    type filter hook input priority -5 \; policy accept \; \
}

# Allow only 10 ICMP echo-replies per second (burst 20); drop the rest.
# Legitimate ping traffic rarely exceeds a handful per second.
nft add rule inet smurf_victim input \
    ip protocol icmp \
    icmp type echo-reply \
    limit rate over 10/second burst 20 packets \
    drop

echo "    ✓ ICMP echo-reply rate limited to 10 pps (burst 20)."
echo ""
echo "[+] Smurf protection applied."
nft list ruleset | grep -A5 "smurf"
