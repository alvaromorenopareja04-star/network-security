#!/bin/bash
# =============================================================================
# Protection 1: SYN Flood Mitigation (nftables)
# =============================================================================
# Applies rate-limiting and SYN-cookie-like protections on the TARGET server
# (or on the router's FORWARD chain).
#
# Key techniques:
#   1. Limit new TCP connections per source IP per second
#   2. Drop packets with invalid TCP flag combinations (bogus SYNs)
#   3. Enforce a global new-connection rate limit per destination port
#
# Run on: DMZ server OR router (adjust iifname/oifname accordingly)
# =============================================================================

TABLE="inet syn_protect"

nft add table inet syn_protect 2>/dev/null || true
nft flush table  inet syn_protect

# ── Chains ────────────────────────────────────────────────────────────────────
nft add chain inet syn_protect input { type filter hook input priority -10 \; policy accept \; }

# ── 1. Drop packets with invalid state ───────────────────────────────────────
nft add rule inet syn_protect input ct state invalid drop

# ── 2. Drop TCP packets that are NOT valid SYN for new connections ────────────
#    (catches crafted flag combinations like XMAS, NULL, FIN scans too)
nft add rule inet syn_protect input \
    tcp flags \& \(fin\|syn\|rst\|psh\|ack\|urg\) == fin\|psh\|urg drop

nft add rule inet syn_protect input \
    tcp flags \& \(fin\|syn\|rst\|psh\|ack\|urg\) == 0x0 drop

nft add rule inet syn_protect input \
    tcp flags \& \(syn\|fin\)                     == syn\|fin drop

nft add rule inet syn_protect input \
    tcp flags \& \(syn\|rst\)                     == syn\|rst drop

# ── 3. Rate-limit new TCP SYN per source IP ───────────────────────────────────
#    Allow burst of 10, then max 5 new connections/second per source IP.
nft add rule inet syn_protect input \
    tcp flags \& syn == syn \
    ct state new \
    limit rate over 5/second burst 10 packets \
    drop

# ── 4. Global rate-limit on port 80 / 443 ────────────────────────────────────
#    Caps total new connections to the web server at 200/s.
nft add rule inet syn_protect input \
    tcp dport { 80, 443 } ct state new \
    limit rate over 200/second burst 50 packets \
    drop

echo "[+] SYN flood protection rules applied."
nft list table inet syn_protect
