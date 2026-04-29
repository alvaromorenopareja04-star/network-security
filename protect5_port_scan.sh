#!/bin/bash
# =============================================================================
# Protection 5: Port Scan Detection & Blocking (nftables)
# =============================================================================
# Detects and blocks port scanners using two techniques:
#
#   1. TCP flag anomaly detection — drops packets with invalid flag combos
#      used by stealth scanners (FIN, XMAS, NULL, SYN+FIN…).
#
#   2. Port-scan rate detection — an IP that hits more than N DISTINCT ports
#      per second is classified as a scanner and added to a blocklist.
#      Implemented via nftables meters (per-IP connection rate on new flows).
#
# Run on: DMZ servers and/or the router.
# =============================================================================

BLOCK_TIMEOUT="10m"    # How long a detected scanner stays blocked
SCAN_RATE="20/second"  # New connections/second threshold to trigger block
RATE_BURST=10

nft add table inet portscan_protect 2>/dev/null || true
nft flush table inet portscan_protect

# ── Blocklist set ─────────────────────────────────────────────────────────────
nft add set inet portscan_protect scanners { \
    type ipv4_addr \;                         \
    flags dynamic, timeout \;                \
    timeout "$BLOCK_TIMEOUT" \;              \
}

# ── Input chain ───────────────────────────────────────────────────────────────
nft add chain inet portscan_protect input { \
    type filter hook input priority -10 \; policy accept \; \
}

# ── 1. Drop IPs already flagged as scanners ───────────────────────────────────
nft add rule inet portscan_protect input \
    ip saddr @scanners drop

# ── 2. TCP flag anomaly: NULL scan (no flags) ─────────────────────────────────
nft add rule inet portscan_protect input \
    ip protocol tcp \
    tcp flags == 0x00 \
    add @scanners { ip saddr } drop

# ── 3. TCP flag anomaly: FIN scan (only FIN set) ─────────────────────────────
nft add rule inet portscan_protect input \
    ip protocol tcp \
    tcp flags \& \(fin\|ack\) == fin \
    ct state new \
    add @scanners { ip saddr } drop

# ── 4. TCP flag anomaly: XMAS scan (FIN+PSH+URG) ─────────────────────────────
nft add rule inet portscan_protect input \
    ip protocol tcp \
    tcp flags \& \(fin\|psh\|urg\) == fin\|psh\|urg \
    add @scanners { ip saddr } drop

# ── 5. TCP flag anomaly: SYN+FIN ─────────────────────────────────────────────
nft add rule inet portscan_protect input \
    ip protocol tcp \
    tcp flags \& \(syn\|fin\) == syn\|fin \
    add @scanners { ip saddr } drop

# ── 6. Rate-based detection: too many new connections → scanner ───────────────
nft add rule inet portscan_protect input \
    ip protocol tcp ct state new \
    add @scanners { ip saddr limit rate over "$SCAN_RATE" burst "$RATE_BURST" packets } \
    drop

echo "[+] Port-scan protection applied."
echo "    Scan rate threshold : $SCAN_RATE (burst $RATE_BURST)"
echo "    Scanner block time  : $BLOCK_TIMEOUT"
echo ""
echo "Monitor detected scanners with:"
echo "    nft list set inet portscan_protect scanners"
nft list table inet portscan_protect
