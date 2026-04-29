#!/bin/bash
# =============================================================================
# Protection 3: SSH Brute-Force Mitigation (nftables)
# =============================================================================
# Implements a "jail"-style protection entirely within nftables using
# named sets and meters, WITHOUT relying on fail2ban or other external tools.
#
# Strategy:
#   1. Rate-limit SSH new connections per source IP (e.g. max 3/minute).
#   2. Automatically block IPs that exceed the threshold (stored in a named set).
#   3. After a configurable timeout the set entry expires and the IP is freed.
#
# Run on: the SSH server (DMZ host or any workstation with sshd).
# =============================================================================

BLOCK_TIMEOUT="5m"    # How long a brute-forcing IP is blocked
RATE_LIMIT="3/minute" # Allowed new SSH connections per source IP per minute
RATE_BURST=5          # Burst tolerance

nft add table inet ssh_protect 2>/dev/null || true
nft flush table inet ssh_protect

# ── Named set: blocked IPs (auto-expire after BLOCK_TIMEOUT) ─────────────────
nft add set inet ssh_protect blocklist {  \
    type ipv4_addr \;                      \
    flags dynamic, timeout \;             \
    timeout "$BLOCK_TIMEOUT" \;           \
}

# ── Input chain (higher priority than base policy) ───────────────────────────
nft add chain inet ssh_protect input { \
    type filter hook input priority -5 \; policy accept \; \
}

# ── Rule 1: drop any IP already in the blocklist ─────────────────────────────
nft add rule inet ssh_protect input \
    ip saddr @blocklist drop

# ── Rule 2: rate-limit new SSH connections and add offenders to blocklist ─────
nft add rule inet ssh_protect input \
    tcp dport 22 ct state new \
    add @blocklist { ip saddr limit rate over "$RATE_LIMIT" burst "$RATE_BURST" packets } \
    drop

# ── Optional: only allow SSH from the LAN (extra hardening for DMZ servers) ──
# Uncomment and adjust if you want to restrict SSH to management IPs only:
# LAN_NET="10.0.1.0/24"
# nft add rule inet ssh_protect input \
#     tcp dport 22 ip saddr != "$LAN_NET" ct state new drop

echo "[+] SSH brute-force protection applied."
echo "    Block timeout : $BLOCK_TIMEOUT"
echo "    Rate limit    : $RATE_LIMIT (burst $RATE_BURST)"
echo ""
echo "Monitor blocked IPs with:"
echo "    nft list set inet ssh_protect blocklist"
nft list table inet ssh_protect
