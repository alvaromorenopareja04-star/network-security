#!/bin/bash
# =============================================================================
# Firewall for DMZ servers (http / dns / ntp / ftp)
# =============================================================================
# Enforces the "respond only, never initiate" policy at the host level.
# This is a defence-in-depth layer: even if a router rule is misconfigured,
# the server itself will refuse to open new outbound connections.
#
# Run on: http (10.12.0.10), dns (10.12.0.20),
#         ntp  (10.12.0.30), ftp (10.12.0.40)
# =============================================================================

HOSTNAME=$(hostname)
echo "[$HOSTNAME] Applying DMZ host firewall..."

nft flush ruleset

nft add table inet dmz_filter

# ── INPUT chain — accept replies + expected service ports ────────────────────
nft add chain inet dmz_filter input  { type filter hook input  priority 0 \; policy drop \; }
nft add chain inet dmz_filter output { type filter hook output priority 0 \; policy drop \; }

# Always allow established/related (incoming replies to our outbound, loopback)
nft add rule inet dmz_filter input  ct state established,related accept
nft add rule inet dmz_filter output ct state established,related accept
nft add rule inet dmz_filter input  iifname lo accept
nft add rule inet dmz_filter output oifname lo accept

# Allow ICMP echo-request (so we can be pinged — required by policy)
nft add rule inet dmz_filter input ip protocol icmp icmp type echo-request accept
# Allow ICMP echo-reply outbound (response to pings)
nft add rule inet dmz_filter output ip protocol icmp icmp type echo-reply accept

# ── Service-specific INPUT rules ──────────────────────────────────────────────
case "$HOSTNAME" in
  http)
    nft add rule inet dmz_filter input tcp dport { 80, 443, 22 } ct state new accept
    ;;
  dns)
    nft add rule inet dmz_filter input udp dport 53 accept
    nft add rule inet dmz_filter input tcp dport 53 ct state new accept
    ;;
  ntp)
    nft add rule inet dmz_filter input udp dport 123 accept
    nft add rule inet dmz_filter input tcp dport 22 ct state new accept
    ;;
  ftp)
    nft add rule inet dmz_filter input tcp dport { 20, 21, 22 } ct state new accept
    ;;
esac

# ── OUTPUT chain — BLOCK new outbound connections (reply-only) ────────────────
# established,related already accepted above.
# Drop everything else (no new outbound TCP/UDP/ICMP requests).
nft add rule inet dmz_filter output drop

echo "[$HOSTNAME] DMZ host firewall applied."
nft list ruleset
