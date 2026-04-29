#!/bin/bash
# =============================================================================
# Firewall for r2 — Internet-facing router
# =============================================================================
# Interfaces:
#   r2-eth0  : 10.2.0.1/24  — faces internet host (10.2.0.2)
#   r2-eth12 : 10.12.0.2/24 — faces DMZ (10.12.0.0/24) and transit to r1/LAN
#
# Policies enforced here:
#   1. Internet → DMZ servers (10.12.0.0/24) : ALLOW (ping + new connections)
#   2. Internet → Workstations (10.1.0.0/24) : BLOCK
#   3. DMZ servers → internet (new outbound)  : BLOCK (reply only)
#   4. Workstations → internet                : ALLOW (replies pass via ct state)
# =============================================================================

LAN_NET="10.1.0.0/24"
DMZ_NET="10.12.0.0/24"

INET_IF="r2-eth0"
TRANSIT_IF="r2-eth12"

echo "[r2] Flushing ruleset..."
nft flush ruleset

nft add table inet filter

# ── Base chains ───────────────────────────────────────────────────────────────
nft add chain inet filter input   { type filter hook input   priority 0 \; policy drop \; }
nft add chain inet filter forward { type filter hook forward priority 0 \; policy drop \; }
nft add chain inet filter output  { type filter hook output  priority 0 \; policy accept \; }

# ── Stateful ──────────────────────────────────────────────────────────────────
nft add rule inet filter input   ct state established,related accept
nft add rule inet filter forward ct state established,related accept

# ── Loopback ──────────────────────────────────────────────────────────────────
nft add rule inet filter input iifname lo accept

# ── Allow management from transit side ───────────────────────────────────────
nft add rule inet filter input iifname "$TRANSIT_IF" accept

# ── FORWARD rules ─────────────────────────────────────────────────────────────

# Rule 1: Internet → DMZ servers — ALLOW (ping + new TCP/UDP)
nft add rule inet filter forward \
    iifname "$INET_IF" oifname "$TRANSIT_IF" \
    ip daddr "$DMZ_NET" accept

# Rule 2: Internet → Workstations — BLOCK
nft add rule inet filter forward \
    iifname "$INET_IF" oifname "$TRANSIT_IF" \
    ip daddr "$LAN_NET" drop

# Rule 3: DMZ servers initiating NEW connections to internet — BLOCK
#         (DMZ servers can only respond; ct established handles replies)
nft add rule inet filter forward \
    iifname "$TRANSIT_IF" oifname "$INET_IF" \
    ip saddr "$DMZ_NET" ct state new drop

# Rule 4: Workstations → internet — ALLOW (workstations have full outbound)
nft add rule inet filter forward \
    iifname "$TRANSIT_IF" oifname "$INET_IF" \
    ip saddr "$LAN_NET" accept

# Rule 5: Transit ↔ transit (DMZ-internal routing) — allow
nft add rule inet filter forward \
    iifname "$TRANSIT_IF" oifname "$TRANSIT_IF" accept

echo "[r2] Firewall rules applied."
nft list ruleset
