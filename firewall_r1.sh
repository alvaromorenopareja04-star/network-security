#!/bin/bash
# =============================================================================
# Firewall for r1 — LAN router
# =============================================================================
# Interfaces:
#   r1-eth0  : 10.1.0.1/24  — faces workstations (ws2, ws3)
#   r1-eth12 : 10.12.0.1/24 — faces DMZ + transit to r2/internet
#
# Policies enforced here:
#   1. Workstations (10.1.0.0/24) may send to anyone → ALLOW forward from eth0
#   2. Internet (10.2.0.0/24) must NOT reach workstations → DROP forward
#      from eth12 destined to 10.1.0.0/24 (from internet src)
#   3. DMZ servers may not initiate new connections to workstations → DROP
#   4. Established/related traffic always flows freely (stateful).
# =============================================================================

LAN_NET="10.1.0.0/24"
DMZ_NET="10.12.0.0/24"
INET_NET="10.2.0.0/24"

LAN_IF="r1-eth0"
TRANSIT_IF="r1-eth12"

echo "[r1] Flushing ruleset..."
nft flush ruleset

nft add table inet filter

# ── Base chains ───────────────────────────────────────────────────────────────
nft add chain inet filter input   { type filter hook input   priority 0 \; policy drop \; }
nft add chain inet filter forward { type filter hook forward priority 0 \; policy drop \; }
nft add chain inet filter output  { type filter hook output  priority 0 \; policy accept \; }

# ── Stateful: always allow established/related ────────────────────────────────
nft add rule inet filter input   ct state established,related accept
nft add rule inet filter forward ct state established,related accept

# ── Loopback ──────────────────────────────────────────────────────────────────
nft add rule inet filter input iifname lo accept

# ── Allow SSH/ICMP to r1 itself from LAN (management) ────────────────────────
nft add rule inet filter input iifname "$LAN_IF" accept

# ── FORWARD rules ─────────────────────────────────────────────────────────────

# Rule 1: Workstations → anywhere (full outbound access)
nft add rule inet filter forward \
    iifname "$LAN_IF" ip saddr "$LAN_NET" accept

# Rule 2: Internet → Workstations — BLOCK
# (internet packets arrive on transit_if with src 10.2.0.0/24)
nft add rule inet filter forward \
    iifname "$TRANSIT_IF" ip saddr "$INET_NET" \
    ip daddr "$LAN_NET" drop

# Rule 3: DMZ servers initiating NEW connections to workstations — BLOCK
nft add rule inet filter forward \
    iifname "$TRANSIT_IF" ip saddr "$DMZ_NET" \
    ip daddr "$LAN_NET" ct state new drop

# Rule 4: DMZ/Internet → DMZ (DMZ-internal or responses) — allow
#         This handles replies from DMZ servers to internet clients, etc.
nft add rule inet filter forward \
    iifname "$TRANSIT_IF" oifname "$TRANSIT_IF" accept

echo "[r1] Firewall rules applied."
nft list ruleset
