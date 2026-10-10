#!/bin/sh
# Option A gateway: FORWARD chain + ipset (PROJECT_SPEC Section 9). Lab only.
set -eu

IPSET_NAME="${IPSET_NAME:-threatnet_block}"

log() {
  printf '{"ts":"%s","service":"gateway","msg":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1"
}

# Interface order is not deterministic in Docker; resolve interfaces by subnet.
ATT_IF=$(ip -o -4 route show "$ATTACKER_SUBNET" | awk '{print $3}')
DMZ_IF=$(ip -o -4 route show "$DMZ_SUBNET" | awk '{print $3}')
MGMT_IF=$(ip -o -4 route show "$MGMT_SUBNET" | awk '{print $3}')
log "interfaces attacker=$ATT_IF dmz=$DMZ_IF mgmt=$MGMT_IF"

ipset create "$IPSET_NAME" hash:ip timeout 0 -exist

iptables -P FORWARD DROP
iptables -F FORWARD
# Block rule first, so an already-established connection is cut too.
iptables -A FORWARD -m set --match-set "$IPSET_NAME" src -j DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Only attacker_net -> dmz_net may be initiated. Nothing is forwarded to mgmt_net,
# and the DMZ cannot initiate anything (T-09).
iptables -A FORWARD -i "$ATT_IF" -o "$DMZ_IF" -s "$ATTACKER_SUBNET" -d "$DMZ_SUBNET" -j ACCEPT

iptables -P INPUT DROP
iptables -F INPUT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# The command receiver (mechanism b) is reachable from mgmt_net only.
iptables -A INPUT -i "$MGMT_IF" -p tcp --dport "${RECEIVER_PORT:-9099}" -j ACCEPT

log "rules loaded ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"

if [ "${RECEIVER_ENABLED:-0}" = "1" ]; then
  exec python /lab/receiver.py
fi
exec sleep infinity
