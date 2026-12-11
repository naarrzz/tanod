#!/usr/bin/env bash
# TANOD network bring-up, run at boot by tanod-net.service (installed as
# /usr/local/sbin/tanod-net by pi/setup.sh). Settings: /etc/tanod/tanod.env.
#
# Makes the bridge br0 (hostapd adds wlan0 to it, the wired CCTV port is added
# here), gives it the gateway IP, turns on forwarding, and NATs the camera
# network out of the uplink. Safe to run again.
set -euo pipefail
# shellcheck disable=SC1091
. /etc/tanod/tanod.env
BR=br0
PREFIX="${TANOD_LAN#*/}"

rfkill unblock wlan 2>/dev/null || true
modprobe br_netfilter 2>/dev/null || true

# the Wi-Fi driver can be a little late at boot
for _ in $(seq 1 20); do
  [ -e "/sys/class/net/$TANOD_WLAN" ] && break
  sleep 1
done
[ -e "/sys/class/net/$TANOD_WLAN" ] || { echo "tanod-net: no $TANOD_WLAN" >&2; exit 1; }

ip link show "$BR" >/dev/null 2>&1 || ip link add name "$BR" type bridge
# a fixed bridge MAC (the Wi-Fi's), so TANOD_GATEWAY_MAC stays true
ip link set "$BR" address "$(cat "/sys/class/net/$TANOD_WLAN/address")"
if [ -n "${TANOD_WIRED_IF:-}" ]; then
  if [ -e "/sys/class/net/$TANOD_WIRED_IF" ]; then
    ip addr flush dev "$TANOD_WIRED_IF"
    ip link set "$TANOD_WIRED_IF" master "$BR"
    ip link set "$TANOD_WIRED_IF" up
  else
    echo "tanod-net: wired CCTV port $TANOD_WIRED_IF not found, skipping it" >&2
  fi
fi
ip link set "$BR" up
ip addr replace "$TANOD_GATEWAY_IP/$PREFIX" dev "$BR"

sysctl -q -w net.ipv4.ip_forward=1
sysctl -q -w net.bridge.bridge-nf-call-iptables=1 2>/dev/null || true

# NAT the camera network out of the uplink (none in a fully isolated lab)
nft delete table ip tanod_nat 2>/dev/null || true
if [ -n "${TANOD_WAN_IF:-}" ]; then
  nft -f - <<NFT
table ip tanod_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $TANOD_LAN oifname "$TANOD_WAN_IF" masquerade
  }
}
NFT
fi
echo "tanod-net: $BR $TANOD_GATEWAY_IP/$PREFIX up${TANOD_WAN_IF:+, NAT out of $TANOD_WAN_IF}"
