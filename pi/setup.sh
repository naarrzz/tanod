#!/usr/bin/env bash
# TANOD Raspberry Pi 5 setup: turns a fresh Raspberry Pi OS (64-bit) into the
# TANOD gateway. Step-by-step guide: docs/pi-setup.md.
#
#   Wi-Fi cameras ))) wlan0 ─┐
#                            ├─ br0 192.168.50.1  (DHCP, Suricata, TANOD, nftables)
#   wired CCTV ─── eth1 ─────┘          │
#   (optional USB Ethernet)             └─ NAT ─ eth0 ── home/lab router (uplink, SSH)
#
# Everything the cameras send passes through br0, so Suricata and gateway.run
# watch br0. hostapd adds wlan0 to the bridge; client isolation keeps Wi-Fi
# clients from talking to each other directly.
#
# Run on the Pi, from the repo folder, over SSH on eth0 (wlan0 becomes the AP):
#
#     sudo ./pi/setup.sh
#
# Settings come from environment variables (see "Settings" below). Anything not
# given is asked for (the Wi-Fi passphrase) or takes its default. Answers are
# saved in /etc/tanod/setup.env, so running it again keeps them; a variable
# given on the command line wins over the saved one:
#
#     sudo TANOD_CAMERAS="Wi-Fi Camera|a4:cf:12:34:56:78|192.168.50.20|wifi" ./pi/setup.sh
#
# Safe to run again. It never starts an attack, and blocking stays a dry run
# (TANOD_DRY_RUN=1) until you set TANOD_DRY_RUN=0.
#
# On a laptop, `./pi/setup.sh --render DIR` only writes the config files into
# DIR (no root, nothing installed) so you can read them or test them.
set -euo pipefail

usage() {
  sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'
}

RENDER_DIR=""
case "${1:-}" in
  --render) RENDER_DIR="${2:-}"; [ -n "$RENDER_DIR" ] || { echo "usage: $0 --render DIR" >&2; exit 2; } ;;
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) usage >&2; exit 2 ;;
esac

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SETUP_ENV=/etc/tanod/setup.env
die() { echo "error: $*" >&2; exit 1; }
say() { echo "==> $*"; }

# ---- Settings ------------------------------------------------------------
SETTINGS="TANOD_SSID TANOD_WIFI_PASS TANOD_COUNTRY TANOD_CHANNEL TANOD_WPA TANOD_PMF
TANOD_WLAN TANOD_WAN_IF TANOD_WIRED_IF TANOD_GATEWAY_IP TANOD_LAN TANOD_CAMERAS
TANOD_VIEWERS TANOD_DRY_RUN"

# Saved answers from an earlier run. Each line only fills a variable that is
# not already set, so the command line wins.
if [ -z "$RENDER_DIR" ] && [ -r "$SETUP_ENV" ]; then
  # shellcheck disable=SC1090
  . "$SETUP_ENV"
fi

: "${TANOD_SSID:=TANOD-LAB}"            # Wi-Fi name of the camera network
: "${TANOD_COUNTRY:=PH}"                # Wi-Fi regulatory country
: "${TANOD_CHANNEL:=6}"                 # 2.4 GHz channel (the A9 test adapter is 2.4 GHz only)
: "${TANOD_WPA:=2}"                     # 2 = WPA2, 3 = WPA3 with WPA2 fallback (see docs)
: "${TANOD_PMF:=1}"                     # Protected Management Frames: 0 off, 1 optional, 2 required
: "${TANOD_WLAN:=wlan0}"                # the Pi's own Wi-Fi, becomes the camera AP
: "${TANOD_WAN_IF=eth0}"                # uplink to the router; empty = no internet (isolated lab)
: "${TANOD_WIRED_IF=}"                  # wired CCTV port, e.g. eth1 (USB Ethernet); empty = none
: "${TANOD_GATEWAY_IP:=192.168.50.1}"
: "${TANOD_LAN:=192.168.50.0/24}"
: "${TANOD_CAMERAS=}"                   # name|mac|ip|wifi-or-wired, one camera per ';'
: "${TANOD_VIEWERS:=192.168.50.5}"      # comma-separated, allowed to open the camera streams
: "${TANOD_DRY_RUN:=1}"                 # 1 = print blocks only, 0 = really block

# ---- Checks --------------------------------------------------------------
MAC_RE='^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$'
IP_RE='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
NAME_RE='^[A-Za-z0-9 ._-]+$'
IFACE_RE='^[A-Za-z0-9._-]{1,15}$'
SSID_RE='^[^"\\]{1,32}$'

[[ "$REPO_DIR" != *" "* ]] || die "move the repo to a folder without spaces (now: $REPO_DIR)"
[[ "$TANOD_GATEWAY_IP" =~ $IP_RE ]] || die "TANOD_GATEWAY_IP is not an IPv4 address: $TANOD_GATEWAY_IP"
NET3="${TANOD_GATEWAY_IP%.*}"
[ "$TANOD_LAN" = "$NET3.0/24" ] || die "TANOD_LAN must be the /24 of the gateway IP ($NET3.0/24), got $TANOD_LAN"
for v in TANOD_WLAN TANOD_WAN_IF TANOD_WIRED_IF; do
  val="${!v}"
  [ -z "$val" ] || [[ "$val" =~ $IFACE_RE ]] || die "$v is not an interface name: $val"
done
[ "$TANOD_WLAN" != "$TANOD_WAN_IF" ] || die "TANOD_WLAN and TANOD_WAN_IF must differ"
[ -z "$TANOD_WIRED_IF" ] || [ "$TANOD_WIRED_IF" != "$TANOD_WAN_IF" ] \
  || die "the wired CCTV port cannot also be the uplink ($TANOD_WAN_IF). Use a USB Ethernet adapter (eth1) for one of them."
[[ "$TANOD_SSID" =~ $SSID_RE ]] || die "TANOD_SSID must be 1-32 characters, no quotes or backslashes"
[[ "$TANOD_COUNTRY" =~ ^[A-Z]{2}$ ]] || die "TANOD_COUNTRY must be two capital letters, e.g. PH"
[[ "$TANOD_CHANNEL" =~ ^([1-9]|1[0-3])$ ]] || die "TANOD_CHANNEL must be a 2.4 GHz channel, 1-13"
[[ "$TANOD_WPA" =~ ^[23]$ ]] || die "TANOD_WPA must be 2 or 3"
[[ "$TANOD_PMF" =~ ^[012]$ ]] || die "TANOD_PMF must be 0, 1 or 2"
[[ "$TANOD_DRY_RUN" =~ ^[01]$ ]] || die "TANOD_DRY_RUN must be 0 or 1"
if [ "$TANOD_WPA" = 3 ] && [ "$TANOD_PMF" = 0 ]; then
  die "WPA3 needs Protected Management Frames: set TANOD_PMF=1 (or TANOD_WPA=2 for the A9 deauth demo)"
fi

# The Wi-Fi passphrase: from the environment, else asked (never written in this script).
if [ -z "${TANOD_WIFI_PASS:-}" ]; then
  [ -t 0 ] && [ -z "$RENDER_DIR" ] || die "set TANOD_WIFI_PASS (the camera Wi-Fi passphrase)"
  read -rsp "Camera Wi-Fi passphrase (8-63 characters): " TANOD_WIFI_PASS; echo
  read -rsp "Type it again: " again; echo
  [ "$TANOD_WIFI_PASS" = "$again" ] || die "the two passphrases do not match"
fi
[[ "$TANOD_WIFI_PASS" =~ ^[[:print:]]{8,63}$ ]] || die "the Wi-Fi passphrase must be 8-63 printable characters"

# Cameras: the same format gateway/registry.py reads (registry_from_env).
CAM_IPS=""        # for Suricata's $CAMERAS
DHCP_HOSTS=""     # dnsmasq reservations, one per camera MAC
if [ -n "$TANOD_CAMERAS" ]; then
  IFS=';' read -r -a CAMS <<<"$TANOD_CAMERAS"
  for cam in "${CAMS[@]}"; do
    cam="$(echo "$cam" | sed 's/^ *//; s/ *$//')"
    [ -n "$cam" ] || continue
    IFS='|' read -r c_name c_mac c_ip c_link <<<"$cam"
    c_link="${c_link:-wifi}"
    [[ "$c_name" =~ $NAME_RE ]] || die "camera name may use letters, digits, space . _ - only: '$c_name'"
    [[ "$c_mac" =~ $MAC_RE ]] || die "camera '$c_name' has a bad MAC: '$c_mac'"
    [[ "$c_ip" =~ $IP_RE ]] && [ "${c_ip%.*}" = "$NET3" ] || die "camera '$c_name' IP must be in $TANOD_LAN: '$c_ip'"
    last="${c_ip##*.}"
    { [ "$last" -ge 2 ] && [ "$last" -le 99 ]; } || die "camera '$c_name' IP must be $NET3.2-$NET3.99 (outside the DHCP pool)"
    [[ "$c_link" =~ ^(wifi|wired)$ ]] || die "camera '$c_name' link must be wifi or wired: '$c_link'"
    host="$(echo "$c_name" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-' | sed 's/--*/-/g; s/^-//; s/-$//')"
    mac_lc="$(echo "$c_mac" | tr 'A-F' 'a-f')"
    DHCP_HOSTS="${DHCP_HOSTS}dhcp-host=${mac_lc},${c_ip},${host:-camera},infinite
"
    CAM_IPS="${CAM_IPS:+$CAM_IPS,}$c_ip"
  done
fi
if [ -z "$CAM_IPS" ]; then
  # no cameras given yet: match gateway/registry.py's demo cameras so the rules still load
  CAM_IPS="$NET3.20,$NET3.21"
  NO_CAMERAS=1
fi
[[ "$TANOD_VIEWERS" =~ ^[0-9.,]+$ ]] || die "TANOD_VIEWERS must be comma-separated IPv4 addresses"

# The gateway's own MAC on the LAN: br0 takes wlan0's MAC (pi/tanod-net.sh).
if [ -r "/sys/class/net/$TANOD_WLAN/address" ]; then
  GATEWAY_MAC="$(cat "/sys/class/net/$TANOD_WLAN/address")"
else
  [ -n "$RENDER_DIR" ] || die "no Wi-Fi interface $TANOD_WLAN on this machine (check: ip link)"
  GATEWAY_MAC="${TANOD_GATEWAY_MAC:-dc:a6:32:00:00:01}"
fi

# ---- File contents -------------------------------------------------------
hostapd_conf() {
  local keymgmt="WPA-PSK" extra=""
  if [ "$TANOD_WPA" = 3 ]; then
    keymgmt="WPA-PSK SAE"
    extra="sae_require_mfp=1"
  fi
  cat <<EOF
# TANOD camera access point. Written by pi/setup.sh; edit the settings there, not here.
interface=$TANOD_WLAN
bridge=br0
driver=nl80211
# gateway/enforce.py calls hostapd_cli deny_acl / deauthenticate through this socket
ctrl_interface=/var/run/hostapd
ctrl_interface_group=0

ssid=$TANOD_SSID
country_code=$TANOD_COUNTRY
ieee80211d=1
hw_mode=g
channel=$TANOD_CHANNEL
ieee80211n=1
wmm_enabled=1
auth_algs=1
ignore_broadcast_ssid=0

# client isolation: Wi-Fi clients cannot reach each other directly
ap_isolate=1

# everyone with the passphrase may join, except MACs on the deny list (blocked attackers)
macaddr_acl=0
deny_mac_file=/etc/hostapd/tanod.deny

wpa=2
wpa_key_mgmt=$keymgmt
rsn_pairwise=CCMP
ieee80211w=$TANOD_PMF
$extra
wpa_passphrase=$TANOD_WIFI_PASS
EOF
}

dnsmasq_conf() {
  cat <<EOF
# TANOD DHCP and DNS for the camera network on br0. Written by pi/setup.sh.
interface=br0
bind-dynamic
domain-needed
bogus-priv
dhcp-authoritative
dhcp-range=$NET3.100,$NET3.199,255.255.255.0,12h
dhcp-option=option:router,$TANOD_GATEWAY_IP
dhcp-option=option:dns-server,$TANOD_GATEWAY_IP
# the gateway reads this file to match IPs to MACs
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
log-dhcp

# one fixed IP per camera MAC (gateway/registry.py keys cameras by MAC)
${DHCP_HOSTS:-# no cameras yet: rerun setup.sh with TANOD_CAMERAS set}
EOF
}

tanod_env() {
  cat <<EOF
# TANOD runtime settings, read by tanod-net, tanod-gateway and tanod-dashboard.
# Written by pi/setup.sh; change them there and run it again.
TANOD_WLAN="$TANOD_WLAN"
TANOD_WAN_IF="$TANOD_WAN_IF"
TANOD_WIRED_IF="$TANOD_WIRED_IF"
TANOD_LAN="$TANOD_LAN"
TANOD_GATEWAY_IP="$TANOD_GATEWAY_IP"
TANOD_GATEWAY_MAC="$GATEWAY_MAC"
TANOD_CAMERAS="$TANOD_CAMERAS"
TANOD_VIEWERS="$TANOD_VIEWERS"
TANOD_DRY_RUN="$TANOD_DRY_RUN"
TANOD_DB="$REPO_DIR/data/tanod.db"
EOF
}

unit_net() {
  cat <<EOF
[Unit]
Description=TANOD network: bridge br0, IP forwarding and NAT
Wants=network-pre.target
After=network-pre.target NetworkManager.service sys-subsystem-net-devices-$TANOD_WLAN.device
Before=tanod-hostapd.service dnsmasq.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/tanod-net

[Install]
WantedBy=multi-user.target
EOF
}

unit_hostapd() {
  cat <<EOF
[Unit]
Description=TANOD camera Wi-Fi access point (hostapd)
Requires=tanod-net.service
After=tanod-net.service

[Service]
ExecStart=/usr/sbin/hostapd /etc/hostapd/tanod.conf
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
}

unit_suricata() {
  cat <<EOF
[Unit]
Description=TANOD Suricata (local camera rules on br0)
After=tanod-hostapd.service

[Service]
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -i br0 -S /etc/suricata/rules/tanod.rules -l /var/log/suricata --set vars.address-groups.CAMERAS=[$CAM_IPS] --set vars.address-groups.VIEWERS=[$TANOD_VIEWERS]
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
}

unit_gateway() {
  cat <<EOF
[Unit]
Description=TANOD gateway (Isolation Forest, binding check, blocking)
After=tanod-suricata.service tanod-hostapd.service dnsmasq.service
Wants=tanod-suricata.service

[Service]
EnvironmentFile=/etc/tanod/tanod.env
WorkingDirectory=$REPO_DIR
# start from a clean TANOD firewall table (blocks do not yet survive a restart)
ExecStartPre=-/usr/sbin/nft delete table inet tanod
ExecStart=$REPO_DIR/.venv/bin/python -m gateway.run --iface br0 --eve /var/log/suricata/eve.json --db $REPO_DIR/data/tanod.db --decision-log $REPO_DIR/data/decisions.jsonl
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
}

unit_dashboard() {
  cat <<EOF
[Unit]
Description=TANOD dashboard (port 8000)
After=tanod-gateway.service

[Service]
EnvironmentFile=/etc/tanod/tanod.env
WorkingDirectory=$REPO_DIR
ExecStart=$REPO_DIR/.venv/bin/uvicorn dashboard.app:app --host 0.0.0.0 --port 8000
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
}

dnsmasq_dropin() {
  cat <<EOF
[Unit]
Wants=tanod-net.service
After=tanod-net.service
EOF
}

nm_unmanaged() {
  local list="interface-name:$TANOD_WLAN;interface-name:br0"
  [ -z "$TANOD_WIRED_IF" ] || list="$list;interface-name:$TANOD_WIRED_IF"
  cat <<EOF
# TANOD runs these itself (hostapd, bridge); NetworkManager must leave them alone.
[keyfile]
unmanaged-devices=$list
EOF
}

sysctl_conf() {
  cat <<EOF
# TANOD: route the camera network, and let nftables/Suricata see bridged traffic
net.ipv4.ip_forward = 1
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.bridge.bridge-nf-call-arptables = 1
EOF
}

saved_settings() {
  echo "# Answers from pi/setup.sh, reused when it runs again. A variable set on the command line wins."
  for v in $SETTINGS; do
    printf '[ -n "${%s+x}" ] || %s=%q\n' "$v" "$v" "${!v}"
  done
}

# write FILE MODE (content on stdin), under $ROOT
put() {
  local path="$ROOT$1" mode="$2"
  mkdir -p "$(dirname "$path")"
  cat >"$path"
  chmod "$mode" "$path"
}

write_files() {
  hostapd_conf   | put /etc/hostapd/tanod.conf 600
  dnsmasq_conf   | put /etc/dnsmasq.d/tanod.conf 644
  tanod_env      | put /etc/tanod/tanod.env 600
  saved_settings | put /etc/tanod/setup.env 600
  unit_net       | put /etc/systemd/system/tanod-net.service 644
  unit_hostapd   | put /etc/systemd/system/tanod-hostapd.service 644
  unit_suricata  | put /etc/systemd/system/tanod-suricata.service 644
  unit_gateway   | put /etc/systemd/system/tanod-gateway.service 644
  unit_dashboard | put /etc/systemd/system/tanod-dashboard.service 644
  dnsmasq_dropin | put /etc/systemd/system/dnsmasq.service.d/tanod.conf 644
  nm_unmanaged   | put /etc/NetworkManager/conf.d/99-tanod.conf 644
  sysctl_conf    | put /etc/sysctl.d/99-tanod.conf 644
  echo br_netfilter | put /etc/modules-load.d/tanod.conf 644
  [ -e "$ROOT/etc/hostapd/tanod.deny" ] || : | put /etc/hostapd/tanod.deny 600
  put /usr/local/sbin/tanod-net 755 <"$REPO_DIR/pi/tanod-net.sh"
  put /etc/suricata/rules/tanod.rules 644 <"$REPO_DIR/suricata/tanod.rules"
}

# ---- Render only (laptop) --------------------------------------------------
if [ -n "$RENDER_DIR" ]; then
  mkdir -p "$RENDER_DIR"
  ROOT="$(cd "$RENDER_DIR" && pwd)"
  write_files
  echo "Config files written under $ROOT (nothing installed)."
  exit 0
fi

# ---- Install on the Pi -----------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0"
grep -qi debian /etc/os-release || die "this is for Raspberry Pi OS (Debian). See docs/pi-setup.md."
ROOT=""
OWNER="${SUDO_USER:-root}"

say "installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq hostapd dnsmasq suricata nftables conntrack iw rfkill tcpdump \
                       python3-venv python3-pip git >/dev/null

say "turning off the stock hostapd and Suricata services (TANOD runs its own)"
systemctl disable --now hostapd.service suricata.service >/dev/null 2>&1 || true

say "Wi-Fi country $TANOD_COUNTRY"
if command -v raspi-config >/dev/null; then raspi-config nonint do_wifi_country "$TANOD_COUNTRY" || true; fi
rfkill unblock wlan || true

say "writing config files"
write_files
mkdir -p /var/log/suricata

if [ -f /etc/dhcpcd.conf ] && ! grep -q "^denyinterfaces $TANOD_WLAN" /etc/dhcpcd.conf; then
  echo "denyinterfaces $TANOD_WLAN br0 $TANOD_WIRED_IF" >>/etc/dhcpcd.conf   # older OS images use dhcpcd
fi
systemctl reload NetworkManager 2>/dev/null || true
sysctl -q --system || true

say "Python environment (.venv, as $OWNER)"
sudo -u "$OWNER" bash -c "cd '$REPO_DIR' && { [ -d .venv ] || python3 -m venv .venv; } \
  && ./.venv/bin/pip install -q --upgrade pip \
  && ./.venv/bin/pip install -q -r requirements.txt scapy"
sudo -u "$OWNER" mkdir -p "$REPO_DIR/data"

say "log rotation for the decision log (Test T4)"
# about 10 MB a day with two cameras; keep 8 weeks, compressed. copytruncate keeps the
# gateway's open file working. Read every copy with: python -m gateway.decision_log data/decisions.jsonl*
cat >/etc/logrotate.d/tanod <<EOF
$REPO_DIR/data/decisions.jsonl {
    weekly
    rotate 8
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF

say "starting TANOD"
systemctl daemon-reload
systemctl enable tanod-net tanod-hostapd dnsmasq tanod-suricata tanod-gateway tanod-dashboard >/dev/null 2>&1
systemctl restart tanod-net
systemctl restart tanod-hostapd
systemctl restart dnsmasq
systemctl restart tanod-suricata
systemctl restart tanod-gateway
systemctl restart tanod-dashboard

sleep 3
echo
for s in tanod-net tanod-hostapd dnsmasq tanod-suricata tanod-gateway tanod-dashboard; do
  printf '  %-16s %s\n' "$s" "$(systemctl is-active "$s" || true)"
done
echo
echo "Done. Camera Wi-Fi: \"$TANOD_SSID\" on channel $TANOD_CHANNEL, gateway $TANOD_GATEWAY_IP."
[ -z "${NO_CAMERAS:-}" ] || echo "No cameras registered yet: rerun with TANOD_CAMERAS=... once you know their MACs."
[ "$TANOD_DRY_RUN" = 1 ] && echo "Blocking is a DRY RUN (prints only). For real blocks: sudo TANOD_DRY_RUN=0 ./pi/setup.sh"
echo "Make dashboard accounts before opening it:  sudo ./.venv/bin/python -m dashboard.users --db data/tanod.db add narz --role admin"
echo "Dashboard: http://<pi-ip>:8000    Logs: journalctl -fu tanod-gateway"
echo "Next: the 'Check it works' list in docs/pi-setup.md."
