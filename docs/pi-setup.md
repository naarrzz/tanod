# Raspberry Pi 5 setup

This guide turns a fresh Raspberry Pi 5 into the TANOD gateway. When you finish, the Pi runs:

- a Wi-Fi access point for the cameras (hostapd, 2.4 GHz, client isolation),
- DHCP with one fixed IP per camera (dnsmasq),
- Suricata with the TANOD rules,
- the TANOD gateway (Isolation Forest, binding check, blocking), and
- the dashboard on port 8000.

One script does all of it: `pi/setup.sh`. You can run it again at any time. It keeps your earlier answers.

```
Wi-Fi cameras ))) wlan0 ─┐
                         ├─ br0 192.168.50.1   DHCP, Suricata, TANOD, nftables
wired CCTV ─── eth1 ─────┘         │
(optional USB Ethernet)            └─ NAT ─ eth0 ── router (uplink, SSH)
```

The Pi's own Wi-Fi (wlan0) and the optional wired CCTV port are joined in one bridge, `br0`. All camera traffic passes through `br0`, so Suricata and TANOD only have to watch that one interface. Every camera, wired or Wi-Fi, is on the same subnet `192.168.50.0/24`, which is the subnet `gateway/registry.py` expects.

## What you need

- Raspberry Pi 5 with its 27 W USB-C power supply
- microSD card, 32 GB or more (A2 class is faster)
- Ethernet cable to a router, for internet and SSH during setup
- Optional: a USB-to-Ethernet adapter for the wired CCTV. The Pi 5 has only one Ethernet port, and setup uses it as the uplink.
- A laptop with Raspberry Pi Imager

## 1. Flash the card

1. Open Raspberry Pi Imager. Pick **Raspberry Pi 5**, then **Raspberry Pi OS Lite (64-bit)**, then the microSD card.
2. Under **Edit settings**:
   - Hostname: `tanod`
   - Set a username and password.
   - Do **not** fill in the Wi-Fi settings. The Wi-Fi becomes the camera access point, and SSH over Wi-Fi would drop during setup.
   - On the Services tab, turn on SSH.
3. Write the card, put it in the Pi, connect Ethernet to the router, then plug in power.

## 2. Log in and get the code

From the laptop, on the same router:

```bash
ssh <username>@tanod.local
sudo apt update && sudo apt full-upgrade -y && sudo reboot
```

Log in again, then:

```bash
sudo apt install -y git
git clone https://github.com/naarrzz/tanod.git
cd tanod
```

## 3. Run the setup

For a first run you only need the Wi-Fi passphrase, which the script asks for:

```bash
sudo ./pi/setup.sh
```

It takes several minutes (Suricata and the Python packages are large). At the end it lists each service as `active` or `failed`.

Once you know each camera's MAC address (it is on the camera's label, or in `cat /var/lib/misc/dnsmasq.leases` after the camera joins), run it again with the cameras listed:

```bash
sudo TANOD_CAMERAS="Wi-Fi Camera|a4:cf:12:34:56:78|192.168.50.20|wifi;Wired CCTV|aa:bb:cc:00:00:21|192.168.50.21|wired" ./pi/setup.sh
```

Each camera is `name|MAC|IP|wifi or wired`, and cameras are separated by `;`. Camera IPs must be between `.2` and `.99`, because `.100` to `.199` is the DHCP pool for everything else.

### Test cameras: Imou Ranger 2

The group uses two Imou Ranger 2 (3MP) cameras: one on Wi-Fi (the attack target) and one wired. The Ranger 2 has an Ethernet port; the Ranger 2C does not.

1. Set up each camera once in the Imou Life app while it is joined to `TANOD-LAB` (for the wired one, plug it into the Pi's `eth0`).
2. Read each camera's MAC from the app (Device details) or from `cat /var/lib/misc/dnsmasq.leases`.
3. Rerun setup with both cameras. The uplink is Wi-Fi (`wlan1`), so the Pi's own Ethernet port is free for the wired camera:

```
sudo TANOD_WAN_IF=wlan1 TANOD_WIRED_IF=eth0 TANOD_CAMERAS="Wi-Fi Camera|<mac>|192.168.50.20|wifi;Wired CCTV|<mac>|192.168.50.21|wired" ./pi/setup.sh
```

4. Check the stream from an approved viewer (`TANOD_VIEWERS`) in VLC. The password is the safety code on the camera's label:

```
rtsp://admin:<safety code>@192.168.50.20:554/cam/realmonitor?channel=1&subtype=0
```

Imou cameras also listen on TCP 37777 (their app and SDK login). The "repeated logins" Suricata rule watches that port too.

Then make the dashboard accounts (only an admin makes accounts, and there is no sign-up page):

```bash
sudo ./.venv/bin/python -m dashboard.users --db data/tanod.db add narz --role admin
sudo ./.venv/bin/python -m dashboard.users --db data/tanod.db add owner --generate
```

### Settings

Pass any of these the same way as `TANOD_CAMERAS` above.

| Variable | Default | What it does |
|---|---|---|
| `TANOD_SSID` | `TANOD-LAB` | Wi-Fi name of the camera network |
| `TANOD_WIFI_PASS` | (asked) | Wi-Fi passphrase, 8 to 63 characters |
| `TANOD_CHANNEL` | `6` | 2.4 GHz channel, 1 to 13 |
| `TANOD_WPA` | `2` | `2` = WPA2. `3` = WPA3 with WPA2 fallback (see below) |
| `TANOD_PMF` | `1` | Protected Management Frames: `0` off, `1` optional, `2` required |
| `TANOD_CAMERAS` | (none) | The protected cameras, as shown above |
| `TANOD_VIEWERS` | `192.168.50.5` | IPs allowed to open the camera streams (owner's laptop or NVR) |
| `TANOD_WAN_IF` | `eth0` | Uplink to the router. Empty = no internet (fully isolated lab) |
| `TANOD_WIRED_IF` | (none) | Wired CCTV port, e.g. `eth1` for a USB Ethernet adapter |
| `TANOD_DRY_RUN` | `1` | `1` = only print the block commands. `0` = really block |

Your answers are saved in `/etc/tanod/setup.env`. Only root can read that file, because it holds the passphrase.

**WPA3.** The Pi's built-in Wi-Fi chip may not support WPA3 as an access point. Try `TANOD_WPA=3`. If `tanod-hostapd` then shows `failed`, go back to `TANOD_WPA=2` and note it in Chapter 4.

**PMF and the A9 deauth test.** With Protected Management Frames on, a forged deauthentication frame does not work. That is the point of PMF, and it is a good result for the paper. To show the A9 attack, and TANOD detecting it, run that test with `TANOD_PMF=0`. Then run it again with `TANOD_PMF=2` and show that the attack fails.

## 4. Check it works

Do these in order and tick each one. Watch the gateway's log in a second SSH window with `journalctl -fu tanod-gateway`.

- [ ] **Services are up.** `systemctl status tanod-net tanod-hostapd dnsmasq tanod-suricata tanod-gateway tanod-dashboard` shows all six as `active (running)` (tanod-net shows `active (exited)`, which is normal).
- [ ] **A phone joins the AP.** The phone sees `TANOD-LAB`, joins with the passphrase, and gets an address `192.168.50.1xx`.
- [ ] **A camera gets its reserved IP.** After you rerun setup with `TANOD_CAMERAS`, the camera gets its own `.20` / `.21` address. Check with `cat /var/lib/misc/dnsmasq.leases`.
- [ ] **Internet works through the Pi.** From the phone, open any website.
- [ ] **Client isolation works.** Join two phones. From one, pinging the other (any network tools app) fails, but pinging `192.168.50.1` works. If the ping between phones goes through, write down the Pi OS version and report it, because client isolation is part of the design.
- [ ] **Suricata writes alerts.** `sudo tail -f /var/log/suricata/eve.json` shows lines while the phones use the network.
- [ ] **TANOD prints the blocks it would make.** From a test laptop on the AP, run the A1 scan from `docs/attack-playbook.md` at the camera. The gateway log shows `[dry-run] nft add element inet tanod block_mac ...` and `hostapd_cli -i wlan0 deny_acl ADD_MAC ...` for the laptop's MAC.
- [ ] **The dashboard opens.** From a laptop on the router or the AP, open `http://<pi-ip>:8000` and log in with an account you made.
- [ ] **Real blocking.** Only on the isolated test network, run `sudo TANOD_DRY_RUN=0 ./pi/setup.sh`, then repeat the A1 scan. The attacking laptop loses Wi-Fi and cannot rejoin. Check with `sudo nft list table inet tanod`. To undo, use **Unblock** on the dashboard.

Write down in the PR or the paper which of these were tested on the real Pi.

## Range check (metal case)

An aluminum case blocks part of the Wi-Fi signal. With the Pi in its case, walk away with a phone and note the signal strength (dBm, from a Wi-Fi analyzer app) at 1 m, 3 m, 5 m and 10 m, and where the camera will be mounted. If the camera's signal is weak, move the Pi closer or use a USB Wi-Fi adapter with an antenna as the AP. Put the readings in Chapter 4.

## Useful commands

| What | Command |
|---|---|
| Follow the gateway log | `journalctl -fu tanod-gateway` |
| Why a service failed | `journalctl -u tanod-hostapd -n 50` |
| Who is on the Wi-Fi | `sudo hostapd_cli -i wlan0 all_sta` |
| DHCP leases | `cat /var/lib/misc/dnsmasq.leases` |
| What TANOD is blocking | `sudo nft list table inet tanod` |
| Restart everything | `sudo systemctl restart tanod-net tanod-hostapd dnsmasq tanod-suricata tanod-gateway tanod-dashboard` |

## Undo

```bash
sudo systemctl disable --now tanod-dashboard tanod-gateway tanod-suricata tanod-hostapd tanod-net
sudo rm /etc/NetworkManager/conf.d/99-tanod.conf && sudo systemctl reload NetworkManager
```

wlan0 goes back to normal Wi-Fi after a reboot.

## Known limits

- Blocks are kept in memory by nftables. After the gateway restarts or the Pi reboots, the firewall starts clean, but the dashboard still lists the events.
- The dashboard is plain HTTP on port 8000, with no login lockout yet (future hardening).
- Nothing here has run on the real Pi yet. Each step is checked on a laptop with `./pi/setup.sh --render DIR` and `tests/test_pi_setup.py`.

## Checking the files on a laptop

```bash
TANOD_WIFI_PASS=test-pass-123 ./pi/setup.sh --render /tmp/tanod-pi    # writes the config files there, installs nothing
.venv/bin/pytest tests/test_pi_setup.py
```
