"""pi/setup.sh --render: the Pi config files, checked on a laptop (no root, nothing installed)."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SETUP = ROOT / "pi" / "setup.sh"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")

CAMS = ("Wi-Fi Camera|A4:CF:12:34:56:78|192.168.50.20|wifi;"
        "Wired CCTV|aa:bb:cc:00:00:21|192.168.50.21|wired")


def render(tmp_path, **env):
    base = {"PATH": os.environ["PATH"], "TANOD_WIFI_PASS": "camera-pass-123"}
    base.update(env)
    return subprocess.run([BASH, str(SETUP), "--render", str(tmp_path)], env=base,
                          capture_output=True, text=True, timeout=30)


def read(tmp_path, rel):
    return (tmp_path / rel).read_text()


def test_scripts_parse():
    for f in ("setup.sh", "tanod-net.sh"):
        subprocess.run([BASH, "-n", str(ROOT / "pi" / f)], check=True)


def test_hostapd_config_has_what_enforce_py_needs(tmp_path):
    r = render(tmp_path, TANOD_CAMERAS=CAMS)
    assert r.returncode == 0, r.stderr
    conf = read(tmp_path, "etc/hostapd/tanod.conf")
    for line in ("interface=wlan0", "bridge=br0", "ctrl_interface=/var/run/hostapd", "ap_isolate=1",
                 "macaddr_acl=0", "deny_mac_file=/etc/hostapd/tanod.deny", "wpa_key_mgmt=WPA-PSK",
                 "hw_mode=g", "wpa_passphrase=camera-pass-123"):
        assert line in conf.splitlines(), line
    assert oct((tmp_path / "etc/hostapd/tanod.conf").stat().st_mode & 0o777) == "0o600"


def test_wpa3_mode_uses_sae_with_wpa2_fallback(tmp_path):
    assert render(tmp_path, TANOD_WPA="3").returncode == 0
    conf = read(tmp_path, "etc/hostapd/tanod.conf").splitlines()
    assert "wpa_key_mgmt=WPA-PSK SAE" in conf and "ieee80211w=1" in conf


def test_dhcp_reserves_one_ip_per_camera_mac(tmp_path):
    assert render(tmp_path, TANOD_CAMERAS=CAMS).returncode == 0
    conf = read(tmp_path, "etc/dnsmasq.d/tanod.conf").splitlines()
    assert "dhcp-host=a4:cf:12:34:56:78,192.168.50.20,wi-fi-camera,infinite" in conf
    assert "dhcp-host=aa:bb:cc:00:00:21,192.168.50.21,wired-cctv,infinite" in conf
    assert "dhcp-leasefile=/var/lib/misc/dnsmasq.leases" in conf
    suri = read(tmp_path, "etc/systemd/system/tanod-suricata.service")
    assert "CAMERAS=[192.168.50.20,192.168.50.21]" in suri


def test_runtime_env_matches_the_registry_format(tmp_path, monkeypatch):
    assert render(tmp_path, TANOD_CAMERAS=CAMS, TANOD_WIRED_IF="eth1").returncode == 0
    env = {}
    for line in read(tmp_path, "etc/tanod/tanod.env").splitlines():
        if line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v.strip('"')
    assert env["TANOD_DRY_RUN"] == "1" and env["TANOD_WLAN"] == "wlan0"
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    from gateway.registry import registry_from_env
    reg = registry_from_env()
    assert reg.owner_of_mac("a4:cf:12:34:56:78").ip == "192.168.50.20"
    assert reg.get("192.168.50.21").link == "wired"
    nm = read(tmp_path, "etc/NetworkManager/conf.d/99-tanod.conf")
    assert "interface-name:eth1" in nm and "interface-name:eth0" not in nm


@pytest.mark.parametrize("env, msg", [
    ({"TANOD_WIFI_PASS": "short"}, "8-63"),
    ({"TANOD_CAMERAS": "Cam|not-a-mac|192.168.50.20"}, "bad MAC"),
    ({"TANOD_CAMERAS": "Cam|aa:bb:cc:00:00:20|192.168.50.150"}, "outside the DHCP pool"),
    ({"TANOD_CAMERAS": "Cam|aa:bb:cc:00:00:20|10.0.0.5"}, "must be in"),
    ({"TANOD_WIRED_IF": "eth0"}, "cannot also be the uplink"),
    ({"TANOD_WPA": "3", "TANOD_PMF": "0"}, "Protected Management Frames"),
])
def test_bad_settings_are_refused(tmp_path, env, msg):
    r = render(tmp_path, **env)
    assert r.returncode != 0 and msg in r.stderr
