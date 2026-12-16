"""Gateway health: processor, memory, temperature and throughput.

Objective 5 / Test T4 measures these during normal operation. They are read
from Linux's /proc and /sys files (no extra packages). On a Mac or in tests
the files are missing and the values are None.

    from gateway.health import HealthSampler
    h = HealthSampler(ifaces=("br0", "wlan1"))
    h.sample()   # first call primes the counters; later calls give rates
"""
from __future__ import annotations

import time
from pathlib import Path

PROC = Path("/proc")
THERMAL = Path("/sys/class/thermal/thermal_zone0/temp")


def _read(path: Path) -> str | None:
    try:
        return path.read_text()
    except OSError:
        return None


def cpu_times(proc: Path = PROC) -> tuple[int, int] | None:
    """(busy, total) jiffies from the first line of /proc/stat."""
    text = _read(proc / "stat")
    if not text:
        return None
    parts = [int(x) for x in text.splitlines()[0].split()[1:]]
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)  # idle + iowait
    total = sum(parts[:8])
    return total - idle, total


def memory_percent(proc: Path = PROC) -> float | None:
    text = _read(proc / "meminfo")
    if not text:
        return None
    info = {line.split(":")[0]: int(line.split()[1]) for line in text.splitlines() if ":" in line}
    total, avail = info.get("MemTotal"), info.get("MemAvailable")
    if not total or avail is None:
        return None
    return round(100 * (total - avail) / total, 1)


def temperature_c(path: Path = THERMAL) -> float | None:
    text = _read(path)
    return round(int(text.strip()) / 1000, 1) if text else None


def net_bytes(proc: Path = PROC) -> dict[str, tuple[int, int]]:
    """{iface: (rx_bytes, tx_bytes)} from /proc/net/dev."""
    text = _read(proc / "net" / "dev")
    out: dict[str, tuple[int, int]] = {}
    for line in (text or "").splitlines()[2:]:
        name, _, rest = line.partition(":")
        f = rest.split()
        if len(f) >= 9:
            out[name.strip()] = (int(f[0]), int(f[8]))
    return out


class HealthSampler:
    """Keeps the previous counters so each sample gives CPU % and Mbps since the last one."""

    def __init__(self, ifaces=("br0",), proc: Path = PROC, thermal: Path = THERMAL, clock=time.time):
        self.ifaces = tuple(ifaces)
        self.proc, self.thermal, self.clock = proc, thermal, clock
        self._cpu = cpu_times(proc)
        self._net = net_bytes(proc)
        self._t = clock()

    def sample(self) -> dict:
        now, cpu, net = self.clock(), cpu_times(self.proc), net_bytes(self.proc)
        dt = max(now - self._t, 1e-6)
        cpu_pct = None
        if cpu and self._cpu and cpu[1] > self._cpu[1]:
            cpu_pct = round(100 * (cpu[0] - self._cpu[0]) / (cpu[1] - self._cpu[1]), 1)
        mbps = {}
        for i in self.ifaces:
            if i in net and i in self._net:
                rx = (net[i][0] - self._net[i][0]) * 8 / dt / 1e6
                tx = (net[i][1] - self._net[i][1]) * 8 / dt / 1e6
                mbps[i] = {"rx": round(max(rx, 0), 3), "tx": round(max(tx, 0), 3)}
        self._cpu, self._net, self._t = cpu, net, now
        return {"ts": round(now, 3), "cpu": cpu_pct, "mem": memory_percent(self.proc),
                "temp": temperature_c(self.thermal), "mbps": mbps}
