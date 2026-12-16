"""Decision log for the false alarm test (Test T4 in the revised paper).

Every 2-second window of every camera is written here, flagged or not, so the
false positive rate per window can be computed (flagged windows / all windows).
Suricata alerts and binding-check findings are written too, each with its own
"source", so the false alarms of Setup A (Suricata only) and Setup B
(Suricata + Isolation Forest) can be counted separately.

One JSON object per line (JSON Lines). Example lines:
  {"ts": 1765864800.0, "type": "window", "camera": "192.168.50.20", "score": 0.41, "risk": 41.0, "flagged": false}
  {"ts": 1765864802.0, "type": "suricata", "src": "192.168.50.99", "dst": "192.168.50.20", "priority": 1, "sid": 9000001, "signature": "..."}
  {"ts": 1765864803.1, "type": "binding", "ip": "192.168.50.1", "mac": "de:ad:be:ef:00:99", "via": "arp", "reason": "..."}
  {"ts": 1765864830.0, "type": "health", "cpu": 12.5, "mem": 31.0, "temp": 48.2, "mbps": {"br0": {"rx": 4.1, "tx": 0.2}}}
  {"ts": 1765864803.1, "type": "action", "kind": "block", "source": "isolation_forest", "target": "192.168.50.99", ...}

Summarize a log with:  python -m gateway.decision_log data/decisions.jsonl*
(the * includes the weekly rotated copies, which logrotate compresses to .gz)
"""
from __future__ import annotations

import argparse
import gzip
import json
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path


class DecisionLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a", buffering=1)  # line-buffered: survives a crash
        self._lock = threading.Lock()

    def write(self, type_: str, ts: float | None = None, **fields) -> None:
        row = {"ts": round(ts if ts is not None else time.time(), 3), "type": type_, **fields}
        with self._lock:
            self._fh.write(json.dumps(row, default=str) + "\n")

    def window(self, camera: str, start: float, score, flagged: bool, threshold: float | None = None) -> None:
        """threshold is the camera's flag line on the same 0-100 risk scale (for the dashboard chart)."""
        extra = {"threshold": round(threshold, 1)} if threshold is not None else {}
        self.write("window", start, camera=camera, score=round(score.score, 4),
                   risk=round(score.risk, 1), flagged=flagged, **extra)

    def close(self) -> None:
        self._fh.close()


def recent(path: str | Path, seconds: float = 600, now: float | None = None, max_bytes: int = 2_000_000) -> dict:
    """The last few minutes of the log, for the live dashboard chart.

    Reads only the end of the file, so it stays fast on a log that is days long.
    Returns {"cameras": {ip: {"points": [[ts, risk, flagged], ...], "threshold": t}},
             "health": [ {ts, cpu, mem, temp, mbps}, ... ]}.
    """
    out: dict = {"cameras": {}, "health": []}
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        return out
    lines = data.splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]  # the first line may be cut in half
    rows = []
    for line in lines:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    end = now if now is not None else max((r.get("ts", 0) for r in rows), default=0)
    for r in rows:
        if r.get("ts", 0) < end - seconds:
            continue
        if r.get("type") == "window":
            cam = out["cameras"].setdefault(r["camera"], {"points": [], "threshold": None})
            cam["points"].append([r["ts"], r.get("risk"), bool(r.get("flagged"))])
            if r.get("threshold") is not None:
                cam["threshold"] = r["threshold"]
        elif r.get("type") == "health":
            out["health"].append({k: r.get(k) for k in ("ts", "cpu", "mem", "temp", "mbps")})
    return out


def _lines(paths):
    for p in paths:
        opener = gzip.open if str(p).endswith(".gz") else open
        with opener(p, "rt") as fh:
            yield from fh


def summarize(path: str | Path | list) -> dict:
    """Per camera: windows, flagged windows, false positive rate. Per source: alerts and blocks.
    Takes one log or a list (rotated logs, .gz included)."""
    windows: dict[str, Counter] = defaultdict(Counter)
    sources: Counter = Counter()
    health: dict[str, list[float]] = defaultdict(list)
    blocks: Counter = Counter()
    first = last = None
    for line in _lines(path if isinstance(path, list) else [path]):
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        ts = row.get("ts")
        if ts is not None:
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
        t = row.get("type")
        if t == "window":
            c = windows[row["camera"]]
            c["windows"] += 1
            c["flagged"] += bool(row.get("flagged"))
        elif t in ("suricata", "binding"):
            sources[t] += 1
        elif t == "action" and row.get("kind") == "block":
            blocks[row.get("source", "?")] += 1
        elif t == "health":
            for k in ("cpu", "mem", "temp"):
                if row.get(k) is not None:
                    health[k].append(row[k])
    cams = {cam: {"windows": c["windows"], "flagged": c["flagged"],
                  "fpr": (c["flagged"] / c["windows"]) if c["windows"] else 0.0}
            for cam, c in sorted(windows.items())}
    hours = ((last - first) / 3600) if first is not None and last is not None else 0.0
    hs = {k: {"mean": round(sum(v) / len(v), 1), "max": max(v), "samples": len(v)} for k, v in health.items() if v}
    return {"hours": hours, "cameras": cams, "alerts": dict(sources), "blocks": dict(blocks), "health": hs}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Summarize a TANOD decision log (Test T4).")
    ap.add_argument("paths", nargs="*", default=["data/decisions.jsonl"],
                    help="one or more logs; rotated ones too, e.g. data/decisions.jsonl*")
    args = ap.parse_args(argv)
    s = summarize(sorted(args.paths))
    print(f"Log covers {s['hours']:.1f} h")
    for cam, c in s["cameras"].items():
        print(f"  {cam}: {c['windows']} windows, {c['flagged']} flagged, false positive rate {c['fpr']:.2%}")
    print(f"Suricata alerts: {s['alerts'].get('suricata', 0)}   binding findings: {s['alerts'].get('binding', 0)}")
    print("Blocks by source: " + (", ".join(f"{k} {v}" for k, v in s["blocks"].items()) or "none"))
    names = {"cpu": "CPU %", "mem": "Memory %", "temp": "Temperature C"}
    for k, h in s["health"].items():
        print(f"{names.get(k, k)}: mean {h['mean']}, max {h['max']} ({h['samples']} samples)")


if __name__ == "__main__":
    main()
