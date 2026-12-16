"""Run TANOD on real traffic (the Pi 5, or a Linux VM in the Kali test lab).

This is what turns the prototype from a simulation into a working gateway. It
reads real packets from an interface (or a pcap) and Suricata's alerts, runs
the same detection and decision logic as gateway/simulate.py, and blocks the
attacker with real nftables and hostapd commands.

    # safe, prints what it would do (no root needed):
    python -m gateway.run --pcap capture.pcap
    sudo TANOD_DRY_RUN=0 python -m gateway.run --iface wlan0 --eve /var/log/suricata/eve.json

Attacker response (same as the simulation and the paper):
  - a camera is attacked        -> block the attacker, by MAC on the LAN, by IP outside;
  - a camera looks hijacked      -> block the address it talks to; the camera stays online;
  - no attacker can be named      -> alert only (e.g. the camera was deauthenticated).

Models: with --models DIR it loads per-camera Isolation Forests trained from a
real baseline (gateway/train... on the Pi). Without it, it trains throwaway
models on synthetic baseline traffic so the pipeline runs end to end -- the
thresholds are then placeholders, not thesis results, and it says so.
"""
from __future__ import annotations

import argparse
import logging
import os
import threading
import time
from pathlib import Path

from .capture import Frame, frames_from_pcap, sniff_live
from .decision import Action, DecisionEngine, SuricataAlert
from .enforce import Enforcer
from .features import WINDOW_SECONDS, Packet, device_window_features, window_start
from .model import ModelBank
from .registry import Registry, registry_from_env
from .spoof import BindingCheck, Observation
from .suricata import parse_eve_line

log = logging.getLogger("tanod.run")
HEALTH_SECONDS = 30


class GatewayPipeline:
    """One decision engine fed by three detectors: Suricata, the Isolation Forest
    and the IP-MAC binding check. Every block it decides is applied to the firewall
    and written to the dashboard database."""

    def __init__(self, registry: Registry, bank: ModelBank, enforcer: Enforcer,
                 conn=None, baselines: dict | None = None, on_action=None, decision_log=None):
        self.reg = registry
        self.bank = bank
        self.enforcer = enforcer
        self.conn = conn
        self.baselines = baselines or {}
        self.engine = DecisionEngine(registry)
        self.check = BindingCheck(registry)
        self.on_action = on_action
        self.dlog = decision_log  # DecisionLog for Test T4, or None
        self._lock = threading.Lock()

    def _apply(self, actions: list[Action]) -> list[Action]:
        for a in actions:
            if a.kind == "block":
                try:
                    self.enforcer.block(a.target, a.mac)
                except Exception as e:  # a bad address must not crash the gateway
                    log.error("could not block %s/%s: %s", a.target, a.mac, e)
            if self.conn is not None:
                from dashboard import db
                db.record_event(self.conn, a.kind, a.key, a.reason, a.source, a.risk, a.evidence,
                                target_mac=a.mac, victim_ip=a.victim)
            if self.dlog is not None:
                self.dlog.write("action", kind=a.kind, source=a.source, target=a.key, mac=a.mac,
                                victim=a.victim, risk=a.risk, reason=a.reason)
            log.info("%s %s (%s): %s", a.kind, a.key, a.source, a.reason)
            if self.on_action:
                self.on_action(a)
        return actions

    def on_alert(self, alert: SuricataAlert) -> list[Action]:
        with self._lock:
            if self.dlog is not None:
                self.dlog.write("suricata", alert.ts, src=alert.src, dst=alert.dst, priority=alert.priority,
                                sid=alert.sid, signature=alert.signature)
            return self._apply(self.engine.on_suricata_alert(alert))

    def on_observation(self, obs: Observation) -> list[Action]:
        with self._lock:
            finding = self.check.check(obs)
            if finding and self.dlog is not None:
                self.dlog.write("binding", obs.ts, ip=obs.ip, mac=obs.mac, via=obs.via, finding=repr(finding))
            return self._apply(self.engine.on_spoof(finding)) if finding else []

    def on_slice(self, packets: list[Packet], start: float) -> list[Action]:
        """Score one 2-second window for every camera. A camera with no packets
        gets a zero window, so a camera knocked offline (deauth) is noticed."""
        with self._lock:
            out: list[Action] = []
            for cam in self.reg.devices:
                w = device_window_features(cam, packets, self.baselines.get(cam), start=start)
                score = self.bank.score(cam, w.features)
                if score is None:
                    continue
                if self.dlog is not None:
                    m = self.bank.models.get(cam)
                    thr = 100.0 * m.threshold if m is not None and m.threshold is not None else None
                    self.dlog.window(cam, start, score, score.flagged, thr)
                out += self.engine.on_window(w, score.flagged, score.risk)
            return self._apply(out)

    # ---- offline: a whole pcap at once ---------------------------------
    def process_frames(self, frames: list[Frame]) -> list[Action]:
        frames = sorted(frames, key=lambda f: f.ts)
        actions: list[Action] = []
        buckets: dict[float, list[Packet]] = {}
        for f in frames:
            if f.src_ip and f.src_mac:
                self.reg.observe(f.src_ip, f.src_mac)
            if f.observation:
                actions += self.on_observation(f.observation)
            if f.packet:
                buckets.setdefault(window_start(f.packet.ts), []).append(f.packet)
        for start in sorted(buckets):
            actions += self.on_slice(buckets[start], start)
        return actions


# ---- building the pipeline ------------------------------------------------
def load_bank(reg: Registry, models_dir: str | None) -> tuple[ModelBank, dict]:
    if models_dir and Path(models_dir).exists():
        log.info("loading trained models from %s", models_dir)
        return ModelBank.load(models_dir), {}
    log.warning("no --models given: training throwaway models on synthetic baseline. "
                "Thresholds are placeholders, not real results.")
    import random

    from . import simulate
    return simulate.train_bank(reg, random.Random(7))


def make_pipeline(models_dir: str | None = None, db_path: str | None = None, dry_run: bool | None = None,
                  iface: str = "wlan0", on_action=None, decision_log: str | None = None) -> GatewayPipeline:
    reg = registry_from_env()
    bank, baselines = load_bank(reg, models_dir)
    if dry_run is None:
        dry_run = os.environ.get("TANOD_DRY_RUN", "1") != "0"
    # hostapd_cli needs the Wi-Fi interface itself, even when we sniff a bridge (br0 on the Pi)
    enforcer = Enforcer(dry_run=dry_run, wlan=os.environ.get("TANOD_WLAN") or iface)
    conn = None
    if db_path:
        from dashboard import db
        conn = db.connect(db_path)
        for d in reg.devices.values():
            db.upsert_device(conn, d.name, d.mac, d.ip, d.kind, d.link)
    if not dry_run:
        enforcer.setup()
    dlog = None
    if decision_log:
        from .decision_log import DecisionLog
        dlog = DecisionLog(decision_log)
        log.info("writing every window and decision to %s (Test T4)", decision_log)
    return GatewayPipeline(reg, bank, enforcer, conn, baselines, on_action, dlog)


# ---- live loop ------------------------------------------------------------
def tail_eve(path: str, on_alert, stop, poll: float = 0.2) -> None:
    """Follow Suricata's eve.json and hand priority-1 alerts to the pipeline.

    logrotate either truncates eve.json in place (copytruncate) or moves it and
    Suricata starts a new file. Both are noticed, and reading starts again at the
    top of the new file, so alerts keep coming after a rotation.
    """
    while not stop() and not Path(path).exists():
        time.sleep(0.5)
    fh = open(path)
    fh.seek(0, 2)  # start at the end; only new alerts matter
    inode = os.fstat(fh.fileno()).st_ino
    try:
        while not stop():
            line = fh.readline()
            if line:
                alert = parse_eve_line(line)
                if alert:
                    on_alert(alert)
                continue
            time.sleep(poll)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue  # moved away; wait for Suricata to make the new one
            if st.st_ino != inode or st.st_size < fh.tell():
                log.info("eve.json was rotated; reading the new file")
                fh.close()
                fh = open(path)
                inode = os.fstat(fh.fileno()).st_ino
    finally:
        fh.close()


def run_live(pipe: GatewayPipeline, iface: str, eve_path: str | None) -> None:
    """Sniff the interface, flush a window every WINDOW_SECONDS, and tail Suricata."""
    stop_flag = threading.Event()
    buffer: list[Packet] = []
    buf_lock = threading.Lock()

    def on_frame(f: Frame) -> None:
        if f.src_ip and f.src_mac:
            pipe.reg.observe(f.src_ip, f.src_mac)
        if f.observation:
            pipe.on_observation(f.observation)
        if f.packet:
            with buf_lock:
                buffer.append(f.packet)

    def flusher() -> None:
        while not stop_flag.is_set():
            time.sleep(WINDOW_SECONDS)
            with buf_lock:
                slice_, buffer[:] = buffer[:], []
            start = window_start(slice_[0].ts if slice_ else time.time())
            pipe.on_slice(slice_, start)

    def health() -> None:
        """Every HEALTH_SECONDS, write CPU, memory, temperature and throughput to the decision log (T4)."""
        from .health import HealthSampler
        ifaces = [i for i in os.environ.get("TANOD_HEALTH_IFACES", f"{iface},wlan1,eth0").split(",") if i]
        sampler = HealthSampler(ifaces)
        while not stop_flag.wait(HEALTH_SECONDS):
            h = sampler.sample()
            pipe.dlog.write("health", h.pop("ts"), **h)

    threads = [threading.Thread(target=flusher, daemon=True)]
    if pipe.dlog is not None:
        threads.append(threading.Thread(target=health, daemon=True))
    if eve_path:
        threads.append(threading.Thread(target=tail_eve, args=(eve_path, pipe.on_alert, stop_flag.is_set), daemon=True))
    for t in threads:
        t.start()
    log.info("TANOD watching %s (%s). Ctrl+C to stop.", iface, "live block" if not pipe.enforcer.dry_run else "dry run")
    try:
        sniff_live(iface, on_frame, stop_flag.is_set)
    except KeyboardInterrupt:
        pass
    finally:
        stop_flag.set()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="network interface to watch live (needs root), e.g. wlan0 or eth0")
    src.add_argument("--pcap", help="a saved capture to replay instead of sniffing live")
    ap.add_argument("--eve", help="Suricata eve.json to follow for rule alerts")
    ap.add_argument("--models", help="folder of trained per-camera models (joblib)")
    ap.add_argument("--db", default="data/tanod.db", help="dashboard database to write events to")
    ap.add_argument("--decision-log", default="data/decisions.jsonl",
                    help="JSON Lines log of every window and decision, for Test T4 ('' to turn off)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")

    pipe = make_pipeline(args.models, args.db, iface=args.iface or "wlan0", decision_log=args.decision_log or None)
    if args.pcap:
        actions = pipe.process_frames(list(frames_from_pcap(args.pcap)))
        print(f"{len(actions)} action(s) from {args.pcap}. See the dashboard.")
        return
    run_live(pipe, args.iface, args.eve)


if __name__ == "__main__":
    main()
