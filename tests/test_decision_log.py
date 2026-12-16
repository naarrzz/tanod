"""Test T4 decision log: every window is written, and the summary gives the
false positive rate per camera and the blocks per source."""
import json
import random

from gateway import simulate as S
from gateway.capture import make_frame
from gateway.decision_log import DecisionLog, summarize
from gateway.enforce import Enforcer
from gateway.registry import demo_registry
from gateway.run import GatewayPipeline

CAM = "192.168.50.20"
ATTACKER, ATTACKER_MAC = "192.168.50.99", "de:ad:be:ef:00:99"


def pipeline(tmp_path):
    reg = demo_registry()
    bank, baselines = S.train_bank(reg, random.Random(7))
    dlog = DecisionLog(tmp_path / "decisions.jsonl")
    return GatewayPipeline(reg, bank, Enforcer(dry_run=True), baselines=baselines, decision_log=dlog), dlog


def rows(path):
    return [json.loads(line) for line in open(path) if line.strip()]


def test_every_camera_window_is_logged_even_when_not_flagged(tmp_path):
    pipe, dlog = pipeline(tmp_path)
    for i in range(5):
        pipe.on_slice([], 100.0 + 2 * i)
    dlog.close()
    wins = [r for r in rows(dlog.path) if r["type"] == "window"]
    cams = {r["camera"] for r in wins}
    assert len(wins) == 5 * len(cams) and CAM in cams
    assert all({"score", "risk", "flagged"} <= r.keys() for r in wins)


def test_attack_blocks_are_logged_with_their_source(tmp_path):
    pipe, dlog = pipeline(tmp_path)
    packets = S.a1_port_scan(random.Random(1), CAM, 100.0, src=ATTACKER)
    frames = [make_frame(p.ts, ATTACKER_MAC, "", src_ip=p.src, dst_ip=p.dst, proto=p.proto, sport=p.sport,
                         dport=p.dport, size=p.size, syn=p.syn, ack=p.ack, rst=p.rst) for p in packets]
    pipe.process_frames(frames)
    dlog.close()
    blocks = [r for r in rows(dlog.path) if r["type"] == "action" and r["kind"] == "block"]
    assert blocks and blocks[0]["target"] == ATTACKER and blocks[0]["source"]
    s = summarize(dlog.path)
    assert sum(s["blocks"].values()) == len(blocks)
    assert s["cameras"][CAM]["windows"] >= 1


def test_summary_false_positive_rate(tmp_path):
    p = tmp_path / "d.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in [
        {"ts": 0, "type": "window", "camera": CAM, "flagged": False},
        {"ts": 2, "type": "window", "camera": CAM, "flagged": True},
        {"ts": 4, "type": "window", "camera": CAM, "flagged": False},
        {"ts": 6, "type": "window", "camera": CAM, "flagged": False},
        {"ts": 7, "type": "suricata", "src": "x", "dst": CAM},
    ]) + "\n")
    s = summarize(p)
    assert s["cameras"][CAM] == {"windows": 4, "flagged": 1, "fpr": 0.25}
    assert s["alerts"] == {"suricata": 1}


def test_summary_reads_rotated_gz_logs(tmp_path):
    import gzip
    old = tmp_path / "d.jsonl.1.gz"
    with gzip.open(old, "wt") as fh:
        fh.write(json.dumps({"ts": 0, "type": "window", "camera": CAM, "flagged": True}) + "\n")
    new = tmp_path / "d.jsonl"
    new.write_text(json.dumps({"ts": 2, "type": "window", "camera": CAM, "flagged": False}) + "\n")
    s = summarize([str(old), str(new)])
    assert s["cameras"][CAM]["windows"] == 2 and s["cameras"][CAM]["flagged"] == 1
