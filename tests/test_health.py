"""Pi health sampler, fed fake /proc and /sys files."""
from gateway.decision_log import summarize
from gateway.health import HealthSampler


def write_proc(root, busy, idle, rx, tx):
    (root / "net").mkdir(parents=True, exist_ok=True)
    (root / "stat").write_text(f"cpu  {busy} 0 0 {idle} 0 0 0 0 0 0\ncpu0 1 2 3 4\n")
    (root / "meminfo").write_text("MemTotal:  8000000 kB\nMemFree: 1 kB\nMemAvailable:  6000000 kB\n")
    (root / "net" / "dev").write_text(
        "Inter-|   Receive\n face |bytes packets\n"
        f"   br0: {rx} 10 0 0 0 0 0 0 {tx} 10 0 0 0 0 0 0\n")


def test_sampler_gives_cpu_memory_temp_and_mbps(tmp_path):
    proc, temp = tmp_path / "proc", tmp_path / "temp"
    temp.write_text("48250\n")
    write_proc(proc, busy=100, idle=900, rx=0, tx=0)
    t = [0.0]
    h = HealthSampler(("br0",), proc=proc, thermal=temp, clock=lambda: t[0])
    write_proc(proc, busy=150, idle=1350, rx=1_250_000, tx=125_000)   # 10 Mbps in, 1 Mbps out over 1 s
    t[0] = 1.0
    s = h.sample()
    assert s["cpu"] == 10.0 and s["mem"] == 25.0 and s["temp"] == 48.2
    assert s["mbps"]["br0"] == {"rx": 10.0, "tx": 1.0}


def test_missing_files_give_none(tmp_path):
    s = HealthSampler(("br0",), proc=tmp_path / "nope", thermal=tmp_path / "nope2").sample()
    assert s["cpu"] is None and s["mem"] is None and s["temp"] is None and s["mbps"] == {}


def test_summary_reports_health(tmp_path):
    p = tmp_path / "d.jsonl"
    p.write_text('{"ts": 0, "type": "health", "cpu": 10, "mem": 30, "temp": 45}\n'
                 '{"ts": 30, "type": "health", "cpu": 20, "mem": 32, "temp": 49}\n')
    h = summarize(p)["health"]
    assert h["cpu"] == {"mean": 15.0, "max": 20, "samples": 2} and h["temp"]["max"] == 49
