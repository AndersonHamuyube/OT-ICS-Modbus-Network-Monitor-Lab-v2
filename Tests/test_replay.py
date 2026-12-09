#!/usr/bin/env python3
"""PCAP-replay regression test.

Replays each pcap in pcaps/ through Suricata and Zeek (offline, in Docker)
and compares the alerts to tests/expected.json. Exit code 1 on any mismatch.

Usage (from the project root):  python tests\\test_replay.py
"""
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "correlator"))
from correlator import read_jsonl  # noqa: E402

PCAPS = ROOT / "pcaps"
OUT = ROOT / "replay-out"
RULES_DIR = ROOT / "sensor" / "suricata"
ZEEK_DIR = ROOT / "sensor" / "zeek"
EXPECTED = json.loads((Path(__file__).with_name("expected.json")).read_text())
HMI = "10.10.0.20"


def bind(src, dst, ro=False):
    return ["--mount",
            f"type=bind,source={src},target={dst}" + (",readonly" if ro else "")]


def docker_run(*args):
    return subprocess.run(["docker", "run", "--rm", *args],
                          capture_output=True, text=True)


def fresh(path):
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def sensor_image():
    r = subprocess.run(["docker", "inspect", "ot-sensor",
                        "--format", "{{.Config.Image}}"],
                       capture_output=True, text=True)
    return r.stdout.strip() or "zeek/zeek:lts"


def replay_suricata(name):
    out = fresh(OUT / name / "suricata")
    r = docker_run(*bind(PCAPS, "/pcaps", True), *bind(RULES_DIR, "/rules", True),
                   *bind(out, "/out"), "jasonish/suricata:7.0",
                   "-r", f"/pcaps/{name}.pcap", "-S", "/rules/ot-modbus.rules",
                   "-l", "/out", "-k", "none",
                   "--set", "app-layer.protocols.modbus.enabled=yes")
    if r.returncode != 0:
        raise RuntimeError(f"suricata failed on {name}:\n{r.stderr[-800:]}")
    sids, srcs = Counter(), set()
    for ev in read_jsonl(out / "eve.json"):
        if ev.get("event_type") == "alert":
            sids[str(ev["alert"]["signature_id"])] += 1
            srcs.add(ev.get("src_ip"))
    return dict(sids), srcs


def replay_zeek(name, image):
    out = fresh(OUT / name / "zeek")
    r = docker_run("--entrypoint", "zeek", "-w", "/out",
                   *bind(PCAPS, "/pcaps", True), *bind(ZEEK_DIR, "/opt/ot-monitor", True),
                   *bind(out, "/out"), image,
                   "-C", "-r", f"/pcaps/{name}.pcap", "/opt/ot-monitor/local.zeek")
    if r.returncode != 0:
        raise RuntimeError(f"zeek failed on {name}:\n{r.stderr[-800:]}")
    baseline_ok = "baseline complete" in (r.stdout + r.stderr)
    notes, fcs, srcs = Counter(), [], set()
    for n in read_jsonl(out / "notice.log"):
        note = n.get("note", "").replace("OTMonitor::", "")
        notes[note] += 1
        srcs.add(n.get("src"))
        m = re.search(r"FC (\d+)", n.get("msg", ""))
        if note == "New_Modbus_Function" and m:
            fcs.append(int(m.group(1)))
    return baseline_ok, dict(notes), sorted(fcs), srcs


def main():
    image = sensor_image()
    failures = 0

    def check(label, ok, detail=""):
        nonlocal failures
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f"  {detail}" if not ok else ""))
        failures += (not ok)

    for name, exp in EXPECTED.items():
        print(f"== {name}")
        sids, s_srcs = replay_suricata(name)
        baseline_ok, notes, fcs, z_srcs = replay_zeek(name, image)
        check("suricata alerts match", sids == exp["suricata"],
              f"expected {exp['suricata']} got {sids}")
        check("zeek baseline completed", baseline_ok)
        check("zeek notices match", notes == exp["zeek"],
              f"expected {exp['zeek']} got {notes}")
        check("zeek function codes match", fcs == exp["zeek_function_codes"],
              f"expected {exp['zeek_function_codes']} got {fcs}")
        check("HMI never alerts", HMI not in (s_srcs | z_srcs),
              f"HMI present in {s_srcs | z_srcs}")

    print("\nALL PASSED" if not failures else f"\n{failures} CHECK(S) FAILED")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()