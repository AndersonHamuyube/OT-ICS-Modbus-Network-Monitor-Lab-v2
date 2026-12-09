#!/usr/bin/env python3
"""Normalize Suricata eve.json alerts and Zeek notice.log entries into one
unified JSON-lines log, tagged with MITRE ATT&CK for ICS techniques.

Usage (from the project root):
    python correlator\\correlator.py            # one pass
    python correlator\\correlator.py --follow   # re-run every 3 s
"""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVE = ROOT / "logs" / "suricata" / "eve.json"
NOTICE = ROOT / "logs" / "notice.log"
OUT = ROOT / "logs" / "unified.jsonl"

# Technique names. VERIFY every ID at https://attack.mitre.org/matrices/ics/
TECHNIQUES = {
    "T0855": "Unauthorized Command Message",
    "T0836": "Modify Parameter",
    "T0816": "Device Restart/Shutdown",
    "T0846": "Remote System Discovery",
    "T0869": "Standard Application Layer Protocol",
    "T0814": "Denial of Service",
}

# Zeek notices carry no MITRE metadata, so map them here (my best-fit choices;
# document the reasoning in docs/detections.md).
ZEEK_MITRE = {
    "OTMonitor::New_Modbus_Master": ["T0869"],
    "OTMonitor::New_Modbus_Function": ["T0855"],
    "OTMonitor::Polling_Rate_Anomaly": ["T0814"],
}
ZEEK_SEVERITY = {
    "OTMonitor::New_Modbus_Master": "medium",
    "OTMonitor::New_Modbus_Function": "high",
    "OTMonitor::Polling_Rate_Anomaly": "medium",
}
SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low"}


def read_jsonl(path):
    """Yield parsed JSON objects, skipping blank or half-written lines."""
    if not path.exists():
        return
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def parse_eve_ts(s):
    try:
        dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        dt = datetime.fromisoformat(s)
    return dt.astimezone(timezone.utc)


def mitre_tags(ids):
    return [{"id": i, "name": TECHNIQUES.get(i, "unknown (add to TECHNIQUES)")}
            for i in ids]


def from_suricata(ev):
    if ev.get("event_type") != "alert":
        return None
    a = ev.get("alert", {})
    meta = a.get("metadata", {}) or {}
    ids = meta.get("mitre_ics_technique", [])
    if isinstance(ids, str):
        ids = [ids]
    return {
        "timestamp": parse_eve_ts(ev["timestamp"]).isoformat(),
        "source": "suricata",
        "rule": f"sid:{a.get('signature_id')}",
        "title": a.get("signature", ""),
        "severity": SURICATA_SEVERITY.get(a.get("severity"), "medium"),
        "src_ip": ev.get("src_ip"),
        "dst_ip": ev.get("dest_ip"),
        "dst_port": ev.get("dest_port"),
        "message": a.get("signature", ""),
        "mitre": mitre_tags(ids),
    }


def from_zeek(n):
    note = n.get("note", "")
    ts = datetime.fromtimestamp(float(n["ts"]), tz=timezone.utc)
    return {
        "timestamp": ts.isoformat(),
        "source": "zeek",
        "rule": note,
        "title": note.split("::")[-1].replace("_", " "),
        "severity": ZEEK_SEVERITY.get(note, "medium"),
        "src_ip": n.get("src"),
        "dst_ip": n.get("dst"),
        "dst_port": n.get("p"),
        "message": " ".join(str(n.get("msg", "")).split()),
        "mitre": mitre_tags(ZEEK_MITRE.get(note, [])),
    }


def run_once():
    events = list(read_jsonl(OUT))  # keep history from earlier runs
    for ev in read_jsonl(EVE):
        try:
            u = from_suricata(ev)
        except (KeyError, ValueError):
            continue
        if u:
            events.append(u)
    for n in read_jsonl(NOTICE):
        try:
            events.append(from_zeek(n))
        except (KeyError, ValueError):
            continue

    seen, unique = set(), []
    for e in sorted(events, key=lambda e: e["timestamp"]):
        key = (e["timestamp"], e["source"], e["rule"], e["src_ip"], e["message"])
        if key not in seen:
            seen.add(key)
            unique.append(e)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as f:
        for e in unique:
            f.write(json.dumps(e) + "\n")
    return unique

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--follow", action="store_true")
    args = ap.parse_args()
    while True:
        events = run_once()
        print(f"{datetime.now():%H:%M:%S} wrote {len(events)} events -> {OUT}")
        if not args.follow:
            break
        time.sleep(3)


if __name__ == "__main__":
    main()