import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import correlator as c

ALERT = {
    "timestamp": "2026-12-08T14:15:04.123456+0000",
    "event_type": "alert",
    "src_ip": "10.10.0.66",
    "dest_ip": "10.10.0.10",
    "dest_port": 502,
    "alert": {
        "signature_id": 1000001,
        "signature": "OT-MODBUS Write Single Coil from non-HMI",
        "severity": 1,
        "metadata": {"severity": ["high"], "mitre_ics_technique": ["T0855"]},
    },
}

NOTICE = {
    "ts": 1796738104.5,
    "note": "OTMonitor::New_Modbus_Function",
    "src": "10.10.0.66",
    "msg": "FC 5 (Write Single Coil)\n   from 10.10.0.66",
}


class NormalizeTests(unittest.TestCase):
    def test_suricata_alert_is_normalized(self):
        u = c.from_suricata(ALERT)
        self.assertEqual(u["source"], "suricata")
        self.assertEqual(u["rule"], "sid:1000001")
        self.assertEqual(u["severity"], "high")
        self.assertEqual(u["src_ip"], "10.10.0.66")
        self.assertEqual(u["dst_port"], 502)
        self.assertEqual([m["id"] for m in u["mitre"]], ["T0855"])

    def test_non_alert_events_are_ignored(self):
        self.assertIsNone(c.from_suricata({"event_type": "flow"}))

    def test_alert_without_mitre_metadata_gets_empty_list(self):
        ev = json.loads(json.dumps(ALERT))
        del ev["alert"]["metadata"]["mitre_ics_technique"]
        self.assertEqual(c.from_suricata(ev)["mitre"], [])

    def test_zeek_notice_is_normalized_and_tagged(self):
        u = c.from_zeek(NOTICE)
        self.assertEqual(u["source"], "zeek")
        self.assertEqual(u["title"], "New Modbus Function")
        self.assertEqual(u["severity"], "high")
        self.assertEqual(u["message"], "FC 5 (Write Single Coil) from 10.10.0.66")
        self.assertEqual([m["id"] for m in u["mitre"]], ["T0855"])


class RunOnceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.saved = (c.EVE, c.NOTICE, c.OUT)
        c.EVE, c.NOTICE, c.OUT = d / "eve.json", d / "notice.log", d / "unified.jsonl"
        c.EVE.write_text(json.dumps(ALERT) + "\n", encoding="utf-8")
        c.NOTICE.write_text(json.dumps(NOTICE) + "\n", encoding="utf-8")

    def tearDown(self):
        c.EVE, c.NOTICE, c.OUT = self.saved
        self.tmp.cleanup()

    def test_rerun_does_not_duplicate(self):
        c.run_once()
        self.assertEqual(len(c.run_once()), 2)

    def test_history_survives_source_log_reset(self):
        c.run_once()
        c.NOTICE.write_text("", encoding="utf-8")  # simulate Zeek log reset
        events = c.run_once()
        self.assertEqual(len(events), 2)
        self.assertIn("zeek", [e["source"] for e in events])

    def test_half_written_line_is_skipped(self):
        with c.EVE.open("a", encoding="utf-8") as f:
            f.write('{"timestamp": "2026-12-08T14')  # truncated JSON
        self.assertEqual(len(c.run_once()), 2)


if __name__ == "__main__":
    unittest.main()