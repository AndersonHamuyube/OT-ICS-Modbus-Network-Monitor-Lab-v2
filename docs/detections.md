# Detection catalog

| SID | Signature | Triggered by | ATT&CK for ICS | False-positive notes |
|-----|-----------|--------------|----------------|----------------------|
| 1000001 | Write Single Coil from non-allowlisted host | `attacker write-coil` | T0855 Unauthorized Command Message | Any new engineering laptop must be added to the allowlist |
| 1000002 | Write Multiple Coils from non-allowlisted host | (not yet simulated) | T0855 | Same as above |
| 1000003 | Write Single Register from non-allowlisted host | `attacker write-register` | T0836 Modify Parameter | HMI setpoint writes are allowlisted and do NOT alert |
| 1000004 | Write Multiple Registers from non-allowlisted host | (not yet simulated) | T0836 | Same as above |
| 1000010 | Diagnostics function used | `attacker diagnostic` | T0855 Unauthorized Command Message | Vendor maintenance tools may legitimately use FC 8 |
| 1000011 | Diagnostics: Restart Communications Option | `attacker diagnostic` | T0816 Device Restart/Shutdown | Maintenance windows |
| 1000020 | Read sweep from non-allowlisted host | `attacker recon` | T0846 Remote System Discovery | Legit monitoring tools polling heavily |

## Zeek behavioral detections (`sensor/zeek/ot_monitor.zeek`)

| Notice | Fires when | Triggered by | Why not a signature? | Known weaknesses |
|--------|-----------|--------------|----------------------|------------------|
| New_Modbus_Master | A host sends Modbus requests but was absent from the learned baseline | any `attacker` scenario | No fixed IP list to maintain; adapts to the network | Baseline poisoning if an attacker is active while learning |
| New_Modbus_Function | A host uses a function code it never used in baseline (unbaselined hosts: risky codes only) | `write-coil`, `write-register`, `diagnostic` | Catches a *known* host changing behavior, which a signature can't express | Legit new maintenance tasks will alert until re-baselined |
| Polling_Rate_Anomaly | A baselined master exceeds 3x its peak request rate in a 10 s window (min 20 requests) | HMI started with `POLL_INTERVAL=0.2` | Rate is a property of behavior over time, not of one packet | Fixed multiplier; seasonal/shift patterns need longer baselines |

Suricata (signatures, static allowlist) and Zeek (learned behavior) overlap on purpose:
the same attack should be caught by both, and each covers cases the other misses.

### ATT&CK mapping for Zeek notices

Zeek notices carry no ATT&CK metadata, so the correlator assigns tags from a lookup table
(`ZEEK_MITRE` in `correlator/correlator.py`). These are best-fit choices, and the first one is loose.

| Notice | Technique | Rationale |
|--------|-----------|-----------|
| New_Modbus_Master | T0869 Standard Application Layer Protocol | A new host speaking Modbus is unexpected use of an ICS protocol. This is the weakest mapping, since it flags a new talker rather than a specific technique |
| New_Modbus_Function | T0855 Unauthorized Command Message | A known or new host issuing a function code outside its baseline |
| Polling_Rate_Anomaly | T0814 Denial of Service | A request flood can degrade the PLC. It can also be a misconfigured poller |

Technique IDs should be re-checked at https://attack.mitre.org/matrices/ics/ before publishing.

## Replay test coverage

`python tests\test_replay.py` replays the captures in `pcaps/` through Suricata and Zeek
offline and compares the results to `tests/expected.json`. It exits non-zero on any mismatch.

| Capture | Contents | Expected Suricata | Expected Zeek |
|---------|----------|-------------------|---------------|
| `normal.pcap` | HMI polling and periodic setpoint writes only (about 100 s) | No alerts | No notices; baseline must complete |
| `attack-mix.pcap` | 75 s normal traffic, then `recon`, `write-coil`, `write-register`, `diagnostic` | 1000001, 1000003, 1000010, 1000011, 1000020 (x2) | New_Modbus_Master x1, New_Modbus_Function x3 (FC 5, 6, 8) |

The test also asserts that the HMI (10.10.0.20) never alerts in either capture.

**Not yet covered by replay tests:** rules 1000002 and 1000004 (FC 15 and 16, no attack
scenario sends them) and Polling_Rate_Anomaly (verified live, not yet captured in a pcap).

## Unified event schema

`correlator/correlator.py` normalizes both sources into `logs/unified.jsonl`:
`timestamp` (UTC ISO 8601), `source` (`suricata` or `zeek`), `rule`, `title`, `severity`
(`high`/`medium`/`low`), `src_ip`, `dst_ip`, `dst_port`, `message`, and `mitre` (a list of
`{id, name}`). The correlator merges and de-duplicates on every run, so history survives
Zeek log resets when the sensor restarts.

## Known limitations

- **Baseline poisoning:** an attacker active during the 60 s learning window is baselined
  as normal. Mitigation: learn only on a known-clean network, or seed the baseline from an
  approved master and function-code list.
- **Notices are per run:** Zeek holds state in memory, so restarting the sensor re-learns the
  baseline and repeats notices.
- **Identity is the source IP:** Modbus/TCP has no authentication, so a spoofed or
  hijacked allowlisted address (including the HMI's) evades both engines.
- **Fixed thresholds:** the 3x rate multiplier and the 10-read sweep threshold are static.
- **Detection only:** the sensor is passive, with no blocking or active response.