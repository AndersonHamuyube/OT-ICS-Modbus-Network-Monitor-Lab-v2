# OT/ICS Modbus Network Monitor

A passive intrusion-detection lab for Modbus/TCP, built on **Zeek** and **Suricata**.
A simulated water-tank PLC and HMI run in an isolated Docker network, and an attacker
container launches realistic attacks. Two sensors watch the traffic without touching it:
Suricata for signature-based detection, Zeek for learned behavioral baselines. A small
Python correlator merges both into one MITRE ATT&CK for ICS-tagged event stream, shown
in a Streamlit dashboard.

> **Lab use only.** Everything runs on an isolated Docker network with simulated devices.
> The attack scenarios are intended for this lab and nowhere else.

## Architecture

```mermaid
flowchart LR
  subgraph lab["Docker lab 10.10.0.0/24 (isolated)"]
    HMI["HMI 10.10.0.20<br/>only legitimate writer"]
    ATK["Attacker 10.10.0.66<br/>compose profile: attack"]
    subgraph ns["PLC network namespace"]
      PLC["PLC 10.10.0.10<br/>pymodbus water tank<br/>Modbus/TCP :502"]
      ZEEK["Zeek<br/>60 s baseline, behavioral notices"]
      SUR["Suricata<br/>Modbus signature rules"]
    end
  end
  HMI -->|polls and setpoint writes| PLC
  ATK -->|recon and attacks| PLC
  PLC -.->|passive tap, same interface| ZEEK
  PLC -.->|passive tap, same interface| SUR
  ZEEK -->|notice.log| COR["Correlator (Python)<br/>normalize + ATT&CK for ICS tags"]
  SUR -->|eve.json| COR
  COR --> UNI[("logs/unified.jsonl")]
  UNI --> DASH["Streamlit dashboard"]
```

The Zeek and Suricata containers share the PLC's network namespace (`network_mode: "service:plc"`),
so they see exactly the traffic the PLC sees, with no mirror port and no inline hop.

## What it detects

| Engine | Approach | Examples |
|--------|----------|----------|
| Suricata | Static signatures with an HMI allowlist | Write FC 5/15/6/16 from any host except the HMI, Diagnostics (FC 8), restart option, read sweeps |
| Zeek | Learns a 60 s baseline, then flags deviations | New Modbus master, new function code per host, polling rate above 3x baseline peak |

Each detection, its false-positive notes and its ATT&CK for ICS technique are listed in
[docs/detections.md](docs/detections.md).

## Quick start

Requirements: Docker Desktop and Python 3.10+ (PowerShell commands shown).

```powershell
# 1. Start the lab (PLC, HMI, Zeek, Suricata)
New-Item -ItemType Directory -Force logs\suricata | Out-Null
docker compose up -d --build

# 2. Wait about 70 s with no attacks so Zeek can learn the baseline

# 3. Launch an attack scenario: recon, write-coil, write-register, diagnostic
docker compose --profile attack run --rm attacker write-coil

# 4. Build the unified event log (keep it running with --follow)
python correlator\correlator.py --follow

# 5. Open the dashboard at http://localhost:8501
pip install streamlit pandas
streamlit run dashboard\app.py
```

To rerun a demo from scratch, restart the sensor with `docker compose restart sensor` and
wait for a fresh baseline.

## Tests

```powershell
python -m unittest discover -s correlator -v   # correlator unit tests
python tests\test_replay.py                    # PCAP replay regression test
```

The replay test runs `pcaps/normal.pcap` (expect zero alerts) and `pcaps/attack-mix.pcap`
(expect a fixed set of alerts) through both engines offline and compares the results to
`tests/expected.json`. It also asserts that the HMI never alerts.

## Screenshots

<!-- TODO: add after capturing -->
| Dashboard under attack | Zeek and Suricata alerts side by side |
|------------------------|---------------------------------------|
| ![dashboard](docs/img/dashboard.png) | ![alerts](docs/img/alerts.png) |



## Project layout

```
docker-compose.yml        lab definition (PLC, HMI, attacker, sensors)
sensor/zeek/              ot_monitor.zeek (behavioral detections) and local.zeek
sensor/suricata/          ot-modbus.rules
correlator/               normalizer + ATT&CK tagging, with unit tests
dashboard/                Streamlit app
pcaps/                    recorded traffic for replay tests
tests/                    replay test and expected results
docs/                     detection catalog and images
```

## Lessons learned

- On a live interface `network_time()` is 0 in `zeek_init`, so timers scheduled there fire
  immediately. The baseline timers start lazily on the first Modbus message instead.
- Zeek buffers log writes, so notices can lag by several seconds.
- Zeek's notice state lives in memory, and its logs are reset when the sensor restarts. The
  correlator keeps history by merging and de-duplicating on every run.
- An attacker active during the 60 s learning window gets baselined as normal
  (baseline poisoning).

## Limitations and next steps

**Limitations**
- Baseline poisoning: learn on a known-clean network, or seed the baseline from an approved list.
- Identity is the source IP. Modbus/TCP has no authentication, so a spoofed or hijacked
  allowlisted address evades both engines.
- Static thresholds (3x rate multiplier, 10-read sweep) and a single 60 s learning window.
- Detection only: no blocking or active response.
- Rules for FC 15/16 (`1000002`, `1000004`) and the polling-rate detection are not yet
  covered by the replay tests.

**Next steps**
- Add attack scenarios and pcap fixtures for FC 15/16 and rate drift
- DNP3 detection via Zeek
- Purdue-model zone tagging on events
- ICSNPP parsers for additional protocols
- Re-baselining on a schedule or on demand, instead of only at sensor start