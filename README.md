# OT/ICS Network Monitor (Zeek + Suricata)

A passive monitoring lab for Modbus/TCP: simulated process, simulated operator,
a rogue host, and a sensor that builds visibility and (in later milestones)
detections mapped to MITRE ATT&CK for ICS.

```
 hmi 10.10.0.20 --Modbus/TCP:502--> plc 10.10.0.10 <-- attacker 10.10.0.66 (opt-in)
                                       | (shared netns = passive tap)
                                    sensors: Zeek -> ./logs/*.log | Suricata -> ./logs/suricata/eve.json
```

## Quick start
```bash
docker compose up --build -d
docker compose logs -f hmi            # normal operator polling
tail -f logs/modbus.log               # Zeek's view of the same traffic

# generate suspicious traffic from the rogue host
docker compose --profile attack run --rm attacker recon
docker compose --profile attack run --rm attacker write-coil
docker compose --profile attack run --rm attacker write-register
docker compose --profile attack run --rm attacker diagnostic
```
Stop: `docker compose down`. Everything runs on an isolated local Docker network.

## Roadmap
- [x] M1  Repo skeleton, Compose lab, Zeek producing `modbus.log`
- [x] M2  Suricata signatures (writes, diagnostics, restart function codes)
- [x] M3  Zeek scripts: new device, write from non-allowlisted host, polling drift
- [ ] M4  Python correlator + MITRE ATT&CK for ICS tagging
- [ ] M5  Dashboard
- [ ] M6  PCAP-replay tests, detection docs, demo GIF

## Seeing Suricata alerts (PowerShell)
```powershell
Get-Content logs\suricata\eve.json | ConvertFrom-Json | Where-Object event_type -eq alert |
  Select-Object timestamp, src_ip, @{n='signature';e={$_.alert.signature}}
```
See `docs/detections.md` for what each rule catches.

## Milestone 3: behavioral detection (Zeek)
Zeek learns a baseline for 60 s after the sensor starts (keep the lab clean during
this time), then writes `New_Modbus_Master`, `New_Modbus_Function` and
`Polling_Rate_Anomaly` notices to `logs/notice.log`.
```powershell
docker compose restart sensor            # restart = relearn baseline; wait ~70 s
docker compose --profile attack run --rm attacker write-coil
Get-Content logs\notice.log | ConvertFrom-Json | Select-Object note, msg | Format-List

# polling drift: make the HMI poll 10x faster, then restore it
$env:POLL_INTERVAL = "0.2"; docker compose up -d hmi
Remove-Item Env:POLL_INTERVAL; docker compose up -d hmi
```
