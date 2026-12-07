# Detection catalog

| SID | Signature | Triggered by | ATT&CK for ICS | False-positive notes |
|-----|-----------|--------------|----------------|----------------------|
| 1000001 | Write Single Coil from non-allowlisted host | `attacker write-coil` | T0855 Unauthorized Command Message | Any new engineering laptop must be added to the allowlist |
| 1000002 | Write Multiple Coils from non-allowlisted host | (not yet simulated) | T0855 | Same as above |
| 1000003 | Write Single Register from non-allowlisted host | `attacker write-register` | T0836 Modify Parameter | HMI setpoint writes are allowlisted and do NOT alert |
| 1000004 | Write Multiple Registers from non-allowlisted host | (not yet simulated) | T0836 | Same as above |
| 1000010 | Diagnostics function used | `attacker diagnostic` | - | Vendor maintenance tools may legitimately use FC 8 |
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
