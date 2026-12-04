# Splunk-SIEM-Threat-Detection-Lab
A single-laptop security lab where I collect Sysmon telemetry in Splunk Enterprise, simulate a multi-stage attack against my own machine, and write SPL detections mapped to MITRE ATT&amp;CK that catch each stage.
# Splunk SIEM Threat Detection Lab

A single-laptop security lab where I collect Sysmon telemetry in Splunk Enterprise, simulate a multi-stage attack against my own machine, and write SPL detections mapped to MITRE ATT&CK that catch each stage.

## Goals

- Build a working SIEM pipeline: endpoint telemetry, ingestion, parsing, search
- Write detections mapped to MITRE ATT&CK and document thresholds and false positives
- Validate detections with simulated attack activity
- Practice the analyst workflow: alert, timeline, evidence, response

## Architecture

```
Windows laptop activity
        |
   Sysmon (SwiftOnSecurity config)
        |
   Windows Event Log
        |
   Splunk Enterprise (local input)
        |
   Index: win_lab  (Splunk Add-on for Sysmon parses fields)
        |
   SPL detections  ->  Scheduled alert  ->  Dashboard
```

| Component | Purpose |
|---|---|
| Splunk Enterprise (free license) | SIEM: indexing, search, alerting, dashboards |
| Sysmon | Detailed endpoint telemetry (process, network, registry, DNS) |
| Splunk Add-on for Sysmon | Field extraction (`Image`, `CommandLine`, `ParentImage`, etc.) |
| PowerShell and built-in Windows tools | Safe attack simulation |

## Setup summary

1. Installed Splunk Enterprise on Windows and created the index `win_lab`
2. Installed Sysmon with the SwiftOnSecurity config
3. Added the input in `inputs.conf`:
   ```
   [WinEventLog://Microsoft-Windows-Sysmon/Operational]
   index = win_lab
   disabled = false
   renderXml = true
   source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
   ```
4. Installed the Splunk Add-on for Sysmon and verified fields with `stats count by EventCode`

## Challenges and fixes

**Fields were not being extracted.** Events were arriving, but about 96% had no `EventCode`. The cause was a source name mismatch: events were labeled `WinEventLog:...` while the add-on expects `XmlWinEventLog:...`. I found it by grouping events by `source` and `sourcetype`, then set the `source` explicitly in `inputs.conf`. Newly indexed events parsed correctly.

**Noise from Splunk's own processes.** Splunk's helper binaries appeared in process-creation results. I excluded `C:\Program Files\Splunk\*` from detections and documented it as a tuning decision.

## Detections

| # | Detection | MITRE ATT&CK | File |
|---|---|---|---|
| 1 | Encoded PowerShell execution | T1059.001 | `detections/T1059.001-encoded-powershell.spl` |
| 2 | Burst of discovery commands | T1033, T1016, T1082 | `detections/T1082-recon-burst.spl` |
| 3 | Scheduled task creation | T1053.005 | `detections/T1053.005-schtasks-create.spl` |
| 4 | Registry Run key persistence | T1547.001 | `detections/T1547.001-run-key.spl` |
| 5 | Local account creation | T1136.001 | `detections/T1136.001-new-user.spl` |

Each `.spl` file starts with a header: name, MITRE technique, description, threshold, and false-positive notes.

## Attack simulation

I ran these on my own machine in sequence, then confirmed each one in Splunk:

| Stage | Action | Technique |
|---|---|---|
| Execution | PowerShell with `-enc` | T1059.001 |
| Discovery | `whoami /all`, `ipconfig /all`, `systeminfo`, `net user` | T1033, T1016, T1082 |
| Persistence | `schtasks /create` | T1053.005 |
| Persistence | `reg add` to the Run key | T1547.001 |
| Account creation | `net user ... /add` | T1136.001 |

All test artifacts were removed afterward. Commands used harmless payloads (for example, launching Notepad).

## Alert and dashboard

- **Alert:** `T1059.001 - Encoded PowerShell Execution`, runs every 5 minutes over the last 5 minutes, triggers on any result, throttled for 30 minutes, severity High
- **Dashboard:** `SOC Overview - Sysmon Lab` with panels for events by EventCode, process creations over time, top processes, suspicious activity, detection hits by technique, and network connections

Screenshots are in `/screenshots`:

- `01-ingestion-eventcode.png`: parsed Sysmon events by EventCode
- `02-attack-timeline.png`: reconstructed attack timeline
- `03-alert-triggered.png`: alert firing
- `04-dashboard.png`: SOC dashboard

## Investigation

See [`incident-report.md`](incident-report.md) for the full write-up: timeline, evidence, root cause, and response.

## Evasion and limitations

I try to be honest about what these detections miss:

- Encoded PowerShell detection can be bypassed by passing commands in plain text or using other interpreters
- Recon-burst thresholds depend on timing and can be avoided by spreading commands out
- Sysmon config choices affect what is logged; a different config may miss events (or add noise)
- This is a single-host lab with no network sensor, so there is no network-level detection

## What I learned

- [Your own takeaways, for example: how Sysmon events map to ATT&CK techniques]
- [Troubleshooting ingestion and field extraction]
- [Tuning to reduce noise without hiding real activity]

## Repo layout

```
README.md
incident-report.md
/detections        one .spl file per detection
/dashboards        dashboard JSON export
/screenshots
```

## Privacy note

Screenshots and logs have been redacted: usernames, hostnames, and any real IP addresses are removed. No credentials are included.
