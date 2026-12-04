# Incident Report: Simulated Multi-Stage Intrusion on Lab Endpoint

> Template pre-filled from the planned attack simulation. Replace every `[bracketed]` item with real results and screenshots, and correct anything that differs from what you observed. Delete this line afterward.

| Field | Value |
|---|---|
| Incident ID | LAB-001 |
| Date and time | [date, time range from your notes] |
| Severity | High (simulated) |
| Status | Resolved (lab cleanup completed) |
| Analyst | [your name] |
| Affected host | [redacted hostname] |
| Data source | Sysmon via Splunk (`index=win_lab`) |

## 1. Summary

At 11:30, a scheduled alert (`T1059.001 - Encoded PowerShell Execution`) fired on the lab endpoint. Investigation showed a sequence of activity consistent with an attacker gaining execution, performing reconnaissance, establishing two forms of persistence, and creating a new local account. This was a controlled simulation on my own machine.

## 2. Detection

- **Alert:** `T1059.001 - Encoded PowerShell Execution`
- **Trigger:** PowerShell launched with `-enc` / `-EncodedCommand`
- **Time alert fired:** 11:30
- **Screenshot:** `screenshots/03-alert-triggered.png`

## 3. Timeline

| Time | Stage | ATT&CK | Evidence |
|---|---|---|---|
| 11:30 | Execution | T1059.001 | EventCode 1, `powershell.exe` with `-enc` in `CommandLine` |
| 11:30 | Discovery | T1033, T1016, T1082 | EventCode 1: `whoami`, `ipconfig`, `systeminfo`, `net` within [N] minutes |
| 11:31 | Persistence | T1053.005 | EventCode 1, `schtasks.exe /create` creating task `WindowsUpdateCheck` |
| 11:31 | Persistence | T1547.001 | EventCode 13, Run key value `LabTest` set |
| 11:32 | Account creation | T1136.001 | EventCode 1, `net1.exe user ... /add` |


## 4. Analysis

**Initial activity.** The encoded PowerShell command decoded to [decoded output, e.g. a harmless print statement]. In a real incident, this is where I would decode the payload and look for download or execution behavior.

**Parent process.** The command was launched by [ParentImage]. [Explain whether this is expected, e.g. launched from an interactive terminal.]

**Reconnaissance.** Several discovery tools ran within [N] minutes, which is atypical for normal use and matches post-compromise enumeration.

**Persistence.** The scheduled task and Run key would both survive a reboot, giving an attacker two independent footholds.

**Account creation.** A new local account would give an attacker a fallback way back in.

## 5. Root cause

In this simulation, the cause was deliberate execution of the test commands by the analyst. In a real incident, I would determine the initial access vector by examining the parent process chain and activity before the first alert, for example a malicious document, a phishing link, or a remote login.

## 6. Indicators observed

| Type | Value |
|---|---|
| Task name | `WindowsUpdateCheck` (named to look legitimate) |
| Registry value | `HKCU\...\Run\LabTest` |
| Account | `labtest` |
| Command pattern | `powershell -enc ...` |

## 7. Response and remediation

**Containment (what I would do first):**
- Isolate the host from the network
- Disable the new account

**Eradication (completed in lab):**
- Deleted the scheduled task: `schtasks /delete /tn "WindowsUpdateCheck" /f`
- Removed the Run key value
- Deleted the new account: `net user labtest /delete`

**Recovery and hardening:**
- Reset credentials for any affected accounts
- Verify no other persistence exists (services, startup folder, WMI subscriptions)
- Enable PowerShell script block logging for deeper visibility
- Alert on new local accounts and new scheduled tasks created outside change windows

## 8. Detection assessment

| Stage | Detected |
|---|---|
| Encoded PowerShell | Yes |
| Discovery burst | Yes |
| Scheduled task | Yes |
| Run key | Yes |
| New account | Yes |

**False positives and tuning:** Splunk's own helper processes appeared in process-creation results and were excluded. 

**Evasion considerations:** An attacker could avoid the `-enc` flag by passing the command in plain text, space out recon commands to stay below the burst threshold, or use living-off-the-land alternatives to `schtasks` and `net`.
