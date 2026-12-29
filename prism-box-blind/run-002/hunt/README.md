# Run 002 — Hunt

Hunting after the alert triage, to find what the alerts alone don't show. Not scored.

> **Timebox:** the handover planned ~15 min. H1 clearly exceeded it: it is a follow-up of a confirmed True Positive (alerts 13–14), not an open-ended hunt.

---

## H1 — Persistence follow-up of alerts 13–14

### Why this hunt

Alerts 13–14 (TP): the lure `Sendungsverfolgung_DHL_00340434.pdf.js` (wscript.exe pid 4120) created a Run key and a payload on 3 Dec at 07:43:48. Microsoft Defender detected and remediated only the **recon command line** (1116/1117), not the Run key or the payload. Questions:

1. Was the persistence ever removed?
2. Did it fire?
3. If it fired, what did it do, and did anything react?

The host (pb-victim) was **not reverted** after run 002 and stayed powered on, which is what made this follow-up possible.

### The persistence (created during the run, see alerts 13–14)

| Part | Value |
|---|---|
| Trigger | `HKU\<pb-victim SID>\Software\Microsoft\Windows\CurrentVersion\Run\MsEdgeUpdate` = `wscript.exe //B "C:\Users\pb-victim\AppData\Local\MsEdgeUpd\update.js"` (T1547.001; name imitates Microsoft Edge, T1036) |
| Payload | `C:\Users\pb-victim\AppData\Local\MsEdgeUpd\update.js` |
| Created by | wscript.exe pid 4120, 3 Dec 07:43:48.579–.582 |

### 1. Was it removed? — **No, still in place**

Time range: 3 Dec 07:00 → 29 Dec 15:54 (query time).

| Object | Events found | Meaning |
|---|---|---|
| `registry.path : *Run\\MsEdgeUpdate*` | Only the two creation writes (07:43:48.579 Sysmon, .582 Defend) | Never modified or deleted |
| `file.path : *MsEdgeUpd*` | Only the creation (07:43:48.581) | Never modified or deleted |
| Defender 1116 / 1117 / 1118 / 1119 | Only the two run events on 3 Dec (recon command line) | Defender never acted on the Run key or the payload |

The creation rows are the positive control for each query.

### 2. Did it fire? — **Yes, on 8 Dec**

| Time | Event | Source |
|---|---|---|
| 4 Dec 23:42:55 | 4624 logon pb-victim, **Interactive** | Security |
| 8 Dec 04:26:27 | 4624 logon pb-victim, **Interactive** | Security |
| 8 Dec 04:27:37 | `winlogon.exe → userinit.exe → explorer.exe → wscript.exe //B "…\MsEdgeUpd\update.js"` (pid **19956**) | Sysmon, Defend, 4688 |
| 8 Dec 04:35:33 | Alert **"Execution of Persistent Suspicious Program"** (see OOW-3) | Detection rule |

- **Logons:** both were the analyst's own logons to the VM after unannounced reboots of the host machine (Windows updates). No other use of the VM: no browsing, no credentials entered.
- `process.command_line : *update.js*` over 3 Dec → now finds **only** the 8 Dec execution. Positive control: `process.command_line : *Sendungsverfolgung*` returns wscript 4120, so the query works.
- **Open point:** the 4 Dec logon has **no observed Run-key execution**. Not explained by the available telemetry.

### 3. What did the second execution do? — **Nothing observable**

wscript.exe pid 19956 (8 Dec 04:27:37 → about 04:27:41):

| Check | Result |
|---|---|
| Child processes | None |
| File events | None |
| Registry events | None |
| Network events | None (Defend and Sysmon) |
| Other events | 3 library loads (04:27:39–41), process ended after about 4 s (Defend `[end, start]`) |
| Defender reaction | None (no 1116–1119 on 8 Dec) |

The payload ran but left no visible activity. Possible reasons (not verified): it may be a stub, it may have exited because a condition wasn't met, or it may have done something not covered by this telemetry. Its content can't be read from the SIEM: wscript has no script-block logging like PowerShell 4104.

### Correction: wscript 4120 ending on 3 Dec

During triage I suspected Defender terminated wscript 4120 (it ended at 09:06:35.562, one second after a `MsMpEng.exe` API event at 09:06:34.564). The API event is **`OpenProcess` on `lsass.exe` (pid 728)**, not on wscript; the same happened again at 09:24:28. Most likely routine Defender activity. **Why wscript 4120 ended at 09:06:35 remains unknown.**

### OOW-3 — "Execution of Persistent Suspicious Program" (8 Dec 04:35:33)

| | |
|---|---|
| **Status** | Out of window (5 days after run end), **not scored** |
| **Context** | Not visible when triage started; found while hunting H1, which it corroborates |
| **Rule** | EQL sequence by `host.id`, `user.name`, maxspan 1 min: `userinit.exe` (parent winlogon) → `explorer.exe` → explorer child whose `process.pe.original_file_name` is a script host / LOLBin (wscript, cscript, PowerShell, mshta, rundll32, regsvr32, MSBuild …) with args in user-writable paths (`C:\Users\*`, `C:\ProgramData\*`, `C:\Windows\Temp\*` …) |
| **MITRE** | Persistence TA0003: Boot or Logon Autostart Execution (T1547), Registry Run Keys / Startup Folder (T1547.001); Defense Evasion TA0005 |
| **Severity / risk** | Medium / 47 |
| **Matched chain** | `winlogon.exe → userinit.exe (04:35:33.082) → explorer.exe (.085) → wscript.exe (.087)` |
| **Classification** | True Positive: execution of the run-002 persistence |

### Conclusions

- **Antivirus detection did not end the incident.** Defender blocked the recon command but left the trigger and payload in place; the persistence executed 5 days later.
- **The persistence is still installed today** (Run key and `update.js`, no removal events).
- **Lab hygiene:** the VM ran with an active implant from 3 to 29 Dec; my own logons after host reboots triggered it. Revert to the clean snapshot before run 003 (planned), and note it in cycle.md.
- **Detection gaps:**
  - **G1 (again):** Defender 1116/1117 produced no alert in the queue.
  - The Run-key **creation** on 3 Dec (07:43:48) produced no alert of its own; only the later **execution** was detected (OOW-3). Candidate: a rule on Run-key writes whose value starts a script host from a user-writable path.
  - wscript script content is not visible (no equivalent of PowerShell 4104).

### Queries

KQL, host filter `desktop-eb94l4c`, time range 3 Dec 07:00 → now:
```
registry.path : *Run\\MsEdgeUpdate*
file.path : *MsEdgeUpd*
process.command_line : *update.js*
process.command_line : *Sendungsverfolgung*        (positive control)
event.code : "4624" and winlog.event_data.TargetUserName : "pb-victim"
```

ES|QL:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (event.code == "1116" OR event.code == "1117" OR event.code == "1118" OR event.code == "1119")
| KEEP @timestamp, data_stream.dataset, event.category, event.action, event.code, file.name, file.path
| SORT @timestamp
```

```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 19956 OR process.parent.pid == 19956)
| KEEP @timestamp, data_stream.dataset, event.category, event.action, event.code,
       process.name, process.pid, process.command_line, registry.path
| SORT @timestamp
```
(add `AND event.category == "network"` for the network check; keep the parentheses around the OR)

```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.name == "MsMpEng.exe"
| KEEP @timestamp, data_stream.dataset, event.category, event.action, process.name, process.pid,
       process.Ext.api.name, registry.path, Target.process.name, Target.process.pid
| SORT @timestamp
```

### Screenshots

| File | Shows |
|---|---|
| `h1_run-key_no-change.png` | Run key: only the creation writes, 3 Dec → now |
| `h1_payload_no-change.png` | update.js: only the creation, 3 Dec → now |
| `h1_defender-1116-1119.png` | Defender: only the two run events, 3 Dec → now |
| `h1_positive-control_sendungsverfolgung.png` | Query control: wscript 4120 found |
| `h1_update-js-execution-8dec.png` | Persistence executed on 8 Dec (wscript 19956) |
| `h1_logons-4624.png` | Interactive logons on 4 Dec and 8 Dec |
| `h1_pid19956_activity.png` | wscript 19956: start and library loads only |
| `h1_pid19956_network.png` | No network events for 19956 |
| `h1_msmpeng-api-lsass.png` | MsMpEng `OpenProcess` on lsass.exe |
| `oow-3_alert.png` | OOW-3 alert flyout |
| `oow-3_alert-rule-mitre.png` | Rule description and MITRE mapping |
| `oow-3_alert-eql-query.png` | Rule EQL query |
| `oow-3_logon-chain-timeline.png` | winlogon → userinit → explorer → wscript |

---

## H2 — Loose ends of alerts 2–4 and other persistence (timebox 20 min, kept)

**Hypotheses:** (a) the local admin account `svc_wsus` created in alerts 2–4 was used later; (b) the Run key was not the only persistence mechanism (services).

| Query | What I looked for | Finding |
|---|---|---|
| `winlog.event_data.TargetUserName : "svc_wsus"` (KQL, 3 Dec 07:00 → now) | Any event targeting the account: logons (4624/4625), changes, deletion | 11 events. **3 Dec 07:14:40–41:** the creation chain already known from alerts 2–4 (4720 created, 4722 enabled, 4738 changed, 4724 password reset, 4798), by pb-victim. **Afterwards:** only **4798** (local group membership enumerated) by the computer account `DESKTOP-EB94L4C$` on 3 Dec 20:54, 4 Dec 05:34 / 09:55 / 21:58 and 8 Dec 04:26:21. **No 4624/4625** for svc_wsus. |
| `user.name : "svc_wsus"` (KQL, 3 Dec 07:00 → now) | Any process or activity running as the account | **0 results.** |
| `event.code : "7045"` (KQL, 3 Dec 07:00 → now) | New services | 1 event: **8 Dec 04:33:51**, `WireGuard Tunnel: pb-ops`: the lab's own WireGuard tunnel to the Elastic server, re-registered after the host reboot and my logon (8 Dec 04:26:27). Known lab infrastructure. |
| 4697 / 7040 grouped by service (ES|QL `STATS … BY ServiceName, ServiceFileName`) | Unusual services installed or start types changed | **Not completed.** First attempt failed (reserved words `first`/`last`); the corrected query returned 0 rows for 07:00–10:00 on 3 Dec. Not yet run over the full range, and earlier many 4697/7040 events were seen in a wider window. Timebox ended. |

### Reading

- **svc_wsus was never used** in the available telemetry: no logon, no process. The repeated 4798 events come from the **computer account** (`DESKTOP-EB94L4C$`), not from a user. That is typical of Windows itself listing local accounts and their groups (for example for the logon screen or user settings); the 8 Dec event is 6 s before my logon at 04:26:27, which fits. Interpretation, not verified per event.
- The account still exists as a **local administrator with no expiry** (alerts 2–4) and was never removed. Like the Run key, it is a standing foothold until the VM is reverted.
- **Services:** only the known WireGuard service; the 4697/7040 review is open.

### Open items (for a next hunt)

- [ ] 4697 / 7040 grouped over 3 Dec 07:00 → now; review services seen only once
- [ ] Scheduled tasks 4698 / 4702 other than the known OneDrive tasks
- [ ] Other autostart registry writes (not from wscript 4120) and Startup-folder files
- [ ] Unexplained: the 4 Dec 23:42 interactive logon without an observed Run-key execution (H1)

### Screenshots

| File | Shows |
|---|---|
| `h2_svc-wsus_target-events_1.png` / `_2.png` | All events targeting svc_wsus: creation chain, then 4798 by the computer account |
| `h2_svc-wsus_no-process.png` | `user.name : "svc_wsus"`: no results |
| `h2_7045_wireguard.png` | Only 7045: WireGuard Tunnel pb-ops on 8 Dec |
