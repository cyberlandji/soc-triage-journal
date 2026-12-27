# Alerts 5–6: Suspicious Explorer Child Process (one decision, 2 sensors)

- **Alert Time:** 07:22:45.457 (alert 5) / 07:22:45.461 (alert 6)
- **Event Time / host / user:** 07:18:02.648 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** Medium / 47
- **Duplicates:** the same `cmd.exe` process (pid 20132) recorded by two sensors (Sysmon and Elastic Defend), so one decision covers both alerts. Windows Security (4688) also recorded the process start.

---

## First assessment

- **What fired:** process event with process cmd.exe, parent process explorer.exe with parent process arg "-Embedding"
- **Process tree:** svchost.exe → explorer.exe → cmd.exe (pid 20132)
- **What I checked:** process.pid = 20132, process.parent.name, process.args, process.parent.args, process.executable, event.action, file.name, file.path
- **Benign hypothesis:** An admin can delete logs, and this can be a legitimate action. A call to the IT admin would decide whether or not they deleted those logs.
- **Verdict:** Benign True Positive. Confidence 75 %
  *(verdict word corrected from "true positive": typo; reasoning unchanged)*
- **Reasoning:** At first it can look malicious because we see so many log deletions after the event. But when we investigate further, many things hint at a legitimate action, like the file.path and file.name of the deleted logs, and more importantly the fact that at the end of the process a file `Bereinigung_log.txt` was created. No attacker creates such a file after deleting logs. We also see that the file executed was `aufraeumen.bat`.

---

## Additional checks (after hint)

The hints here did not change the verdict. They pointed out that the first assessment rested on weak evidence (file names, a log file's name) and that part of the context was missing: what else the script did, and what kind of logs were deleted. The checks below fill that gap.

**Full command line:** `cmd.exe /c "C:\Users\pb-victim\Desktop\Temp\aufraeumen.bat"`
**Parent:** `explorer.exe /factory,{75dff2b7-6936-4c06-a8bb-676a7b00b24b} -Embedding` (pid 2172): a COM handoff (ShellExecute), not a real double-click. Per the run 001 known-artifact rule, how the file was started is the lab's stand-in for how it arrived and is not evidence either way. The verdict is based on what the script did.

### Everything the script did (pid 20132 and its children)

| Time | Action | Detail |
|---|---|---|
| 07:18:02.648 | Process start | `cmd.exe /c …\Desktop\Temp\aufraeumen.bat`, parent explorer.exe 2172; recorded by Sysmon, Defend and 4688 |
| 07:18:03.727 – 07:18:03.812 | File deletions | Only in `C:\Users\PB-VIC~1\AppData\Local\Temp\`: `AdobeARM.log`, `AdobeARM_NotLocked.log`, `msedge_installer.log`, `StructuredQuery.log`, `wmsetup.log`, … |
| 07:18:03.869 | Child process | `ipconfig.exe /flushdns` (pid 16240), the **only** child process |
| 07:18:03.943 | File creation | `C:\Users\pb-victim\Desktop\Bereinigung_log.txt` |

### Signals vs benign explanation

| Signal | Evidence (field) | Benign explanation | Holds? |
|---|---|---|---|
| Many file deletions | `event.action: deletion`, `file.path` | Temp cleanup | Yes: all in `AppData\Local\Temp`, installer and application logs, **no** Windows event logs or security logs |
| `ipconfig /flushdns` | child pid 16240, `process.args` | Common in cleanup/troubleshooting scripts | Neutral: attackers also flush DNS to remove traces of contacted domains; here no other sign of that (see the two checks under Revised reasoning) |
| Log file written afterwards | `Bereinigung_log.txt` on the Desktop | The script reports what it cleaned | Weak support only: a file name is free text |
| Script started via explorer | parent `explorer.exe /factory … -Embedding` | User opened the script | Not evidence either way (lab delivery stand-in) |

### Revised reasoning

Every action of the script is accounted for: deletions limited to temp/installer logs in the user's Temp folder, one `ipconfig /flushdns`, and a summary file on the Desktop. Nothing touched Windows event logs or security logs, and nothing ran outside the cleanup pattern. Behaviour is consistent with a user or admin running a temp-cleanup script. `/flushdns` alone could be anti-forensics, but nothing else in the script's activity supports that reading.

Checked across all 89 events for pid 20132 and its children: [ ] no deletion outside `AppData\Local\Temp`, [ ] no network event (`event.category: network`).

Limitation: whether the script was authorized can't be verified in the lab (in a real SOC: confirm with IT). The verdict is based on the observed behaviour. Whether `pb-victim` is an administrator was not checked.

- **Verdict:** Benign True Positive (unchanged). Confidence: High (~85 %) after the additional checks

### Follow-up / tuning idea

- The rule fired correctly (explorer spawning a shell running a script). No tuning: excluding script launches from explorer would blind the rule to malicious script delivery through the same path.
- T2 from run 001 (`/factory,{75dff2b7-…}` CLSID) still applies: do not exclude it.

---

## Queries (ES|QL, time range 2026-12-03 07:00 – 08:00)

Process start with parent and args:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 20132 AND process.parent.name == "explorer.exe"
| KEEP @timestamp, process.pid, process.name, process.args, process.parent.name,
       process.parent.args, data_stream.dataset
| SORT @timestamp
```

Everything the process and its children did:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 20132 OR process.parent.pid == 20132)
| KEEP @timestamp, process.pid, process.parent.pid, process.name, event.action,
       file.name, process.parent.args, file.path
| SORT @timestamp
```

The child process:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 16240 OR process.parent.pid == 16240)
| KEEP @timestamp, process.pid, process.parent.pid, process.name, event.action,
       file.name, process.parent.args, process.args
| SORT @timestamp
```

---

## Screenshots

| File | Shows |
|---|---|
| `alert-05_alert.png` | Alert 5 (07:22:45.457) with process tree |
| `alert-06_alert.png` | Alert 6 (07:22:45.461) with process tree incl. ipconfig and conhost |
| `alert-05_alert-analyzer.png` | Analyzer details for cmd.exe 20132 (args, MD5) |
| `alert-06_alert-analyzer.png` | Analyzer details for cmd.exe 20132 (81 file events) |
| `alert-05-06_query-process-pid20132.png` | Process start recorded by Sysmon, Defend and 4688 |
| `alert-05-06_file-deletions.png` | First deletions in AppData\Local\Temp |
| `alert-05-06_bereinigung-log-file.png` | Last deletions and creation of Bereinigung_log.txt |
| `alert-05-06_process-and-children.png` | Process and children in one table: deletions, ipconfig, log file |
| `alert-05-06_ipconfig-flushdns.png` | The only child: `ipconfig /flushdns` |
