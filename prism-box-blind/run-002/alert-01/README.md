# Alert 1: Suspicious Execution via Scheduled Task

- **Alert Time:** 07:12:59.381
- **Event Time / host / user:** 07:09:08.335 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** Medium / 47
- **What fired:** execution from a scheduled task with svchost.exe as parent process and Schedule in process.parent.args
- **Process tree:** services.exe → svchost.exe (-k netsvcs -p -s Schedule) → powershell.exe (pid 4796)
- **What I checked:** queries: `process.pid : 4796` (KQL) and the ES|QL queries below; fields: process.pid, process.name, process.args, process.command_line, process.parent.name, process.parent.args, process.parent.pid; data sources: Sysmon (EID 1), Elastic Defend, Windows Security (4688), PowerShell logs (4103/4104) for my own start command
- **Benign hypothesis:** Benign explanation would be: this is the LabRunner harness I started at 07:09:06. Confirmed or ruled out by the command line, the script path, the parent and the start time compared with my own `Start-ScheduledTask`. Scheduled tasks are commonly used by IT support and administrators, but attackers also use this trusted mechanism to get past controls or to set up persistence, which is why the fields have to be checked and not assumed.
- **Verdict:** Benign True Positive. Confidence: High (~90 %)
- **Reasoning:** process.args contains `C:\ProgramData\LabRunner\runner.ps1`: this is the lab harness start. The command line (`"powershell.exe" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\ProgramData\LabRunner\runner.ps1"`) and parent (`svchost.exe`, Task Scheduler) match the known lab artifacts from run 001. Timing matches my own start: `Get-Date` 07:09:06, event 07:09:08.335, task LastRunTime 07:09:09; my `Start-ScheduledTask` command is also recorded in the PowerShell logs. All three sensors (Sysmon, Defend, Windows Security 4688) recorded the same process creation at that time. Benign TP because the rule fired as it is supposed to: this is not a false positive. Residual risk: the content of runner.ps1 was not checked (no VM access at L1).
- **Follow-up / tuning idea:** T1 (from run 001), not applied in run 002. Candidate: a rule exception on the exact `process.command_line` of the runner (Exceptions tab, not a query edit; it is a prebuilt rule). The parent condition is already part of the rule, so the exception only removes this exact launch. Residual blind spots: (1) a modified runner.ps1 with an unchanged command line would be hidden, because the exception cannot see the script content; (2) the command line has no path for powershell.exe, so a renamed binary started with the same arguments would also match. Decide after the debrief; it is a baseline change (rule CSV export, change log, new snapshot).
  - Side note: the rule's own exclusion `process.command_line : ("C:\\ProgramData\\ElasticAgent-HealthCheck.ps1", …)` compares the full command line with a bare path and no wildcards. Check whether it can ever match.

## Queries (ES|QL)

Process start across sensors (time range 2026-12-03 07:00 – 07:30):

```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 4796
  AND event.action IN ("start", "created-process", "Process creation")
| KEEP @timestamp, data_stream.dataset, event.code, event.action,
       user.name, process.pid, process.command_line,
       process.parent.name, process.parent.args
| SORT @timestamp
```

My own start command (time range 07:05 – 07:15):

```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND event.code IN ("4103", "4104")
  AND message LIKE "*Start-ScheduledTask*"
| KEEP @timestamp, event.code, user.name, process.pid, message
| SORT @timestamp
```

## Screenshots

- `alert-01_alert.png`: the alert (rule, severity, alert time)
- `alert-01_process-start_pid4796.png`: process start recorded by Defend, Sysmon and 4688 (command line, parent)
- `alert-01_run-start-time_1.png`: `Get-Date` 07:09:06 + `Start-ScheduledTask` on the VM
- `alert-01_run-start-time_2.png`: task LastRunTime 07:09:09
- `alert-01_run-start-time_telemetry.png`: my `Start-ScheduledTask` command in the PowerShell logs
