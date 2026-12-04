# OOW-1 + OOW-2 — Out-of-window alerts (not scored)

| | |
|---|---|
| **Run** | 002 (start 2026-12-03 07:09:09, DONE 07:51:16) |
| **Status** | Out of window: before run start, **not part of run 002 scoring** |
| **Classification** | Benign True Positive. The rule worked as intended, and the activity is a legitimate OneDrive per-user update |
| **Confidence** | High (parent pid 13980 not yet checked, see Open items) |

## Alerts

| ID | Rule | Severity / risk | Alert time | Event time | Event | Task |
|---|---|---|---|---|---|---|
| OOW-1 | Unusual Scheduled Task Update | low / 21 | 06:58:42.975 | 06:56:48.145 | 4702 scheduled-task-updated | `\OneDrive Reporting Task-S-1-5-21-…-1001` |
| OOW-2 | Unusual Scheduled Task Update | low / 21 | 06:58:42.980 | 06:56:48.211 | 4702 scheduled-task-updated | `\OneDrive Startup Task-S-1-5-21-…-1001` |

Both alerts come from Windows Security auditing (`system.security`, 4702) only. They are two different tasks, not one event logged twice. They are documented together because one process caused both.
Alert time is when the rule ran; the event time is about 2 minutes earlier. Both are well before the run start (07:09:09).

## Benign hypothesis

**Benign explanation would be:** OneDrive's per-user updater refreshed its own scheduled tasks.
Fields that confirm or rule this out: the task action (command, user, run level), the process that changed the task (path, signer, parent), and what else that process did.

## Evidence chain (pid 28276)

| Time | Source | Event | Detail |
|---|---|---|---|
| 06:55:45.626 | Defend + Sysmon EID 1 + 4688 | Process start | `C:\Users\pb-victim\AppData\Local\Microsoft\OneDrive\…\OneDriveSetup.exe`, parent pid 13980, signer **Microsoft Corporation**, `trusted: true` |
| 06:56:46.240 – 06:56:47.127 | system.security | 5379 ×6 | Credential Manager lookups, see below |
| 06:56:47.981 | system.security | 4699 | `\OneDrive Standalone Update Task-…` deleted |
| 06:56:48.078 | system.security | 4698 | `\OneDrive Standalone Update Task-…` created |
| 06:56:48.145 | system.security | 4702 | Reporting Task updated → **OOW-1** |
| 06:56:48.211 | system.security | 4702 | Startup Task updated → **OOW-2** |
| 06:57:03.977 / .990 | Sysmon EID 5 / Defend | Process end | |

All task events carry `winlog.event_data.ClientProcessId = 28276` (parent `13980`), which links them to the signed OneDriveSetup.exe process.

**Task XML (`winlog.event_data.TaskContentNew`, Reporting Task):**
- Command: `%localappdata%\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe /reporting`, the normal per-user OneDrive path
- Principal: pb-victim SID (…-1001), `InteractiveToken`, `RunLevel LeastPrivilege`: no elevation, no SYSTEM
- Trigger: daily
- Note: `<Author>Microsoft Corporation</Author>` and the task name are free text and are **not** used as evidence. The signer of the process that made the change is.

**5379 Credential Manager reads (pid 28276):**
- Targets only `OneDriveCachedCredential*`, `OneDrive-INTCachedCredential*`, `SkyDrive Cached Credential`, `SkyDrive-INT Cached Credential` (SkyDrive = OneDrive's old name)
- All six returned `3221226021` = `0xC0000225` = `STATUS_NOT_FOUND`
- Consistent with OneDrive Setup checking whether an account is signed in. None is on this host. No credentials outside OneDrive were touched.

## Queries (ES|QL, time range 2026-12-03 06:50 – 06:59)

Correlation (alert source ↔ process):

```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (winlog.event_data.ClientProcessId == "28276"
       OR (process.pid == 28276 AND event.category == "process"))
| KEEP @timestamp, data_stream.dataset, event.code, event.action,
       winlog.event_data.TaskName, winlog.event_data.ClientProcessId,
       process.pid, process.parent.pid, process.executable,
       process.code_signature.subject_name, process.code_signature.trusted
| SORT @timestamp
```

Credential reads:

```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND event.code == "5379"
  AND winlog.event_data.ClientProcessId == "28276"
| KEEP @timestamp, event.code, winlog.event_data.TargetName,
       winlog.event_data.ReadOperation,
       winlog.event_data.CountOfCredentialsReturned,
       winlog.event_data.ReturnCode, winlog.event_data.SubjectUserName
| SORT @timestamp
```

## Screenshots

- `alert_oow1-2.png`: the two alerts in the alert queue
- `event_time_oow1-2.png`: the 4702 source events (event time 06:56:48)
- `correlation_pid28276.png`: correlation query result (process start → task events → end)
- `5379_credential_reads.png`: credential-read query result

## Open items

- [ ] Parent pid 13980: identify the process (expected: `OneDriveStandaloneUpdater.exe`)

## Tuning / lessons

- A rule on 4702 alone shows **what** changed, not **who** changed it. The analyst has to correlate by `ClientProcessId` → `process.pid` (Defend/Sysmon). Candidate: an exception for task updates by a Microsoft-signed `OneDriveSetup.exe` / `OneDriveStandaloneUpdater.exe` under `%localappdata%\Microsoft\OneDrive\` (match signer + path, not task name). Evaluate only after the debrief.
- In the Security data view, alert documents appear in Discover next to source events. Always use the source event's time, not the alert's.
- Field equivalents across sensors (Defend / Sysmon / Windows Security): see `reference/sensor-field-map.md` (to create).
