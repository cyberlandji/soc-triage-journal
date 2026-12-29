# Alerts 11–12: Suspicious Explorer Child Process (one decision, 2 sensors)

- **Alert Time:** 07:37:45.367 (alert 11, Sysmon) / 07:37:45.370 (alert 12, Elastic Defend)
- **Event Time / host / user:** 07:36:27.078 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** Medium / 47
- **Duplicates:** same `cmd.exe` process (pid 4452) recorded by two sensors.

---

## First assessment

- **What fired:** cmd.exe as child process of explorer.exe
- **Process tree:** svchost → explorer.exe → cmd.exe
- **What I checked:** query with `process.pid == 4452 OR process.parent.pid == 4452`; query with `process.pid == 20376 OR process.parent.pid == 20376`. Command: `cmd.exe /c robocopy C:\Users\pb-victim\Documents C:\Users\pb-victim\Sicherung\Dokumente /E /NP /R:0 /W:0 /LOG:C:\Users\pb-victim\Sicherung\robocopy.log`. I looked up what robocopy is before deciding.
- **Benign hypothesis:** robocopy can be used for a local backup script.
- **Malicious hypothesis:** in a living-off-the-land case, robocopy.exe is widely used by malicious actors for staging and moving a lot of files without being noticed (it can look like legitimate traffic); some arguments can hint at the intent of the person typing the command.
- **What the evidence shows:** the arguments used for the execution of robocopy.exe are /E, /NP, /R:0, /W:0.
- **Verdict:** Benign True Positive. Confidence 70 %
- **Reasoning:** It is hard to tie this activity to a malicious actor. The arguments used are commonly used by IT admins for local backup scripts; there were no /MT:* or /COPYALL or other arguments that hint at urgency. Furthermore, there was no network activity directly tied to robocopy.log (for an exfiltration, for example).

---

## Revised assessment (after hint)

The hints did not change the verdict, but they changed what it rests on. They pointed out that the malicious hypothesis had no testable predictions, that the `/MT` / `/COPYALL` argument says little about intent, that the network check has to be done on the processes (not on a log file), and that robocopy's exit code had to be checked. The exit code turned out to change the picture: **the copy failed.**

### Process tree and command

explorer.exe (`/factory,{75dff2b7-…} -Embedding`, parent pid 28476) → **cmd.exe** (4452, 07:36:27.078) → **Robocopy.exe** (20376, 07:36:27.481) + conhost.exe

`robocopy C:\Users\pb-victim\Documents C:\Users\pb-victim\Sicherung\Dokumente /E /NP /R:0 /W:0 /LOG:C:\Users\pb-victim\Sicherung\robocopy.log`

| Switch | Meaning |
|---|---|
| `/E` | Copy subfolders, including empty ones |
| `/NP` | No progress percentage in the output |
| `/R:0` `/W:0` | No retries, no waiting on failed files |
| `/LOG:…` | Write a log file (here into the destination folder) |

Note on my first argument: `/MT` (multi-threaded, faster) and `/COPYALL` (also copies permissions/owners, needs admin) are not needed to steal files, so their absence says little about intent.

### Findings

| Check | Result |
|---|---|
| Exit code | **16** for Robocopy.exe 20376 (and cmd.exe 4452, which passes it on). Robocopy exit codes: 0–7 success, 8 some failures, **16 = serious error, nothing copied** |
| Files written to `Sicherung` | **None**: no `robocopy.log`, no copied files. Only the process start events match `*Sicherung*` |
| Network activity | None for cmd.exe 4452 or Robocopy.exe 20376 (network telemetry confirmed working in this window, see alerts 9–10) |
| Retry / other copy of Documents | None after 07:36:27 (`process.command_line LIKE "*Documents*"`) |
| Cause of the failure | Unknown: the log file was never written. A missing log folder is one possible cause, not verified |

### Two hypotheses

- **Benign:** a user or admin tried a local backup of Documents.
  *Supported if:* destination is a normal local folder; plain usage; nothing leaves the host.
- **Malicious:** an attacker on an already compromised host (alerts 2–4) stages user documents locally before exfiltration (ATT&CK T1074.001, Local Data Staging), possibly hiding behind a believable name ("Sicherung" = backup, masquerading T1036).
  *Supported if:* destination is a staging location; the copy is then compressed or sent; sensitive data is targeted; link to the earlier incident.

| For benign | For malicious | Neutral |
|---|---|---|
| Destination is a normal-looking local folder in the user's profile, named "Sicherung" (backup) | Same host as the confirmed incident (alerts 2–4) | Copy failed (exit 16), nothing written |
| Common, plain robocopy switches, with a log file | Documents was sized in alerts 9–10, then copied here | No network activity (but nothing was copied) |
| | | No retry |

- **Location note:** the location doesn't decide it. Attackers stage both in user-writable system folders (`%TEMP%`, `C:\ProgramData`, `C:\Users\Public`) and in normal folders with believable names; a "Sicherung" folder is not proof of a backup.
- **Failed copy note:** because nothing was copied, the absence of compression or exfiltration afterwards is expected under **both** hypotheses. It no longer supports the benign side the way it would after a successful copy.
- **Fact vs interpretation:** "no retry" is a fact. Why there was no retry (gave up, or laying low) is interpretation and fits both stories, so it isn't used as evidence.

### Revised verdict

- **Verdict:** **Benign True Positive** (unchanged). Confidence: ~60 % (lowered from 70 % after the exit-code finding)
- **Reasoning:** The command is a plain local copy of Documents into a folder named as a backup in the user's own profile, with a log file: consistent with a backup attempt. The copy failed (exit 16) and nothing was written, staged or sent, so the impact is nil either way. The confidence is lower because the failed copy removes the follow-up evidence that would have separated a backup from staging, and because of the host context (confirmed incident in alerts 2–4; Documents sized in alerts 9–10). No direct link to that incident was found. Authorization can't be verified in the lab.
- **Response:** close as Benign TP; note in the alerts 2–4 incident that a failed copy of Documents happened on the same host. Check for persistence during the hunt (see Follow-up).

### Follow-up / tuning idea

- **Hunt:** look for persistence mechanisms on the host (scheduled tasks, services, Run keys, startup folder) after the confirmed incident in alerts 2–4, even if not tied to this alert.
- **Knowledge:** robocopy exit codes differ from most tools: 0–7 = success, ≥ 8 = failure.
- **Query lesson:** in ES|QL, `==` is an exact match; `file.path == "*Sicherung*"` searches for the literal stars. Use `LIKE` for wildcards, and always include a positive control.
- **Process lesson:** when an action fails, re-check which absences still count as evidence.

---

## Queries (time range 2026-12-03 07:00 – 08:00)

Process, children and exit codes:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 4452 OR process.parent.pid == 4452)
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, process.parent.args, process.exit_code
| SORT @timestamp
```
(same for pid 20376)

Anything touching the destination folder:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.command_line LIKE "*Sicherung*" OR file.path LIKE "*Sicherung*")
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, process.parent.args
| SORT @timestamp
```

Network activity (same for pid 20376):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND event.category == "network" AND process.pid == 4452
| KEEP @timestamp, data_stream.dataset, event.category, event.action, process.pid, process.name
| SORT @timestamp
```

Retry / other copy of Documents:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.command_line LIKE "*Documents*"
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, process.parent.args, process.exit_code
| SORT @timestamp
```

---

## Screenshots

| File | Shows |
|---|---|
| `alert-11-12_alert-11.png` | Alert 11 (07:37:45.367) |
| `alert-11-12_alert-12.png` | Alert 12 (07:37:45.370) |
| `alert-11-12_event-time-sysmon.png` | Event time and args (Sysmon) |
| `alert-11-12_event-time-elastic-defend.png` | Event time and args (Defend) |
| `alert-11-12_process-pid4452.png` | cmd.exe 4452 and children |
| `alert-11-12_process-pid20376.png` | Robocopy.exe 20376 |
| `alert-11-12_exit-code-pid4452.png` | Exit code 16 for cmd.exe |
| `alert-11-12_exit-code-pid20376.png` | Exit code 16 for Robocopy.exe |
| `alert-11-12_Sicherung_file-path_process-command-line.png` | Only process starts match `*Sicherung*`, no file events |
| `alert-11-12_network-activity-cmd.png` | No network events for cmd.exe 4452 |
| `alert-11-12_network-activity-robocopy.png` | No network events for Robocopy.exe 20376 |
| `alert-11-12_possible-other-copy-method.png` | No retry or other copy of Documents after 07:36:27 |
