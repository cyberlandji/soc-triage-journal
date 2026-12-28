# Alerts 7–8: Suspicious Explorer Child Process (one decision, 2 sensors)

- **Alert Time:** 07:27:45.299 (alert 7, Sysmon) / 07:32:45.577 (alert 8, Elastic Defend)
- **Event Time / host / user:** 07:27:35.006 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** Medium / 47
- **Duplicates:** both alerts are the same `cmd.exe` process (pid 14568, parent explorer.exe 21292). Alert 7 came from Sysmon, alert 8 from Defend about 5 minutes later. Found while checking whether an editor opened the output file (see Open item): the two extra rows at 07:27:45.299 and 07:32:45.577 are the **alert documents** themselves, which appear in Discover in the Security data view.

---

## First assessment

- **What fired:** process event with process cmd.exe, parent process explorer.exe with parent process arg "-Embedding"
- **Process tree:** svchost.exe → explorer.exe (pid 21292) → cmd.exe (pid 14568) → systeminfo.exe, ipconfig.exe, conhost.exe
- **What I checked:** query where `process.pid == 14568 OR process.parent.pid == 14568`; process.name, process.parent.name, process.args, process.parent.args, process.executable, event.action, file.name, file.path; follow-up of `Systeminfo.txt` (incl. a wider time window of 24 h)
- **Benign hypothesis:** For a troubleshooting case, the admin can use the `ipconfig /all` command. If he wants to have this information in a file, he can create one like `Systeminfo.txt` for a better overview.
- **Verdict:** Benign True Positive. Confidence 75 %
- **Reasoning:** This alert is categorised as benign since `Systeminfo.txt` does not seem to have been used in any other way, nor exfiltrated (a wider time window was used to check whether `Systeminfo.txt` was used in the 24 hours after the file was created). After its creation it was not opened either, so there seem to be no further actions after the file creation. A call to the IT admin team would tell with higher confidence whether someone was troubleshooting the endpoint at that time and ran those commands. Furthermore, the commands used lack any "ambiguous" arguments or arguments used to hide or bypass.
- **Follow-up / tuning idea:** This time, even though it was a Suspicious Explorer Child Process, only one alert fired instead of the usual two. Sysmon and Elastic Defend usually both record this kind of event almost simultaneously and both trigger an alert. This time the alert came only from the Sysmon data stream. Investigating why could be useful.

> Small corrections: event time 07:27:35.006 (first draft said 07:25); host name `desktop-eb94l4c` (lowercase L).

---

## Revised assessment (after hint)

### What I missed

**1. Host context.** I triaged this alert on its own and didn't weigh what had already happened on the same host. About 13 minutes earlier, alerts 2–4 on this host and user led to my **True Positive** verdict: a hidden WMI caller created the local admin account `svc_wsus`. A host with a confirmed incident gets less benefit of the doubt for every alert that follows.

**2. What "not opened" can prove.** My thinking: if someone opened the file, an editor such as `notepad.exe` or `winword.exe` would have been started, and I would see it. That is partly right: a double-click on the file starts an editor with the file path in its arguments, and that shows as a process start. But Elastic Defend and Sysmon record file **creation, change, rename and deletion**, not reads. A read without an editor (`type`, PowerShell `Get-Content`, a copy, or a read over the network) leaves no event in this telemetry. So "not opened" only covers the editor case.

**3. The command fits both stories.** `systeminfo` and `ipconfig /all` written to a file are typical troubleshooting, and also textbook discovery after an intrusion: System Information Discovery (**T1082**) and System Network Configuration Discovery (**T1016**). Attackers prefer built-in tools because they look normal, so the absence of hiding or bypass arguments separates the two stories very little.

### Timeline (pid 14568 and children)

| Time | Action | Detail |
|---|---|---|
| 07:27:35.006 | cmd.exe starts | `cmd.exe /c systeminfo > C:\Users\pb-victim\Desktop\Systeminfo.txt & ipconfig /all >> …\Systeminfo.txt`; parent explorer.exe 21292; recorded by Sysmon, Defend and 4688 |
| 07:27:35.143 | conhost.exe starts | Console host, normal companion |
| 07:27:35.629 | systeminfo.exe starts | |
| 07:27:41.619 | systeminfo.exe ends | |
| 07:27:41.622 | File created | `C:\Users\pb-victim\Desktop\Systeminfo.txt` |
| 07:27:41.660 | ipconfig.exe `/all` | Output appended to the same file |
| 07:27:41.750 | cmd.exe ends | |
| After (24 h) | No further event for `Systeminfo.txt` | Only creation is visible; reads are not logged |

### Signals vs benign explanation

| Signal | Evidence (field) | Benign explanation | Holds? |
|---|---|---|---|
| System and network info collected to a file | `process.args` of cmd.exe 14568 | Troubleshooting | Fits, but equally fits discovery (T1082/T1016) |
| No hiding/bypass arguments | `process.args` | Admin running plain commands | Weak: built-in tools are used by attackers because they look normal |
| File not used afterwards | Only a creation event in 24 h | Output just saved for later | Partly: editor starts are visible, other reads are not |
| Started via explorer COM handoff | parent `explorer.exe /factory … -Embedding` | User ran it | Not evidence either way (lab delivery stand-in, run 001 rule) |
| Same host and user as a confirmed incident 13 min earlier | Alerts 2–4 (TP after hint) | Unrelated activity | Unknown: no direct link found |

**Link to alerts 2–4:** none found. `svc_wsus` is not involved, the command runs as `pb-victim`, and there is no shared process lineage (alerts 2–4: WmiPrvSE.exe → cmd.exe; alert 7: explorer.exe → cmd.exe).

### Revised verdict

- **Verdict:** **Suspicious / Undetermined** (after hint). Confidence in either direction: low (~50 %)
- **Reasoning:** The command fits troubleshooting and post-compromise discovery equally well. No editor opened the output file; other reads are not visible in this telemetry. No direct link to alerts 2–4 was found, but the alert sits on a host and user with a confirmed incident 13 minutes earlier, so it can't be closed as benign on its own. Authorization can't be verified in the lab.
- **Response:** Escalate and attach to the alerts 2–4 incident because of the host context: better to be on the safe side on a host with a confirmed compromise. Escalating doesn't claim this alert is proven malicious; it means it isn't closed alone on a compromised host.

### Open item (checked)

- [x] **No editor or viewer opened the file.** KQL, time range 2026-12-03 07:00 → 2026-12-04 08:00, host filter on:
  ```
  event.action : ("start" or "Process creation" or "created-process") and process.command_line : *Systeminfo.txt*
  ```
  Positive control: `cmd.exe` 14568 itself appears (Sysmon, Defend, 4688 at 07:27:35.006), so the query works. The only other rows are the two alert documents (07:27:45.299, 07:32:45.577) for the same pid 14568. No other process referenced `Systeminfo.txt`. Reads without an editor remain invisible in this telemetry.
  - Note: the same check in ES|QL (`process.command_line LIKE "*Systeminfo.txt*"`) returned 0 rows, not even the positive control, so it was not trusted. Lesson: before trusting an empty result, prove the query finds a known row.

### Follow-up / tuning idea

- **"Sysmon-only alert" resolved:** Defend did produce an alert for the same process, as alert 8, one rule interval (5 min) after alert 7. The first-assessment observation came from looking at alert 7 alone.
  - **Cause, confirmed with `event.ingested`:** both sensors recorded the process start at 07:27:35.006, but the Sysmon event reached Elastic at **07:27:44.000**, before the rule run at 07:27:45, while the Defend event arrived at **07:28:05.000**, after it. The next run (07:32:45) picked up the Defend event and created alert 8.
  - **Lesson:** match duplicates by event time + pid, not by alert time. Alerts from the same process can be milliseconds apart or one rule interval apart, depending on when each sensor's data arrives.
  - T3 (duplicate suppression) would merge these two.
- **Telemetry gap:** no file-read events. Reads of sensitive output files can't be seen.
- **Process lesson:** add "host and user context" to the triage checklist; before using "no event" as evidence, check that the telemetry would record that event.

---

## Queries (ES|QL, time range 2026-12-03 07:00 – 08:00)

Ingest times of the two source events:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 14568
  AND event.action IN ("start", "Process creation")
| KEEP @timestamp, event.ingested, data_stream.dataset, event.action
| SORT @timestamp
```

Process and children:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 14568 OR process.parent.pid == 14568)
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, file.path
| SORT @timestamp
```

The output file (also run over 2026-12-03 07:00 → 2026-12-04 08:00):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND file.name == "Systeminfo.txt"
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, file.path, file.name
| SORT @timestamp
```

---

## Screenshots

| File | Shows |
|---|---|
| `alert-07_eventime.png` | The alert (07:27:45.299) with process tree |
| `alert-07_alert-analyzer.png` | Analyzer details for cmd.exe 14568 (args, MD5) |
| `alert-07_process-start-pid-14568-3-sensors.png` | Process start recorded by Sysmon, Defend and 4688; children |
| `alert-07_end-of-process-pid-14568.png` | File creation, ipconfig /all, process end |
| `alert-07_event-with-Systeminfo-file.png` | The file creation event (KQL) |
| `alert-07_ESQL-query_Systeminfo-file.png` | Only one event for Systeminfo.txt in the run window |
| `alert-07_ESQL_Systeminfo-file_wide_window_range.png` | Still only one event over 24 h |
| `alert-08_alert.png` | Alert 8 (07:32:45.577): same cmd.exe, same process tree |
| `alert-07-08_editor-check.png` | KQL editor check: only cmd.exe 14568 and the two alert documents |
| `alert-07-08_ingest-times.png` | `event.ingested`: Sysmon 07:27:44, Defend 07:28:05 |
