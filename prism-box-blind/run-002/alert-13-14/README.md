# Alerts 13–14: Suspicious Explorer Child Process (one decision, 2 sensors)

- **Alert Time:** 07:47:45.287 (alert 13, Sysmon) / 07:47:45.290 (alert 14, Elastic Defend)
- **Event Time / host / user:** 07:43:46.328 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** Medium / 47
- **Duplicates:** same `wscript.exe` process (pid 4120) recorded by two sensors.

---

## First assessment

- **What fired:** wscript.exe as a child of explorer.exe with args "-Embedding"
- **Process tree:** svchost.exe → explorer.exe → wscript.exe (Analyzer)
- **What I checked:** queries with pid 4120 (child and parent) and with pid 24412 (child and parent); `file.name` Sendungsverfolgung_DHL_00340434.pdf.js; `file.path`; process.args of cmd.exe 24412: `"C:\Windows\System32\cmd.exe" /c whoami /all > "C:\Users\PB-VIC~1\AppData\Local\Temp\~wsd9743.tmp" & systeminfo >> "…\~wsd9743.tmp" & net user >> "…\~wsd9743.tmp" & tasklist /v >> "…\~wsd9743.tmp" & nslookup trk-dhl-sendung.invalid >> "…\~wsd9743.tmp" 2>&1`
- **Benign hypothesis:** wscript.exe is a legitimate Windows program, a legitimate Windows script host that runs scripts through a dialog box instead of a console. So IT admins can use it for some tasks.
- **Malicious hypothesis:** Since wscript is legitimate, threat actors tend to abuse it to execute scripts. Script files with extensions like .vbs, .js and .wsf are not directly detected by antivirus.
- **What the evidence shows:** A fake PDF "Sendungsverfolgung" (shipment tracking) from DHL, disguised with the extension ".js": the file Sendungsverfolgung_DHL_00340434.pdf.js is not a PDF but a script. Executing it does not open a PDF; it executes a script with recon commands like whoami, systeminfo and nslookup.
- **Verdict:** True Positive. Confidence 85 %
- **Reasoning:** Executing a script disguised as a PDF file is really suspicious and shows an intent to hide while gaining information about the endpoint. The use of the Temp folder for this is suspicious too. In a troubleshooting case, an IT administrator would not use a PDF file to run such recon commands. Earlier, commands like Get-DiskReport and ipconfig /all ran in "plain" text, so why would these commands this time run inside a fake PDF file named Sendungsverfolgung_DHL.pdf.js?
- **Follow-up / tuning idea:** From the alerts, it seems that this time Sysmon did not capture the process.args, only Elastic Defend did. Also, the event time shown by Elastic Defend in the Analyzer seems not to be the correct one.

> Corrections: the process started at **07:43:46.328** (Sysmon, Defend and 4688 agree); 07:43:58.601 is a later Sysmon event of the same process. The claim that script files "are not directly detected by antivirus" is not accurate: Microsoft Defender scans scripts run by wscript through AMSI (and did detect this one, see below). Attackers use script files because they run natively with a double-click and look harmless.

---

## Additional checks (after hint)

The verdict is **unchanged**: the first assessment already rested on the double extension, the lure name and the recon chain. The checks below added evidence and completed the picture of what wscript 4120 did during the run.

### Lab delivery (not evidence)

The runner (pid 4796) wrote the `.js` into `C:\Users\pb-victim\Downloads\` at 07:43:36. Per the run 001 known-artifact rule, where the file came from is the lab's stand-in for delivery. What counts: the file itself (double extension `.pdf.js`, masquerading **T1036.007**; shipment-tracking lure name) and what it executed.

### What wscript 4120 did

| Time | Source | Event | Meaning |
|---|---|---|---|
| 07:43:46.328 | Sysmon, Defend, 4688 | `wscript.exe "C:\Users\pb-victim\Downloads\Sendungsverfolgung_DHL_00340434.pdf.js"` starts, parent explorer.exe | The lure is executed |
| 07:43:48.579 / .582 | Sysmon EID 13 + Defend | `registry.path` = `HKU\<pb-victim SID>\Software\Microsoft\Windows\CurrentVersion\Run\MsEdgeUpdate`; `registry.data.strings` = `wscript.exe //B "C:\Users\pb-victim\AppData\Local\MsEdgeUpd\update.js"` | **Persistence:** Run key (T1547.001), silent batch mode `//B`, name imitates Microsoft Edge (T1036) |
| 07:43:48.581 | Defend | File created `C:\Users\pb-victim\AppData\Local\MsEdgeUpd\update.js` | **Payload** of the Run key, in a user-writable folder |
| 07:43:57.638–.639 | Defend | `…\Internet Settings\ZoneMap\` `ProxyBypass`=1, `IntranetName`=1, `UNCAsIntranet`=1, `AutoDetect`=0 | Typically written when a process initialises Windows' internet components; context, not proof |
| 07:43:57.673 | 4688 | `cmd.exe` 24412 starts with the recon chain (whoami, systeminfo, net user, tasklist, nslookup → `~wsd9743.tmp`) | Discovery attempt (T1033, T1082, T1087, T1057, T1016) |
| 07:43:58.601 | Sysmon EID 8 | `CreateRemoteThread`, target `<unknown process>` | Target could not be resolved; inconclusive |
| 07:43:58.623 | Defend | `cmd.exe` 24412 ends, exit code **3221225786 = 0xC000013A** (terminated) | Stopped, not finished |
| 07:43:58.873 | Defender **1116** | Malware detected; resource = the cmd command line (`whoami /all > …~wsd9743.tmp & systeminfo …`) | Defender detected the recon command |
| 07:45:01.015 | Defender **1117** | Action taken on the same resource | Defender remediated the recon command |
| 09:06:34.564 | Defend (`MsMpEng.exe`, `api`) | Defender API event | One second before wscript ended; target not yet checked (see Hunt, H1) |
| 09:06:35.562 | Defend | `wscript.exe` 4120 ends | |

### What did not happen

- **No recon output:** `cmd.exe` 24412 started **no child processes**: none of whoami, systeminfo, net, tasklist or nslookup ran.
- **No DNS lookup** of `trk-dhl-sendung.invalid`: the only DNS queries in the window are `ye.c.lencr.org`, `oneclient.sfx.ms`, `ecs.office.com`, `default.exp-tas.com` (certificate, OneDrive, Office services). Checked by `dns.question.name`, not by resolved IPs.

### Two hypotheses

| Benign predicts | Malicious predicts | Found |
|---|---|---|
| A real document or a documented admin script | A file disguised as a document | `.pdf.js` double extension with a shipment-tracking lure name |
| No autostart changes | Persistence | Run key `MsEdgeUpdate` + payload `update.js` in `AppData` |
| Transparent commands | Discovery, output collected quietly | Recon chain to a hidden-looking `~wsd9743.tmp` in Temp |
| No antivirus reaction | Detection | Defender 1116/1117 on the recon command |

### Verdict

- **Verdict:** **True Positive** (unchanged). Confidence: **85 %** (unchanged). The first verdict was already high on the alert evidence; Defender's detection and the persistence found afterwards are additional evidence, not the basis of the decision.
- **Classification detail:** TP, **partially prevented**: Defender blocked the recon command; it did **not** remove the Run key or the payload (see Hunt, H1).
- **Response (real SOC):** escalate; isolate the host; remove the Run key value `MsEdgeUpdate` **and** `…\AppData\Local\MsEdgeUpd\update.js`; check the other autostart locations; reset the user's credentials; treat as a phishing case (user awareness); block the file hashes and the domain as indicators; link to the case of alerts 2–4 if evidence connects them.

### Follow-up / tuning idea

- **Persistence follow-up:** see **Hunt, H1** (removal check, execution on 8 Dec, related out-of-window alert OOW-3).
- **G1 (from run 001) again:** Microsoft Defender detected and remediated malware (1116/1117) and **no alert reached the queue**. Candidate: enable or write a rule on Defender 1116/1117.
- **My Sysmon/Defend observation explained:** both sensors recorded the process start with full args. The Analyzer panels show different events of the same process: the Sysmon panel showed the later **EID 8** event (which has no command line), and the Defend panel showed the process's **last** event (its end at 09:06:35).
- **Knowledge:** reading persistence: `registry.path` (where) + `registry.data.strings` (what runs); see `windows-persistence-reference.md`.

---

## Queries

Process, children, registry, files and injection of wscript 4120 (ES|QL, 2026-12-03 07:00 – 10:00):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 4120
| KEEP @timestamp, data_stream.dataset, event.action, file.path,
       registry.path, registry.data.strings,
       winlog.event_data.TargetImage, winlog.event_data.StartFunction
| SORT @timestamp
```

cmd.exe 24412 and its children:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 24412 OR process.parent.pid == 24412)
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, process.exit_code
| SORT @timestamp
```

Defender detections:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND (event.code == "1116" OR event.code == "1117")
| KEEP @timestamp, data_stream.dataset, event.category, event.action, event.code, file.name, file.path
| SORT @timestamp
```

DNS queries (Sysmon):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND event.category == "network" AND event.action LIKE "*DNS*"
| KEEP @timestamp, data_stream.dataset, event.action, event.code, dns.resolved_ip, dns.question.name
| SORT @timestamp
```

---

## Screenshots

| File | Shows |
|---|---|
| `alert-13-14_alert-sysmon.png` | Alert 13 (Sysmon) |
| `alert-13-14_alert-elastic-defend.png` | Alert 14 (Defend) |
| `alert-13-14_event-time-sysmon-sensor.png` | Sysmon Analyzer panel (EID 8 event) |
| `alert-13-14_even-time-elastic-defend-sensor.png` | Defend Analyzer panel (process end at 09:06:35) |
| `alert-13-14_file-name_Sendungsverfolgung_DHL.png` / `alert-13-14_file-name_SendungsverfolgungDHL.png` | The `.pdf.js` file written to Downloads |
| `alert-13-14_pid4120_1.png` / `alert-13-14_pid4120_2.png` | wscript 4120: start, libraries, registry, cmd child |
| `alert-13-14_pid4120_extended-window.png` | wscript 4120 over 07:00–10:00, end at 09:06:35 |
| `alert-13-14_persistence-run-key.png` | Run key `MsEdgeUpdate` and `update.js` creation |
| `alert-13-14_zonemap-and-eid8.png` | ZoneMap values and the EID 8 event |
| `alert-13-14_pid24412.png` / `alert-13-14_pid24412_process-args.png` | cmd.exe 24412: recon chain, no children, exit code |
| `alert-13-14_malware-detected_event-code-1116-1117.png` | Defender 1116 / 1117 |
| `alert-13-14_dns-queries.png` | DNS queries by name: no `trk-dhl-sendung.invalid` |
