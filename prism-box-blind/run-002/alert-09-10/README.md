# Alerts 9–10: Suspicious Explorer Child Process (one decision, 2 sensors)

- **Alert Time:** 07:32:45.580 (alert 9, Sysmon) / 07:37:45.365 (alert 10, Elastic Defend)
- **Event Time / host / user:** 07:32:18.194 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** Medium / 47
- **Duplicates:** same `powershell.exe` process (pid 20964); same event time, alerts one rule interval apart (ingest timing, as in alerts 7–8).

---

## First assessment

- **What fired:** powershell as child process of explorer.exe with process args -NoProfile, -ExecutionPolicy Bypass, -File
- **Process tree:** svchost → explorer.exe → powershell.exe
- **What I checked:** ES|QL query where process.pid is 19124 or process.parent.pid is 19124; other fields such as process.args, process.parent.args, data_stream.dataset, process.name, file.path; KQL query `file.name : "Get-DiskReport.ps1"`
- **Benign hypothesis:** When troubleshooting, the IT administrator may need information about the disks of the endpoint and can execute a script to do it efficiently and get all the information he needs.
- **Verdict:** Suspicious / Undetermined. Confidence 50 %. Response: escalate.
- **Reasoning:** Normally I would hold my benign hypothesis to the end, since I did not find anything suspicious when I investigated this event alone. However, in the broader context with alerts 2–4 and 7–8, it may hint at malicious intent disguised as a legitimate action. I could not see what exactly was inside the script Get-DiskReport.ps1, or whether the name given to the script really is about disk info; the script was created shortly before its launch. Again, there is no big or clear sign of malicious activity, nor of benign activity, so I would escalate it only because of the broader context, tied mostly to alerts 2–4. Of course it could be an attacker who, after the compromise, is collecting all the info he can: ipconfig first, then disk info. For the troubleshooting case, can `ipconfig /all` be linked somehow with disk space or other info about the disk? It seems this person really wants to collect all possible info about the endpoint.

> Small corrections: the script is `Get-DiskReport.ps1` (first draft also said Get-DiskInfo.ps1). pid 19124 is the parent explorer.exe; the alerted PowerShell is pid 20964.

---

## Revised assessment (after hint)

The hints changed the verdict, mainly through one piece of evidence I did not know I could get: **the script's content**, recorded by PowerShell script block logging (event 4104, field `powershell.file.script_block_text`). The other hints completed the picture: what the process did on the network, whether the script block was complete, and how to keep the lab delivery out of the reasoning.

### Lab delivery (not evidence)

The runner (pid 4796, `runner.ps1`) wrote `C:\Users\pb-victim\Documents\Scripts\Get-DiskReport.ps1` (07:32:17.403) and `C:\Users\pb-victim\Desktop\Speicherplatz-Bericht.lnk` (07:32:17.435), then started `explorer.exe` with the `.lnk` (07:32:17.509). Per the run 001 known-artifact rule, how the file arrived and was started is the lab's stand-in for delivery and is not evidence either way. "The script was created shortly before its launch" is therefore removed from the reasoning. The verdict is based on what the script did.

### Command and process tree

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\pb-victim\Documents\Scripts\Get-DiskReport.ps1`
explorer.exe (19124) → powershell.exe (20964, 07:32:18.194) → conhost.exe

### What the script does (4104, `powershell.file.script_block_text`)

```powershell
# Speicherplatz-Bericht fuer den eigenen Rechner
$out = Join-Path $env:USERPROFILE 'Desktop\Speicherbericht.txt'
"Speicherbericht $(Get-Date -Format 'yyyy-MM-dd HH:mm')" | Set-Content $out
Get-PSDrive -PSProvider FileSystem | Select-Object Name, @{n='FreiGB';e={[math]::Round($_.Free/1GB,1)}}, @{n='BelegtGB';e={[math]::Round($_.Used/1GB,1)}} | Format-Table -AutoSize | Out-String | Add-Content $out
foreach ($d in 'Documents','Downloads','Desktop') { $p = Join-Path $env:USERPROFILE $d; $s = (Get-ChildItem $p -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum; "{0,-10} {1,8:N1} MB" -f $d, ($s/1MB) | Add-Content $out }
```

| Part | What it does |
|---|---|
| Comment | "Disk-space report for your own computer" |
| `$out = …` / `Set-Content` | Creates `Speicherbericht.txt` on the user's Desktop with a title line and timestamp |
| `Get-PSDrive … FreiGB, BelegtGB` | Writes free and used space (GB) per drive |
| `foreach … Measure-Object Length -Sum` | For Documents, Downloads and Desktop, writes the total **size** in MB (no file names, no contents) |

- **Complete script:** all three 4104 events for pid 20964 have `powershell.total` = 1. The two small blocks `{[math]::Round($_.Used/1GB,1)}` and `{[math]::Round($_.Free/1GB,1)}` are the nested calculations inside the main script; PowerShell logs nested script blocks as separate 4104 events. No other code ran.

### Everything pid 20964 did

| Time | Action | Detail |
|---|---|---|
| 07:32:18.194 | Process start | parent explorer.exe 19124 |
| 07:32:19.342 – .477 | 4104 / 4103 | Script block logged (complete); pipeline execution |
| 07:32:19.498 | File created | `C:\Users\pb-victim\Desktop\Speicherbericht.txt` |
| 07:32:20.955 | File modified | `Speicherbericht.txt` (report lines appended) |
| — | Child process | `conhost.exe` only |
| — | Network | **None** in Defend or Sysmon; both sensors recorded network events from other processes in the same window (positive control) |

### Two hypotheses

- **Benign hypothesis:** a user or admin ran a disk-space report for their own machine.
  *Supported if:* the script only reads drive/folder sizes and writes a local report; nothing leaves the host.
- **Malicious hypothesis:** an attacker on an already compromised host (alerts 2–4) runs discovery disguised as a disk report ("living off the land": normal-looking commands and names).
  *Supported if:* the script collects something useful to an attacker (file names, credentials, sensitive paths), stages or sends data (network, archive, upload), or runs more than its name says.

| Check | Benign predicts | Malicious predicts | Found |
|---|---|---|---|
| What is collected | Drive space, folder sizes | File names, credentials, sensitive paths | Drive free/used space and total sizes of 3 folders only |
| Where the output goes | Local report file | Staged or sent off the host | Local `Speicherbericht.txt` on the Desktop; no network activity |
| Does it do more than its name | No | Yes, hidden actions | No: script complete, only child conhost |
| Link to alerts 2–4 | None | Same account, lineage, files or output reuse | None found: runs as pb-victim, different lineage, no use of svc_wsus or earlier files |

A disguise changes how something looks, not what it does. The script's function is fully visible, and it serves no purpose for an attacker beyond what its name says.

### Revised verdict

- **Verdict:** **Benign True Positive** (after hint). Confidence: ~75 %
- **Reasoning:** The full script content, its file activity and the absence of network activity all match the benign hypothesis; none of the malicious hypothesis's predictions are found. The host context (confirmed incident in alerts 2–4, 18 minutes earlier) is why the confidence isn't higher, but no evidence links this process to that incident. Authorization can't be verified in the lab.
- **Response:** close as Benign TP; note in the alerts 2–4 incident that this alert on the same host was reviewed and found unrelated by content.

### Answer to my own question

`ipconfig /all` (alert 7) is network configuration and has nothing to do with disks. A general troubleshooting or inventory collection often gathers both, but alert 7 and alerts 9–10 were two separate launches (a cmd one-liner, then a PowerShell script), so a shared theme alone doesn't link them.

### Follow-up / tuning idea

- Rule fired correctly (explorer starting PowerShell with `-ExecutionPolicy Bypass -File`). No tuning: excluding this pattern would blind the rule to malicious scripts launched from shortcuts.
- Process lesson: for every PowerShell alert, read the 4104 script block first; check `powershell.total` and remember that nested script blocks are logged separately.
- Process lesson: write benign **and** malicious hypotheses, each with "supported if" checks, and fill in what was found.

---

## Queries

Process and children (ES|QL, 2026-12-03 07:00 – 08:00):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND (process.pid == 20964 OR process.parent.pid == 20964)
| KEEP @timestamp, data_stream.dataset, event.category, event.action,
       process.pid, process.name, process.args, process.parent.args, file.path
| SORT @timestamp
```

Script file and script block (KQL, 2026-12-03 07:00 → 2026-12-04 08:00): `file.name : "Get-DiskReport.ps1"`, columns `powershell.file.script_block_text`, `powershell.total`

Network activity of pid 20964 (ES|QL):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 20964 AND event.category == "network"
| KEEP @timestamp, data_stream.dataset, event.action, process.name,
       destination.ip, destination.port, dns.question.name
| SORT @timestamp
```

Positive control (ES|QL):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND event.category == "network"
| STATS events = COUNT(*) BY data_stream.dataset, process.name
| SORT events DESC
```

---

## Screenshots

| File | Shows |
|---|---|
| `alert-09_alert.png` | Alert 9 (07:32:45.580) |
| `alert-09_event-time.png` | Analyzer details: event time 07:32:18.194, args |
| `alert-10_alert.png` | Alert 10 (07:37:45.365) |
| `alert-10_same-event-time_as_alert-09.png` | Alert 10 has the same event time and pid → duplicate |
| `alert-09-10_lab-delivery-runner.png` | Runner (pid 4796) writing the script and .lnk, then starting explorer |
| `alert-09-10_creation_speicherplatz-bericht-lnk.png` | .lnk created by the runner |
| `alert-09-10_kql_GetDiskReport-ps1.png` | All events for Get-DiskReport.ps1 (4103/4104 for pid 20964) |
| `alert-09-10_script-content-4104.png` | Full script content (`powershell.file.script_block_text`) |
| `alert-09-10_script-block-total.png` | Main script block with `powershell.total` = 1 |
| `alert-09-10_nested-script-blocks.png` | The two nested blocks (Used/Free) with total = 1 |
| `alert-09-10_creation_modification_Speicherbericht.txt.png` | Report file created and modified by pid 20964 |
| `alert-09-10_network-pid20964.png` | No network events for pid 20964 |
| `alert-09-10_network-positive-control_1.png` / `_2.png` | Network events from other processes, Defend and Sysmon |
