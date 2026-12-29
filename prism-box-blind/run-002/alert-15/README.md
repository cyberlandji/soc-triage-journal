# Alert 15: Command and Scripting Interpreter via Windows Scripts

- **Alert Time:** 07:47:56.945
- **Event Time / host / user:** 07:43:57.673 / desktop-eb94l4c / pb-victim
- **Severity / risk score:** High / 73
- **Source:** system.security (4688) only
- **What fired:** a script host starting a shell
- **Process tree:** explorer.exe → wscript.exe (4120) → cmd.exe (24412)
- **What I checked:** process.pid 24412, process.parent.name wscript.exe, process.parent.pid 4120, kibana.alert.original_time 07:43:57.673, source system.security / 4688
- **Benign hypothesis:** a legitimate script from an admin, or a logon script, calling cmd.exe to run a command
- **Malicious hypothesis:** a lure script spawning a shell for discovery
- **What the evidence shows:** the parent is pid 4120, the .pdf.js lure already confirmed as malicious in alerts 13–14. The shell runs a recon chain into a Temp file, and Defender detected exactly that command line.
- **Verdict:** True Positive / 85 %
- **Reasoning:** pid and parent pid match the confirmed lure from alerts 13–14, and the command line is recon. TP for the same reasons; full evidence in alerts 13–14.
- **Link to alerts 13–14:** same process chain. Process activity, Defender 1116/1117, exit code and DNS checks: see [`../alert-13-14/README.md`](../alert-13-14/README.md). Persistence follow-up: [`../hunt/README.md`](../hunt/README.md) (H1).
- **Follow-up / tuning idea:** Only 4688 recorded the start of cmd.exe 24412, while Defend only recorded its end (07:43:58.623). Without Windows Security auditing, this high-severity alert would not exist. This strengthens my decision to keep all three sensors on (Sysmon, Elastic Defend, Windows Security auditing), regardless of the duplicate alerts they produce.
  - Severity note: this rule (script host → shell) is high / 73, while alerts 13–14 (explorer → script host) are medium / 47. The same attack chain produced a medium alert on the first step and a high alert on the second.

---

## Evidence

### Specific to this alert

| File | Shows |
|---|---|
| [`alert-15_alert.png`](alert-15_alert.png) | Rule, high / 73, MITRE |
| [`alert-15_field-match.png`](alert-15_field-match.png) | cmd.exe pid 24412, parent wscript.exe pid 4120 (4688) |
| [`alert-15_command-line.png`](alert-15_command-line.png) | Full command line in the 4688 message |

### Shared with alerts 13–14 (not duplicated)

| File | Shows |
|---|---|
| [`../alert-13-14/alert-13-14_pid24412.png`](../alert-13-14/alert-13-14_pid24412.png) | cmd.exe 24412: 4688 start, Defend end, no child processes, exit code 0xC000013A |
| [`../alert-13-14/alert-13-14_pid24412_process-args.png`](../alert-13-14/alert-13-14_pid24412_process-args.png) | Recon command line (whoami, systeminfo, net user, tasklist, nslookup) |
| [`../alert-13-14/alert-13-14_malware-detected_event-code-1116-1117.png`](../alert-13-14/alert-13-14_malware-detected_event-code-1116-1117.png) | Defender 1116 / 1117 on that command line |
| [`../alert-13-14/alert-13-14_dns-queries.png`](../alert-13-14/alert-13-14_dns-queries.png) | No DNS lookup of `trk-dhl-sendung.invalid` |
| [`../alert-13-14/alert-13-14_pid4120_1.png`](../alert-13-14/alert-13-14_pid4120_1.png) / [`_2`](../alert-13-14/alert-13-14_pid4120_2.png) | Parent wscript 4120: the `.pdf.js` lure and its cmd child |
| [`../alert-13-14/alert-13-14_persistence-run-key.png`](../alert-13-14/alert-13-14_persistence-run-key.png) | Run key and payload created by the parent |
