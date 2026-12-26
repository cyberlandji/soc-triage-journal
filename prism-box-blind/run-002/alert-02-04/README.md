# Alerts 2–4: User Account Creation (one decision, 3 sensors)

- **Alert Time:** 07:18:00.158 / .162 / .164 (alerts 2, 3, 4)
- **Event Time / host / user:** 07:14:40.630 / .631, desktop-eb94l4c, pb-victim
- **Severity / risk score:** Low / 21
- **Duplicates:** the same `net.exe` process (pid 18608) was recorded by Sysmon (EID 1), Elastic Defend and Windows Security (4688), so one decision covers all three alerts.

---

## First assessment (before hints)

- **What fired:** the arguments `user` and `/add` in process `net.exe`, parent process `cmd.exe`
- **Process tree:** `cmd.exe` (pid 18692) → `net.exe` (pid 18608)
- **What I checked:** 2 queries; fields process.pid, process.parent.pid, process.args, process.parent.args, related.user, event.action, event.code
- **Benign hypothesis:** `[/add, /comment:WSUS Service, Upd4te!Srv26, net, svc_wsus, user]` is mainly used by IT administrators to create a service account for Windows Server Update Services. Also, svc_wsus seems to have only been created and did not take part in any other activity. It could still be malicious if the endpoint is a normal workstation rather than a server, where an attacker tries to hide and can easily continue with further actions.
- **Verdict:** Benign True Positive. Confidence 60 %
- **Reasoning:** The creation of svc_wsus did not lead to any abuse from this account. Even though the account never expires, which may hint at persistence, the account did nothing it should not have done.

> `Upd4te!Srv26` is the password from the lab command line on a disposable lab VM, not a real credential.

---

## Revised assessment (after hint)

- **Verdict:** **True Positive** (after hint). Confidence: High (~85 %)
- **Benign hypothesis:** Benign explanation would be: an administrator created a WSUS service account. Confirmed or ruled out by host role, executing account and method, group membership, and what launched cmd.exe.
- **Full command (process.parent.args of cmd.exe 18692):**
  `cmd.exe /c net user svc_wsus <password> /add /comment:"WSUS Service" & net localgroup Administratoren svc_wsus /add & net localgroup Administrators svc_wsus /add & net user svc_wsus /expires:never`
- **Process tree:** `svchost.exe` (836) → `WmiPrvSE.exe` (2284, started on demand 07:14:39.955) → `cmd.exe` (18692, 07:14:40.107, user pb-victim) → `net.exe` / `net1.exe`

### Timeline

| Time | What happened | Evidence |
|---|---|---|
| 07:13:11 | Windows servicing (TrustedInstaller, TiWorker), SYSTEM service logon | Background, not related |
| 07:14:39.955 | `WmiPrvSE.exe` (2284) starts on demand | parent svchost 836 |
| 07:14:40.107 | `cmd.exe` (18692) starts **via WMI** as pb-victim | parent WmiPrvSE 2284 |
| 07:14:40.630 | `net user svc_wsus … /add /comment:"WSUS Service"` → exit 0 | **Alerts 2–4**; 4720 created, 4722 enabled, 4724, 4738 |
| 07:14:40.905 | 4732: member added to a local group (expected: Users, automatic on `net user /add`) | TargetSid to confirm |
| 07:14:40.938 | `net localgroup Administratoren svc_wsus /add` → **exit 2 (failed)** | pid 14604 |
| 07:14:41.039 | `net localgroup Administrators svc_wsus /add` → **exit 0** | pid 25528; 4732 at 07:14:41.115 |
| 07:14:41.145 | `net user svc_wsus /expires:never` → exit 0 | pid 3996; 4738 at 07:14:41.248 |
| After | No activity by svc_wsus in the window; no network logon (4624 type 3) | WMI caller not identified |

### Signals vs benign explanation

| Signal | Evidence (field) | Benign explanation | Holds? |
|---|---|---|---|
| Local account named for WSUS on a workstation | `net user … /add` without `/domain`; host is a workstation | WSUS service account | No: WSUS clients need no account; a real WSUS account would be a domain account on the server |
| Local admin rights | 4732 at 07:14:41.115; `net.exe` pid 25528 exit 0 | Admin needs rights for the service | Weak |
| Never expires | `net user svc_wsus /expires:never` | Service accounts often don't expire | Partly |
| Password in plain text | `process.args` | Lazy admin | Weak |
| Both group names tried, failure ignored | pid 14604 exit 2 (Administratoren), pid 25528 exit 0 (Administrators), chained with `&` | Generic multi-language admin script | Possible, but not written for this host; an admin targeting it would use one name or the SID `S-1-5-32-544` |
| Executed via WMI, caller hidden | cmd.exe parent `WmiPrvSE.exe` 2284 | Management tool (SCCM/RMM) | No management agent seen; runs as a normal user, not SYSTEM or a service account |

### Reasoning

No single field proves this is malicious; each signal on its own has a lazy-admin explanation. Together they don't: on a workstation, a hidden WMI caller created a local account with a WSUS-themed name, a plain-text password, local admin rights and no expiry, using a command written for any language rather than for this host. Nothing shows that this was authorized or expected, so it can't be a Benign TP.

The lack of activity from svc_wsus afterwards does not support the benign hypothesis: an account prepared for later access would also be quiet.

**WMI caller:** not identified. No new process started in the window before WmiPrvSE (only Windows servicing at 07:13:11), and no network logon (4624 type 3): the only 4624 in 07:10–07:15 is a SYSTEM service logon at 07:13:11.148. Most likely an already-running local process made the WMI call. Not resolvable with current telemetry.

### Hints received

- How to read the command: `/c`, `&` vs `&&`, `net user` / `net localgroup`, `/expires:never`
- Event 4732 (member added to local group; logged on success only; target is the group) and `process.exit_code` to see which `net` call failed
- Group names depend on the OS language; the SID `S-1-5-32-544` is language-independent
- WSUS clients need no local account
- Meaning of the parent `WmiPrvSE.exe` (WMI execution, caller hidden) and how to look for the caller
- Reasoning trap: "no activity afterwards" fits both benign and malicious
- KQL uses `:` not `==` (first 4624 search returned "no results" because of the syntax)

### Open items

- [ ] 4732 TargetSid on both events: expected `S-1-5-32-545` (Users) at 07:14:40.905 and `S-1-5-32-544` (Administrators) at 07:14:41.115
- [ ] 4624 at 07:13:11.148: confirm `winlog.logon.type` = Service (5)

### Follow-up / tuning idea

- **Response (real SOC):** escalate; disable svc_wsus, remove it from Administrators, identify the WMI caller on the host.
- **Detection gap:** the rule fires on the account creation (low / 21), but the more serious step, adding the account to local Administrators (4732 with TargetSid `S-1-5-32-544`), raised no alert of its own. Candidate: check whether a prebuilt rule covers "user added to privileged group" and enable it.
- **Telemetry gap:** WMI-Activity log (`Microsoft-Windows-WMI-Activity/Operational`, 5857–5861) not collected, so a WMI call from an already-running process can't be attributed.
- **Context gap:** no correlation of the 3 sensor duplicates (T3 from run 001 still open).

---

## Queries (ES|QL)

Process with parent args (time range 2026-12-03 07:00 – 08:00):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 18608 AND process.parent.pid == 18692
| KEEP @timestamp, event.code, user.name, event.action, process.pid, process.parent.pid,
       data_stream.dataset, process.args, process.parent.args
| SORT @timestamp
```

svc_wsus activity:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND user.target.name == "svc_wsus"
| KEEP @timestamp, event.code, user.name, event.action, data_stream.dataset, user.target.name
| SORT @timestamp
```

Group membership changes:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND event.code == "4732"
| KEEP @timestamp, event.code, user.name, event.action, data_stream.dataset,
       related.user, user.target.group.name, user.target.name
| SORT @timestamp
```

Exit codes of each `net` call:
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.parent.pid == 18692
  AND data_stream.dataset == "endpoint.events.process"
| KEEP @timestamp, event.action, process.pid, process.args, process.exit_code
| SORT @timestamp
```

Parent chain (cmd.exe, then WmiPrvSE.exe):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c" AND process.pid == 18692   // then 2284
| KEEP @timestamp, event.action, event.category, process.args, process.pid,
       process.parent.pid, process.parent.name
| SORT @timestamp
```

Process starts before WmiPrvSE (time range 07:00 – 08:00, read 07:13 – 07:14:40):
```
FROM logs-*
| WHERE host.name == "desktop-eb94l4c"
  AND data_stream.dataset == "endpoint.events.process" AND event.action == "start"
| KEEP @timestamp, process.pid, process.name, process.args, process.parent.name, user.name
| SORT @timestamp
```

Network logon (KQL, time range 07:10 – 07:15): `event.code : "4624"`

---

## Screenshots

| File | Shows |
|---|---|
| `alert-02_alert.png` | Alert 2 (timestamp 07:18:00.158) |
| `alert-03_alert-analyzer.png` | Alert 3 with process tree cmd.exe → net.exe → net1.exe |
| `alert-04_alert-timeline.png` | Alert 4 in a timeline |
| `alert-02-04_duplicates-3-sensors.png` | pid 18608 recorded by Sysmon, Defend and 4688 |
| `alert-02-04_parent-args.png` | Full cmd.exe command line (process.parent.args) |
| `alert-02-04_svc-wsus-activity.png` | All events for svc_wsus (4720, 4722, 4738, 4724, 4798) |
| `alert-02-04_4732-group-adds.png` | Two 4732 events |
| `alert-02-04_exit-codes.png` | Exit codes: Administratoren failed (2), Administrators succeeded (0) |
| `alert-02-04_parent-wmiprvse.png` | cmd.exe 18692 started by WmiPrvSE.exe 2284 |
| `alert-02-04_wmiprvse-start.png` | WmiPrvSE.exe 2284 started on demand by svchost 836 |
| `alert-02-04_process-starts-before.png` | No new process before WmiPrvSE except Windows servicing |
| `alert-02-04_4624-logons.png` | Only a SYSTEM service logon at 07:13:11 |
