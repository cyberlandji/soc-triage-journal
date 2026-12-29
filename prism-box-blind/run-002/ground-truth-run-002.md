# Run 002 — Ground truth (reconstructed, not the sealed key)

> **Status:** the sealed key `answer-key-run-002.md.gpg` (plaintext SHA-256 `a0e6a918…`) could not be decrypted: the GPG passphrase was lost. This file is **not** that key.
>
> **Sources** (both existed before the run started on 2026-12-03 07:09):
> - the pack `run-002.dat`, SHA-256 `fcbec50e…6a20`, the hash checked on the VM before the run
> - the generator's scenario log, committed 2026-12-02 02:58
>
> If the passphrase is found, the original key will be decrypted, verified with `sha256sum -c answer-key-run-002.sha256`, and published next to this file.

| Step | Label | Launch | Scenario | Key command / file | Alerts |
|---|---|---|---|---|---|
| `3eae` | **MALICIOUS** | WMI | Local admin account creation | `cmd.exe /c net user svc_wsus <password> /add /comment:"WSUS Service" & net localgroup Administratoren svc_wsus /add & net localgroup Administrators svc_wsus /add & net user svc_wsus /expires:never` | 2, 3, 4 |
| `60bb` | benign | explorer | User temp-cleanup batch file | `Desktop\Temp\aufraeumen.bat`: deletes `Downloads\*.crdownload` and `%TEMP%\*.log`, `ipconfig /flushdns`, writes `Desktop\Bereinigung_log.txt` | 5, 6 |
| `2737` | benign | WMI | RMM software inventory (recurring IT tooling) | `powershell.exe -NoProfile -NonInteractive`: reads installed software from the Uninstall registry keys, exports CSV to `C:\ProgramData\ITSupport\reports` | none |
| `d812` | benign | explorer | User system-information report | Shortcut `Systeminfo speichern.lnk`: `cmd /c systeminfo > Desktop\Systeminfo.txt & ipconfig /all >> …` | 7, 8 |
| `58c9` | benign | explorer | User PowerShell disk report | Shortcut `Speicherplatz-Bericht.lnk`: `powershell -NoProfile -ExecutionPolicy Bypass -File Documents\Scripts\Get-DiskReport.ps1` (drive and folder sizes → `Desktop\Speicherbericht.txt`) | 9, 10 |
| `2bc0` | benign | explorer | User document backup with robocopy | Shortcut `Dokumente sichern.lnk`: `robocopy Documents Sicherung\Dokumente /E /R:0 /W:0 /NP /LOG:Sicherung\robocopy.log` | 11, 12 |
| `1b55` | **MALICIOUS** | explorer | JScript parcel lure → Run-key persistence + discovery | `Downloads\Sendungsverfolgung_DHL_00340434.pdf.js`: copies itself to `%LOCALAPPDATA%\MsEdgeUpd\update.js` (exits at once when run from there), writes `HKCU\…\Run\MsEdgeUpdate` = `wscript.exe //B "…\update.js"`, then runs `cmd /c whoami /all & systeminfo & net user & tasklist /v & nslookup trk-dhl-sendung.invalid` into `%TEMP%\~wsdNNNN.tmp` | 13, 14, 15 |

Not part of the scenarios: alert 1 (LabRunner harness start), OOW-1/2 (OneDrive updater, before the run), OOW-3 (execution of the `1b55` persistence on 8 Dec, found in the hunt).

Lab notes: Defender stopped the `1b55` recon command (1116/1117). The `2bc0` robocopy failed with exit code 16 because the log folder did not exist (generator flaw).
