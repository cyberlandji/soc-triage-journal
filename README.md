# SOC Triage Journal

Blind L1 alert triage practice. I make TP/FP verdicts with documented reasoning, without knowing what was simulated, then debrief them against ground truth that was locked before the run.

This is a self-directed home lab, not professional SOC experience. All verdicts, including the wrong ones, are published as they were made.

## Runs

| Run | Answer key sealed | Run | Alerts | First-verdict accuracy (independent decisions) | Malicious activity | Debrief |
|---|---|---|---|---|---|---|
| [Run 001](prism-box-blind/run-001) | 2026-11-20 (`d0c6496`) | 2026-11-21 | 10 + 3 hunts | 4/6 | 1 of 1 caught and scoped | [debrief.md](prism-box-blind/run-001/debrief.md) |
| [Run 002](prism-box-blind/run-002) | 2026-12-02 (`<commit>`) | 2026-12-03 | 15 + 2 hunts | 6/8 | 2 of 2 in the queue: 1 caught on the first verdict, 1 after a hint; persistence followed up in the hunt | [debrief.md](prism-box-blind/run-002/debrief.md) ⚠ |

Accuracy counts independent decisions: duplicate alerts for the same event are counted once. On all alerts the raw figures are 8/10 (run 001) and 10/15 (run 002), which overstate it. The answer key is always sealed before the run, which is why the two dates differ.

⚠ **Run 002:** I lost the GPG passphrase, so the sealed key could not be decrypted and is **not hash-verified**. The debrief uses ground truth reconstructed from the run pack (its SHA-256 was checked on the endpoint before the run) and from the generator's scenario log (committed before the run). See [ground-truth-run-002.md](prism-box-blind/run-002/ground-truth-run-002.md). If the passphrase turns up, the original key will be decrypted, verified and published next to it.

## How the blind setup works

- **Lab:** self-hosted Elastic Stack (SIEM, Fleet) with a Windows 10 endpoint running Elastic Defend, Sysmon, Windows Security auditing, PowerShell logging and Microsoft Defender, about 550 prebuilt detection rules enabled after a documented baseline. The infrastructure comes from my [Prism Box](https://github.com/cyberlandji/prism-box) project.
- **Generator:** a scheduled PowerShell runner executes a run plan that mixes benign admin activity with one or more simulated attack chains. The only timing information I get is a completion marker. The generator was built with AI assistance (Claude), and I don't read the run plans, so the triage stays blind. Generator source and run plans stay private so future runs stay blind.
- **Cycle:** generate (blind) → triage → hunt → debrief → gap analysis → tune → replay.

## How you can check the verdicts weren't changed afterwards

1. **Before each run** the answer key is GPG-encrypted and committed together with the SHA-256 hash of its plaintext.
2. **During triage** reports and screenshots are committed in small batches (one or two alerts per commit), before the debrief.
3. **After the debrief** the plaintext answer key is published.

### How to verify a run

```bash
git log --format='%h %ad %s' --date=iso -- prism-box-blind/run-001/
# the sealed-key commit (d0c6496) must be older than the report commits

cd prism-box-blind/run-001/
sha256sum -c answer-key-run-001.sha256
# must print: answer-key-run-001.md: OK
```

For run 002, the commit order can be checked the same way, but the hash check is not possible until the key is decrypted (see above).

If I revise a verdict after a hint, the revision is kept next to the original and marked "after hint". The original is never edited.

## What each run contains

- **One folder per alert** (sensor duplicates of the same event share a folder): alert summary, evidence (queries and screenshots), verdict and reasoning. From run 002, each report starts with a benign hypothesis and, where useful, a malicious one with the evidence that would support each.
- **Hunts** for activity that raised no alert, or for follow-up after a confirmed alert (15–20 minute timebox; a follow-up of a confirmed true positive may run longer and is marked as such)
- **Debrief:** verdicts compared with the ground truth, root cause of each mislabel, detection coverage gaps, tuning candidates
- **Run 001** also has `triage.md`, a summary of all verdicts and hunts with confidence levels

## Repository layout

- `prism-box-blind/baseline/`: enabled detection rules at the documented baseline, and my public GPG key
- `prism-box-blind/run-NNN/`: one folder per run (alerts, hunts, sealed answer key, debrief)

## Not published

Server addresses, credentials, generator source, run plans for future runs, and any finding that hasn't been fixed yet.

## Contact

Questions, or interested in the runner (`runner.ps1`)? Reach me on [LinkedIn](https://www.linkedin.com/in/yohan-cedric-landji).
