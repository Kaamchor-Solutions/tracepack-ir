# TracePack IR

An offline Windows incident-response triage kit: a PowerShell collector gathers logs and
metadata from a suspect machine onto a USB drive, and a Python analyzer turns them into a
timeline, evidence-backed findings and a plain-language report.

Live demo report: <https://kaamchor-solutions.github.io/tracepack-ir/> (built from synthetic evidence)

[![Demo report](docs/media/report.png)](https://kaamchor-solutions.github.io/tracepack-ir/)

It is meant for small and medium businesses responding to a suspected phishing, trojan or
payment-fraud email incident, where someone needs to answer "what happened on these machines,
and who may have been exposed?" before anything is wiped.

TracePack IR is **report-only**. It does not remediate, delete, quarantine, execute suspicious
files, scan networks, dump credentials or memory, collect browser passwords, upload evidence,
call cloud APIs, or use cloud AI.

## Three commands

Python 3.11 or newer. It runs offline and has no runtime dependencies: the analyzer uses only
the standard library, and the collector uses only what ships with Windows PowerShell.

```sh
# 1. Install (from a checkout)
git clone https://github.com/Kaamchor-Solutions/tracepack-ir && cd tracepack-ir
python -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
#    or: uv venv && uv pip install -e '.[dev]'

# 2. Demo: generate synthetic evidence for two hosts and analyze it
tracepack demo --output out/
#    then open out/final_report.html

# 3. Analyze real evidence (validates manifests and hashes first)
tracepack analyze --input /path/to/evidence --output reports/ --case-id CASE-001
```

`tracepack validate --input tests/fixtures/demo_case` checks a bundle's manifest, hashes and
sizes without writing a report. `analyze` refuses evidence that fails validation; an
authorised responder can pass `--allow-invalid` to get a report that lists the gaps instead.
`make usb` builds `dist/tracepack-ir-usb.zip`, a portable kit with the collector, the analyzer,
the rules and the docs, for a machine with no internet access.

Without installing, `python -m tracepack …` works from the repository root.

## What the collector gathers

`collector/windows/collect_windows.ps1` runs on an authorised Windows host (as administrator
for full coverage; `Run-Collector-As-Admin.cmd` is the double-click wrapper) and writes to the
evidence drive you give it. What it gathers depends on the profile (`minimal`, `standard`,
`server`), within a look-back window (14 days in `standard`):

- **Event logs**, exported as `.evtx` and summarised to `event_summaries.jsonl` for selected
  event IDs: Security (logons, privilege use, process creation, service and task creation,
  account and group changes, log clearing, share access), System (service installs),
  PowerShell Operational (script block logging), and, where present, Sysmon, Windows Defender,
  Task Scheduler and WMI-Activity.
- **Processes** with parent process, path and command line.
- **Services**, **scheduled tasks**, **registry Run/RunOnce** entries, **startup folders** and
  **WMI event subscriptions** (filters, consumers, bindings).
- **Network connections** with the owning process, and the **DNS client cache**.
- **Local users, groups** and Administrators membership.
- **Microsoft Defender** status and recent threats.
- **PowerShell history** metadata (not the contents), **Prefetch** metadata, **installed
  programs**.
- **Recent file metadata** and SHA-256 hashes of executables and scripts in user-writable
  locations (Downloads, Desktop, Temp, AppData, Startup), within size and count limits.
- A `host_summary.json` and a `manifest.json` with the SHA-256 and size of every file it wrote,
  plus a collection log.

It collects metadata first. It does not copy document contents by default.

For business email compromise, an administrator exports Microsoft 365 or Google Workspace audit
files (message trace, unified audit log, inbox rules) into the evidence folder's
`cloud_exports/`. The tool never signs in to a cloud service itself.

## What the analyzer does

- **Validates** each host bundle: required files, manifest paths that stay inside the bundle,
  SHA-256 and size of every listed file.
- **Normalises** the JSON/JSONL summaries and cloud exports into one timeline
  (`timeline.jsonl`), each event with a stable ID.
- **Runs deterministic rules** (`analyzer/rules/`, 21 Windows triage rules mapped to MITRE
  ATT&CK, plus correlation checks): encoded or downloading PowerShell, Office or a browser
  launching a script interpreter, persistence in user-writable paths (tasks, services, Run
  keys, startup, WMI), new or elevated accounts, cleared logs, Defender detections and
  configuration changes, LSASS access, local IOC hash matches, the same hash on several hosts,
  failed logons followed by success, mailbox forwarding rules, and gaps in the evidence itself.
- **Writes reports**: `final_report.html`, `.txt` and `.json`, `findings.json`,
  `chain_of_custody.json`, and `customer_exposure.csv` when cloud exports show outbound mail to
  external recipients. Each finding cites the timeline event IDs it rests on, and the report
  separates what is confirmed, what is likely, and what remains unknown.

## Authorised use only

Run the collector only on systems you are authorised in writing to examine. Before collecting,
agree the scope with the system owner using
[`docs/CLIENT_AUTHORIZATION_AND_SCOPE_TEMPLATE.md`](docs/CLIENT_AUTHORIZATION_AND_SCOPE_TEMPLATE.md),
keep the chain of custody ([`docs/CHAIN_OF_CUSTODY.md`](docs/CHAIN_OF_CUSTODY.md)), and read
[`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) before you rely on a report. The collected evidence
can contain personal data; see
[`docs/PRIVACY_AND_LEGAL_TECH_HANDLING.md`](docs/PRIVACY_AND_LEGAL_TECH_HANDLING.md).

The full step-by-step workflow for an IT person on site is in
[`docs/CLIENT_IT_INSTRUCTION_MANUAL.md`](docs/CLIENT_IT_INSTRUCTION_MANUAL.md); the responder's
side is in [`docs/RESPONDER_RUNBOOK.md`](docs/RESPONDER_RUNBOOK.md).

## Honest limits

- **The analyzer does not parse raw `.evtx`.** It reads the collector's JSON and JSONL
  summaries (`event_summaries.jsonl` and the other `*.json` files). The exported `.evtx` files
  are preserved as evidence for a forensic tool, but nothing in the analyzer opens them, so an
  event the collector did not summarise is not in the timeline.
- It cannot prove a system is clean, confirm data exfiltration without network or cloud logs,
  recover overwritten logs, or detect rootkit or firmware compromise. It is not a forensic image.
- The rules are deterministic pattern checks, not a malware engine. The bundled IOC list is a
  demo list.
- The collector targets Windows only and has to be run by hand on each host.
- Install from a checkout with `pip install -e .`: the rules and templates live beside the
  package rather than inside it, so a plain `pip install .` wheel does not carry them yet.

## What is synthetic

Everything under `tests/fixtures/` and everything `tracepack demo` generates is invented: the
hosts (`LT-LAPTOP-07`, `LT-FILESRV-01`), the `EXAMPLE\alice` account, the `lawfirm.example` mail
domain, IP addresses from the documentation ranges, and the "IOC" hashes. The `.evtx` files in
the fixture are one-line placeholders, not event logs. No real incident data is in this
repository.

The published report at the link above is `site/index.html`, regenerated with
`python scripts/build_site.py`.

## Who builds this

Built by [Kaamchor](https://bekaamchor.com/?utm_source=github&utm_medium=readme&utm_campaign=tracepack-ir),
a small team that connects the tools a business already uses to AI, with a person keeping the
final say. If this looks like a problem you have,
[book a free 30-minute call](https://bekaamchor.com/contact?utm_source=github&utm_medium=readme&utm_campaign=tracepack-ir)
or write to [hello@bekaamchor.com](mailto:hello@bekaamchor.com).
More: [demos](https://github.com/Kaamchor-Solutions/demos) ·
[all Kaamchor repos](https://github.com/Kaamchor-Solutions).

## License

MIT. See [LICENSE](LICENSE).
