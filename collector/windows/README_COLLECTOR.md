# TracePack IR Windows Collector

Authorized-use only. This collector gathers local Windows logs and metadata for offline analysis. It does not clean malware, delete files, quarantine files, execute suspicious files, scan networks, or upload evidence.

## Basic Use

Run from an elevated Command Prompt when possible:

```cmd
collector\windows\Run-Collector-As-Admin.cmd
```

Or run PowerShell directly:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\collector\windows\collect_windows.ps1 `
  -CaseId "CLIENT-2026-TEST-001" `
  -OutputRoot "E:\TracePackEvidence" `
  -Profile ".\collector\windows\collection_profile.standard.json"
```

Use a separate evidence drive or folder for `-OutputRoot`. The collector writes only under that path.

## Profiles

- `collection_profile.minimal.json`: shorter event window and smaller targeted hash set.
- `collection_profile.standard.json`: recommended endpoint default.
- `collection_profile.server.json`: longer log window and server-safe metadata paths.

## Privacy Handling

The collector is metadata-first. It records logs, file paths, timestamps, sizes, selected hashes, service/task metadata, registry persistence metadata, and host state. It does not collect full user documents by default.

The standard profile also records bounded DNS cache metadata, WMI persistence metadata, process snapshots, selected Prefetch metadata, installed-program metadata, and hashes for persistence-referenced files that are local and under the configured size limit. These are metadata records only; TracePack IR does not execute referenced files.

## Output

Each run creates a case folder and host bundle containing `host_summary.json`, `event_summaries.jsonl`, selected JSON artefacts, exported event logs when available, `collector_log.txt`, and `manifest.json` with SHA-256 hashes.
