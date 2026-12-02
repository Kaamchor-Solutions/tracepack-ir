# TracePack IR Client IT Instruction Manual

This manual is for the client's IT person who will run TracePack IR during an authorized incident triage. It explains how to collect evidence from Windows systems, analyze it on an offline workstation, and share the resulting reports with the client or responder.

TracePack IR is report-only. It does not clean malware, delete files, quarantine files, remediate systems, scan the network, upload evidence, call cloud services, or use cloud AI.

## 1. Before You Begin

Do not run TracePack IR until the client has approved the work and the systems are clearly in scope.

Confirm these items first:

- Client legal name and authorized contact.
- Case ID to use for this incident.
- Systems in scope, such as laptops, servers, domain controllers, or file servers.
- Date and time range of concern.
- Where evidence should be stored.
- Who is allowed to receive the reports and evidence.
- Whether legal, privileged, regulated, or client-confidential data handling rules apply.

Use `docs/CLIENT_AUTHORIZATION_AND_SCOPE_TEMPLATE.md` if the client has not already provided a written authorization document.

## 2. What TracePack IR Collects

TracePack IR collects Windows logs and metadata that help reconstruct a suspected phishing or trojan incident.

Typical collected data includes:

- Windows event log exports when available.
- Summaries of important event IDs, such as process creation, logons, scheduled task changes, service installation, file share access, Defender alerts, WMI activity, and log clearing.
- Host summary metadata, such as hostname, OS version, timezone, domain, collection time, and admin status.
- Startup folder, registry Run/RunOnce, scheduled task, service, WMI persistence, process, DNS cache, and network connection metadata.
- File paths, timestamps, sizes, and selected SHA-256 hashes from targeted high-risk paths and persistence references.
- Defender status and threat history when available.
- Chain-of-custody manifests for collected and generated files.

TracePack IR does not intentionally collect full client documents by default. It records metadata such as filenames, paths, timestamps, sizes, and hashes.

### Important Add-On for Fraudulent Payment Email Incidents

If the incident involves fraudulent payment requests sent from a real company mailbox, Windows endpoint logs are not enough. Also collect administrator exports from the email and identity platform before removing rules, resetting the account, or deleting messages.

Create this folder beside the host evidence folders:

```text
E:\TracePackEvidence\CLIENT-2026-INCIDENT-001\cloud_exports
```

Copy Microsoft 365, Google Workspace, or other mail-platform CSV/JSON exports into that folder. During analysis, TracePack IR reads supported exports from `cloud_exports`, adds them to `timeline.jsonl`, and writes `customer_exposure.csv` when outbound messages to external recipients are found.

For Microsoft 365 or Exchange Online, ask an administrator with the correct roles to export:

- Message trace or historical message trace for each suspected sender.
- Unified audit log events for sent mail, mailbox item access, inbox rule changes, forwarding, mailbox permission changes, and send-as/send-on-behalf changes.
- Current inbox rules, forwarding settings, mailbox delegates, and send-as permissions.
- Microsoft Entra sign-in logs for each suspected user.
- SharePoint or OneDrive sharing/download audit logs if client files may have been accessed.

Example Exchange Online PowerShell commands:

```powershell
Connect-ExchangeOnline

Get-MessageTrace -SenderAddress "accounts@example.com" `
  -StartDate "2026-04-25 00:00" `
  -EndDate "2026-05-01 23:59" `
  -PageSize 5000 |
  Export-Csv ".\cloud_exports\m365_message_trace_accounts.csv" -NoTypeInformation

Search-UnifiedAuditLog `
  -StartDate "2026-04-25" `
  -EndDate "2026-05-01" `
  -UserIds "accounts@example.com" `
  -Operations Send,SendAs,SendOnBehalf,MailItemsAccessed,New-InboxRule,Set-InboxRule,Remove-InboxRule,Set-Mailbox,Add-MailboxPermission,Add-RecipientPermission `
  -ResultSize 5000 |
  Select-Object CreationDate,UserIds,Operations,RecordType,AuditData |
  Export-Csv ".\cloud_exports\m365_unified_audit_accounts.csv" -NoTypeInformation

Get-InboxRule -Mailbox "accounts@example.com" |
  Select-Object Name,Enabled,Description,ForwardTo,RedirectTo,DeleteMessage,MoveToFolder,MarkAsRead |
  Export-Csv ".\cloud_exports\m365_inbox_rules_accounts.csv" -NoTypeInformation

Get-Mailbox "accounts@example.com" |
  Select-Object UserPrincipalName,ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward |
  Export-Csv ".\cloud_exports\m365_mailbox_forwarding_accounts.csv" -NoTypeInformation
```

For older Exchange message trace data, use `Start-HistoricalSearch` and save the completed CSV into `cloud_exports`.

For Google Workspace, export CSV files from the Admin console for:

- Gmail log events or Email Log Search for each suspected sender.
- Login audit events for each suspected user.
- OAuth log events and app access changes.
- Gmail filters and forwarding settings where available.
- Drive sharing/download events if client files may have been accessed.

Do not collect full mailbox contents, client files, or privileged legal documents unless the client, counsel, and incident lead explicitly approve that collection.

## 3. Required Equipment

Prepare:

- A TracePack IR tool USB or extracted TracePack IR folder.
- A separate evidence drive or dedicated evidence folder. Prefer an encrypted removable drive if available.
- Local administrator access on each Windows system when possible.
- A clean analysis workstation with Python 3.11 or later installed.
- Enough storage for copied event logs and reports.

The tool USB and the evidence drive should be separate. Assume the tool USB is read-only and write evidence only to the evidence drive or the output folder you choose.

## 4. Recommended Collection Order

If multiple systems are in scope, collect in this order unless the incident lead instructs otherwise:

1. Suspected initial user endpoint, such as the laptop that opened the suspicious email or attachment.
2. Other endpoints used by the same user.
3. Domain controller or authentication server, if authorized.
4. File server, if data access is a concern.
5. Other servers that show signs of related activity.

For high-stakes incidents involving ransomware, possible legal privilege, regulated data, or suspected domain compromise, consider escalating to professional DFIR before changing powered-off systems.

## 5. Preparing the Evidence Drive

Create a top-level folder on the evidence drive, for example:

```text
E:\TracePackEvidence
```

Do not place the evidence output inside the TracePack IR tool folder. Do not use a temporary folder that may be deleted automatically.

Use a case ID that is clear and stable, for example:

```text
CLIENT-2026-INCIDENT-001
```

Avoid spaces and special characters in the case ID where practical.

## 6. Running the Collector on a Windows Host

Use this section on each authorized Windows system.

### Option A: Run the Guided CMD Wrapper

1. Sign in with an administrator account if available.
2. Open the TracePack IR folder.
3. Right-click `collector\windows\Run-Collector-As-Admin.cmd`.
4. Choose **Run as administrator**.
5. Read the warning text.
6. Enter the case ID.
7. Enter the evidence output root path, such as:

```text
E:\TracePackEvidence
```

The wrapper runs the standard collector profile.

### Option B: Run PowerShell Directly

Open an elevated PowerShell or Command Prompt from the TracePack IR folder and run:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\collector\windows\collect_windows.ps1 `
  -CaseId "CLIENT-2026-INCIDENT-001" `
  -OutputRoot "E:\TracePackEvidence" `
  -Profile ".\collector\windows\collection_profile.standard.json"
```

Use the server profile on Windows servers when appropriate:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\collector\windows\collect_windows.ps1 `
  -CaseId "CLIENT-2026-INCIDENT-001" `
  -OutputRoot "E:\TracePackEvidence" `
  -Profile ".\collector\windows\collection_profile.server.json"
```

Use the minimal profile only when time or storage is limited:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\collector\windows\collect_windows.ps1 `
  -CaseId "CLIENT-2026-INCIDENT-001" `
  -OutputRoot "E:\TracePackEvidence" `
  -Profile ".\collector\windows\collection_profile.minimal.json"
```

## 7. Confirming Collection Completed

After the collector finishes, it should print a collection complete message and an output path.

The output should look similar to:

```text
E:\TracePackEvidence\CLIENT-2026-INCIDENT-001\host_LAPTOP-07_20260501_103000Z
```

Inside each host folder, expect files such as:

```text
host_summary.json
event_summaries.jsonl
manifest.json
collector_log.txt
exported_event_logs\
scheduled_tasks.json
services.json
registry_persistence.json
autoruns_summary.json
network_connections.json
dns_cache.json
wmi_persistence.json
processes.json
file_hashes.jsonl
recent_file_metadata.jsonl
defender_status.json
```

Some optional files or logs may be missing on systems where the source is unavailable or access is denied. Missing optional evidence is recorded as a warning or evidence gap.

## 8. Preserving Evidence

After collection:

1. Do not edit files inside the evidence folder.
2. Do not rename host folders.
3. Keep `manifest.json` and `collector_log.txt` with each host bundle.
4. Safely remove the evidence drive.
5. Store the original evidence drive securely.
6. Analyze a copy if possible.

If evidence must be transferred, use the client's approved secure transfer method. Reports may contain usernames, hostnames, filenames, paths, IP addresses, domains, and file hashes.

## 9. Installing or Opening the Analyzer

On the clean analysis workstation:

1. Copy or open the TracePack IR folder.
2. Ensure Python 3.11 or later is installed.
3. Open PowerShell or Command Prompt in the TracePack IR folder.
4. Confirm the analyzer starts:

```bash
python -m tracepack --help
```

If Python is not found, install Python 3.11 or later using the client's approved software process.

## 10. Validating Evidence

Validate the evidence before analysis:

```bash
python -m tracepack validate --input "E:\TracePackEvidence\CLIENT-2026-INCIDENT-001"
```

Validation checks that host bundles exist, required files are present, manifest-listed files exist, file sizes match, and SHA-256 hashes match.

If validation passes, continue to analysis.

If validation fails:

- Review the error messages.
- Confirm the evidence path is correct.
- Confirm the copy was not interrupted.
- Recopy or recollect evidence if practical.
- Do not ignore validation errors without telling the incident lead.

If the incident lead accepts the gap and still needs a report, use `--allow-invalid` during analysis. This causes validation errors to appear as evidence gaps in the report.

## 11. Running Analysis

Create a report output folder, for example:

```text
C:\TracePackReports\CLIENT-2026-INCIDENT-001
```

Run:

```bash
python -m tracepack analyze --input "E:\TracePackEvidence\CLIENT-2026-INCIDENT-001" --output "C:\TracePackReports\CLIENT-2026-INCIDENT-001" --case-id "CLIENT-2026-INCIDENT-001"
```

If validation failed but the incident lead still wants a gap-aware report:

```bash
python -m tracepack analyze --input "E:\TracePackEvidence\CLIENT-2026-INCIDENT-001" --output "C:\TracePackReports\CLIENT-2026-INCIDENT-001" --case-id "CLIENT-2026-INCIDENT-001" --allow-invalid
```

The analyzer writes:

```text
final_report.json
final_report.txt
final_report.html
timeline.jsonl
findings.json
chain_of_custody.json
```

## 12. Understanding the Reports

Start with `final_report.html` or `final_report.txt`.

The report includes:

- Executive summary.
- Confirmed, likely, and unknown items.
- Systems examined.
- Likely initial access indicators.
- Suspicious execution indicators.
- Persistence indicators.
- Credential-risk indicators.
- Lateral movement indicators.
- Data-access or exfiltration-risk indicators.
- Evidence table with finding IDs and evidence event IDs.
- Recommended immediate actions.
- Limitations.
- Chain-of-custody reference.

Important interpretation rules:

- A finding is an evidence-backed indicator, not an automatic proof of compromise.
- Severity describes business and technical risk.
- Confidence describes the strength of the supplied evidence.
- Evidence gaps mean the analyzer cannot see enough data to answer some questions.
- Data exfiltration cannot be confirmed without supporting file server, proxy, firewall, VPN, endpoint, or cloud audit logs.
- TracePack IR cannot prove that a system is clean.

## 13. What to Share With the Client or Responder

Share these report files:

```text
final_report.html
final_report.txt
final_report.json
findings.json
timeline.jsonl
chain_of_custody.json
```

When requested, also preserve and share the original evidence folder, including each host folder and its `manifest.json`.

Do not share evidence or reports with anyone outside the approved contact list. Treat the files as sensitive incident material.

## 14. Running the Built-In Demo

The demo uses synthetic safe evidence. It is useful for confirming the tool works before running a real case.

```bash
python -m tracepack demo --output ".\demo_out"
```

The demo includes both Windows host evidence and a Microsoft 365-style email audit example. The synthetic mail exports are written under:

```text
demo_out\evidence\cloud_exports
```

The M365 email demo shows:

- Payment-themed outbound messages from a synthetic law firm account to external recipients.
- A synthetic inbox rule that forwards invoice and wire replies externally.
- Unified audit rows for mailbox rule creation and mail send activity.

Open:

```text
demo_out\final_report.html
```

For the email exposure list, also open:

```text
demo_out\customer_exposure.csv
```

The demo does not contain real malware or real client evidence.

## 15. Building a USB Package

If the IT person needs to build a portable package from the repo:

```bash
python scripts\build_usb_package.py --output ".\dist\tracepack-ir-usb.zip"
```

Extract the ZIP to the tool USB. The package contains the collector, analyzer, docs, schemas, rules, and helper commands.

Do not place client evidence inside the source repo or inside the tool package.

## 16. Troubleshooting

### PowerShell says script execution is disabled

Use the documented command with `-ExecutionPolicy Bypass`. This bypass applies to the process being launched and does not permanently change system policy.

### Collector is not running as administrator

The collector can still run, but some logs or metadata may be unavailable. Re-run as administrator if the system is in scope and authorization allows it.

### Event logs are missing

Some logs are optional or disabled by default. The report will include evidence gaps when important sources are missing.

### Validation says a file hash or size does not match

Do not edit the evidence bundle. Recopy from the original evidence drive or recollect if necessary. If the report is still needed, use `--allow-invalid` only with incident lead approval.

### Python is not recognized

Install Python 3.11 or later using the client's approved process, then reopen PowerShell or Command Prompt and try again.

### The report has no findings

No findings does not prove the system is clean. It means the supplied evidence did not match TracePack IR's deterministic rules. Review evidence gaps and consider whether more systems or logs are needed.

### The HTML report will not open

Use a standard browser to open `final_report.html` from disk. The HTML is static and does not require internet access.

## 17. Escalation Guidance

Escalate to professional DFIR, legal counsel, law enforcement, the cyber insurer, or the client's incident lead when any of these apply:

- Ransomware or active business interruption.
- Suspected domain controller compromise.
- Suspected privileged account compromise.
- Possible regulated, privileged, legal, healthcare, financial, or client-confidential data exposure.
- Evidence of persistence on multiple systems.
- Signs that logs were cleared or disabled.
- The client needs regulatory, insurance, litigation, or public notification decisions.

TracePack IR supports triage and reporting. It is not a replacement for full forensic imaging or professional incident response in high-stakes cases.

## 18. Collection Checklist

Use this checklist for each host:

- Confirm host is in written scope.
- Record hostname and logged-in user if visible.
- Connect the evidence drive.
- Run collector as administrator if authorized.
- Use the correct case ID.
- Confirm the host output folder was created.
- Confirm `manifest.json` exists.
- Confirm `collector_log.txt` exists.
- Safely remove the evidence drive.
- Record any warnings shown by the collector.

## 19. Analysis Checklist

Use this checklist on the analysis workstation:

- Confirm Python 3.11 or later works.
- Run `python -m tracepack --help`.
- Validate the evidence folder.
- Recopy or recollect if validation fails and practical.
- Run analysis with the correct case ID.
- Open `final_report.html`.
- Review evidence gaps and limitations.
- Preserve `chain_of_custody.json`.
- Share reports only with authorized contacts.
