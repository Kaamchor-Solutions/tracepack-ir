# Responder Runbook

## Pre-Collection Questions

- Who authorized the collection?
- Which systems and users are in scope?
- What time range is in scope?
- Are privileged, legal, regulated, or client-confidential materials present?
- Where should evidence be written and how will it be encrypted during transport?

## Collection Order

Start with the suspected initial host, then collect from domain controllers, file servers, and relevant mail gateway or firewall log exports if available and authorized.

TracePack IR collects local Windows host evidence with the Windows collector. For business email compromise or fraudulent payment-request incidents, it can also analyze administrator-exported Microsoft 365, Google Workspace, or other mail-platform CSV/JSON files placed under an evidence `cloud_exports` folder. Export mail, identity, mailbox-rule, forwarding, delegate, send-as, and file-sharing audit data before mailbox cleanup when those sources are in scope.

## Powered-On Systems

Avoid unnecessary interaction. Record who is present, the system name, time, and visible state. Run the collector to an operator-supplied evidence path.

## Powered-Off Systems

Do not power on a system solely for TracePack collection without approval from the incident lead. Consider professional forensic imaging if the matter is high stakes.

## Evidence Handling

Keep original bundles unchanged. Work from copies during analysis. Preserve `manifest.json`, `collector_log.txt`, and analyzer `chain_of_custody.json`.

For BEC/payment-fraud cases, preserve the original cloud export files in `cloud_exports` alongside the host evidence. The analyzer references those rows in `timeline.jsonl`, findings, and `customer_exposure.csv` when outbound external recipients are found.

Run `python -m tracepack validate --input <evidence>` before analysis. Validation errors mean the report may be incomplete or misleading; recollect when practical. If the incident lead accepts the gap, `python -m tracepack analyze --allow-invalid ...` will still generate reports and record the validation errors as evidence gaps.

## Escalation

Escalate to professional DFIR, counsel, law enforcement, or the cyber insurer when there is potential privileged data exposure, business interruption, ransomware, domain controller compromise, likely exfiltration, or regulated data impact.
