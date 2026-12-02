# Quick Start

For detailed instructions intended for the client's IT person, read `docs/CLIENT_IT_INSTRUCTION_MANUAL.md`.

1. Get written authorization and scope before touching any client system.
2. If instructed by the client's incident lead, isolate the affected host using approved business procedures.
3. Insert the read-only TracePack IR tool USB.
4. Connect a separate evidence drive or choose a dedicated evidence folder.
5. Run the Windows collector as administrator when possible.
6. For fraudulent payment or mailbox compromise incidents, export mail/identity audit logs into `cloud_exports` before mailbox cleanup.
7. Remove and secure the evidence drive after collection.
8. Analyze the evidence on a clean offline workstation.
9. Review the report with a human analyst before taking action.

TracePack IR is report-only. It does not clean, delete, quarantine, or remediate.

Validate evidence before analysis:

```bash
python -m tracepack validate --input ./evidence
```

If validation fails, prefer fixing or recollecting the bundle. Use `--allow-invalid` only when the responder intentionally wants a report that documents the validation errors as evidence gaps.

For email payment-fraud cases, place administrator-exported Microsoft 365 or Google Workspace CSV/JSON files under:

```text
.\evidence\cloud_exports
```

When outbound external mail is found, analysis writes `customer_exposure.csv` beside the final reports.
