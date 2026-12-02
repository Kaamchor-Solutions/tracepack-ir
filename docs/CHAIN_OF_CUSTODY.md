# Chain of Custody

TracePack IR creates collector manifests and analyzer chain-of-custody output to support evidence handling.

Record the following for each transfer:

- Case ID
- Evidence bundle path
- Source host
- Collector version
- Collection start and finish time
- Operator name
- Storage device identifier
- SHA-256 hashes from `manifest.json`
- Recipient name
- Transfer date and time
- Storage location

Never alter original evidence bundles. Analyze from a working copy when possible.
