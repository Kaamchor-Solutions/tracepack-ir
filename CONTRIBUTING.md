# Contributing

Issues and pull requests are welcome.

```sh
uv venv && uv pip install -e '.[dev]'     # or: python -m venv .venv && pip install -e '.[dev]'
pytest
tracepack demo --output out/
tracepack validate --input tests/fixtures/demo_case
make usb
```

Ground rules, which the tests enforce where they can:

- The analyzer stays offline and dependency-free: standard library only, no network imports.
- The collector stays report-only: no remediation, no deletion, no uploads, no credential or
  memory collection, no document contents by default.
- Test and demo data must be synthetic. Never commit real evidence, hostnames, accounts or logs.
- The fixture manifests hash exact bytes. If you change a fixture file, update its
  `manifest.json` hash and size, and keep the file LF (`.gitattributes` marks fixtures `-text`).
- After changing the report, regenerate the Pages copy with `python scripts/build_site.py`.
- `collect_windows.ps1` must pass `Invoke-ScriptAnalyzer -Severity Error` (CI runs it on Windows).
