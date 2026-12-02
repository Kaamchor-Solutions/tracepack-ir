# Test Drive Script

Use this script to demonstrate TracePack IR without real client data.

```bash
python -m tracepack --help
python scripts/generate_demo_evidence.py --output ./tests/fixtures/demo_case
python -m tracepack validate --input ./tests/fixtures/demo_case
python -m tracepack analyze --input ./tests/fixtures/demo_case --output ./demo_reports --case-id DEMO-001
python -m tracepack demo --output ./demo_out
python scripts/build_usb_package.py --output ./dist/tracepack-ir-usb.zip
```

Open `demo_out/final_report.html` locally. It is static HTML with no external JavaScript or CSS.
