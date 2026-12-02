PYTHON ?= python

.PHONY: help demo test validate-fixture usb site clean

help:
	$(PYTHON) -m tracepack --help

demo:
	$(PYTHON) -m tracepack demo --output ./demo_out

test:
	$(PYTHON) -m pytest

validate-fixture:
	$(PYTHON) -m tracepack validate --input ./tests/fixtures/demo_case

usb:
	$(PYTHON) scripts/build_usb_package.py --output ./dist/tracepack-ir-usb.zip

site:
	$(PYTHON) scripts/build_site.py

clean:
	rm -rf demo_out demo_reports out .pytest_cache dist/*.zip
