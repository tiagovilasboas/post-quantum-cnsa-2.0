.PHONY: test validate scan-examples check hooks

test:
	python3 -m unittest discover -s tests -v

validate:
	python3 sensors/validate_skills.py

scan-examples:
	@echo "Scanning examples/before (expecting findings)..."
	@python3 sensors/scan.py examples/before --fail-on high >/dev/null && { echo "ERROR: examples/before unexpectedly passed"; exit 1; } || true
	@echo "Scanning examples/after (expecting clean pass)..."
	python3 sensors/scan.py examples/after --fail-on high

check: test validate scan-examples

hooks:
	lefthook install
