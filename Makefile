
.PHONY: setup test lint synth enrich score run-api run-ui

setup:
	python -m pip install -e ".[dev]"

test:
	python -m pytest -v

lint:
	python -m ruff check .

synth:
	@echo "Synthetic data generator not implemented yet."

enrich:
	python -m vpe.enrich.cli --input $(INPUT) --output $(OUTPUT)

score:
	@echo "Scoring engine not implemented yet."

run-api:
	@echo "API not implemented yet."

run-ui:
	@echo "Dashboard not implemented yet."
