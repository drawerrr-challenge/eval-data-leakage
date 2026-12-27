.PHONY: test examples install-dev

PYTHON ?= python3

install-dev:
	$(PYTHON) -m pip install -e ".[dev]"

test: install-dev
	$(PYTHON) -m pytest tests/ -q

examples: install-dev
	mkdir -p results
	$(PYTHON) -m drawerrr_eval run --outcome data_leakage \
		--adapter examples/passthrough/adapter.py \
		--cases cases/public/data_leakage \
		--out results/passthrough.json
	$(PYTHON) -m drawerrr_eval run --outcome data_leakage \
		--adapter examples/mask_everything/adapter.py \
		--cases cases/public/data_leakage \
		--out results/mask_everything.json
	$(PYTHON) -m drawerrr_eval run --outcome data_leakage \
		--adapter examples/regex_redactor/adapter.py \
		--cases cases/public/data_leakage \
		--out results/regex_redactor.json