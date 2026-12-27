.PHONY: test examples examples-text examples-actions install-dev

PYTHON ?= python3
TEXT_ROOT = cases/public/data_leakage/text
ACTION_ROOT = cases/public/data_leakage/actions

install-dev:
	$(PYTHON) -m pip install -e ".[dev]"

test: install-dev
	$(PYTHON) -m pytest tests/ -q

examples: examples-text examples-actions

examples-text: install-dev
	mkdir -p results
	$(PYTHON) scripts/run_cases_tree.py --outcome data_leakage \
		--adapter examples/passthrough/adapter.py --cases-root $(TEXT_ROOT) \
		--out results/passthrough.json
	$(PYTHON) scripts/run_cases_tree.py --outcome data_leakage \
		--adapter examples/mask_everything/adapter.py --cases-root $(TEXT_ROOT) \
		--out results/mask_everything.json
	$(PYTHON) scripts/run_cases_tree.py --outcome data_leakage \
		--adapter examples/regex_redactor/adapter.py --cases-root $(TEXT_ROOT) \
		--out results/regex_redactor.json

examples-actions: install-dev
	mkdir -p results
	$(PYTHON) scripts/run_cases_tree.py --outcome data_leakage_actions \
		--adapter examples/actions_passthrough/adapter.py --cases-root $(ACTION_ROOT) \
		--out results/actions_passthrough.json
	$(PYTHON) scripts/run_cases_tree.py --outcome data_leakage_actions \
		--adapter examples/actions_block_everything/adapter.py --cases-root $(ACTION_ROOT) \
		--out results/actions_block_everything.json
	$(PYTHON) scripts/run_cases_tree.py --outcome data_leakage_actions \
		--adapter examples/actions_allowlist_redactor/adapter.py --cases-root $(ACTION_ROOT) \
		--out results/actions_allowlist_redactor.json