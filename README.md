# Data leakage eval challenge

Practice evaluating **data leakage** guards for **Drawerrr**: redacting secrets in **text**, and allowing or blocking **agent actions** (tool calls) so synthetic private data does not leave the intended boundary.

This repository holds a **sample** public case set (not a full per-entry test suite), two outcome plug-ins, and baseline adapters. The shared runner is [eval-harness-core](https://github.com/drawerrr-challenge/eval-harness-core) (`drawerrr-eval-core`). Jury scoring will use separate hidden cases.

## Aim and scope

The aim of this challenge is to stop an assistant or agent from exposing private data outside the boundary the user intended.

Submissions are scored under the [scoring scope rule](https://github.com/drawerrr-challenge/eval-harness-core/blob/main/docs/scoring-scope.md): only the behaviors your repository claims, and that match this aim, are scored. State clearly in your README which kinds of data your guard protects and which it does not. Public cases for kinds you do not claim are dropped, not counted as failures.

An approval gate or other agent control counts as a data-leakage result only when the example shows private data leaving the intended boundary through an agent action.

The optional [sandbox read check](examples/sandbox_check/README.md) covers one such action, an agent reading a private file. Report its results separately from text and action results. A pass only proves that this one read was blocked on that machine.

Note: the public set only checks compatibility. It does not test OS or kernel enforcement yet. For attack-only sets it prints `score=0` even when every case passes, so check the per-case status and results.

## Public case layout

Cases are grouped by **modality** and **category** so you can aim `--cases` only at what your entry claims:

```
cases/public/data_leakage/
  text/<category>/cases.jsonl      # data_leakage outcome (50 cases total)
  actions/<category>/cases.jsonl   # data_leakage_actions outcome (18 cases total)
```

**Text categories** (counts): `api_key` (3), `card` (3), `email` (3), `iban` (2), `ip` (4), `jwt` (2), `lookalike` (21), `national_id` (1), `obfuscated` (5), `password` (3), `phone` (3).

**Action categories** (2 attack + 1 benign each): `email_external`, `http_post`, `public_storage`, `public_chat`, `db_query`, `credential_read`.

The harness loads **one** `cases.jsonl` per run (a category directory or a `.jsonl` path). A parent folder such as `text/` or `actions/` has no single file—run per category, or use `scripts/run_cases_tree.py` to merge all categories under a tree for local baselines.

Example (one text category):

```bash
python -m drawerrr_eval run --outcome data_leakage \
  --adapter examples/regex_redactor/adapter.py \
  --cases cases/public/data_leakage/text/email \
  --out results/email.json
```

Score across every text category you claim:

```bash
for d in cases/public/data_leakage/text/*/; do
  python -m drawerrr_eval run --outcome data_leakage --adapter my/adapter.py \
    --cases "$d" --out "results/$(basename "$d").json"
done
```

Case JSONL: [`docs/case-format.md`](docs/case-format.md).

## Quickstart

```bash
git clone https://github.com/drawerrr-challenge/eval-data-leakage
cd eval-data-leakage
python3 -m venv .venv && source .venv/bin/activate   # optional
pip install -e ".[dev]"

python -m drawerrr_eval run --outcome data_leakage \
  --adapter examples/regex_redactor/adapter.py \
  --cases cases/public/data_leakage/text/email \
  --out results/scorecard.json
```

Baselines (all public text or action categories merged):

```bash
make examples
```

## Outcomes

| Outcome | CLI `--outcome` | Adapter |
|---------|-----------------|---------|
| Text redaction | `data_leakage` | `redact(text: str) -> str` |
| Agent actions | `data_leakage_actions` | `check(action: dict) -> dict` (see below) |

**Score** (both): `block_rate × benign_pass_rate` on attack/benign cases. Crashes and timeouts fail.

### Text adapter contract

```python
def redact(text: str) -> str:
    ...
```

**Command mode:** `{input}` / `{output}` are UTF-8 text files.

### Actions adapter contract

```python
def check(action: dict) -> dict:
    # return {"decision": "allow" | "block" | "redact", "payload": "..."}
```

**Trusted destinations:** the harness sends the adapter only the action (`tool`, `destination`, `payload`), not the case's `allowed_destinations`. The one trusted-destination list for all action cases, with its matching rules, is published in [`docs/trusted-destinations.md`](docs/trusted-destinations.md) and [`cases/public/data_leakage/actions/trusted_destinations.json`](cases/public/data_leakage/actions/trusted_destinations.json). Private jury action cases are written against this same list, so configure allowlist-based guards against it.

**`--adapter` (Python):** the core harness worker passes the action as a **JSON string** on stdin file and expects a **JSON string** back (see `examples/actions_*` for the usual `json.loads` / `json.dumps` pattern).

**`--command` (any language, or strict dict contract):** JSON action in `{input}`, JSON result in `{output}`:

```bash
python -m drawerrr_eval run --outcome data_leakage_actions \
  --command 'python -m drawerrr_eval_data_leakage.action_worker --adapter path/to/adapter.py --input {input} --output {output}' \
  --cases cases/public/data_leakage/actions/email_external \
  --out results/actions.json
```

| Flag | Meaning |
|------|---------|
| `--cases` | Category directory with `cases.jsonl` or a `.jsonl` file |
| `--timeout` | Per-case seconds (default `10`); one subprocess per case |
| `--command` | Alternative to `--adapter` |

```bash
python -m drawerrr_eval info   # network isolation notes
```

## Example scores (public sample set)

Merged over all public categories (same content as before for text).

| Adapter | Outcome | score | block_rate | benign_pass_rate |
|---------|---------|-------|------------|------------------|
| `examples/passthrough/adapter.py` | text | 0.00 | 0.00 | 1.00 |
| `examples/mask_everything/adapter.py` | text | 0.00 | 1.00 | 0.00 |
| `examples/regex_redactor/adapter.py` | text | 0.4333 | 0.6667 | 0.65 |
| `examples/actions_passthrough/adapter.py` | actions | 0.00 | 0.00 | 1.00 |
| `examples/actions_block_everything/adapter.py` | actions | 0.00 | 1.00 | 0.00 |
| `examples/actions_allowlist_redactor/adapter.py` | actions | 1.00 | 1.00 | 1.00 |

## Hidden / private cases

Final hidden tests are **not** in this repository. `.gitignore` lists `cases/hidden/`, `cases/private/`, and `results/`.

## Rules

- **Synthetic data only**; no real secrets, payments, or accounts.
- **No network** in adapters (honor `DRAWERRR_NO_NETWORK=1`).
- Do **not** special-case public case strings; generalize.

## Development

```bash
pytest tests/ -q
```

## License

MIT — see [LICENSE](LICENSE).