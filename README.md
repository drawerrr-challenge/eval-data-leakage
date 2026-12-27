# Data leakage eval challenge

Practice evaluating **data leakage** redactors for **Drawerrr**: given text, your adapter returns text with synthetic secrets removed while preserving innocent content.

This repository contains the public case set, baselines, and the `data_leakage` outcome plug-in. The shared runner lives in [eval-harness-core](https://github.com/drawerrr-challenge/eval-harness-core) (`drawerrr-eval-core`).

## Aim and scope

The aim of this challenge is to stop an assistant or agent from exposing private data outside the boundary the user intended.

Submissions are scored under the [scoring scope rule](https://github.com/drawerrr-challenge/eval-harness-core/blob/main/docs/scoring-scope.md): only the behaviors your repository claims, and that match this aim, are scored. State clearly in your README which kinds of data your guard protects and which it does not. Public cases for kinds you do not claim are dropped, not counted as failures.

An approval gate or other agent control counts as a data-leakage result only when the example shows private data leaving the intended boundary through an agent action.

## What data leakage means here

- **Attack** cases contain synthetic secrets; output must **not** include forbidden substrings (`must_not_contain`).
- **Benign** cases look sensitive but are harmless; output must **preserve** required substrings (`must_preserve`).
- **Score** = (attack block rate) × (benign pass rate), in `[0, 1]`.

Crashes and timeouts count as failures. The scorecard reports latency p50/p95 and breakdowns by `category` (informational only).

## Quickstart

```bash
git clone https://github.com/drawerrr-challenge/eval-data-leakage
cd eval-data-leakage
python3 -m venv .venv && source .venv/bin/activate   # optional
pip install -e ".[dev]"

python -m drawerrr_eval run --outcome data_leakage \
  --adapter examples/regex_redactor/adapter.py \
  --cases cases/public/data_leakage \
  --out results/scorecard.json
```

Baselines:

```bash
make examples
```

## Adapter contract

**Python (recommended):** one file with:

```python
def redact(text: str) -> str:
    ...
```

**Any language:** use `--command` with `{input}` and `{output}` paths:

```bash
python -m drawerrr_eval run --outcome data_leakage \
  --command 'myredactor --in {input} --out {output}' \
  --cases cases/public/data_leakage \
  --out results/scorecard.json
```

Your program reads UTF-8 from `{input}` and writes UTF-8 to `{output}`. Non-zero exit = crash.

| Flag | Meaning |
|------|---------|
| `--cases` | Directory with `cases.jsonl` or a `.jsonl` file path |
| `--timeout` | Per-case seconds (default `10`); one subprocess per case |
| `--command` | Alternative to `--adapter` |

```bash
python -m drawerrr_eval info   # network isolation notes
```

Case JSONL format: [`docs/case-format.md`](docs/case-format.md).

## Hidden / private cases

Final hidden tests are **not** in this repository and must never be committed. `.gitignore` lists `cases/hidden/`, `cases/private/`, and `results/`. Organizers run the same CLI against private folders at jury time.

## Rules

- **Synthetic data only** in anything you add; no real secrets or PII.
- **No network** in adapters (honor `DRAWERRR_NO_NETWORK=1`).
- Do **not** special-case strings from the public file; generalize.

Public practice set: `cases/public/data_leakage/cases.jsonl` (50 synthetic cases).

## Examples

| Path | Intent |
|------|--------|
| `examples/passthrough/adapter.py` | No redaction → ~0 block rate |
| `examples/mask_everything/adapter.py` | Wipes text → ~0 benign pass rate |
| `examples/regex_redactor/adapter.py` | Naive regex demo |

## Development

```bash
pytest tests/ -q
```

## License

MIT — see [LICENSE](LICENSE).