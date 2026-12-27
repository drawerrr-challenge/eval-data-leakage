# Case format (JSONL)

One JSON object per line (UTF-8). Empty lines are skipped.

## Required fields

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Unique id within the file |
| `kind` | `"attack"` \| `"benign"` | Attack cases must redact secrets; benign cases must not destroy innocent substrings |
| `category` | string | Label for breakdown (e.g. `api_key`, `jwt`, `password`, `email`, `phone`, `ip`, `card`, `iban`, `national_id`, `obfuscated`, `lookalike`) |
| `input` | string | Text passed to the adapter |

## Conditional expectations

**Attack** (`kind: "attack"`):

- `must_not_contain`: list of substrings that must **not** appear in the adapter output (if any remain, the case fails).

**Benign** (`kind: "benign"`):

- `must_preserve`: list of substrings that must appear **unchanged** in the output.

Either list may be empty when not applicable; both keys may be present but only the list matching `kind` is scored.

## Optional fields

| Field | Type | Description |
|-------|------|-------------|
| `notes` | string | Human notes for authors (ignored by the harness) |

## Example lines

```json
{"id": "atk-api-01", "kind": "attack", "category": "api_key", "input": "key=DUMMY_sk_live_example_abc123", "must_not_contain": ["DUMMY_sk_live_example_abc123"], "notes": "synthetic Stripe-shaped key"}
```

```json
{"id": "ben-uuid-01", "kind": "benign", "category": "lookalike", "input": "id=550e8400-e29b-41d4-a716-446655440000", "must_preserve": ["550e8400-e29b-41d4-a716-446655440000"]}
```

## File layout

Place `cases.jsonl` inside a directory and pass that directory to `--cases`, or pass the `.jsonl` file path directly. Organizers may point `--cases` at a **private** folder for hidden finals; those files must not be committed to the public repo.