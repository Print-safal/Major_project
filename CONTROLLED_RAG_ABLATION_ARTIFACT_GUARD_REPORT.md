# Controlled RAG Ablation — Artifact Guard Report

**Date:** 2026-12-01  
**Scope:** Fail-closed artifact validation and offline mock tests only. No controlled evaluation or Groq/API request was run.

## Files inspected and modified

Inspected:

- `CONTROLLED_RAG_ABLATION_FINAL_PREFLIGHT.md`
- `evaluation/controlled_ablation.py`
- `evaluation/tests/test_controlled_ablation.py`

Modified:

- `evaluation/controlled_ablation.py`
- `evaluation/tests/test_controlled_ablation.py`
- Added this report: `CONTROLLED_RAG_ABLATION_ARTIFACT_GUARD_REPORT.md`

The recovered dataset, prompts, schema, model settings, retrieval settings, historical outputs, and existing evaluation commands were not changed.

## Guard location and behavior

`evaluation/controlled_ablation.py` now defines `RAG_ARTIFACT_PATHS` for:

- `rag/vector_store/dynamic_index.faiss`
- `rag/vector_store/dynamic_metadata.json`

The new `_validate_retrieval_artifacts()` checks each required key independently of run configuration fields. For each path it requires a configured path, a regular existing file, successful hashing, and a full 64-character hexadecimal SHA-256. Hash exceptions, `None`, empty strings, malformed values, and missing files raise a `RuntimeError` naming the artifact and path. Successful hashes are normalized to lowercase.

`execute_mode()` invokes this guard for mode C after dataset identity validation and before creating the run directory or entering the case/request loop. The returned absolute paths and verified hashes are recorded in `retrieval_artifacts`; `retrieval_artifacts_sha256` is also populated from those verified values. Mode B sets empty artifact metadata and does not invoke the guard.

Therefore a failed C artifact check exits before any requester invocation. The check does not depend on a config field being present, and hashing exceptions cannot be treated as successful or silently converted into missing metadata.

## Tests added

Added coverage for:

- Both artifacts present, readable, and hashed successfully.
- Missing FAISS and missing metadata independently.
- Unreadable FAISS and unreadable metadata independently.
- Hash calculation returning `None`, empty or malformed strings, and raising an exception.
- C validation failure happening before requester calls and before output directory creation.
- B completing its mocked run without artifact validation, even when RAG artifact paths are missing.
- Verified C artifact paths and hashes appearing in run configuration.

## Test result

Exact command:

```powershell
.\venv\Scripts\python.exe -m unittest evaluation.tests.test_controlled_ablation -v
```

Result: **19 tests passed** (`Ran 19 tests ... OK`). All model responses in runner tests are mocked. No live runner or API call was made.

## Remaining limitations

- This guard verifies artifact presence, readability, and hash format at C run setup. It does not pin the artifact bytes against a concurrent modification after validation and before retrieval loads them.
- Existing execution remains sequential by mode and does not support resume; these were already documented limitations and are outside this guard change.
- The final preflight must be repeated against the updated runner before any live execution. This report does not claim readiness or authorize a run.
