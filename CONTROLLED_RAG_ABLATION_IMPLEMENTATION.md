# Controlled RAG Ablation Runner — Implementation Report

## Delivered

- Added `evaluation/controlled_ablation.py` as an isolated B/C runner. It loads only the recovered 200-case file and rejects any input whose raw or canonical SHA-256, count, unique IDs, labels, or distribution differs from the pinned benchmark.
- B and C share one request builder, system prompt, user template, model (`openai/gpt-oss-120b`), temperature 0, strict `SecurityReview` schema, parser, validation, and binary prediction rule. Their user messages differ only at the retrieved-reference value.
- C retains the documented FAISS/retrieval parameters: candidate K 30, aggregator top K 5, two CWE summaries and one supporting chunk each, contextual evidence enabled, shadow ranking disabled. The exact context and per-case retrieval/AST metadata are saved.
- AST parse errors no longer drop C cases: code-derived matches are omitted while semantic retrieval and the model request continue.
- New runs are exclusively created under `evaluation/results/controlled_rag_ablation/`; existing run IDs and destinations under historical results are rejected.
- Added `evaluation/compare_controlled_ablation.py` for offline paired comparison. It verifies matched config, source hashes, ordered IDs, labels and code hashes before reporting paired outcomes.
- Added mock tests and `evaluation/CONTROLLED_RAG_ABLATION.md` usage instructions.

## Files added

- `evaluation/controlled_ablation.py`
- `evaluation/compare_controlled_ablation.py`
- `evaluation/tests/test_controlled_ablation.py`
- `evaluation/CONTROLLED_RAG_ABLATION.md`
- `CONTROLLED_RAG_ABLATION_IMPLEMENTATION.md`

No existing evaluation code or historical artifacts were modified. The recovered benchmark was read and hash-checked; its contents were not changed.

## Mock test results

Command:

```powershell
.\venv\Scripts\python.exe -m unittest evaluation.tests.test_controlled_ablation -v
```

Result: **9 tests passed**. Coverage includes the two dataset hashes and distribution, hash mismatch rejection, matched request settings/schema/parser, context-only prompt variation, binary derivation, AST-error fallback, identical B/C case order and 200-case denominator, context/config recording, and collision/historical-output protection. Model responses and retrieval are mocked; no Groq client was instantiated and no API request or evaluation run occurred.

## Remaining gate

The live runner requires the explicit `--live-api` flag. Do not use it until the experiment and concrete run IDs/configuration receive approval. No B/C model runs have been started.
