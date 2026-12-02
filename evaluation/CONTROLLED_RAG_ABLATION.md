# Controlled RAG Ablation Runner

This runner implements B (controlled LLM-only) and C (controlled RAG+LLM) using only `llm/final_200_cases.json`. It is separate from the fixed 1,200-case evaluator. Do not use `evaluation.cli --limit 200` for this experiment.

## Safety and identity checks

Before it creates a run directory or makes a request, the runner verifies:

- Input file SHA-256: `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`.
- Canonical dataset SHA-256: `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210`.
- Exactly 200 unique records, the expected five-CWE/SAFE distribution, non-empty code, and valid labels.

Each mode gets a new, exclusive run directory under `evaluation/results/controlled_rag_ablation/`. Existing directories are never resumed or overwritten. An interrupted run must be restarted with a new run ID; that repeats successful requests and may incur additional provider cost. Resume is intentionally unsupported because the current implementation does not yet have an atomic checkpoint plus strict configuration signature. The historical `llm-200` and `rag-200` outputs are not used as destinations.

## Mock-only tests

Run the tests from the project virtual environment:

```powershell
.\venv\Scripts\python.exe -m unittest evaluation.tests.test_controlled_ablation -v
```

All test clients are fakes. The suite does not instantiate a Groq client or make network calls.

## B/C run commands

The executable refuses to make model requests unless `--live-api` is supplied. This is a deliberate gate: review the plan/configuration and get approval before running these commands.

### Retry failed cases from a completed C run

Failed or invalid cases from a completed C run can be retried into a separate, new diagnostic run directory. For example:

```powershell
.\venv\Scripts\python.exe -m evaluation.controlled_ablation --retry-failed-from controlled-c-v4 --run-id controlled-c-v4-retry1 --live-api
```

The retry loader verifies the original run is a complete C run for the pinned 200-case dataset, checks case IDs/order, labels, code hashes, current prompt/schema/model settings and retrieval settings, and requires the current RAG artifact hashes to match the source run. It selects only records without a valid completed prediction, preserving their original dataset order. Results go under `C-controlled-rag-llm-retries/<run-id>`; the source run is never edited or resumed. The retry output reports its selected denominator and any cases still unresolved. A retry subset is diagnostic only and cannot be used as an authoritative 200-case paired comparison or merged into the source run for headline metrics. Use a unique retry run ID; existing retry output is never overwritten.

```powershell
python -m evaluation.controlled_ablation --mode B --run-id controlled-b-v1 --live-api
python -m evaluation.controlled_ablation --mode C --run-id controlled-c-v1 --live-api
```

Run B and C with new, distinct run IDs after approval. Both read the same frozen input in source order. The current CLI executes a full mode run at a time and does not alternate B/C requests case by case; this leaves a temporal model-serving drift limitation. B sends the fixed no-references value; C uses the existing FAISS and CWE aggregation configuration. The prompt template, system prompt, strict `SecurityReview` schema, JSON parser, model, temperature, request options and prediction normalization are shared. C records the exact serialized context, its hash, AST status, semantic candidates, aggregated evidence, and contextual matches per case.

The controlled RAG path pins contextual evidence on and shadow ranking off, matching the intended saved-run configuration. If Python AST parsing fails, it omits AST-derived evidence and still performs semantic retrieval and a model request for that case.

## Output layout

```text
evaluation/results/controlled_rag_ablation/
  B-controlled-llm-only/<run-id>/
  C-controlled-rag-llm/<run-id>/
  paired_comparison.json
  paired_comparison.md
```

Each run contains `run_config.json`, `raw_results.jsonl`, `predictions.csv`, `metrics.json`, `confusion_matrix.csv`, and `report.md`. Configs record source revision and implementation hashes, dataset identity, request/schema/prompt versions and hashes, and retrieval settings. Raw case records include case order, code hash, prediction status, token usage, prompt/context hashes, and RAG evidence metadata.

## Offline paired comparison

After both approved runs complete with exactly 200/200 valid responses, compare only matching run IDs and configs. The comparator rejects partial/invalid runs, verifies both configs and records against the pinned dataset in canonical order, calculates all headline metrics from the same 200 pairs, and refuses to replace an existing comparison report:

```powershell
python -m evaluation.compare_controlled_ablation --b-run-id controlled-b-v1 --c-run-id controlled-c-v1
```

It validates matched settings, dataset identity, ordered case IDs, labels and code hashes, then writes the paired summary at the experiment root. Failed/invalid cases remain visible in coverage and are not converted to safe predictions.
