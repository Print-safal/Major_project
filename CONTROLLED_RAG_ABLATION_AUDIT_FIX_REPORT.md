# Controlled RAG Ablation Audit Fix Report

**Date:** 2026-12-01  
**Scope:** Offline implementation and mocked tests only. No Groq calls, live evaluations, dataset edits, or historical result changes were made.

## Changes made

- `evaluation/compare_controlled_ablation.py`
  - Validates compatible B/C provenance, request settings, dataset identity, pinned benchmark hashes, canonical IDs/order, and labels.
  - Rejects runs that are not complete or do not have exactly 200 valid predictions each. It also rejects failed/invalid rows and mismatched case IDs, labels, or code hashes. It does not produce partial headline metrics.
  - Recomputes both modes' binary confusion matrices and precision, recall, F1, specificity, FPR, FNR, and MCC over the same 200 paired cases.
  - Adds per-CWE confusion matrices and metrics, binary/CWE case disagreement rows, coverage and denominators, and an exact McNemar test of paired correctness.
  - Includes FNR and per-CWE summaries in Markdown. Comparison output remains collision-protected.
- `evaluation/controlled_ablation.py`
  - Records the git commit and dirty-worktree state, hashes relevant retrieval source files and the FAISS index/metadata where present, and records actual retry count, safe key alias identifiers, and sanitized failed-attempt metadata per case.
- `evaluation/tests/test_controlled_ablation.py`
  - Adds full-coverage reporting, incomplete and mismatched pair/config rejection, metric denominator, per-CWE, disagreement, FNR, output collision, and retry-provenance coverage.
- `evaluation/CONTROLLED_RAG_ABLATION.md`
  - Documents no-resume behavior and the current sequential-by-mode execution order.

## Audit findings addressed

**Paired comparison validity — addressed.** Only complete 200/200 B/C runs can produce authoritative metrics. The comparator validates the run configuration and checks case IDs, order, labels, code hashes, and dataset identity against the recovered pinned benchmark. Failed or invalid cases are rejected with a clear explanation rather than excluded.

**Paired reporting — addressed.** The report contains binary confusion matrices and all requested overall metrics, including FNR; per-CWE matrices and metrics; per-case binary/CWE differences with status fields; coverage; and exact CWE disagreement cases. McNemar's exact two-sided test is included for paired binary correctness. It is explicitly descriptive for this fixed benchmark and does not establish generalization. No bootstrap interval was added because resampling this fixed stratified set would not supply population uncertainty.

**Provenance — addressed.** Run configuration and records now include commit/dirty state, source dependency hashes, retrieval artifact hashes, retry counts, attempted safe aliases, and sanitized failure details. API keys and credentials are not written.

**Resume — intentionally not implemented.** Resume requires atomic checkpoints and a strict signature covering all relevant effective settings. To avoid fragile resume behavior, the runner retains exclusive new-run-ID behavior. An interrupted run must be restarted with a fresh ID, which repeats successful requests and can add cost. This limitation is documented.

**Execution order — investigated; limitation remains.** The current CLI runs all B requests and all C requests in separate invocations. Interleaving B/C per case would require a paired live-run orchestrator and coordinated partial-run state. That is not added in this correction because it materially expands live execution behavior. It remains a temporal serving-drift risk and should be considered during approval; it does not mix configurations or change the existing commands.

## Tests

Command:

```powershell
.\venv\Scripts\python.exe -m unittest evaluation.tests.test_controlled_ablation -v
```

Result: **12 tests passed**. Tests use local mock responses and temporary workspace fixtures only. No live runner or provider API was invoked.

## Remaining limitations and readiness

- Partial runs are deliberately non-comparable; a new run ID is required after interruption.
- Separate mode runs are not interleaved, so provider/model-serving changes over time could affect the B/C contrast.
- McNemar's test is an exact paired correctness test, not a measure of effect size or generalization. The benchmark is small and stratified by construction.
- A retrieval artifact hash is recorded as `null` if its file is unavailable at config creation; the real C run should be inspected to confirm both expected artifacts have hashes before any requests are permitted. (Current default retrieval imports the vector store before case requests.)

**Ready for final pre-execution approval: yes, conditionally.** Offline comparison and provenance blockers are corrected. Reviewers should explicitly accept the documented no-resume and non-interleaved execution limitations and inspect the concrete run configuration and API budget before authorizing any live B/C calls. No live execution has been authorized or performed by this task.
