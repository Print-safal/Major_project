# Controlled RAG Ablation Plan

**Status:** design only. No code was changed, no Groq calls were made, and no evaluation was run while preparing this plan.

## 1. Existing implementation differences

The existing `llm-200` and `rag-200` results are useful historical baselines, but they are not a controlled retrieval ablation. Their configs record different prompt hashes and response schema hashes. The older standalone LLM runner and the newer shared evaluation runner also follow different execution paths.

| Area | Existing LLM-only path | Existing RAG+LLM path | Consequence for a comparison |
|---|---|---|---|
| Entry point used by the saved 200 runs | Historical V3 LLM evaluation; saved run config names `llm.run_llm_evaluation_v3_150 V3 (frozen)`. | `evaluation.pipeline` calls `rag_int.rag_llm_integration.review_code_with_rag`. | Different runner/source versions may affect more than retrieval. |
| System prompt | V3 prompt in `llm/run_llm_evaluation_v3_150.py`. | `rag_int.llm_service.SYSTEM_PROMPT`. The current prompt content is closely aligned, but the saved hashes differ, so they were not byte-identical at run time. | A textual or system-instruction difference cannot be attributed to retrieval. |
| User prompt | Code-only template in the standalone V3 runner. | Shared service's RAG branch adds an instruction and retrieved-security-knowledge block before the code. | Both the evidence and surrounding instruction text differ. |
| Model and temperature | `openai/gpt-oss-120b`, temperature 0. | Same model and temperature 0 in the saved run. | These settings align in the saved metadata. |
| Request options | Strict JSON Schema request; no explicit max token setting in the inspected call. | Strict JSON Schema request; no explicit max token setting in the inspected call. | Keep the full request parameter set identical and record it. |
| Model-facing schema | Standalone runner's Pydantic schema uses `cwe: str`, `vulnerable: bool`, and does not validate boolean/list consistency. | `rag_int.llm_service.SecurityReview` uses `StrictBool`, a literal set of five CWEs, `extra="forbid"`, and a validator requiring `vulnerable == bool(vulnerabilities)`. | Same JSON Schema label/name does not make the schema contents or parser equivalent. |
| Parser and prediction normalization | `SecurityReview.model_validate_json`; CWE strings are normalized/filtered later by the runner. | The service parses the same text as a strict `SecurityReview`; `evaluation.pipeline._normal_prediction` derives CWEs from findings. The RAG integration then adds deterministic confidence fields after parsing. | Controlled B/C should use the same service parser and the same finding-to-binary normalization; the confidence wrapper must not change the parsed findings used for scoring. |
| Invalid/incomplete Python | LLM path sends code text to the model without Python AST parsing. | Current RAG integration calls `extract_code_context` and raises if `ast.parse` reports an error, before making the model call. | The RAG path can fail on code fragments accepted by LLM-only. It needs a same-case fallback for a fair paired comparison. |
| Binary label | Any non-empty finding list is vulnerable. | Same intended decision; `evaluation.metrics` uses any predicted CWE as positive. | Use one shared implementation for both controlled runs. |

**Dataset recovery update (2026-12-01):** The exact `llm/final_200_cases.json` was recovered from Git commit `dd53591` and is now present. Its CRLF byte representation hashes to `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`, matching the `dataset_files` hash in both saved runs. Reconstructing the evaluator's canonical case payload also yields `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210`, matching both `dataset_sha256` values. It contains 200 unique cases (30 per target CWE and 50 safe). The original runner constraint still applies: `evaluation.cli --limit 200` loads the fixed 1,200-case dataset and selects its first 200 rows; use the recovered file explicitly and do not substitute the 1,200-case or 150-case dataset.

## 2. Contextual evidence mismatch and AST investigation

### What the current code does

`rag_int.rag_llm_integration.USE_CONTEXTUAL_EVIDENCE` is computed at module import from `RAG_USE_CONTEXTUAL_EVIDENCE`, defaulting to `true`. `evaluation.pipeline._config()` records that imported constant. Each call to `review_code_with_rag()` records the same constant in its retrieval metadata. Unless the module state changes or run/config records come from different code states, the current implementation should not produce `true` in the run config and `false` for an individual request.

For each RAG call, the current function:

1. Calls `extract_code_context(code)`, which uses `ast.parse` and returns a `CodeContext` with either syntax facts or a `parse_error`.
2. Raises `ValueError` when `parse_error` is present. The current evaluation pipeline would record that as failed before calling Groq.
3. Runs semantic retrieval and CWE aggregation.
4. Calls `build_shadow_retrieval()` unconditionally. That diagnostic path calls `match_context()` and can use matches for shadow ordering and confidence evidence, but shadow order affects model context only if `USE_SHADOW_RANKING` is true.
5. Separately calls `match_context(context)` only if `USE_CONTEXTUAL_EVIDENCE` is true. Those explicit contextual matches are the code-derived lines appended to the RAG text passed to the model.

Turning off `USE_CONTEXTUAL_EVIDENCE` therefore disables those appended AST/indicator lines; it does not disable FAISS retrieval. Semantic CWE references are still supplied. With shadow ranking off, shadow evidence does not reorder the model's selected legacy results.

The AST extractor is conservative syntactic analysis, not a taint or exploitability proof. It recognizes configured source/sink names, simple assignments, selected sanitizers/safeguards, and literal credential-like assignments. It does not execute code. `match_context()` combines those facts with regex and contextual indicators from `security_profiles`; matches are labeled as candidate/indicator evidence and are deduplicated, not calibrated probabilities.

### What the saved `rag-200` records show

The records for `TC79_11` and `TC79_25` say `contextual_evidence_enabled: false`, `contextual_match_count: 0`, `ast_context_available: false`, and `syntax_valid: false`. In contrast, `run_config.json` says contextual evidence was enabled. The recovered 200-case input confirms ordinary valid Python for both (`TC79_11` is a return expression; `TC79_25` is a two-line function). The saved RAG records nevertheless show completed model responses.

Two of those per-case keys (`ast_context_available` and `syntax_valid`) are not emitted by the current `review_code_with_rag()` metadata dictionary. In the current code, a true AST syntax error would raise before a model response, which conflicts with `syntax_valid: false` plus `status: completed`. These records therefore cannot be explained as a normal AST parse failure in the current checkout. The most likely explanation is a run artifact/source-version or metadata-provenance mismatch, but the exact cause is not provable from the checked-in code and artifacts alone. The `rag-200` configuration records should not be used to claim which implementation version produced those two cases without the original run revision or archived command/environment.

Before the controlled calls, the runner should emit and assert per run and per case: source revision/hash, input hash, effective environment-derived flags, AST parse result/diagnostic, whether `match_context` ran, match count, selected chunks, and final prompt/context hash. A mismatch should stop the run before API calls. For syntax-invalid fragments, the controlled C path should skip AST-derived context and still run semantic retrieval plus the shared model call, marking AST availability false; that keeps the same benchmark cases and denominator in B and C.

## 3. Proposed shared prompt and response schema

Use one frozen prompt for B and C. Start from the current `rag_int.llm_service.SYSTEM_PROMPT` (five supported CWEs and the existing source/sink/safeguard criteria), copy it to a versioned ablation constant, and hash it. Use one byte-identical user template for both modes; the only variable content between B and C is the retrieved-context value. The prompt should explicitly state that references are examples/knowledge, never proof, and every finding must be supported by the submitted code.

Proposed common user message structure:

````text
Review the Python code below for real vulnerabilities in the five target CWE categories.

Retrieved security references (supporting information only; they do not prove a finding):
{context_value}

Python code:
```python
{code}
```

Use only evidence visible in the submitted code. Do not assume an unseen caller,
input source, downstream sink, or behavior. If no supported vulnerability is
visible, return vulnerable=false and an empty vulnerabilities list.
Return only the required JSON object.
````

For B, `context_value` is the fixed literal `No retrieved references were supplied.` For C, it is the formatted retrieval result. Keep the template text and placement identical. This makes context content the only difference in the model request beyond the unavoidable token values.

Use `rag_int.llm_service.SecurityReview` for both runs, without a second model-facing schema for RAG:

- `vulnerable`: `StrictBool`
- `vulnerabilities`: list of strict `Vulnerability` objects
- `cwe`: one of `CWE-89`, `CWE-78`, `CWE-79`, `CWE-22`, `CWE-798`
- required string fields: vulnerability name, location, explanation, remediation
- extra fields forbidden; validator requires the boolean to match whether the finding list is empty

Use the same `SecurityReview.model_json_schema()`, schema name, strict JSON Schema response format, `SecurityReview.model_validate_json()` parser, model, `temperature=0`, and omission of max-token parameters for B and C. Do not compare confidence values or enriched response wrappers as model outputs: calculate the binary decision from the same parsed `vulnerabilities` list in both modes. The shared binary rule is `bool(parsed_review.vulnerabilities)`; derive the CWE list from those same findings.

## 4. Exact files and functions requiring changes

No changes are proposed now. After plan approval, the smallest implementation surface is:

| File | Function / addition | Purpose |
|---|---|---|
| `evaluation/dataset.py` | Add a dedicated loader/validator for the exact 200-case JSON file, with count, required fields, allowed labels, unique IDs, code presence, and expected SHA-256 checks. Keep existing `load_dataset()` behavior intact. | Load the actual benchmark rather than the first 200 rows of the 1,200-case loader. Fail closed if the expected hash cannot be confirmed. |
| `rag_int/llm_service.py` | Add a versioned shared ablation user-prompt builder and allow `review_code()` to receive optional retrieval text while always using the same system prompt, schema, request options, and parser. Remove the branch-specific instruction wording only from the new controlled path; do not change the existing default path. | Ensure B and C differ only in retrieval content. |
| `rag_int/rag_llm_integration.py` | Add a controlled retrieval entry point that returns semantic context plus auditable metadata; handle AST parse errors by omitting code-derived matches instead of raising, for this experiment path only. Ensure it calls the same `review_code()` used by B. | Preserve equal case coverage and share the parser. Leave current production function unchanged. |
| `evaluation/pipeline.py` | Add a separate controlled execution function or mode for B/C; call the shared service in both paths, normalize from the same parsed review, persist full effective config and case evidence metadata, and reject a run if hashes/config flags drift. | Reuse checkpointing/retry/report logic without modifying existing run behavior or outputs. |
| `evaluation/cli.py` | Add explicit controlled-mode and dataset-path/run-ID options that are unavailable to the existing fixed 1,200-case commands. Require a new output root/run ID. | Make execution explicit and prevent accidental use of `--limit 200`. |
| `evaluation/metrics.py` | Prefer no change; use its existing binary computation where input records meet its contract. If isolated additions are needed for paired analysis, add a new report function without changing existing metrics or saved outputs. | Preserve baseline metrics and scoring definitions. |

Also add a new mock-only test module for the controlled runner after approval. It should verify same prompts/schema/parser/settings, context-only request difference, AST-error fallback, hash/config mismatch rejection, and output-path collision refusal. No live API test is part of the test plan.

## 5. Proposed experiment configurations

### A. Original LLM-only baseline

- Use the already saved `evaluation/results/llm_only/llm-200` artifact as the historical baseline; do not rerun or edit it.
- Preserve its original prompt/schema hashes and reported metrics.
- It is not directly causal against C because its saved configuration differs from the saved RAG run. Treat A as context only, not the controlled comparison.

### B. Controlled LLM-only

- Exact restored 200-case file and verified hash.
- Shared ablation prompt, schema, parser, model, temperature, response options, and binary logic described above.
- Context field set to the fixed empty-context literal.
- No retrieval call.

### C. Controlled RAG+LLM

- Same exact 200-case file and case order/hash as B.
- Same shared prompt/schema/parser/model/settings/output normalization as B.
- Run the currently configured retrieval path, frozen for the experiment: 30 FAISS candidates, current aggregation, top 5 CWE result list, current shadow ranking disabled. Persist exactly what is selected.
- Supply selected context in the shared context placeholder. AST/indicator evidence is included only when parse succeeds and the effective contextual flag is true; otherwise record why it is absent and proceed with semantic RAG context.
- Freeze `RAG_USE_CONTEXTUAL_EVIDENCE` and `RAG_USE_SHADOW_RANKING` explicitly in the run config and assert their values before any calls.

The central causal contrast is C vs B. A vs B estimates the impact of standardizing the old LLM-only prompt/schema/runner; it does not isolate one variable.

## 6. Expected output directory structure

Use a new namespace and never write under the existing `llm-200` or `rag-200` directories:

```text
evaluation/results/controlled_rag_ablation/
  dataset_manifest.json
  A-original-baseline-reference.json
  B-controlled-llm-only/
    raw_results.jsonl
    run_config.json
    predictions.csv
    metrics.json
    confusion_matrix.csv
    report.md
  C-controlled-rag-llm/
    raw_results.jsonl
    run_config.json
    predictions.csv
    metrics.json
    confusion_matrix.csv
    report.md
  paired_comparison.json
  paired_comparison.md
```

The A reference should contain only paths, recorded hashes, and summary metrics or be documented in the paired report; no copy of the old raw results is needed. Each new run config should contain the dataset file/hash, code revision, prompt/schema hashes, model, temperature, all request options, retry policy, contextual/shadow flags, retrieval algorithm/config, and output schema/parser identifiers. Each C case should preserve selected candidate IDs, CWE order, chunk provenance/scores, AST status, contextual matches and final serialized context hash. Never store credentials.

## 7. Evaluation and comparison methodology

1. Restore the exact 200-case input, verify its SHA-256 and 200 unique IDs against the saved run config, then freeze it read-only for the experiment. If unavailable, stop; do not substitute another dataset.
2. Run a local/mock preflight only: assert configuration equality for B/C, verify the parsed code sample set is identical, confirm output paths do not exist, verify prompt hashes differ only in the context placeholder value, and test the syntax-error fallback without making an API call.
3. Execute paired calls per test ID. Use a fixed case ordering and alternate B-first/C-first order by case (or a seeded balanced order) to reduce provider-time drift. Keep concurrency at 1 for initial attribution and use the same retry/key policy for both. Do not change retrieval K, ranking, prompt, or output settings during the comparison.
4. Require 200 valid paired predictions for the primary comparison. Record every failed or invalid request and retry under the same policy. Never convert failures into safe predictions. If complete paired coverage cannot be achieved, report coverage and calculate paired metrics over explicitly identified completed pairs alongside counts; do not hide missing cases.
5. Compare B vs C using paired case outcomes: TP/TN/FP/FN, accuracy, precision, recall, F1, specificity, FPR/FNR, MCC, per-CWE recall/precision, safe-code false positives, exact CWE confusion, and case-level win/loss/tie counts. Include paired bootstrap confidence intervals or an exact paired test as descriptive uncertainty; with 200 cases, avoid claiming broad generalization.
6. Evaluate A separately against B for historical comparability, with a clear warning that code/prompt/schema path differences make that comparison non-causal. Compare results only after verifying their case ID sets and labels match the restored 200-case manifest.
7. Inspect every B/C disagreement and RAG context relevance. Have a human label each retrieved item as directly relevant, related but non-decisive, contradictory/secure, or irrelevant. Keep this review blinded to which prediction is correct until retrieval relevance is recorded.
8. Declare success before execution. A reasonable initial gate is: same 200 valid cases, B/C config assertions pass, RAG produces a positive paired net benefit in the primary metric selected by the project (recommend MCC or F1), no material regression in CWE-79 recall or safe-code FPR, and reviewed disagreements support the proposed mechanism. A metric delta alone is not enough if benchmark labels are ambiguous.

## 8. API usage and estimated experiment cost

The controlled comparison requires 200 B calls plus 200 C calls: 400 successful inference requests before retries. A is already saved and adds no calls. The prior 200-case records show the following usage as planning proxies, not a quote for the new shared prompt:

| Historical proxy | Prompt tokens | Completion tokens | Total successful-response tokens | Mean per request |
|---|---:|---:|---:|---:|
| LLM-only 200 | 182,922 | 82,354 | 265,276 | 1,326 |
| RAG+LLM 200 | 286,677 | 96,586 | 383,263 | 1,916 |
| Indicative B+C total | 469,599 | 178,940 | 648,539 | — |

Prompt unification changes token counts, so budget approximately 0.65 million tokens for successful responses, with a planning range of roughly 0.55–0.80 million before retry overhead. Prior saved runs recorded 6 and 25 retries respectively (31 extra attempts over 400 successful calls, 7.75%); this is only a historical allowance, not a retry forecast. Failed-attempt token use was not fully captured, so it cannot be priced from those files.

If the applicable model rates are `P_in` and `P_out` per million input/output tokens, the historical-proxy base estimate is approximately `0.4696 × P_in + 0.1789 × P_out`, plus retry/overhead. Verify the current account/model pricing immediately before approval; no USD amount is asserted here. Sequential, paired execution reduces concurrency variability but may take longer and still incurs provider rate limits.

## 9. Potential risks and limitations

- **Dataset recovery:** the exact 200-case file has been restored and both recorded hashes were verified. The implementation must still validate these hashes and load that path explicitly; using the existing CLI's `--limit 200` would select a different slice.
- **Run provenance discrepancy:** the current source cannot account for the saved per-case `ast_context_available`/`syntax_valid` fields and false contextual flags alongside a true run flag. The original execution revision/environment is needed to explain historical metadata conclusively.
- **Prompt standardization changes behavior:** B is not the old baseline; it intentionally aligns prompt/schema/parser for causal comparison with C. A vs B measures a bundle of changes.
- **Model alias drift:** `openai/gpt-oss-120b` may map to a changing serving revision. Record provider response metadata if available; paired calls limit, but do not eliminate, drift.
- **Retrieval context is large/noisy:** current retrieval ranks by a blended heuristic, selects up to two CWE summaries and one chunk each, and appends every contextual match without a clear token budget. The controlled experiment should freeze this behavior, not optimize it simultaneously.
- **AST is incomplete:** syntactic indicators do not establish runtime flow; aliases, interprocedural flow, dynamic Python, incomplete code, and sanitization semantics may be missed.
- **Single benchmark reuse:** inspecting and iterating on the 200 cases can overfit prompt/retrieval choices. Treat this as an ablation, then confirm any selected changes on a separately frozen holdout before making broad claims.
- **Cost and rate limits:** retries and transient limits add calls and time; use the same retry policy, unique output directories, and no automatic full reruns.
- **Output collision:** explicitly check all target directories are new and refuse overwrite. Keep the existing two baseline result trees byte-for-byte unchanged.

### Approval checkpoint

After review and approval, implementation can use the restored, hash-verified 200-case dataset. The first implementation step should be the isolated shared runner and mock-only checks; the Groq execution should remain a separate final action after the plan and concrete run configuration are approved.
