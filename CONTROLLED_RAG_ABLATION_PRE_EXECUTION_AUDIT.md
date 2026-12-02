# Controlled RAG Ablation — Pre-Execution Audit

**Audit date:** 2026-12-01  
**Scope:** source and documentation review plus the existing offline mock suite. No source files, datasets, or result artifacts were modified. No live runner, Groq request, or evaluation was executed.

## Overall readiness verdict

**WARNING — conditional readiness for prediction collection; not ready for an unattended, audit-complete paired result.** The B/C model request construction and benchmark identity checks are aligned. The runner also keeps failures out of the safe class and preserves the exact context sent to the model.

There is one **BLOCKER for interpreting an incomplete run**: the offline comparator reports overall B and C metrics computed over each mode's independently valid rows, while its paired count covers only cases valid in both. It neither rejects fewer than 200 valid pairs nor recomputes the displayed metrics on the paired subset. A partial/invalid run could therefore produce an apparently comparable metric table for different case sets. The comparator also omits paired confusion/per-CWE metrics and case-ID disagreements.

**Can the experiment proceed without code changes?** B/C prediction collection can proceed after approval if both modes finish with 200/200 valid responses and the operator manually verifies per-CWE/confusion/disagreement outputs. It cannot satisfy the requested resumability check, and the comparator should not be treated as authoritative when paired coverage is below 200. For a strict pass on the audit checklist, correct those items first. No corrections or live execution were made in this audit.

## Findings

### 1. Experimental validity

| Status | Finding |
|---|---|
| **PASS** | B/C share `SYSTEM_PROMPT`, one `USER_PROMPT_TEMPLATE`, one request builder, schema, parser and normalizer. The request has model `openai/gpt-oss-120b`, temperature 0, strict JSON Schema, and no max-token/top-p/seed arguments. The only intentional message-content difference is `context_value` (`NO_CONTEXT` for B, formatted retrieved context for C). See `evaluation/controlled_ablation.py` lines 47–69, 183–230. |
| **PASS** | Both paths parse through `SecurityReview.model_validate_json`; the same Pydantic constraints and consistency validator are therefore applied. Binary prediction is `bool(review.vulnerabilities)` and CWEs come from the same findings (lines 207–230). The shared code checks the imported service model against the pinned model before execution (lines 396–398). |
| **PASS** | Provider retry handling is shared: both modes call the same `make_groq_requester` closure backed by `GroqKeyPool`, configured by default for five retries and 30 RPM (lines 544–558). Invalid JSON/schema output becomes `invalid_response`; request/retrieval exceptions become `failed`, not safe predictions (lines 481–499). |
| **WARNING** | Separate B and C commands run 200 requests in sequence by mode; they do not alternate B/C calls per test ID as the plan recommends to reduce time/model-serving drift. Both modes preserve input order, so this is a temporal/provider drift risk rather than a case-order mismatch. See the commands in `evaluation/CONTROLLED_RAG_ABLATION.md` lines 27–32 and the per-mode loop in `evaluation/controlled_ablation.py` lines 469–529. |

### 2. Dataset integrity

| Status | Finding |
|---|---|
| **PASS** | Default input is fixed to `ROOT / "llm" / "final_200_cases.json"`; no dataset option is exposed by the live CLI (lines 32–36, 596–618). The loader verifies the expected raw-file and canonical hashes, exactly 200 rows, unique IDs, non-empty code, labels, and the 30-per-CWE/50-safe distribution (lines 115–181). The current raw hash rechecked during this audit is `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`; the nine-test suite also revalidated the canonical hash. |
| **PASS** | Both mode runs load the same path and preserve array order; each record stores `case_index`, test ID, and code hash. `compare_modes` rejects changed ID order, labels, or code hashes (lines 469–529, 561–570). The existing 1,200-case CLI is not called; `--limit 200` is explicitly prohibited in the usage doc. |
| **PASS** | Failed and invalid responses store no predicted boolean/CWEs and the existing metric helper includes only completed, valid responses. They cannot be interpreted as safe by the common binary rule. |
| **WARNING** | The runner permits the Python API `execute_mode()` to accept a `dataset_path`, but the file and canonical hashes remain pinned and the actual CLI does not expose it. Thus another dataset cannot pass identity checks accidentally; this is an internal test seam, not a practical 1,200/150-case selection path. |

### 3. RAG integrity

| Status | Finding |
|---|---|
| **PASS** | Effective RAG settings are pinned: 30 semantic candidates, CWE aggregation top K=5, two CWE entries and one chunk per CWE in the prompt, contextual evidence on, shadow ranking off, and no similarity cutoff (lines 71–76, 268–330, 452–460). Aggregated ranking is retained; the prompt formatter receives the first two ranked CWEs and first supporting chunk for each. Contextual matches append after these entries. |
| **PASS** | AST parse failure does not drop the case. It suppresses AST/shadow/contextual-derived material, retains semantic retrieval, records parse diagnostics, formats the available semantic results and proceeds to the same model requester (lines 270–308; test at `evaluation/tests/test_controlled_ablation.py` lines 119–152). |
| **PASS** | Retrieval exceptions are distinguishable from successful empty retrieval: exceptions are recorded as `status=failed` with a `retrieval ...` error; a successful empty result proceeds with the formatter's no-relevant-evidence text and empty candidate metadata (lines 477–495, 516–523). |
| **PASS** | Each case records the exact `context_value` interpolated into the user message, its SHA-256, and the rendered user-prompt SHA-256. RAG metadata records candidate content/scores, aggregated evidence, ordering, AST status and matches (lines 252–338, 502–523). |
| **WARNING** | The actual FAISS index and metadata files are named but not hashed in the config. The recorded source-file hashes also omit retrieval dependencies such as `rag/retrieval/security_profiles.py` and the FAISS store itself. Saved context makes the executed run auditable, but recreating the same retrieval from the recorded revision/config is not guaranteed if the index/metadata or omitted dependency files change. |

### 4. Reproducibility

| Status | Finding |
|---|---|
| **PASS** | Each run config records the canonical/raw dataset hashes, ordered-ID hash, model, temperature, request options, prompt/schema hashes, parser and binary rule, mode, retrieval parameters, source revision, and hashes of selected implementation files (lines 341–359, 416–464). Each case records input code hash, prediction/status, token usage, context and prompt hashes, and retrieval metadata. |
| **WARNING** | Successful calls that required retries lose the attempt count, aliases used, and failed-attempt detail: `make_groq_requester` discards all but the `ModelCall` from `pool.call()` (lines 551–557). `request_settings` records configured retry/RPM limits, but the raw case record does not record actual retries or key alias. This limits token-cost and failure provenance. |
| **WARNING** | `source_revision` is `git rev-parse HEAD`, but there is no dirty-worktree marker. Selected source files are hashed, which helps, but not every file affecting retrieval is included and the FAISS artifacts are not hashed. |

### 5. Safety, output isolation, and restart behavior

| Status | Finding |
|---|---|
| **PASS** | Live execution requires `--live-api`; without it the CLI exits before creating a requester or making a model call (`evaluation/controlled_ablation.py` lines 596–608). Only the new controlled module was added; existing `evaluation.cli`, pipeline, metrics, and historical run trees were not changed. |
| **PASS** | Output uses a new controlled root, rejects destinations under historical LLM/RAG roots, and creates each run directory exclusively. A collision fails rather than overwriting (lines 33–34, 407–415; tests lines 213–233). |
| **WARNING** | Partial runs cannot resume. The runner creates the directory with `exist_ok=False` and opens the JSONL with mode `"x"`; it has no checkpoint reader or resume signature. A process interruption leaves a partial `status=running` directory, and reusing the ID fails. Restarting with a new ID repeats successful calls in that mode. This is safe against mixing/overwriting but does not meet the requested resume behavior and can add substantial API cost. |

### 6. Evaluation and comparison

| Status | Finding |
|---|---|
| **PASS** | Per-mode `metrics.json` and `confusion_matrix.csv` are generated. The underlying metric function contains one-vs-rest per-CWE results and exact-class confusion; `_add_complete_binary_metrics` adds specificity, FPR, FNR, and MCC (controlled runner lines 371–383; `evaluation/metrics.py` lines 25–73, 76–94). |
| **BLOCKER** | The comparator does not require 200 valid paired cases. It calls `compare_modes`, which counts only rows valid in both, but then copies overall metrics calculated separately for each mode's own valid rows. If B and C have different failed/invalid cases, those metric columns use different denominators while the summary is labeled paired. It also does not calculate paired-subset confusion/metrics. Before relying on comparator output, require all 200 valid pairs or compute every displayed metric on the common paired subset. See `evaluation/controlled_ablation.py` lines 561–593 and `evaluation/compare_controlled_ablation.py` lines 35–55. |
| **WARNING** | The comparator JSON includes the overall `mcc`, precision, recall, F1, specificity, FPR and FNR from each run's metrics file, but the Markdown table omits FNR (line 76). It does not include either mode's confusion matrix or per-CWE metrics in the paired report; those remain available in each run's separate metrics/CSV files. |
| **WARNING** | `compare_modes` returns aggregate correct-only/win/tie counts, not a list of test IDs and B/C labels for disagreements, nor an exact CWE disagreement table (lines 561–593). Manual joining of the two `predictions.csv` files would be required for the planned case review. |
| **WARNING** | No McNemar/exact paired test or paired bootstrap interval is calculated, although the plan asks for an exact paired test or bootstrap as descriptive uncertainty. The nine tests exercise `compare_modes` on a full mock pair but do not test `compare_run_directories`, incomplete coverage behavior, or comparator output collision/config validation. |

## Required corrections before an audit-complete result

1. Update the comparator to reject incomplete coverage for headline metrics, or calculate all headline and per-CWE/confusion metrics strictly on common valid pairs. Include failed/unscorable IDs explicitly.
2. Add B/C disagreement rows with test ID, truth, both predictions and exact CWE labels; include paired confusion matrices, per-CWE metrics, and FNR in the Markdown report.
3. Record per-case retry count, alias(es) used, and failed attempt metadata without recording secrets. Include a worktree/source manifest and hashes for the FAISS index, metadata, and retrieval-profile code.
4. Add either safe checkpoint/resume with a strict run signature or explicitly remove resumability as a readiness requirement and document that interrupted runs must restart under a new ID. The current implementation does the latter in practice but the pre-execution checklist asks for the former.
5. Add comparator tests for full coverage, incomplete/mismatched IDs/config, per-pair computation, and output collision. Consider alternating B/C by case to match the approved protocol's temporal-drift control.

## Can it proceed without code changes?

**For B/C call collection:** conditionally yes, after approval, if the operator accepts the no-resume behavior and plans for a clean 200-case completion in each run.

**For an authoritative paired comparison:** not if either run has fewer than 200 valid responses. The comparator currently computes overall metrics on different valid subsets in that condition. If both runs are 200/200 valid, the per-mode confusion/per-CWE metrics can be compared manually, but the case-level disagreement report and statistical comparison still need separate work.

## Recommended commands for a later approved run — not executed

Use new run IDs, and do not issue either live command until the run configuration and API budget are approved:

```powershell
python -m evaluation.controlled_ablation --mode B --run-id controlled-b-v1 --live-api
python -m evaluation.controlled_ablation --mode C --run-id controlled-c-v1 --live-api
python -m evaluation.compare_controlled_ablation --b-run-id controlled-b-v1 --c-run-id controlled-c-v1
```

The first two commands are model evaluations and require approval. The final command is offline; it should be used only after verifying both runs are complete and have 200/200 valid paired cases, or after the comparator has been corrected to handle incomplete pairs correctly.
