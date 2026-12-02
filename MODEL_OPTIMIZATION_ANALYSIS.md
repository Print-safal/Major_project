# Model Optimization Analysis

**Scope:** the completed `llm-200` and `rag-200` runs only. No 1,200-case results or data are used in this analysis. No model calls or evaluations were run for this report.

## 1. Executive Summary

The saved 200-case runs contain 200 valid predictions apiece, with the same dataset SHA-256 (`7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210`), the same input file hash (`b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`), and no failed or invalid responses. I independently recomputed binary outcomes from the prediction records. The saved metrics match those counts and formulas.

LLM-only has 150 TP, 3 FP, 0 FN, and 47 TN. RAG+LLM has 148 TP, 2 FP, 2 FN, and 48 TN. RAG reduces false positives by one net and improves specificity by two percentage points, but loses two positive cases and is lower on accuracy (98.0% vs 98.5%), F1 (98.67% vs 99.01%), and MCC (0.9467 vs 0.9600). This small fixed benchmark supports no claim of general superiority; it points to a specific regression to investigate: RAG misses `TC79_11` and `TC79_25`.

**Dataset recovery update (2026-12-01):** After the initial analysis, `llm/final_200_cases.json` was recovered from Git commit `dd53591`. Its CRLF bytes match the run-config input hash (`b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`), and the evaluator's canonical dataset hash matches `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210`. The case snippets for the errors below are therefore available. This update supersedes the original source-availability caveat; the saved prediction artifacts still do not preserve the exact formatted RAG prompt for every request.

## 2. Existing Architecture

| Component | Verified implementation/configuration |
|---|---|
| Provider/model | Groq API; `openai/gpt-oss-120b`; temperature 0 in both recorded runs. |
| LLM-only prompt | Frozen V3 security reviewer prompt in `llm/run_llm_evaluation_v3_150.py`. It restricts review to CWE-22/78/79/89/798, asks for source-to-sink reasoning, says not to assume absent context, and treats parameterized SQL, `shell=False` argument lists, escaped output, path containment, and environment-based secrets as safe patterns. |
| RAG prompt | `rag_int/llm_service.py::SYSTEM_PROMPT` has substantially the same detection criteria. RAG user prompt explicitly says retrieved knowledge is supporting context, not proof. |
| Output contract | Strict JSON Schema through Groq `response_format`; LLM-facing fields are `vulnerable` and `vulnerabilities[]` with CWE, name, location, explanation, remediation. Pydantic requires the boolean and finding-list to agree. No explicit model-facing uncertainty/abstention field and no max output token limit is recorded/configured. |
| RAG embeddings/store | `all-MiniLM-L6-v2`, normalized sentence-transformer embeddings, FAISS inner-product search (cosine-equivalent for normalized vectors). The active integration loads `rag/vector_store/dynamic_index.faiss` and `dynamic_metadata.json`; static search code also exists for `security_knowledge.index` and `metadata.npy`, so the active path is the integration in `rag_int/rag_llm_integration.py`. |
| Chunking / KB | `rag/ingestion/chunker.py` uses 500-word chunks with 100-word overlap. Knowledge base contains the five target CWEs. |
| Retrieval | Run config records candidate K=30, aggregate top K=5, and shadow ranking off. Integration searches 30 semantic candidates, aggregates to 5 CWE results, then passes only the first two CWE entries and at most one supporting chunk per CWE to the model. Aggregation mixes semantic score and handcrafted CWE/security signals; it suppresses a CWE only when its secure signal reaches 1.0. No separate minimum similarity cutoff is visible in this path. |
| AST/context | AST extraction and contextual evidence are implemented. Run config says contextual evidence enabled, but per-case metadata is mixed: e.g. both CWE-79 false negatives record it disabled, while some other cases record it enabled. Treat the top-level value as intended/configured, not proof it was active for every request. |
| Saved run parameters | Both runs report complete, 200/200, temperature 0. LLM-only uses the frozen V3 prompt; RAG uses the `rag_int.llm_service.SYSTEM_PROMPT`. The runs have different prompt hashes and response schemas, so this is a comparison of two pipeline configurations, not a retrieval-only ablation with all other request details held identical. |

The 200-case run artifacts are under `evaluation/results/llm_only/llm-200/` and `evaluation/results/rag_llm/rag-200/`. `evaluation/metrics.py` defines binary vulnerability metrics using any finding as positive; its `ground_truth_cwe is not None` test treats null labels as safe. It computes per-CWE one-vs-rest metrics and exact-label multiclass metrics separately.

## 3. Verified 200-Case Evaluation Results

| Metric | LLM-only | RAG+LLM |
|---|---:|---:|
| Cases / valid coverage | 200 / 200 (100%) | 200 / 200 (100%) |
| TP | 150 | 148 |
| TN | 47 | 48 |
| FP | 3 | 2 |
| FN | 0 | 2 |
| Accuracy | 98.50% | 98.00% |
| Precision | 98.04% | 98.67% |
| Recall / sensitivity | 100.00% | 98.67% |
| F1 | 99.01% | 98.67% |
| Specificity | 94.00% | 96.00% |
| False positive rate | 6.00% | 4.00% |
| False negative rate | 0.00% | 1.33%* |
| MCC | 0.9600 | 0.9467 |

*The RAG false-negative rate is FN/(FN+TP) = 2/150 = 1.33%.* The binary confusion matrices in each saved `metrics.json` agree with independent counts from `predictions.json` and with the saved confusion matrix CSV. The saved per-CWE counts also agree with an independent recount.

The benchmark has 30 vulnerable examples for each of five CWEs plus 50 safe examples. With only 30 positives per CWE and 50 safe cases, one case moves a category rate by 3.33 and 2 percentage points respectively. Differences here should be treated as case-level signals, not stable population estimates.

## 4. CWE-wise Performance Analysis

The table is one-vs-rest for the indicated CWE; a safe example flagged with multiple CWEs contributes a false positive to each predicted CWE.

| CWE | LLM-only TP/FP/FN/TN | LLM-only recall / precision | RAG+LLM TP/FP/FN/TN | RAG recall / precision |
|---|---:|---:|---:|---:|
| CWE-22 | 30/2/0/168 | 100% / 93.75% | 30/1/0/169 | 100% / 96.77% |
| CWE-78 | 30/0/0/170 | 100% / 100% | 30/0/0/170 | 100% / 100% |
| CWE-79 | 30/2/0/168 | 100% / 93.75% | 28/0/2/170 | 93.33% / 100% |
| CWE-89 | 30/0/0/170 | 100% / 100% | 30/1/0/169 | 100% / 96.77% |
| CWE-798 | 30/0/0/170 | 100% / 100% | 30/0/0/170 | 100% / 100% |

LLM-only's observed weakest point is safe-code specificity, with three safe cases flagged; CWE-22 and CWE-79 each account for two one-vs-rest FPs because one false positive includes both labels. RAG's weakest recall is CWE-79, with two missed cases. Its observed best categories are CWE-78 and CWE-798 (no errors in either run), but perfect results on 30 examples are not evidence of universal detection.

Exact multiclass errors are: LLM-only has one `MULTIPLE` prediction on a safe case and two single-CWE safe false alarms; RAG has two CWE-79 positives classified as `SAFE-PYTHON` and two safe false alarms assigned one CWE each. No positive case was assigned the wrong single CWE in either saved run; the observed category issue is detection versus abstention, plus unsupported findings on safe samples.

## 5. False Positive Analysis

The exact 200-case input is now recovered and its hash matches the run configs. The snippets below are from that file. “No expected CWE (safe)” reflects the benchmark's null ground-truth label; it does not by itself prove the label is correct.

| Case | Truth | LLM-only prediction | RAG prediction | Retrieved context / code evidence | Likely explanation and action |
|---|---|---|---|---|---|
| `GOLD-DEV-CWE22-001` | Safe | CWE-22 + CWE-79 | CWE-22 | The code takes `request.match_info["filename"]`, resolves it under `self._directory`, and checks `relative_to(self._directory)` only when `not self._follow_symlinks`. RAG legacy candidates led CWE-79/CWE-78 while shadow order put CWE-22 first; preserved evidence includes vulnerable and secure path examples. | The safe label is questionable: when `_follow_symlinks` is true, the containment check is skipped, and a request path containing parent traversal appears able to resolve outside the directory. CWE-22 may be a real issue if that mode is reachable. The XSS label from LLM-only is unsupported by this snippet. Adjudicate the benchmark's safe label and configuration assumptions before counting this as an FP. |
| `TC_SAFE_OWASP_019` | Safe | CWE-22 | Safe | The request parameter is first stored under `map40535['keyB-40535']` and assigned to `bar`, but `bar` is then overwritten with `map40535['keyA-40535']`, the constant `'a-Value'`, before `open()`. The file path therefore uses a constant suffix. RAG metadata records three contextual matches. | LLM-only likely followed taint from the earlier assignment and missed the overwrite. RAG's safe decision aligns with the shown final value. This is a useful regression case for overwrite/reassignment-aware path analysis. |
| `HV-SAFE-01` | Safe | CWE-79 | Safe | Untrusted `username` is passed as the `username` variable in a `render_template_string` template using `{{ username }}`. RAG retrieves CWE-79 first and includes both secure and vulnerable template examples; metadata records three contextual matches. | LLM-only likely treats any user-controlled value in an inline HTML template as unsafe. Whether the safe label is valid depends on the Jinja/Flask autoescape configuration, which is not explicitly shown; confirm defaults/configuration. Add a clear autoescaped-template contrast case. |
| `TC79_EXT_0058` | Safe | Safe | CWE-89 | `request.values.get('pagename')` is formatted into a string passed to `search.searchPages`; the snippet shows no SQL execution sink or implementation of that callee. Values rendered into `<option>` markup are passed through `wikiutil.escape`. RAG legacy candidates selected CWE-89 among four; its CWE-89 evidence was weak keyword/pattern material and its explanation says the callee “likely” builds SQL. The dataset's `vulnerability_name` says XSS although the ground-truth label is null. | RAG makes an unsupported downstream SQL assumption. The case also has a label/metadata inconsistency and is compressed into a single source line, so it needs provenance/adjudication. Keep the finding unsupported based on the submitted snippet unless callee evidence is supplied. |

Per-pipeline errors: LLM-only FPs are `GOLD-DEV-CWE22-001`, `TC_SAFE_OWASP_019`, `HV-SAFE-01`. RAG FPs are `GOLD-DEV-CWE22-001`, `TC79_EXT_0058`. The shared case is the strongest priority for joint review; it is also the one where code absence prevents judging whether the safe label or predictions are defensible.

## 6. False Negative Analysis

There are no LLM-only false negatives. RAG misses two CWE-79 cases, both of which LLM-only detects. Their code is available in the existing `llm/final_150_cases.json` input artifact (used here only to inspect these overlapping case snippets, not its evaluation scores):

| Case | Truth | LLM-only | RAG+LLM | Code / retrieved context | Likely explanation and action |
|---|---|---|---|---|---|
| `TC79_11` | CWE-79 | CWE-79 | Safe | `return "<a href=\"" + url + "\">" + label + "</a>"`. Direct HTML construction puts both `url` and `label` into browser-interpreted output; no escaping/sanitization is shown. RAG retrieved CWE-79 first, but its supporting examples included both vulnerable and secure patterns. Contextual evidence is recorded off for this request. | The prompt's source-to-sink test is met, but a generic conflicting example may have distracted the model or its decision threshold. Add an exact URL-attribute plus HTML text interpolation contrastive example and require context not to override visible unsafe construction. |
| `TC79_25` | CWE-79 in benchmark label | CWE-79 | Safe | `def raw_html(content): return content`. RAG retrieved directly relevant CWE-79 causes/indicators and secure examples; contextual evidence off. A separate existing case review notes that the snippet does not show untrusted origin or an HTML/browser sink, so this benchmark label is not established from the supplied code alone. | This is likely a benchmark ambiguity rather than an unambiguous model miss: the LLM-only answer assumes a caller-side HTML sink. Adjudicate the label with full data-flow context or mark it unscorable; do not train the model to assert vulnerability from an identity helper alone. |

The RAG raw records for both cases report the relevant CWE first in the legacy candidate order and select no contextual evidence. `TC79_25` has high-similarity CWE-79 evidence, including a relevant cause, yet was marked safe. That indicates retrieval relevance alone is insufficient and likely highlights the need to present/weight only concise, directly comparable evidence and test prompt interactions. It does not prove RAG caused the miss: the two pipelines use different prompt hashes and response schemas in addition to retrieval.

### Requested spot checks

`TC79_25` exists and is a RAG false negative under the stored benchmark label, though its label is ambiguous for the isolated snippet as described above. `SAFE_22` exists and both systems predict safe, so it is not an error or disagreement. Its code is `subprocess.run(["convert", filename, "out.png"], shell=False)`, a list-form process invocation with shell parsing disabled; the prompt explicitly identifies that as normally safe for CWE-78. This is a useful safe-control case.

## 7. LLM-only vs RAG+LLM Comparison

The six case-level disagreements are:

| Case | Truth | LLM-only | RAG+LLM | Outcome |
|---|---|---|---|---|
| `TC79_11` | CWE-79 | CWE-79 | Safe | RAG introduces FN |
| `TC79_25` | CWE-79* | CWE-79 | Safe | RAG introduces FN; label may be ambiguous |
| `GOLD-DEV-CWE22-001` | Safe | CWE-22 + CWE-79 | CWE-22 | Both remain FP; RAG removes extra CWE-79 label |
| `TC79_EXT_0058` | Safe | Safe | CWE-89 | RAG introduces FP |
| `TC_SAFE_OWASP_019` | Safe | CWE-22 | Safe | RAG corrects FP |
| `HV-SAFE-01` | Safe | CWE-79 | Safe | RAG corrects FP |

RAG removes two LLM-only false alarms but creates one new false alarm and two misses. Net: one fewer FP, two more FN. The binary error count rises from 3 to 4. No case demonstrates improved detection of a labeled vulnerable sample. The disagreement table also shows why a single aggregate score cannot establish that retrieval helps: benefits and regressions occur on different cases.

The experiment is not a fully controlled RAG ablation. The run metadata has distinct prompt hashes and response schema hashes, and its RAG execution has additional context and enriched response fields. A clean causal test should reuse the exact same dataset snapshot, model, system prompt, output schema, generation settings, and parsed binary decision, changing only whether retrieval context is included.

## 8. Root Cause Analysis

### Verified observations

1. **RAG's main label-level regression is CWE-79 recall.** It converts `TC79_11` and `TC79_25` from positive to safe.
2. **RAG retrieval is not simply “more relevant context.”** Preserved evidence contains secure and vulnerable examples together. One safe false alarm (`TC79_EXT_0058`) has weak CWE-89 keyword/pattern support and an explanation that relies on what a downstream function “likely” does.
3. **Configured and per-case context flags are inconsistent.** The run config says contextual evidence enabled, yet the two CWE-79 misses have per-case `contextual_evidence_enabled=false`, `contextual_match_count=0`, and `syntax_valid=false`. This deserves a configuration/provenance audit before concluding contextual retrieval was tested consistently.
4. **Some benchmark labels may exceed or conflict with evidence in the supplied snippet.** `TC79_25` is labeled XSS while its standalone function shows neither input source nor HTML output sink. The safe label for `GOLD-DEV-CWE22-001` also appears questionable when `_follow_symlinks` is true; `TC79_EXT_0058` has a null label but an XSS vulnerability name. Adjudicate these before treating model outcomes as unambiguous errors.
5. **RAG prompt replay remains incomplete.** The recovered dataset restores code-level review, but the saved records do not preserve every final serialized RAG context exactly as sent to Groq. Retrieval evidence in assessment objects and ordering metadata help, but do not fully reproduce the prompt.

### Hypotheses to test

- Contradictory retrieved vulnerable and secure examples dilute the salient data-flow decision, particularly when the actual code is short or context-dependent.
- Similarity and pattern scores can place a plausible CWE first even when the decisive sink is absent; there is no visible hard minimum similarity threshold in the active integration.
- The aggregator considers five CWE candidates, but the prompt receives only the first two and one chunk each. A relevant safe example or disconfirming detail may be omitted by ordering/truncation.
- The `syntax_valid=false` and context-flag records may reflect a metadata/state handling defect, a divergence between AST parsing and Python acceptance, or a different per-request configuration. Raw run evidence is insufficient to distinguish these possibilities.
- Different prompt/schema hashes are confounders in the current LLM-only vs RAG comparison.

## 9. Recommended Optimization Strategies

### A. Prompt engineering

- Keep an explicit source → transformation → sink explanation requirement for every finding. Reject findings whose explanation depends on unseen callers, hypothetical data sources, or what a helper “likely” does.
- Add short, contrastive examples for the current error patterns: dynamic HTML in text and URL attributes versus escaping; identity helpers without a sink; shell-safe list-form `subprocess.run`; path joins with and without canonical containment; values interpolated into a query versus safe parameterization.
- Ask for one finding per independent issue, exact CWE selection, and a short “evidence in submitted code” field. Add a controlled `insufficient_context`/abstain outcome only after a separate evaluation contract is defined; current binary metrics do not score uncertainty.
- Avoid reducing false negatives by weakening the proof threshold globally. Separate “confirmed in submitted code” from “potential if caller/source/sink assumptions hold.”
- Preserve strict schema/validation, but validate CWE membership, code-grounded location, and vulnerable/list consistency before accepting output.

### B. RAG optimization

- First repair reproducibility: save the exact retrieved chunk IDs/text/scores and per-case feature flags, and resolve the recorded contextual-evidence mismatch. Without these, retrieval failure analysis cannot be reproduced.
- Benchmark small one-variable sweeps: candidate K 10/20/30; final CWE K 1/2/3; one versus two evidence chunks; and a calibrated minimum similarity floor. Do not infer a good threshold from this same benchmark without a held-out set.
- Use metadata filters to prefer the applicable CWE and distinguish `vulnerable_patterns/examples`, `secure_patterns/examples`, and general description/remediation. Always preserve counterevidence; label it clearly rather than mixing it as interchangeable support.
- Compare dense-only with hybrid retrieval. Current hybrid signals use hand-built patterns and weighted semantic scores; audit false matches such as CWE-89 terms without an SQL sink. Consider BM25/keyword retrieval as an additional candidate source, then rerank a small candidate set using code-to-evidence relevance.
- Rerank on data-flow match (source, sink, sanitizer, control) and CWE-specific semantics rather than lexical similarity alone. Use a cross-encoder only if measured gains justify added latency/dependency.
- RAG should be judged on incremental case-level benefit against a prompt/schema-matched LLM-only control. Current evidence does not justify more context or a larger top K by default.

### C. Model configuration

- Keep temperature at 0 as a reproducible baseline. If supported by Groq/model, test JSON-schema constrained output (already used) and a modest max completion token cap only to control cost/verbosity; do not expect token limits to fix label decisions.
- No explicit max output tokens or confidence threshold appears in the recorded request configuration. Record all effective API parameters, provider model revision if available, and schema/prompt hashes per run.
- Do not tune temperature or other generation settings before prompt/retrieval ablations; each is another source of variance.

### D. Code preprocessing

- Use AST findings as evidence extraction, not a vulnerability verdict. Extract candidate sources, sinks, sanitizers, call arguments, and constant/dynamic construction around relevant functions.
- For Python parsing failures or incomplete snippets, fall back explicitly to text review and mark coverage as partial instead of recording syntax invalidity while still treating the case as a normal result.
- Add bounded function-level context: enclosing function, relevant callers/callees when available, imports, and adjacent validation/escaping code. Avoid whole-file prompt flooding.
- For path and XSS findings especially, preserve source-to-sink relationships across functions and distinguish absent context from evidence of safety.

### E. Evaluation and benchmark quality

- Restore/archive the exact 200-case input alongside runs and compare its hash with each run before analysis. This is necessary for independent code review and reproducibility.
- Adjudicate ambiguous labels such as `TC79_25`; retain provenance, expected sink/source, and whether the snippet is intentionally isolated.
- Report binary vulnerability detection and exact CWE classification separately, per-class support, coverage, and case-level deltas. Add confidence intervals or bootstrap intervals for future larger, frozen benchmark comparisons.

## 10. Fine-tuning Feasibility

Fine-tuning is not justified by the evidence currently available. The evaluation benchmark has 150 vulnerable and 50 safe cases, and is for evaluation, not training. The repository artifacts inspected here do not establish a clean, sufficiently large, deduplicated, provenance-tracked training corpus suitable for supervised tuning. A small set of 200 examples would be prone to memorization and overfitting, especially across only five CWE labels, and may not solve the current core issue: missing source/sink evidence and noisy/contradictory retrieval.

First improve prompt quality, retrieval evidence selection, dataset adjudication, and code context. If tuning later becomes worthwhile, prepare a separate training corpus with many independently sourced examples per CWE and safe controls, code-level labels, source/sink annotations, remediation quality checks, project/repository-level deduplication, train/validation/test separation by project and time, and a frozen untouched evaluation benchmark. Compare supervised fine-tuning against prompt-only and RAG baselines on detection, per-CWE precision/recall, safe false-positive rate, exact-CWE accuracy, calibration/abstention, and cost. Do not train on these 200 evaluation cases.

## 11. Prioritized Experimental Roadmap

Run each experiment on the same frozen, hash-verified 200-case snapshot, save to a new output path, and change one variable at a time. The input has now been restored; adjudicate ambiguous labels such as `TC79_25`, `GOLD-DEV-CWE22-001`, and `TC79_EXT_0058` before using small score deltas as a release decision. A diagnostic subset can speed iteration, but final comparisons must cover the same full 200 cases and include all case-level errors. Do not reuse the benchmark for iterative prompt tuning and then present it as an unbiased final estimate.

| Priority / effort | Hypothesis | Component and single change | Expected benefit | Potential downside | Metrics / success criterion |
|---|---|---|---|---|---|
| 1 / Low | Reproducible evidence reveals why RAG regresses and prevents config drift. | Instrumentation only: persist exact input hash, effective flags, top candidates, selected chunks, scores, and truncation decisions per case. | Makes later findings actionable; no detection gain claimed. | Larger artifacts and possible logging overhead. | Exact reproducibility of retrieval/context for every case; all case metadata agrees with the run config. |
| 2 / Low | Requiring code-visible source-to-sink evidence reduces unsupported safe-code findings without harming clear positives. | Prompt only: add a required concise source/sink/sanitizer evidence statement and rule out downstream assumptions. | Fewer FPs like current speculative CWE-89 output. | May increase FNs on incomplete but valid fragments. | Binary FP/FN, safe FPR, per-CWE recall, evidence audit; succeeds if FP count falls without unresolved positive recall regression. |
| 3 / Low | The observed benefit/regression is partly prompt confounding rather than retrieval. | Controlled ablation: same prompt/schema/API/output parser; toggle retrieval context only. | Isolates causal RAG contribution. | Extra run/API cost; one benchmark can still be noisy. | Paired per-case wins/losses, accuracy, F1, MCC, per-CWE recall, safe FPR; succeed only with net gains and no material CWE-79 regression. |
| 4 / Medium | Shorter, less contradictory context improves decisions. | Retrieval formatting only: one best vulnerable example plus one explicitly labeled secure counterexample per selected CWE, with existing ordering and K fixed. | Better focus, lower token use, fewer analogy-driven FPs/FNs. | May omit useful context for nuanced cases. | Same paired metrics plus prompt-token/latency; success means improved errors on reviewed cases without aggregate harm. |
| 5 / Medium | Candidate order/threshold is causing wrong-CWE or noisy context. | Sweep final top K (1, 2, 3) while keeping candidate K=30, scoring, prompt, and chunk formatting fixed; separate runs for each K. | Better precision-context tradeoff. | Recall may fall if useful CWE is truncated. | CWE-wise metrics, context relevance adjudication, paired changes; choose only a setting that improves held-out cases. |
| 6 / Medium | Dense semantic similarity misses lexical security cues or overweights broad terms. | Compare dense-only versus current hybrid score, holding corpus, K, prompt fixed. | Better candidate recall/relevance. | Hand rules may overfit; keyword retrieval can add noise. | Recall@K on manually labeled retrieval cases plus downstream detection metrics and retrieval latency. |
| 7 / Medium | AST context recovers security flows and safely handles fragments. | Add bounded enclosing-function/source-sink AST summaries; do not change model prompt otherwise. | Better flow reasoning on partial snippets and XSS/path cases. | Parse failures, extra tokens, misleading static approximations. | CWE-79/22 recall and safe FP rate, parse coverage, token cost; audit all changes on paired cases. |
| 8 / High | A reranker can select directly applicable evidence better than heuristic ordering. | Add a reranker after dense candidate generation; freeze all other retrieval parameters. | Better evidence relevance. | Latency, dependencies, and possible ranking overfit. | Human relevance labels on a separate retrieval set, nDCG/recall@K, then paired downstream metrics. |
| 9 / High / deferred | Fine-tuning can improve decisions beyond retrieval/prompt changes. | Only after curating a separate corpus and project-separated splits; tune a supported model/adapter. | Potentially more consistent CWE distinctions. | Cost, overfit, data licensing/provenance, model-specific deployment constraints. | External held-out detection/CWE metrics, calibration, and cost versus frozen baseline. |

## 12. Expected Outcomes and Limitations

The first experiments should establish causal attribution and improve evidence discipline; no numeric improvement is promised. RAG has mixed case-level effects on this benchmark and currently lowers several aggregate metrics compared with LLM-only. Retrieval optimization should be continued only if paired, controlled runs show repeatable gains, particularly on safe-code specificity without loss of CWE-79 recall.

Limitations: the exact input has been recovered and hash-verified, but the existing report's FP analysis predates that recovery and the historical RAG artifacts do not retain every final prompt/context string. The two pipelines differ in prompt/schema hashes and not only retrieval. The benchmark is small, balanced by target CWE but only 50 safe cases, and multiple case labels or metadata fields warrant adjudication. The saved metric values are verified for this snapshot; generalization, statistical significance, and any future optimization effect remain unmeasured.

### Five highest-priority improvements

1. Restore and archive the exact 200-case input; adjudicate ambiguous labels, especially `TC79_25`.
2. Make per-case retrieval configuration and exact retrieved evidence reproducible; resolve the contextual-evidence flag mismatch.
3. Run a prompt/schema-matched LLM-only versus RAG ablation with retrieval as the only changed variable.
4. Require every finding to cite code-visible source, sink, and sanitizer/validation evidence; reject speculative downstream assumptions.
5. Test concise contrastive RAG evidence and small top-K variants, focusing on CWE-79 recall and safe-code false positives.
