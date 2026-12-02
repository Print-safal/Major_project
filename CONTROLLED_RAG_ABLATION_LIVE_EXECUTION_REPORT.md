# Controlled RAG Ablation — Live Execution Report

**Updated:** 2026-12-01 13:07 UTC  
**Outcome:** B completed successfully. C was stopped after account-wide quota errors and is partial. No paired comparison was run.

## Pre-execution checks

- Working directory: `C:\Users\safal\major_project`.
- The documented CLI and arguments were verified in `evaluation/CONTROLLED_RAG_ABLATION.md` and `evaluation/controlled_ablation.py`.
- Root `.env` was loaded using the project's existing `python-dotenv` mechanism. The loader detected exactly the enabled aliases `KEY_1` through `KEY_4`. Credential values were not printed or recorded.
- Dataset: `llm/final_200_cases.json`
  - Raw SHA-256: `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`
  - Canonical SHA-256: `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210`
  - 200 unique cases: 30 per target CWE and 50 safe cases.
- Both approved run paths were absent before their respective runs.

## B — completed

**Start:** 2026-12-01 12:39:17.937 UTC  
**End:** 2026-12-01 12:59:12.617 UTC  
**Command:**

```powershell
.\venv\Scripts\python.exe -m evaluation.controlled_ablation --mode B --run-id controlled-b-v1 --live-api
```

The documented command using system `python` was attempted first, but that interpreter failed before runner setup because it lacked `python-dotenv`. No request or run directory was created by that attempt. The command above, with the repository virtual environment and the same documented arguments, completed B.

| Measure | B result |
|---|---:|
| Status | `complete` |
| Successful requests | 200 |
| Valid predictions | 200 / 200 |
| Failed cases | 0 |
| Invalid responses | 0 |
| Retries / failed attempts | 0 / 0 |
| Prompt tokens | 208,922 |
| Completion tokens | 79,994 |
| Total tokens | 288,916 |

Available B headline metrics: TP 148, FP 2, FN 2, TN 48; accuracy 0.9800; precision 0.9867; recall 0.9867; F1 0.9867; specificity 0.9600; FPR 0.0400; FNR 0.0133; MCC 0.9467.

Output: `evaluation/results/controlled_rag_ablation/B-controlled-llm-only/controlled-b-v1/`.

## C — interrupted on quota error

**Start:** 2026-12-01 13:00:13.560 UTC  
**Interruption:** approximately 2026-12-01 13:06 UTC, immediately after account-wide quota failures were identified. The last case record was written at 13:06:16.195 UTC. The process was interrupted; it exited nonzero and was not resumed.

**Command:**

```powershell
.\venv\Scripts\python.exe -m evaluation.controlled_ablation --mode C --run-id controlled-c-v1 --live-api
```

Immediately before C, `controlled-c-v1` was absent, all four safe key aliases were detected, and the artifact hashes matched the expected values. The C run config recorded those same hashes:

| Artifact | SHA-256 before C and in run config | SHA-256 after stopping |
|---|---|---|
| `rag/vector_store/dynamic_index.faiss` | `4f8dd484997d8c29b529ab50238ed2279cb82ab5048f02a834242472d1bd85e8` | Same |
| `rag/vector_store/dynamic_metadata.json` | `8f8d90a05f7ca0337326aa0f8760d2256b2723af472fab6f778ea5121a09883f` | Same |

The runner loaded the retrieval model and emitted a Hugging Face Hub unauthenticated-rate-limit warning; the weights loaded successfully. This was not the stop condition. The stop condition was repeated Groq HTTP 429 account-wide token-per-day quota/billing errors. No credentials, organization identifiers, or full error payloads are included here. Retry count remained zero because these were account-wide quota failures; the runner did not retry them.

| Measure | C partial result |
|---|---:|
| Run-config status | `running` (interrupted; not complete) |
| Case records written | 57 / 200 |
| Successful requests / valid predictions | 27 / 27 |
| Failed requests (quota errors) | 30 |
| Invalid responses | 0 |
| Retries / failed-attempt records | 0 / 30 |
| Prompt tokens from successful responses | 40,118 |
| Completion tokens from successful responses | 14,851 |
| Total tokens from successful responses | 54,969 |

The token totals above cover successful responses only; token usage for rejected quota requests was unavailable and is not counted as actual usage.

Partial output: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v1/`. Per the no-resume rule, this run ID must not be reused. The partial results are not a valid 200-case C result.

## Comparator and paired result

The comparator was **not run** because C did not complete with 200/200 valid predictions. No paired comparison files or authoritative paired metrics were produced. B's metrics above are a standalone completed-run summary only.

## Historical outputs and safety

- Historical `evaluation/results/llm_only/llm-200/` and `evaluation/results/rag_llm/rag-200/` raw outputs remained present with the same observed sizes and timestamps as before execution. They were not modified.
- The dataset, prompts, schema, model/retrieval settings, and source files were not modified for this execution.
- C's two RAG artifacts had the expected hashes before and after the partial run; neither was rebuilt or changed by this work.
- No run was resumed, and the comparator was not run on incomplete data.

## Credential security note

Credential values were not repeated in this report. Groq key values appeared in plaintext in the conversation's IDE context. Treat those credentials as exposed: revoke/rotate the four keys in Groq's key management interface, then update the ignored local `.env` securely. Do not include the replacement values in chat, reports, source control, or command history.

## Final status

B is complete at 200/200 valid predictions. C is interrupted at 27 valid predictions because the provider reported account-wide token-per-day quota exhaustion. **The controlled B/C experiment is incomplete; do not interpret this as a paired result.** Before a new C attempt, wait for or arrange adequate provider quota, rotate the exposed keys, reverify all preconditions, and use a fresh run ID. No further API calls were made after the quota condition was detected.

## Fresh C run preflight — blocked

**Check time:** 2026-12-01 13:17 UTC. No C-v2 command or API request was made.

- Root `.env` was loaded using the project dotenv mechanism. The key manager detected three enabled, non-empty aliases: `KEY_1`, `KEY_2`, and `KEY_3`. `GROQ_EVAL_KEY_COUNT` is present but the key manager does not use that setting. No key values were printed or recorded.
- Dataset raw/canonical hashes still match the expected values above; B remains `complete` with 200 valid predictions.
- Proposed C path `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v2/` is absent.
- The fail-closed C artifact guard remains active. FAISS and metadata hashes currently match the expected values recorded above.
- **Blocked precondition:** local variable names and the key manager expose aliases only; they contain no safe account identity metadata. I cannot confirm from the inspected local metadata that the three credentials belong to three separate Groq accounts without making an external account/API check. Therefore the requested separate-account condition is unverified, and C was not started.
- **Rotation limitation:** `GroqKeyPool` rotates on key-specific rate limits and disables rejected individual keys. It raises immediately for errors classified as account-wide quota/billing restrictions; the previous C run was stopped on exactly that category. Therefore the requested behavior of rotating to another alias after an account-wide token quota is not supported by the current key manager. No source change or workaround was made.

The `controlled-c-v2` run ID remains unused. Before execution, confirm account separation through safe account metadata available to the account owner and resolve the account-wide quota handling expectation without bypassing the key manager's current safety behavior. No `.env`, source, dataset, run output, or historical result was modified during this preflight.
