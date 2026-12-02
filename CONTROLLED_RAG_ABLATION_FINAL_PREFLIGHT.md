# Controlled RAG Ablation — Final Preflight

**Preflight timestamp:** 2026-12-01 12:05 UTC  
**Scope:** Read-only review. No runner/evaluation was executed, no Groq calls were made, and no dataset or historical output was modified.

## Verdict: BLOCKER

Dataset identity, effective settings, output paths, and current RAG artifact hashes pass. **Do not begin live B/C execution yet:** the runner does not fail closed if the FAISS index or metadata hash is missing/unreadable. `_artifact_hash()` returns `None` and the value is written to C's config without stopping execution. This required safety guard is absent. No source change was made; add and review that guard, run offline tests, then repeat this preflight.

## 1. Dataset verification — PASS

The CLI is fixed to `llm/final_200_cases.json`; no other dataset was selected. Local `load_controlled_dataset()` validation returned:

| Property | Value |
|---|---|
| Path | `llm/final_200_cases.json` |
| Raw SHA-256 | `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3` |
| Canonical SHA-256 | `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210` |
| Case count / unique IDs | 200 / 200 |
| Ordered case IDs SHA-256 | `2426fff399f7b2d692e797fc9bd0008756428c83caba99d522b6e0759626cba1` |
| CWE-22, CWE-78, CWE-79, CWE-89, CWE-798 | 30 each |
| Safe cases | 50 |

## 2. Complete effective B/C configuration

| Setting | B | C |
|---|---|---|
| Model | `openai/gpt-oss-120b` | `openai/gpt-oss-120b` |
| Temperature | 0 | 0 |
| System prompt | `rag_int.llm_service.SYSTEM_PROMPT`; SHA-256 `84e65a54250cea61ca9524af2acf718ab49326fce77c7700ba9f673d0bf3195a` | Identical |
| User template | `USER_PROMPT_TEMPLATE`; SHA-256 `9f56d9c6c566e6a6c3bad5c3eb7fb67e8a3f503870e4c6fc9c04083655be5f11` | Identical |
| Response schema | `SecurityReview.model_json_schema()`, strict JSON Schema, name `security_review`; SHA-256 `164b5c5fa39001dfdb0a70d35cc40148a0874245c5daca0b81da8ffc6851b05f` | Identical |
| Parser/validation | `SecurityReview.model_validate_json`; shared consistency validator | Identical |
| Binary decision | `bool(parsed_review.vulnerabilities)` | Identical |
| Request options | `max_tokens=None`, `top_p=None`, `seed=None` | Identical |
| Retry / rate / concurrency | max 5 retries, 30 RPM, concurrency 1 | Identical |
| Dataset/order | Above pinned 200 cases; same order hash | Identical |
| Context | `No retrieved references were supplied.` | Formatted retrieved security references |

Only the context value in the shared user template intentionally changes. The case code is supplied in the same location in both requests. Provider key alias identifiers come from the local environment at run time; credentials are not stored. The aliases cannot be verified without loading local credentials. If alias configuration differs between runs, the comparator rejects the request-settings mismatch.

**Exact user prompt template:**

````text
Analyze the following Python code for security vulnerabilities.

Use the retrieved security references, if any, as supporting information only; they do not prove that the submitted code is vulnerable. Base every finding on the code shown below. Do not assume an unseen caller, input source, downstream sink, or behavior. If no supported vulnerability is visible, return vulnerable=false and an empty vulnerabilities list.

Retrieved security references:
{context_value}

Python code:

```python
{code}
```

Determine whether the submitted code contains any of the five target CWE vulnerabilities defined in the system instructions. Return only the requested structured output.
````

The complete system prompt is the literal `SYSTEM_PROMPT` imported from `rag_int.llm_service`; its full byte identity is pinned by the hash above. It instructs analysis of the five target CWEs (89, 78, 79, 22, 798), code-supported data-flow reasoning, false for no supported finding, and exact CWE output. The schema requires `vulnerable` boolean plus a `vulnerabilities` array. Each finding requires `cwe`, `vulnerability_name`, `location`, `explanation`, and `remediation`; only the five target CWE values are accepted, extra fields are forbidden, and the validator requires the boolean to agree with whether the list is empty.

Full effective system prompt wording: review Python for real vulnerabilities; evaluate only CWE-89 SQL injection, CWE-78 OS command injection, CWE-79 XSS, CWE-22 path traversal, and CWE-798 hard-coded credentials. Trace untrusted input to sensitive sinks, check all five categories independently, use the most specific CWE, and do not invent unsupported issues or assume unseen behavior. Dynamic SQL is unsafe when untrusted data is concatenated/formatted; parameterized SQL is generally safe. Shell commands are unsafe when untrusted data reaches shell execution; argument lists with `shell=False` are normally safe. XSS requires unescaped untrusted data in browser-rendered output. Path traversal requires untrusted path control that can escape the intended directory. Directly embedded credentials should be reported as CWE-798; environment variables and secret managers are not. Report independently supported multiple issues, but do not multiply labels for one issue. If none of the target issues is shown, output `vulnerable=false` and an empty list. Each finding supplies exact CWE, name, location, explanation, and remediation. CWE identifiers must be exactly one of the five listed; never return only a numeric CWE. Return only the requested structured output.

## 3. C retrieval artifacts — current state PASS; runtime gate BLOCKER

| Artifact/dependency | Exists | SHA-256 |
|---|---:|---|
| `rag/vector_store/dynamic_index.faiss` | Yes | `4f8dd484997d8c29b529ab50238ed2279cb82ab5048f02a834242472d1bd85e8` |
| `rag/vector_store/dynamic_metadata.json` | Yes | `8f8d90a05f7ca0337326aa0f8760d2256b2723af472fab6f778ea5121a09883f` |
| `rag/retrieval/hybrid_retriever.py` | Yes | `d84af98e6cf69afc566cd759f481a3389f4286b3cd8dff184cfd1c29d72a63c1` |
| `rag/retrieval/security_profiles.py` | Yes | `0daf1a9bcdef5d9b5a792bbc2f646a7d97811dd4c8071ec5c7634c2d9b64f0b` |
| `rag/retrieval/cwe_aggregator.py` | Yes | `2d0961624b2ad96d80c11fae2d3663bf31b5f93d06c75a50e5cdc4557b26ff7d` |
| `rag/retrieval/contextual_retrieval.py` | Yes | `dcf3a20856537976269be1ba90f86744fcf5a5974bcee960ea975bbd8f96230e` |
| `rag/analysis/ast_context.py` | Yes | `972e7a966087550de368a32d469d2145f84e74c2847d1b4fe6f84fae3460ca46` |
| `rag_int/rag_llm_integration.py` | Yes | `dff16c4dee5ed64bea8ad4ae5f8cdccbaba9436b6eb8cae960f3157c678c7346` |

Effective C retrieval: 30 semantic candidates; aggregate top 5; prompt up to 2 CWE entries with 1 supporting chunk each; `all-MiniLM-L6-v2`; contextual evidence on; shadow ranking off; no similarity cutoff. AST failure omits AST-derived evidence while preserving the case and semantic retrieval.

The current hashes are valid point-in-time checks. The runner does not assert both hashes are non-null before continuing. That missing runtime refusal is a blocker under this preflight's requirements.

## 4. Output paths and execution safety

Proposed documented IDs are new and collision-free at inspection time:

- B `controlled-b-v1`: `evaluation/results/controlled_rag_ablation/B-controlled-llm-only/controlled-b-v1/` — absent.
- C `controlled-c-v1`: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v1/` — absent.
- Paired comparison JSON/Markdown — both absent. Controlled output root is absent.

Historical `evaluation/results/llm_only/llm-200/` and `evaluation/results/rag_llm/rag-200/` exist and are not target paths. This task made no writes to them. Comparator source requires complete runs and exactly 200/200 valid paired predictions; it verifies pinned dataset identity, case IDs/order, labels, and code hashes.

Expected command order is B across 200 cases in canonical order, then C across the same 200 cases, with separate invocations. Calls are not interleaved by case. Each run config records UTC ISO-8601 `created_at` and `completed_at`; actual timestamps will be assigned during execution. An interrupted run requires fresh IDs and repeats successful requests.

## 5. Request and token budget

- Planned successful requests: 200 B + 200 C = **400**.
- Historical retries: 6 in LLM-only + 25 in RAG+LLM = 31 extra attempts (7.75%); planning proxy **431 total attempts**, not a forecast.
- Max configured retries: 5 per case. The extreme attempt ceiling is 1,200 per mode, 2,400 combined.

| Historical usage proxy | Prompt | Completion | Total tokens |
|---|---:|---:|---:|
| LLM-only, 200 cases | 182,922 | 82,354 | 265,276 |
| RAG+LLM, 200 cases | 286,677 | 96,586 | 383,263 |
| Combined | 469,599 | 178,940 | 648,539 |

Planning estimate for the new shared prompt is about **0.65 million total tokens**, with a **0.55–0.80 million** range before retry overhead. These are usage estimates derived from historical runs; the prompt is changing, so actual token usage can differ. No current provider rate was verified and no dollar quote is asserted. Historical proxy formula is `0.4696 × P_in + 0.1789 × P_out` where rates are per million tokens, plus retry/overhead.

## 6. Remaining limitations and final decision

- **BLOCKER:** add fail-closed execution-time validation for both C artifact hashes; then run offline tests and repeat preflight.
- B and C are run sequentially by mode, not alternated per case; temporal serving drift remains possible.
- No resume support; interrupted runs need new IDs and repeat successful requests.
- Key alias list is environment-derived; secrets were not inspected or recorded.
- Historical token counts do not predict current usage or provider cost.

**Final verdict: BLOCKER — not ready for live B/C.** Dataset, configuration, current retrieval files/hashes, output isolation, request budget, and comparator coverage checks pass. Do not run the live commands until the runner-side artifact guard is implemented, tested offline, and this preflight is repeated. No live runner or API call was executed.
