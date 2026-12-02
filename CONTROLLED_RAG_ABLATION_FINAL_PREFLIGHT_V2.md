# Controlled RAG Ablation — Final Preflight V2

**Preflight timestamp:** 2026-12-01 12:24 UTC  
**Scope:** Read-only inspection of the updated runner/comparator/tests/docs, pinned dataset, and RAG artifacts. No run directory or evaluation output was created. No API calls or tests were run during this repeat preflight.

## Final verdict: PASS for explicit user authorization, with one operational safeguard

The dataset, current RAG artifact hashes, shared B/C request configuration, comparator coverage requirements, and proposed output paths pass inspection. C now fails closed before output setup if either RAG artifact cannot be verified. This is a technical preflight result only; it does **not** authorize or execute live B/C runs.

The remaining TOCTOU risk is limited to concurrent modification between C's pre-run hash validation and lazy FAISS loading on its first case. It could undermine artifact provenance if an index rebuild or replacement occurs during that interval. The files are currently present and their hashes verify, and the normal controlled run has no reason to modify them. **Operational recommendation:** keep the vector-store artifacts frozen and do not run index/metadata rebuilds during C. A post-load hash comparison would provide stronger enforcement if concurrent rebuilds cannot be excluded; it is not required for this preflight provided the artifacts remain operationally frozen.

## 1. Dataset verification — PASS

`load_controlled_dataset()` was used only to verify the pinned input. The runner's fixed dataset path is `llm/final_200_cases.json` and the CLI does not accept an alternate dataset.

| Property | Verified value |
|---|---|
| Dataset path | `llm/final_200_cases.json` |
| Raw SHA-256 | `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3` |
| Canonical SHA-256 | `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210` |
| Case count / unique IDs | 200 / 200 |
| Ordered case ID SHA-256 | `2426fff399f7b2d692e797fc9bd0008756428c83caba99d522b6e0759626cba1` |
| Vulnerable count per target CWE | 30 each for CWE-22, CWE-78, CWE-79, CWE-89, CWE-798 |
| Safe cases | 50 |

No other dataset was used.

## 2. Effective B/C configuration — PASS

Both modes use `build_request_kwargs()`, the same prompt template, schema, parser, normalizer, and request settings. Configuration values below were read from the runner and current schema/prompt hash helper.

| Setting | B — controlled LLM-only | C — controlled RAG+LLM |
|---|---|---|
| Model | `openai/gpt-oss-120b` | `openai/gpt-oss-120b` |
| Temperature | `0` | `0` |
| System prompt | `SYSTEM_PROMPT`; SHA-256 `84e65a54250cea61ca9524af2acf718ab49326fce77c7700ba9f673d0bf3195a` | Identical |
| User prompt template | `USER_PROMPT_TEMPLATE`; SHA-256 `9f56d9c6c566e6a6c3bad5c3eb7fb67e8a3f503870e4c6fc9c04083655be5f11` | Identical |
| Response schema | Strict `SecurityReview.model_json_schema()`, name `security_review`; SHA-256 `164b5c5fa39001dfdb0a70d35cc40148a0874245c5daca0b81da8ffc6851b05f` | Identical |
| Parser / validation | `SecurityReview.model_validate_json`; shared Pydantic constraints and consistency validator | Identical |
| Binary classification | `bool(parsed_review.vulnerabilities)` | Identical |
| Generation options | temperature 0; max tokens, top-p, and seed omitted (`None`) | Identical |
| Retry / request policy | concurrency 1, maximum 5 retries, 30 RPM | Identical policy |
| Dataset and order | Same 200-case file and order hash above | Same |
| Context field | `No retrieved references were supplied.` | Retrieved security context |

Only the context value is the intended model-request difference. The submitted code appears at the same prompt location. The environment-derived key alias list is recorded in run config but is not fixed in source; comparator compatibility checks require B and C `request_settings` to match. No credentials were read or recorded.

Response schema details: the top-level object requires boolean `vulnerable` and array `vulnerabilities`; each finding requires `cwe`, `vulnerability_name`, `location`, `explanation`, and `remediation`. CWE is constrained to the five target identifiers, extra properties are forbidden, and the validator requires `vulnerable == bool(vulnerabilities)`.

## 3. RAG artifacts and fail-closed guard — PASS

The artifacts exist, were read, and produced valid non-empty 64-character hexadecimal SHA-256 hashes during this preflight.

| Artifact | Current SHA-256 |
|---|---|
| `rag/vector_store/dynamic_index.faiss` | `4f8dd484997d8c29b529ab50238ed2279cb82ab5048f02a834242472d1bd85e8` |
| `rag/vector_store/dynamic_metadata.json` | `8f8d90a05f7ca0337326aa0f8760d2256b2723af472fab6f778ea5121a09883f` |

`RAG_ARTIFACT_PATHS` identifies both required files. `_validate_retrieval_artifacts()` rejects a missing configured path, a nonexistent/non-file artifact, hashing exceptions, `None`, empty hashes, and anything other than 64 hexadecimal characters. `execute_mode()` invokes validation for C after dataset validation but **before** `run_dir.mkdir()` and before the case/request loop. It records verified absolute paths and hashes in `retrieval_artifacts` and `retrieval_artifacts_sha256`. B skips this guard and has no RAG artifact requirement.

The test file covers both-file success, either file missing, either file unreadable, missing/empty/malformed hash, hashing exception, C failure before requester/output creation, and B bypass. The artifact guard report records **19 offline tests passed** on the implementation. Tests were not rerun during this read-only preflight.

Effective C retrieval remains: 30 semantic candidates, aggregator top 5, at most 2 CWE entries and 1 supporting chunk per CWE, embedding model `all-MiniLM-L6-v2`, contextual evidence enabled, shadow ranking disabled, and no similarity threshold. Retrieval source manifest includes `hybrid_retriever.py`, `security_profiles.py`, `cwe_aggregator.py`, `contextual_retrieval.py`, `ast_context.py`, and `rag_llm_integration.py`.

### TOCTOU review

The current order is: hash both files → create the C run directory/config → process the first case → lazy-import `hybrid_retriever` through `rag_int.rag_llm_integration.semantic_search` → load FAISS index and metadata into memory → make the model request. The files are not rehashed after that lazy load. A concurrent rebuild or replacement in the interval can mean the recorded preflight hashes do not describe the objects loaded by the retriever.

This is a **low-likelihood but material provenance risk** if any index builder or manual artifact replacement can run concurrently; it could change C's retrieved context without changing the run's recorded hashes. For the proposed isolated run, freeze the two files and avoid retrieval-index rebuilds throughout C. If that operational freeze cannot be guaranteed, add a post-load hash comparison before the first C model request and fail if either digest differs. No TOCTOU code change was made under this read-only task.

## 4. Comparator and output isolation — PASS

The comparator checks matched B/C source, dataset, model, request, prompt/schema, parser, and decision configuration. It validates dataset identity and canonical case IDs/order/labels against the pinned file. Both configs must be complete with 200 valid predictions, and `compare_modes()` independently rejects any failed or invalid row. Authoritative metrics therefore require exactly **200/200 valid paired predictions**.

Proposed IDs remain absent/collision-free at inspection time:

- B `controlled-b-v1`: `evaluation/results/controlled_rag_ablation/B-controlled-llm-only/controlled-b-v1/`
- C `controlled-c-v1`: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v1/`
- `paired_comparison.json` and `paired_comparison.md`: absent
- Controlled output root: absent

Historical `evaluation/results/llm_only/llm-200/` and `evaluation/results/rag_llm/rag-200/` remain present. This preflight did not write to either historical result tree; their existing raw-result files were inspected read-only.

## 5. Execution order, timestamps, and restart behavior

Expected order is all 200 B cases in canonical order, followed by all 200 C cases in that same order. The runs are sequential by mode, not interleaved by case, so temporal model-serving drift remains possible. Each run records `created_at` and `completed_at` in UTC ISO-8601 format. Actual run timestamps will be generated at execution time.

Resume is unsupported. An interrupted run needs a fresh run ID and repeats successful requests. This behavior is documented in `evaluation/CONTROLLED_RAG_ABLATION.md` and the artifact guard report.

## 6. Request and token budget

- Planned successful model requests: 200 B + 200 C = **400**.
- Historical retries: 6 for LLM-only and 25 for RAG+LLM, 31 extra attempts total (7.75%). Planning proxy: **about 431 request attempts**, not a forecast.
- Maximum configured retries are 5 per case; extreme upper bound is 1,200 attempts per mode (2,400 combined), including initial attempts.

Historical usage proxy:

| Run | Prompt tokens | Completion tokens | Total tokens |
|---|---:|---:|---:|
| LLM-only, 200 cases | 182,922 | 82,354 | 265,276 |
| RAG+LLM, 200 cases | 286,677 | 96,586 | 383,263 |
| Combined | 469,599 | 178,940 | 648,539 |

For the shared prompt, planning estimate is approximately **0.65 million tokens**, with a rough range of **0.55–0.80 million** before retry overhead. These are usage estimates; changed prompt/context can change actual tokens. No current provider pricing was checked, and no monetary quote is asserted. Historical rate formula only: `0.4696 × P_in + 0.1789 × P_out` per million-token rates, plus retry/overhead.

## Remaining limitations

- Concurrent artifact mutation after initial hashing is not detected by the runner; freeze artifacts for the run or add a post-load hash check if that cannot be assured.
- B and C do not alternate by case.
- Interrupted runs cannot resume and repeat successful requests under new IDs.
- Effective key aliases are environment-dependent; secrets are not inspected.
- A passing preflight is not execution authorization.

## Final decision

**PASS — technically ready to seek explicit user authorization**, provided the two RAG artifact files remain frozen during C. The TOCTOU safeguard is recommended if concurrent rebuilds cannot be excluded. No source/data/output changes were made, no tests or evaluations were run in this repeat preflight, and no live execution is authorized by this report.
