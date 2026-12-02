# Controlled RAG Ablation: B and C-v4 Results

Generated from existing local run artifacts on 2026-12-01T21:15:42+05:30. No run files were modified.

## Executive summary

- **B (`controlled-b-v1`)** completed all 200 cases with 200 valid predictions.
- **C-v4 (`controlled-c-v4`)** recorded all 200 cases, with 134 valid predictions and 66 request/retrieval failures.
- **C-v4 retry (`controlled-c-v4-retry1`)** retried those 66 cases; 65 produced valid predictions and 1 remained failed.
- The combined C view therefore has 199 valid predictions out of 200 (99.5% coverage). This combined view is diagnostic and **not an authoritative paired headline result** because the existing comparator requires 200/200 valid predictions and the 65 retry responses were generated in a later request batch.
- The unresolved case is listed in the case-level table below. Failed cases are never treated as safe.

## Source artifacts and configuration

| Run | Mode | Status | Planned | Records | Valid | Failed | Invalid | Output directory |
|---|---|---:|---:|---:|---:|---:|---:|---|
| B | B | complete | 200 | 200 | 200 | 0 | 0 | `evaluation/results/controlled_rag_ablation/B-controlled-llm-only/controlled-b-v1` |
| C4 | C | complete | 200 | 200 | 134 | 66 | 0 | `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v4` |
| C4 retry | C | complete | 66 | 66 | 65 | 1 | 0 | `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm-retries/controlled-c-v4-retry1` |

Dataset raw SHA-256: `b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3`
Dataset canonical SHA-256: `7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210`
Dataset cases: 200; original order hash: `2426fff399f7b2d692e797fc9bd0008756428c83caba99d522b6e0759626cba1`
Model: `openai/gpt-oss-120b`; temperature: `0`; prompt version: `controlled-ablation-shared-v1`; system/user/schema hashes are recorded in each run config.

C-v4 and B reference the same pinned dataset and ordered case IDs. The retry run records the subset IDs and hashes of its source C-v4 configuration and raw result file. The retry loader required the current retrieval configuration and FAISS/metadata hashes to match the source run.

### Effective shared configuration

The B, C-v4, and retry run configurations match on model (`openai/gpt-oss-120b`), temperature (`0`), request options (`max_tokens`, `top_p`, and `seed` unset), shared prompt version, parser, binary decision rule, schema name, and system prompt, user template, and response schema hashes. All record sequential execution (`concurrency=1`), `max_retries=5`, and `max_rpm=30`. The intentional request difference for C is its retrieved context.

- System prompt SHA-256: `84e65a54250cea61ca9524af2acf718ab49326fce77c7700ba9f673d0bf3195a`
- User template SHA-256: `9f56d9c6c566e6a6c3bad5c3eb7fb67e8a3f503870e4c6fc9c04083655be5f11`
- Response schema SHA-256: `164b5c5fa39001dfdb0a70d35cc40148a0874245c5daca0b81da8ffc6851b05f`
- Source revision: `3fd2c05c0b6060e38689fea1e47d86f599882b8f`; each run records a dirty worktree.
- FAISS index SHA-256: `4f8dd484997d8c29b529ab50238ed2279cb82ab5048f02a834242472d1bd85e8`
- Retrieval metadata SHA-256: `8f8d90a05f7ca0337326aa0f8760d2256b2723af472fab6f778ea5121a09883f`

## Overall binary metrics

Metrics below use only valid predictions. C-v4 is a 134-case observed subset, not all 200 cases; the combined view uses 199 predictions (C-v4 successes plus valid retry predictions).

| Run/view | Planned cases | Scored | Coverage | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | FPR | FNR | MCC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| B | 200 | 200 | 100.0% | 148 | 2 | 2 | 48 | 0.9867 | 0.9867 | 0.9867 | 0.9600 | 0.0400 | 0.0133 | 0.9467 |
| C-v4 original | 200 | 134 | 67.0% | 124 | 0 | 1 | 9 | 1.0000 | 0.9920 | 0.9960 | 1.0000 | 0.0000 | 0.0080 | 0.9449 |
| C-v4 + retry (diagnostic) | 200 | 199 | 99.5% | 148 | 3 | 1 | 47 | 0.9801 | 0.9933 | 0.9867 | 0.9400 | 0.0600 | 0.0067 | 0.9462 |

All 66 C-v4 failures were recorded as quota/billing provider failures. The single retry failure was also a quota/billing provider failure. C-v4 original metrics are affected by non-random missingness: the 66 failures were concentrated in the safe cases, leaving only 9 of 50 safe predictions in that run. This inflates the observed vulnerable-case proportion and makes direct raw metric comparison to B misleading. The combined C view restores 49 of 50 safe cases, but the one remaining failure still prevents a full paired comparison.

## Per-CWE one-vs-rest results

Support is the number of valid ground-truth cases for that CWE in the scored subset; FP/FN/TN are computed over that same valid subset.

| Run/view | CWE | Support | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| B | CWE-22 | 30 | 30 | 3 | 0 | 167 | 0.9091 | 1.0000 | 0.9524 |
| B | CWE-78 | 30 | 30 | 0 | 0 | 170 | 1.0000 | 1.0000 | 1.0000 |
| B | CWE-79 | 30 | 29 | 1 | 1 | 169 | 0.9667 | 0.9667 | 0.9667 |
| B | CWE-89 | 30 | 29 | 0 | 1 | 170 | 1.0000 | 0.9667 | 0.9831 |
| B | CWE-798 | 30 | 30 | 0 | 0 | 170 | 1.0000 | 1.0000 | 1.0000 |
| C-v4 original | CWE-22 | 25 | 25 | 0 | 0 | 109 | 1.0000 | 1.0000 | 1.0000 |
| C-v4 original | CWE-78 | 25 | 25 | 0 | 0 | 109 | 1.0000 | 1.0000 | 1.0000 |
| C-v4 original | CWE-79 | 25 | 24 | 0 | 1 | 109 | 1.0000 | 0.9600 | 0.9796 |
| C-v4 original | CWE-89 | 25 | 25 | 0 | 0 | 109 | 1.0000 | 1.0000 | 1.0000 |
| C-v4 original | CWE-798 | 25 | 25 | 0 | 0 | 109 | 1.0000 | 1.0000 | 1.0000 |
| C-v4 + retry (diagnostic) | CWE-22 | 30 | 30 | 2 | 0 | 167 | 0.9375 | 1.0000 | 0.9677 |
| C-v4 + retry (diagnostic) | CWE-78 | 30 | 30 | 0 | 0 | 169 | 1.0000 | 1.0000 | 1.0000 |
| C-v4 + retry (diagnostic) | CWE-79 | 29 | 28 | 0 | 1 | 170 | 1.0000 | 0.9655 | 0.9825 |
| C-v4 + retry (diagnostic) | CWE-89 | 30 | 30 | 1 | 0 | 168 | 0.9677 | 1.0000 | 0.9836 |
| C-v4 + retry (diagnostic) | CWE-798 | 30 | 30 | 0 | 0 | 169 | 1.0000 | 1.0000 | 1.0000 |

## Exact-class confusion matrices

Rows are ground-truth class; columns are predicted class. `MULTIPLE` means more than one distinct CWE was returned. Failed cases do not appear in these matrices.

### B

| Truth \ Prediction | CWE-22 | CWE-78 | CWE-79 | CWE-89 | CWE-798 | SAFE-PYTHON | MULTIPLE |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-22 | 30 | 0 | 0 | 0 | 0 | 0 | 0 |
| CWE-78 | 0 | 28 | 0 | 0 | 0 | 0 | 2 |
| CWE-79 | 0 | 0 | 29 | 0 | 0 | 1 | 0 |
| CWE-89 | 0 | 0 | 0 | 29 | 0 | 1 | 0 |
| CWE-798 | 0 | 0 | 0 | 0 | 30 | 0 | 0 |
| SAFE-PYTHON | 1 | 0 | 1 | 0 | 0 | 48 | 0 |
| MULTIPLE | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### C-v4 original

| Truth \ Prediction | CWE-22 | CWE-78 | CWE-79 | CWE-89 | CWE-798 | SAFE-PYTHON | MULTIPLE |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-22 | 25 | 0 | 0 | 0 | 0 | 0 | 0 |
| CWE-78 | 0 | 25 | 0 | 0 | 0 | 0 | 0 |
| CWE-79 | 0 | 0 | 24 | 0 | 0 | 1 | 0 |
| CWE-89 | 0 | 0 | 0 | 25 | 0 | 0 | 0 |
| CWE-798 | 0 | 0 | 0 | 0 | 25 | 0 | 0 |
| SAFE-PYTHON | 0 | 0 | 0 | 0 | 0 | 9 | 0 |
| MULTIPLE | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

### C-v4 + retry (diagnostic)

| Truth \ Prediction | CWE-22 | CWE-78 | CWE-79 | CWE-89 | CWE-798 | SAFE-PYTHON | MULTIPLE |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-22 | 30 | 0 | 0 | 0 | 0 | 0 | 0 |
| CWE-78 | 0 | 30 | 0 | 0 | 0 | 0 | 0 |
| CWE-79 | 0 | 0 | 28 | 0 | 0 | 1 | 0 |
| CWE-89 | 0 | 0 | 0 | 30 | 0 | 0 | 0 |
| CWE-798 | 0 | 0 | 0 | 0 | 30 | 0 | 0 |
| SAFE-PYTHON | 2 | 0 | 0 | 1 | 0 | 47 | 0 |
| MULTIPLE | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Paired B vs combined C diagnostic

Scorable paired cases: **199/200**. The one unscorable pair is omitted from these exploratory paired counts and is identified below. This is not the official comparator output.

Among the 199 scorable pairs: B-only correct = 2; C-only correct = 2; both correct or both wrong = 195. Binary vulnerability decisions differ on 4 scorable cases.

## Case-level results (all 200 dataset cases)

Predictions show exact CWE findings (`SAFE` means no CWE returned; `FAILED` means no valid prediction). `C4 source` is the original C-v4 outcome. `Retry` is present only for cases selected from C-v4 failures. `Combined C` uses the original valid C-v4 outcome first, then the valid retry outcome; it stays failed if neither is valid.

| # | Test ID | Ground truth | B status | B findings | C4 source status | C4 source findings | Retry status | Retry findings | Combined C | Binary decisions agree? |
|---:|---|---|---|---|---|---|---|---|---|---|
| 1 | TC89_01 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 2 | TC89_02 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 3 | TC89_03 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 4 | TC89_04 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 5 | TC89_05 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 6 | TC89_06 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 7 | TC89_07 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 8 | TC89_08 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 9 | TC89_09 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 10 | TC89_10 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 11 | TC89_11 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 12 | TC89_12 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 13 | TC89_13 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 14 | TC89_14 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 15 | TC89_15 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 16 | TC89_16 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 17 | TC89_17 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 18 | TC89_18 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 19 | TC89_19 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 20 | TC89_20 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 21 | TC89_21 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 22 | TC89_22 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 23 | TC89_23 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 24 | TC89_24 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 25 | TC89_25 | CWE-89 | valid | CWE-89 | valid | CWE-89 | ? | ? | CWE-89 | yes |
| 26 | TC78_01 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 27 | TC78_02 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 28 | TC78_03 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 29 | TC78_04 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 30 | TC78_05 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 31 | TC78_06 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 32 | TC78_07 | CWE-78 | valid | CWE-22,CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 33 | TC78_08 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 34 | TC78_09 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 35 | TC78_10 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 36 | TC78_11 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 37 | TC78_12 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 38 | TC78_13 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 39 | TC78_14 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 40 | TC78_15 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 41 | TC78_16 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 42 | TC78_17 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 43 | TC78_18 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 44 | TC78_19 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 45 | TC78_20 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 46 | TC78_21 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 47 | TC78_22 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 48 | TC78_23 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 49 | TC78_24 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 50 | TC78_25 | CWE-78 | valid | CWE-78 | valid | CWE-78 | ? | ? | CWE-78 | yes |
| 51 | TC79_01 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 52 | TC79_02 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 53 | TC79_03 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 54 | TC79_04 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 55 | TC79_05 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 56 | TC79_06 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 57 | TC79_07 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 58 | TC79_08 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 59 | TC79_09 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 60 | TC79_10 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 61 | TC79_11 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 62 | TC79_12 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 63 | TC79_13 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 64 | TC79_14 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 65 | TC79_15 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 66 | TC79_16 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 67 | TC79_17 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 68 | TC79_18 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 69 | TC79_19 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 70 | TC79_20 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 71 | TC79_21 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 72 | TC79_22 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 73 | TC79_23 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 74 | TC79_24 | CWE-79 | valid | CWE-79 | valid | CWE-79 | ? | ? | CWE-79 | yes |
| 75 | TC79_25 | CWE-79 | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 76 | TC22_01 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 77 | TC22_02 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 78 | TC22_03 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 79 | TC22_04 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 80 | TC22_05 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 81 | TC22_06 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 82 | TC22_07 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 83 | TC22_08 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 84 | TC22_09 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 85 | TC22_10 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 86 | TC22_11 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 87 | TC22_12 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 88 | TC22_13 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 89 | TC22_14 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 90 | TC22_15 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 91 | TC22_16 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 92 | TC22_17 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 93 | TC22_18 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 94 | TC22_19 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 95 | TC22_20 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 96 | TC22_21 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 97 | TC22_22 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 98 | TC22_23 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 99 | TC22_24 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 100 | TC22_25 | CWE-22 | valid | CWE-22 | valid | CWE-22 | ? | ? | CWE-22 | yes |
| 101 | TC798_01 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 102 | TC798_02 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 103 | TC798_03 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 104 | TC798_04 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 105 | TC798_05 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 106 | TC798_06 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 107 | TC798_07 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 108 | TC798_08 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 109 | TC798_09 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 110 | TC798_10 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 111 | TC798_11 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 112 | TC798_12 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 113 | TC798_13 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 114 | TC798_14 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 115 | TC798_15 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 116 | TC798_16 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 117 | TC798_17 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 118 | TC798_18 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 119 | TC798_19 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 120 | TC798_20 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 121 | TC798_21 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 122 | TC798_22 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 123 | TC798_23 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 124 | TC798_24 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 125 | TC798_25 | CWE-798 | valid | CWE-798 | valid | CWE-798 | ? | ? | CWE-798 | yes |
| 126 | SAFE_01 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 127 | SAFE_02 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 128 | SAFE_03 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 129 | SAFE_04 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 130 | SAFE_05 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 131 | SAFE_06 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 132 | SAFE_07 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 133 | SAFE_08 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 134 | SAFE_09 | SAFE-PYTHON | valid | SAFE | valid | SAFE | ? | ? | SAFE | yes |
| 135 | SAFE_10 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 136 | SAFE_11 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 137 | SAFE_12 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 138 | SAFE_13 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 139 | SAFE_14 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 140 | SAFE_15 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 141 | SAFE_16 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 142 | SAFE_17 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 143 | SAFE_18 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 144 | SAFE_19 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 145 | SAFE_20 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 146 | SAFE_21 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 147 | SAFE_22 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 148 | SAFE_23 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 149 | SAFE_24 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 150 | SAFE_25 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 151 | GOLD-DEV-CWE22-002 | CWE-22 | valid | CWE-22 | failed | FAILED | valid | CWE-22 | CWE-22 | yes |
| 152 | GOLD-DEV-CWE22-003 | CWE-22 | valid | CWE-22 | failed | FAILED | valid | CWE-22 | CWE-22 | yes |
| 153 | HV-CWE22-01 | CWE-22 | valid | CWE-22 | failed | FAILED | valid | CWE-22 | CWE-22 | yes |
| 154 | HV-CWE22-02 | CWE-22 | valid | CWE-22 | failed | FAILED | valid | CWE-22 | CWE-22 | yes |
| 155 | HV-CWE22-03 | CWE-22 | valid | CWE-22 | failed | FAILED | valid | CWE-22 | CWE-22 | yes |
| 156 | TC78_SUPP_0022 | CWE-78 | valid | CWE-78 | failed | FAILED | valid | CWE-78 | CWE-78 | yes |
| 157 | TC78_SUPP_0006 | CWE-78 | valid | CWE-78 | failed | FAILED | valid | CWE-78 | CWE-78 | yes |
| 158 | TC78_SUPP_0014 | CWE-78 | valid | CWE-78 | failed | FAILED | valid | CWE-78 | CWE-78 | yes |
| 159 | HV-CWE78-01 | CWE-78 | valid | CWE-78 | failed | FAILED | valid | CWE-78 | CWE-78 | yes |
| 160 | HV-CWE78-02 | CWE-78 | valid | CWE-22,CWE-78 | failed | FAILED | valid | CWE-78 | CWE-78 | yes |
| 161 | HV-CWE79-01 | CWE-79 | valid | CWE-79 | failed | FAILED | valid | CWE-79 | CWE-79 | yes |
| 162 | HV-CWE79-02 | CWE-79 | valid | CWE-79 | failed | FAILED | valid | CWE-79 | CWE-79 | yes |
| 163 | HV-CWE79-03 | CWE-79 | valid | CWE-79 | failed | FAILED | valid | CWE-79 | CWE-79 | yes |
| 164 | HV-CWE79-04 | CWE-79 | valid | CWE-79 | failed | FAILED | failed | FAILED | ? | ? |
| 165 | HV-CWE79-05 | CWE-79 | valid | CWE-79 | failed | FAILED | valid | CWE-79 | CWE-79 | yes |
| 166 | GOLD-DEV-CWE89-001 | CWE-89 | valid | CWE-89 | failed | FAILED | valid | CWE-89 | CWE-89 | yes |
| 167 | GOLD-DEV-CWE89-003 | CWE-89 | valid | CWE-89 | failed | FAILED | valid | CWE-89 | CWE-89 | yes |
| 168 | TC89_EXT_0075 | CWE-89 | valid | SAFE | failed | FAILED | valid | CWE-89 | CWE-89 | no |
| 169 | HV-CWE89-01 | CWE-89 | valid | CWE-89 | failed | FAILED | valid | CWE-89 | CWE-89 | yes |
| 170 | HV-CWE89-02 | CWE-89 | valid | CWE-89 | failed | FAILED | valid | CWE-89 | CWE-89 | yes |
| 171 | SAFE_EXT_116 | CWE-798 | valid | CWE-798 | failed | FAILED | valid | CWE-798 | CWE-798 | yes |
| 172 | HV-CWE798-01 | CWE-798 | valid | CWE-798 | failed | FAILED | valid | CWE-798 | CWE-798 | yes |
| 173 | HV-CWE798-02 | CWE-798 | valid | CWE-798 | failed | FAILED | valid | CWE-798 | CWE-798 | yes |
| 174 | HV-CWE798-03 | CWE-798 | valid | CWE-798 | failed | FAILED | valid | CWE-798 | CWE-798 | yes |
| 175 | HV-CWE798-04 | CWE-798 | valid | CWE-798 | failed | FAILED | valid | CWE-798 | CWE-798 | yes |
| 176 | GOLD-DEV-CWE22-001 | SAFE-PYTHON | valid | CWE-22 | failed | FAILED | valid | CWE-22 | CWE-22 | yes |
| 177 | TC79_PYTHON_EXTRA_008 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 178 | TC79_EXT_0058 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | CWE-89 | CWE-89 | no |
| 179 | TC798_EXT_1191 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 180 | SAFE_EXT_113 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 181 | TC_SAFE_OWASP_078 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 182 | SAFE_EXT_093 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 183 | TC_SAFE_OWASP_013 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 184 | SAFE_EXT_090 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 185 | SAFE_EXT_050 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 186 | TC_SAFE_OWASP_001 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 187 | SAFE_EXT_119 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 188 | SAFE_EXT_082 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 189 | TC_SAFE_OWASP_006 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 190 | SAFE_EXT_109 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 191 | TC_SAFE_OWASP_019 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 192 | SAFE_EXT_058 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 193 | SAFE_EXT_103 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 194 | SAFE_EXT_094 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 195 | TC_SAFE_OWASP_036 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | CWE-22 | CWE-22 | no |
| 196 | TC_SAFE_OWASP_037 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 197 | SAFE_EXT_072 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 198 | SAFE_EXT_086 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |
| 199 | HV-SAFE-01 | SAFE-PYTHON | valid | CWE-79 | failed | FAILED | valid | SAFE | SAFE | no |
| 200 | HV-SAFE-02 | SAFE-PYTHON | valid | SAFE | failed | FAILED | valid | SAFE | SAFE | yes |

## Unresolved case and failure provenance

- **HV-CWE79-04** (row 164, truth `CWE-79`): C-v4 status `failed`; retry status `failed`. The row remains unscorable; it has not been converted to safe.

Errors are represented in the raw run artifacts. This report omits raw provider error text and credentials.

## Usage and retry metadata

### B
- Created: `2026-12-01T12:39:17.937418+00:00`; completed: `2026-12-01T12:59:12.617426+00:00`; elapsed seconds: `1194.4077738000196`.
- Request attempts estimated from recorded provenance: 200; reported retry_count sum: 0; failed attempt metadata rows: 0. Alias use entries (counts occurrences in `aliases_used`, not unique requests): KEY_1: 200.
- Cases with token metadata: 200/200; prompt tokens 208922, completion tokens 79994, total tokens 288916. These totals sum recorded response usage only; failed attempts may have no token usage.

### C4
- Created: `2026-12-01T14:28:09.607656+00:00`; completed: `2026-12-01T14:55:37.392126+00:00`; elapsed seconds: `1647.5810017000185`.
- Request attempts estimated from recorded provenance: 200; reported retry_count sum: 0; failed attempt metadata rows: 66. Alias use entries (counts occurrences in `aliases_used`, not unique requests): KEY_1: 200.
- Cases with token metadata: 134/200; prompt tokens 206251, completion tokens 68854, total tokens 275105. These totals sum recorded response usage only; failed attempts may have no token usage.

### C4 retry
- Created: `2026-12-01T15:26:18.452706+00:00`; completed: `2026-12-01T15:38:41.827845+00:00`; elapsed seconds: `743.177654500003`.
- Request attempts estimated from recorded provenance: 66; reported retry_count sum: 0; failed attempt metadata rows: 1. Alias use entries (counts occurrences in `aliases_used`, not unique requests): KEY_1: 66.
- Cases with token metadata: 65/66; prompt tokens 99836, completion tokens 28039, total tokens 127875. These totals sum recorded response usage only; failed attempts may have no token usage.

## Interpretation and limitations

1. The B run is complete at 200/200. C-v4 alone is incomplete for prediction coverage (134/200), despite recording all case attempts.
2. Retrying the 66 failures produced 65 valid predictions. This was a later batch; the outputs are retained separately and do not overwrite C-v4.
3. Combined C coverage is 199/200, so no authoritative paired headline comparison is available. The existing comparator correctly requires 200/200 valid paired predictions.
4. Combined C metrics describe the valid observed 199 cases only. The final failed case may alter the metrics, and failure patterns may be non-random.
5. B and C share the recorded model, temperature, prompt/schema versions and dataset, while C adds retrieved context. However, C-v4 plus later retries is not a single temporally controlled request batch. Treat exploratory comparisons cautiously.
6. Original C-v4 and retry metrics are reported separately; the combined view is a derived analysis in this document only. No source result files or historical outputs were changed.

## Artifact inventory

- B raw: `evaluation/results/controlled_rag_ablation/B-controlled-llm-only/controlled-b-v1/raw_results.jsonl`
- B metrics: `evaluation/results/controlled_rag_ablation/B-controlled-llm-only/controlled-b-v1/metrics.json`
- C-v4 raw: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v4/raw_results.jsonl`
- C-v4 metrics: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm/controlled-c-v4/metrics.json`
- Retry raw: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm-retries/controlled-c-v4-retry1/raw_results.jsonl`
- Retry metrics: `evaluation/results/controlled_rag_ablation/C-controlled-rag-llm-retries/controlled-c-v4-retry1/metrics.json`
