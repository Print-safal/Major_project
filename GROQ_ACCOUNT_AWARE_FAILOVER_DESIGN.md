# Groq Account-Aware Failover Design

**Status:** Design only. No source code or configuration was changed. No Groq/API request or evaluation was made.

## Files inspected

- `evaluation/key_manager.py`
- `evaluation/controlled_ablation.py`
- `evaluation/tests/test_evaluation.py`

Relevant implementation points are `load_keys()` and `KeyState` (`evaluation/key_manager.py`), `GroqKeyPool._choose()` and `GroqKeyPool.call()`, and `make_groq_requester()` in `evaluation/controlled_ablation.py`. Existing provider tests cover explicit per-key 429 failover, ambiguous 429 behavior, account-wide quota stop, authentication-key switching, connection retries, and secret redaction.

## 1. Current rotation behavior

`load_keys()` reads `GROQ_EVAL_KEY_1` through `GROQ_EVAL_KEY_19`, with optional `GROQ_EVAL_KEY_i_ENABLED` flags. It assigns aliases `KEY_i`; it does not attach organization/account identity. If no enabled numbered keys are loaded, it falls back to `GROQ_API_KEY` as `KEY_1`.

`GroqKeyPool` initially picks the first eligible alias. For a key-specific rate limit, it marks that key unavailable until `Retry-After` (or a short fallback), then chooses another eligible alias. For connection/timeouts and server errors it retries the same preferred key with bounded exponential backoff. An ambiguous 429 also stays on the same key and retries, up to the configured retry bound. The pool currently has no account grouping, so choosing another alias can select a second key that shares the same provider account.

The pool's default `max_retries=5` bounds each `call()` to an initial attempt plus at most five counted retries. Authentication failover also increments this counter and is therefore finite, but it shares the retry budget with unrelated retries.

## 2. Key-specific versus account-wide errors

For HTTP 429, the current code lowercases exception/body/response text and searches for account-wide terms such as `billing`, `organization quota`, `org quota`, `spend limit`, `account quota`, and `insufficient_quota`. A match raises `ProviderFailure` immediately. It does not try another alias. This is why the previous token-per-day quota failure stopped C.

If no account-wide term matches, explicit per-key phrases (`per key`, `api key rate`, `key-specific`, `this key`) cause key cooldown and alias rotation. Other 429 responses are treated as ambiguous: the same key sleeps according to `Retry-After` or exponential fallback and is retried. This text-matching classifier can misclassify new or differently worded provider responses.

For HTTP 401/403, messages containing billing/quota/spend/organization terms are treated as account-wide and stop. Otherwise the current key is disabled and the pool may try another alias, bounded by `max_retries`. Other permanent errors stop without rotation. Connection/timeouts and selected transient HTTP statuses receive bounded same-key retries.

## 3. Account labels

The current code cannot group aliases by account. `KeyState` contains `alias`, `secret`, `disabled`, and `unavailable_until`; it has no account field. The existing tests construct keys with only aliases and secrets.

For a future opt-in account-aware mode, support a manually assigned, non-secret label per alias, for example:

```dotenv
GROQ_EVAL_KEY_1_ACCOUNT_LABEL=account-a
GROQ_EVAL_KEY_2_ACCOUNT_LABEL=account-a
GROQ_EVAL_KEY_3_ACCOUNT_LABEL=account-b
```

These labels are operator assertions, not provider verification. The key manager cannot prove that two credentials belong to the same or different Groq organizations from their secrets, and labels must not be treated as proof. An account owner should verify the grouping in Groq's account-management interface and assign labels accordingly. The design should accept safe opaque labels only (restricted characters/length), never account secrets or credentials in the label.

In account-aware mode, missing labels should fail closed rather than assume every key is a separate account. To avoid changing the behavior of `evaluation.pipeline` and existing evaluation commands, introduce account-aware behavior as an explicit opt-in for the controlled runner first; retain the current default behavior until separately reviewed.

## 4. Proposed architecture

1. Extend `KeyState` with a non-secret `account_label`. Mark `secret` as excluded from dataclass `repr`; do not include it in serialization, logs, exceptions, run configs, or diagnostics.
2. Parse optional labels alongside each numbered key. Validate that every enabled key in account-aware mode has a label, that aliases are unique, and that labels conform to the safe label format. Expose only alias and account label in safe provenance.
3. Build a pool-level map from account label to aliases. Track disabled aliases separately from temporarily cooled aliases, and track blocked account labels for the lifetime of the run.
4. Record provider failures as internal categories (`KEY_RATE_LIMIT`, `ACCOUNT_QUOTA`, `INVALID_KEY`, `ACCOUNT_AUTH`, `TRANSIENT`, `PERMANENT`, `UNKNOWN_429`) using status, structured error code/type, and retry headers where available. Keep text matching only as a conservative fallback. Store sanitized category/status/retry metadata, never raw credential-bearing headers or bodies.
5. For successful request provenance, record alias, account label, actual retries, and failed-attempt categories. Never record key values, authorization headers, or request objects.

## 5. Proposed failure and failover policy

| Failure class | Action |
|---|---|
| Explicit key-scoped 429 | Cool down only that alias through `Retry-After`; try another key, including another alias in the same account, because the provider identified a key-scoped limit. Bound attempts and record the alias transition. |
| Account-wide quota/billing 429 | Mark the account label blocked for the rest of the run. Do not retry the current key or try any other alias with that label. If policy permits cross-account failover, choose one key from a different, explicitly labeled account. If no such account remains, stop with a categorized `ProviderFailure`. |
| Ambiguous 429 | Fail closed or make at most one bounded same-key retry when an authoritative `Retry-After` is present. Do not move to another account on an ambiguous response. Stop if it remains ambiguous. |
| Invalid-key 401 | Disable that alias for the rest of the run and try another alias only once per alias, under a strict maximum distinct-key attempt budget. Never revisit disabled aliases. |
| Account/permission/billing 403 | Block the labeled account and stop or fail over only to a distinct explicitly labeled account if the provider error is clearly scoped to that account. Do not rotate through sibling keys in the failed account. |
| 400/configuration or other permanent error | Stop immediately; do not rotate. |
| Connection timeout / transient 5xx | Retry the same alias with bounded exponential backoff and jitter. Do not consume another account's quota for a transient transport fault. |

Account-wide failure handling must be account-scoped and sticky for the run: once account A has reported an account-wide limit, all of A's aliases are ineligible for subsequent cases, not just the current request. The pool must cap one attempt per distinct account per logical request, cap total retries, and stop when all verified account groups are blocked. It must not repeatedly spend requests against sibling keys in one account.

Authentication errors must also be finite. Maintain a set of attempted/disabled aliases for the logical request and a maximum distinct-key failover count. An invalid key is not retried after disablement. Account-wide authentication or billing failures block the whole account group. A configuration error stops immediately rather than rotating indefinitely.

## 6. Existing-runner integration

`make_groq_requester()` currently calls `load_keys()` once and constructs one `GroqKeyPool` used by every controlled request in that mode. Account-aware state should therefore live in that pool for the entire C run so blocked accounts remain excluded across later cases. The controlled run config may include non-secret configured account labels and the failover policy version; raw keys must never enter the config. Per-case provenance should record aliases/account labels used and failure categories, with no credentials.

Keep B independent of RAG artifacts and preserve the existing B/C model configuration. Enable account-aware routing only for the controlled runner unless a separate change is approved for the general evaluation pipeline.

## 7. Tests required before implementation is approved

- `load_keys()` reads numbered aliases and labels without placing secret values in repr/log/config; missing labels fail closed in account-aware mode.
- Keys with the same label form one group; distinct labels remain separate; labels are never inferred from key strings.
- Explicit key-specific 429 cools one alias and allows a sibling or other eligible alias.
- Account-wide quota on one alias blocks every alias with the same label for the rest of the run, then permits one attempt on a distinct labeled account if policy allows.
- Repeated account-wide responses do not revisit an already blocked account and stop when all account groups are exhausted.
- Ambiguous 429 does not rotate across accounts and has bounded retry behavior.
- Invalid-key 401 disables the key, attempts each eligible alias at most once, and terminates when the finite key budget is exhausted.
- Account-scoped 403 blocks that account; permanent 400/configuration errors stop without rotation.
- Transient connection/timeout/5xx retries stay bounded and do not cause account failover.
- Retry-after and backoff behavior are bounded; actual attempts, retry counts, and aliases are recorded accurately.
- Error messages and logs are redacted; test sentinel secrets never appear in exceptions, output records, config, or repr.
- Existing `evaluation.pipeline` behavior remains unchanged when account-aware mode is not enabled.
- Controlled runner mock tests show no API calls and consistent B/C key policy.

## Limitations and operational safeguards

- Manually assigned labels cannot establish account ownership. The operator must verify accounts out of band using provider account metadata; never infer account identity from API key contents.
- Provider error wording and quota scopes may change. Structured error codes/headers should take precedence, and unknown 429s should fail conservatively.
- Different accounts may have independent limits, but account rotation must be permitted by the provider's terms and must not be used to evade an account's quota or billing controls. A quota response should remain a stop condition for that account.
- This design does not imply that any current credentials are valid, enabled, or independently owned. No credentials were inspected for account identity, and no API calls were made for this design task.
- No implementation or test execution was performed; this document is a proposal for review only.
