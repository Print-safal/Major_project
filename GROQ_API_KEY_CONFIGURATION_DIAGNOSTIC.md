# Groq API Key Configuration Diagnostic

**Date:** 2026-12-01  
**Scope:** Read-only configuration diagnosis. No key values were printed, copied, or recorded. No Groq/API request or evaluation was run. No source, data, or `.env` file was modified.

## Expected variable names

`evaluation/key_manager.py` checks these names:

- Numbered keys: `GROQ_EVAL_KEY_1` through `GROQ_EVAL_KEY_19`.
- Optional enabled flags: `GROQ_EVAL_KEY_1_ENABLED` through `GROQ_EVAL_KEY_19_ENABLED`.
- Single-key fallback: `GROQ_API_KEY`.

Numbered keys are exposed internally as safe aliases `KEY_1` through `KEY_19`. A numbered key is used only when its key value is non-empty and its corresponding enabled flag is not one of `0`, `false`, `no`, or `off` (case-insensitive, whitespace-trimmed). If the enabled flag is omitted, it defaults to enabled. The fallback `GROQ_API_KEY` is considered only when no enabled numbered keys were found; it has no separate enabled flag.

## Environment loading

The controlled runner imports `load_dotenv` from `python-dotenv`. Its CLI loads, in order, the repository root `.env` and then `evaluation/.env.local`, both with `override=False`, before calling `make_groq_requester()` and `load_keys()`. Existing process environment values therefore take precedence over dotenv values. The first earlier documented command used a system Python interpreter without `python-dotenv`; the repository virtual environment had that package installed and reached the key loader.

## Current configuration findings

Only variable names and their presence were inspected; no values were output.

| Location | Status of expected Groq variable names |
|---|---|
| Repository `.env` | File exists; none of the numbered key names, enabled-flag names, or `GROQ_API_KEY` name is present. |
| `evaluation/.env.local` | File does not exist. |
| `.env.example` | File does not exist. |
| Diagnostic process environment | None of the expected numbered key names, enabled-flag names, or fallback name is present. |

This is consistent with the runner error `No enabled Groq API keys configured`. The presence of `.env` alone does not configure a Groq key.

## Git ignore status

`.gitignore` excludes `.env` (line 17) and `.env.*` (line 50), while explicitly allowing `.env.example` (line 51). `git check-ignore` confirmed that the existing root `.env` is ignored. No attempt was made to display its contents or change its tracking status.

## Safe setup instructions

Configure a key locally using a secure environment manager or by manually editing the ignored root `.env`. Do not put the real value in a command line, source file, report, or commit. Example format only:

```dotenv
GROQ_EVAL_KEY_1=<your key, entered locally>
GROQ_EVAL_KEY_1_ENABLED=true
GROQ_EVAL_KEY_2=<optional second key, entered locally>
GROQ_EVAL_KEY_2_ENABLED=true
```

Omit additional numbered entries if they are not needed. To disable one configured numbered alias, set its corresponding flag to `false`; `0`, `no`, or `off` also disable it. Alternatively, configure only `GROQ_API_KEY` as the single-key fallback. After local configuration, start a new process or rerun the documented CLI so `load_dotenv()` and `load_keys()` can read the settings. Verify only that the expected variable names are present; never print their values.

This diagnostic did not alter `.env`, expose credentials, instantiate a live requester, make an API call, or execute the controlled evaluation.
