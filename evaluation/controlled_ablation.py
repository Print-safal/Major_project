"""Isolated, paired-input runner for the controlled B/C RAG ablation.

This module intentionally does not use the fixed 1,200-case evaluation loader.
The only default dataset is the recovered, hash-pinned 200-case file.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, replace as dataclass_replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from dotenv import load_dotenv

from evaluation.dataset import Case
from evaluation.key_manager import GroqKeyPool, ProviderFailure, load_keys, redact
from evaluation.metrics import calculate_metrics, write_reports
from rag_int import llm_service
from rag_int.llm_service import SecurityReview


ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = ROOT / "llm" / "final_200_cases.json"
OUTPUT_ROOT = ROOT / "evaluation" / "results" / "controlled_rag_ablation"
EXPECTED_DATASET_FILE_SHA256 = "b11a574e2220e25d48b6355642b72dde3fd79faafe5fa15477c51de4a40963c3"
EXPECTED_CANONICAL_DATASET_SHA256 = "7648991fb624670dd7734ddb329ad8cbcf9d981d3b2c5ffc159caba443723210"
EXPECTED_CASE_COUNT = 200
EXPECTED_DISTRIBUTION = {
    "CWE-22": 30,
    "CWE-78": 30,
    "CWE-79": 30,
    "CWE-89": 30,
    "CWE-798": 30,
    "SAFE-PYTHON": 50,
}
TARGET_CWES = frozenset(k for k in EXPECTED_DISTRIBUTION if k != "SAFE-PYTHON")
MODEL = "openai/gpt-oss-120b"
TEMPERATURE = 0
SCHEMA_NAME = "security_review"
SYSTEM_PROMPT = llm_service.SYSTEM_PROMPT
PROMPT_VERSION = "controlled-ablation-shared-v1"
PARSER_VERSION = "rag_int.llm_service.SecurityReview.model_validate_json"
NO_CONTEXT = "No retrieved references were supplied."
USER_PROMPT_TEMPLATE = """Analyze the following Python code for security vulnerabilities.

Use the retrieved security references, if any, as supporting information only; they do not prove that the submitted code is vulnerable. Base every finding on the code shown below. Do not assume an unseen caller, input source, downstream sink, or behavior. If no supported vulnerability is visible, return vulnerable=false and an empty vulnerabilities list.

Retrieved security references:
{context_value}

Python code:

```python
{code}
```

Determine whether the submitted code contains any of the five target CWE vulnerabilities defined in the system instructions. Return only the requested structured output."""

# These are the effective settings used by the existing RAG-200 configuration.
# They are explicit here so an environment override cannot silently change C.
RAG_CONTEXTUAL_EVIDENCE_ENABLED = True
RAG_SHADOW_RANKING_ENABLED = False
RAG_CANDIDATE_K = 30
RAG_CWE_TOP_K = 5
RAG_PROMPT_CWE_COUNT = 2
RAG_PROMPT_CHUNKS_PER_CWE = 1
RAG_ARTIFACT_PATHS = {
    "faiss_index": ROOT / "rag" / "vector_store" / "dynamic_index.faiss",
    "metadata": ROOT / "rag" / "vector_store" / "dynamic_metadata.json",
}


@dataclass(frozen=True)
class RetrievedContext:
    text: str
    metadata: dict


@dataclass(frozen=True)
class ModelCall:
    review: SecurityReview | None
    raw_response: str
    usage: dict
    parse_error: str | None = None
    retry_count: int = 0
    key_alias: str | None = None
    aliases_used: tuple[str, ...] = ()
    failed_attempts: tuple[dict, ...] = ()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_case(case: Case) -> dict:
    return {
        "test_id": case.test_id,
        "code": case.code,
        "ground_truth_cwe": case.ground_truth_cwe,
        "vulnerability_name": case.vulnerability_name,
        "category": case.category,
    }


def canonical_dataset_sha256(cases: list[Case]) -> str:
    serialized = "\n".join(
        json.dumps(_canonical_case(case), sort_keys=True, ensure_ascii=False)
        for case in cases
    )
    return _sha256(serialized.encode("utf-8"))


def load_controlled_dataset(
    path: Path = DATASET_PATH,
    *,
    expected_file_sha256: str = EXPECTED_DATASET_FILE_SHA256,
    expected_canonical_sha256: str = EXPECTED_CANONICAL_DATASET_SHA256,
) -> tuple[list[Case], dict]:
    """Load and verify only the recovered 200-case benchmark file."""
    path = Path(path)
    raw = path.read_bytes()
    file_hash = _sha256(raw)
    if file_hash != expected_file_sha256:
        raise ValueError(
            f"200-case input SHA-256 mismatch: expected {expected_file_sha256}, got {file_hash}"
        )
    try:
        items = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"200-case input is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(items, list) or len(items) != EXPECTED_CASE_COUNT:
        count = len(items) if isinstance(items, list) else "not a list"
        raise ValueError(f"Expected exactly 200 case records, got {count}")

    cases: list[Case] = []
    seen: set[str] = set()
    distribution = {label: 0 for label in EXPECTED_DISTRIBUTION}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"Case at index {index} is not an object")
        missing = {"test_id", "code", "ground_truth_cwe"} - item.keys()
        if missing:
            raise ValueError(f"Case at index {index} is missing {sorted(missing)}")
        test_id, code, label = item["test_id"], item["code"], item["ground_truth_cwe"]
        if not isinstance(test_id, str) or not test_id.strip():
            raise ValueError(f"Case at index {index} has an invalid test_id")
        if test_id in seen:
            raise ValueError(f"Duplicate test_id {test_id!r}")
        seen.add(test_id)
        if not isinstance(code, str) or not code.strip():
            raise ValueError(f"Case {test_id} has empty or non-string code")
        if label is not None and label not in TARGET_CWES:
            raise ValueError(f"Case {test_id} has unsupported ground_truth_cwe {label!r}")
        name = item.get("vulnerability_name")
        if name is not None and not isinstance(name, str):
            raise ValueError(f"Case {test_id} has an invalid vulnerability_name")
        category = label if label is not None else "SAFE-PYTHON"
        distribution[category] += 1
        cases.append(Case(test_id, code, label, name, category))

    if distribution != EXPECTED_DISTRIBUTION:
        raise ValueError(f"Unexpected 200-case label distribution: {distribution}")
    canonical_hash = canonical_dataset_sha256(cases)
    if canonical_hash != expected_canonical_sha256:
        raise ValueError(
            "Canonical 200-case dataset SHA-256 mismatch: "
            f"expected {expected_canonical_sha256}, got {canonical_hash}"
        )
    return cases, {
        "path": str(path.resolve()),
        "file_sha256": file_hash,
        "canonical_sha256": canonical_hash,
        "case_count": len(cases),
        "distribution": distribution,
        "ordered_case_ids_sha256": _sha256(
            "\n".join(case.test_id for case in cases).encode("utf-8")
        ),
    }


def build_user_prompt(code: str, context_value: str) -> str:
    return USER_PROMPT_TEMPLATE.format(context_value=context_value, code=code)


def build_request_kwargs(code: str, context_value: str) -> dict:
    """Build the identical model request envelope for B and C."""
    return {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(code, context_value)},
        ],
        "temperature": TEMPERATURE,
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": SCHEMA_NAME,
                "schema": SecurityReview.model_json_schema(),
                "strict": True,
            },
        },
    }


def parse_model_response(raw_response: str) -> SecurityReview:
    """The single parser and validation path for both controlled modes."""
    return SecurityReview.model_validate_json(raw_response)


def invoke_model(code: str, context_value: str, client) -> ModelCall:
    response = client.chat.completions.create(**build_request_kwargs(code, context_value))
    usage = response.usage
    usage_data = {
        "prompt_tokens": usage.prompt_tokens if usage else None,
        "completion_tokens": usage.completion_tokens if usage else None,
        "total_tokens": usage.total_tokens if usage else None,
    }
    raw_response = response.choices[0].message.content or ""
    try:
        review = parse_model_response(raw_response)
    except Exception as exc:
        return ModelCall(None, raw_response, usage_data, f"{type(exc).__name__}: {exc}")
    return ModelCall(review, raw_response, usage_data)


def normalize_prediction(review: SecurityReview) -> tuple[bool, list[str]]:
    """Common binary decision and CWE extraction for B and C."""
    cwes = sorted({finding.cwe for finding in review.vulnerabilities})
    return bool(review.vulnerabilities), cwes


def _load_rag_components() -> dict:
    """Lazy imports keep B and mock tests independent of FAISS model loading."""
    from rag.analysis.ast_context import extract_code_context
    from rag.retrieval.contextual_retrieval import build_shadow_retrieval, match_context
    from rag.retrieval.cwe_aggregator import aggregate_cwe_results
    from rag_int.rag_llm_integration import format_rag_context
    from rag_int.rag_llm_integration import semantic_search

    return {
        "extract_code_context": extract_code_context,
        "semantic_search": semantic_search,
        "aggregate_cwe_results": aggregate_cwe_results,
        "build_shadow_retrieval": build_shadow_retrieval,
        "match_context": match_context,
        "format_rag_context": format_rag_context,
    }


def _retrieval_result_metadata(result: dict) -> dict:
    chunks = []
    for chunk in result.get("supporting_chunks", []):
        chunks.append({
            key: chunk.get(key)
            for key in ("source", "section", "text", "semantic_score", "security_score",
                        "secure_score", "evidence_weight", "combined_score")
            if key in chunk
        })
    return {
        key: result.get(key)
        for key in ("cwe_id", "cwe_name", "score", "security_score", "secure_score",
                    "suppressed", "vulnerable_evidence_count", "supporting_chunk_count")
    } | {"supporting_chunks": chunks}


def build_rag_context(code: str, *, components: dict | None = None) -> RetrievedContext:
    """Mirror the active retriever while preserving cases AST cannot parse."""
    components = components or _load_rag_components()
    context = components["extract_code_context"](code)
    syntax_valid = context.parse_error is None
    semantic_candidates = components["semantic_search"](code, top_k=RAG_CANDIDATE_K)
    aggregated = components["aggregate_cwe_results"](
        code,
        candidate_k=RAG_CANDIDATE_K,
        top_k=RAG_CWE_TOP_K,
        semantic_candidates=semantic_candidates,
    )

    if syntax_valid:
        shadow = components["build_shadow_retrieval"](
            code, semantic_candidates=semantic_candidates, context=context, top_k=RAG_CWE_TOP_K
        )
        contextual_matches = (
            components["match_context"](context)
            if RAG_CONTEXTUAL_EVIDENCE_ENABLED else []
        )
    else:
        # Semantic retrieval remains available; no AST-derived material is added.
        shadow = []
        contextual_matches = []

    legacy_order = [item["cwe_id"] for item in aggregated]
    shadow_order = [item.cwe_id for item in shadow]
    # The controlled config pins shadow ranking off, so the legacy order is used.
    selected = aggregated
    formatted_results = []
    for result in selected[:RAG_PROMPT_CWE_COUNT]:
        formatted_results.append({
            "cwe_id": result["cwe_id"],
            "cwe_name": result["cwe_name"],
            "score": result["score"],
            "security_score": result["security_score"],
            "vulnerable_evidence_count": result["vulnerable_evidence_count"],
            "supporting_chunks": result.get("supporting_chunks", [])[:RAG_PROMPT_CHUNKS_PER_CWE],
        })
    context_text = components["format_rag_context"](formatted_results, contextual_matches)

    candidates = [{
        key: item.get(key)
        for key in ("cwe_id", "source", "section", "text", "semantic_score",
                    "security_score", "secure_score", "evidence_weight", "combined_score")
    } for item in semantic_candidates]
    parse_error = context.parse_error
    metadata = {
        "candidate_k": RAG_CANDIDATE_K,
        "aggregate_top_k": RAG_CWE_TOP_K,
        "prompt_cwe_count": RAG_PROMPT_CWE_COUNT,
        "prompt_chunks_per_cwe": RAG_PROMPT_CHUNKS_PER_CWE,
        "contextual_evidence_enabled": RAG_CONTEXTUAL_EVIDENCE_ENABLED,
        "shadow_ranking_enabled": RAG_SHADOW_RANKING_ENABLED,
        "syntax_valid": syntax_valid,
        "ast_context_available": syntax_valid,
        "ast_parse_error": ({
            "message": parse_error.message,
            "line": parse_error.line,
            "column": parse_error.column,
        } if parse_error else None),
        "contextual_match_count": len(contextual_matches),
        "legacy_candidate_order": legacy_order,
        "shadow_candidate_order": shadow_order,
        "selected_candidate_order": [item["cwe_id"] for item in selected],
        "semantic_candidates": candidates,
        "aggregated_results": [_retrieval_result_metadata(item) for item in aggregated],
        "contextual_matches": [asdict(item) for item in contextual_matches],
    }
    return RetrievedContext(context_text, metadata)


def _git_revision(root: Path = ROOT) -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, check=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def _git_dirty(root: Path = ROOT) -> bool | None:
    try:
        result = subprocess.run(["git", "status", "--porcelain"], cwd=root, check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        return bool(result.stdout.strip())
    except (OSError, subprocess.CalledProcessError):
        return None


def _artifact_hash(path: Path) -> str | None:
    try:
        return _sha256(path.read_bytes()) if path.is_file() else None
    except OSError:
        return None


def _validate_retrieval_artifacts(
    artifact_paths: dict[str, Path] | None = None,
    *,
    hash_function: Callable[[Path], str | None] | None = None,
) -> dict[str, dict[str, str]]:
    """Fail closed unless every required RAG artifact is readable and hashable."""
    paths = RAG_ARTIFACT_PATHS if artifact_paths is None else artifact_paths
    hasher = _artifact_hash if hash_function is None else hash_function
    verified = {}
    for artifact_name in ("faiss_index", "metadata"):
        path = paths.get(artifact_name)
        if path is None:
            raise RuntimeError(f"Required RAG artifact '{artifact_name}' has no configured path")
        path = Path(path)
        if not path.is_file():
            raise RuntimeError(f"Required RAG artifact '{artifact_name}' is missing or not a file: {path}")
        try:
            digest = hasher(path)
        except Exception as exc:
            raise RuntimeError(f"Could not read/hash required RAG artifact '{artifact_name}' at {path}: {type(exc).__name__}: {exc}") from exc
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
            raise RuntimeError(f"Required RAG artifact '{artifact_name}' has an unavailable or invalid SHA-256 at {path}")
        verified[artifact_name] = {"path": str(path.resolve()), "sha256": digest.lower()}
    return verified


def _prompt_hashes() -> dict:
    schema = SecurityReview.model_json_schema()
    schema_bytes = json.dumps(schema, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return {
        "system_prompt_sha256": _sha256(SYSTEM_PROMPT.encode("utf-8")),
        "user_template_sha256": _sha256(USER_PROMPT_TEMPLATE.encode("utf-8")),
        "response_schema_sha256": _sha256(schema_bytes),
    }


def _safe_run_id(run_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", run_id or ""):
        raise ValueError("run_id must contain only letters, digits, dot, underscore, or hyphen")
    return run_id


def _write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _add_complete_binary_metrics(metrics: dict) -> dict:
    """Add specificity, FPR/FNR, and MCC missing from the legacy report helper."""
    overall = metrics["overall"]
    tp, fp = overall["tp"], overall["fp"]
    fn, tn = overall["fn"], overall["tn"]
    overall.update({
        "specificity": tn / (tn + fp) if tn + fp else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
    })
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    overall["mcc"] = ((tp * tn - fp * fn) / denominator) if denominator else 0.0
    return metrics


def execute_mode(
    mode: str,
    *,
    run_id: str,
    requester: Callable[[str, str], ModelCall] | None,
    dataset_path: Path = DATASET_PATH,
    results_root: Path = OUTPUT_ROOT,
    retrieval_builder: Callable[[str], RetrievedContext] = build_rag_context,
    source_revision: str | None = None,
    key_aliases: list[str] | None = None,
) -> Path:
    """Run B or C in a new output directory; `requester` is injectable for mocks."""
    if mode not in {"B", "C"}:
        raise ValueError("mode must be 'B' or 'C'")
    if llm_service.MODEL != MODEL:
        raise RuntimeError(f"Shared service model drift: expected {MODEL}, found {llm_service.MODEL}")
    if requester is None:
        raise RuntimeError("A requester is required; live API use is only wired by the explicit CLI flag")
    run_id = _safe_run_id(run_id)
    cases, dataset_info = load_controlled_dataset(dataset_path)
    # This independent preflight guard deliberately runs before creating an
    # output directory and cannot be bypassed by absent config/hash fields.
    verified_retrieval_artifacts = _validate_retrieval_artifacts() if mode == "C" else {}
    results_root = Path(results_root).resolve()
    run_dir = results_root / ("B-controlled-llm-only" if mode == "B" else "C-controlled-rag-llm") / run_id
    historical_roots = (
        ROOT / "evaluation" / "results" / "llm_only",
        ROOT / "evaluation" / "results" / "rag_llm",
    )
    if any(run_dir.is_relative_to(protected.resolve()) for protected in historical_roots):
        raise ValueError("Controlled run output cannot be placed under historical evaluation directories")
    # Exclusive creation prevents resuming over or replacing any prior artifact.
    run_dir.mkdir(parents=True, exist_ok=False)

    schema_hashes = _prompt_hashes()
    config = {
        "experiment": "controlled-rag-ablation",
        "mode": mode,
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_revision": source_revision or _git_revision(),
        "git_commit": source_revision or _git_revision(),
        "git_dirty_worktree": _git_dirty(),
        "source_files_sha256": {
            str(path.relative_to(ROOT)): _sha256(path.read_bytes())
            for path in (
                Path(__file__),
                ROOT / "rag_int" / "llm_service.py",
                ROOT / "rag_int" / "rag_llm_integration.py",
                ROOT / "rag" / "analysis" / "ast_context.py",
                ROOT / "rag" / "retrieval" / "contextual_retrieval.py",
                ROOT / "rag" / "retrieval" / "cwe_aggregator.py",
                ROOT / "rag" / "retrieval" / "hybrid_retriever.py",
                ROOT / "rag" / "retrieval" / "security_profiles.py",
            )
        },
        "retrieval_artifacts": verified_retrieval_artifacts,
        "retrieval_artifacts_sha256": {
            name: artifact["sha256"] for name, artifact in verified_retrieval_artifacts.items()
        },
        "dataset": dataset_info,
        "model": MODEL,
        "temperature": TEMPERATURE,
        "request_options": {"max_tokens": None, "top_p": None, "seed": None},
        "system_prompt_version": PROMPT_VERSION,
        "parser_version": PARSER_VERSION,
        "binary_decision": "bool(parsed_review.vulnerabilities)",
        "request_schema_name": SCHEMA_NAME,
        **schema_hashes,
        "request_settings": {"concurrency": 1, "max_retries": 5, "max_rpm": 30,
                             "key_aliases_configured": list(key_aliases or [])},
        "retrieval": ({
            "enabled": False,
            "context_value": NO_CONTEXT,
        } if mode == "B" else {
            "enabled": True,
            "embedding_model": "all-MiniLM-L6-v2",
            "vector_store": "FAISS dynamic_index.faiss / dynamic_metadata.json",
            "candidate_k": RAG_CANDIDATE_K,
            "aggregate_top_k": RAG_CWE_TOP_K,
            "prompt_cwe_count": RAG_PROMPT_CWE_COUNT,
            "prompt_chunks_per_cwe": RAG_PROMPT_CHUNKS_PER_CWE,
            "contextual_evidence_enabled": RAG_CONTEXTUAL_EVIDENCE_ENABLED,
            "shadow_ranking_enabled": RAG_SHADOW_RANKING_ENABLED,
            "similarity_threshold": None,
        }),
        "planned_cases": len(cases),
        "case_order_sha256": dataset_info["ordered_case_ids_sha256"],
        "status": "running",
    }
    _write_json(run_dir / "run_config.json", config)
    raw_path = run_dir / "raw_results.jsonl"
    records = []
    start = time.perf_counter()
    with raw_path.open("x", encoding="utf-8", newline="\n") as stream:
        for index, case in enumerate(cases):
            started = time.perf_counter()
            context_value = NO_CONTEXT
            retrieval_metadata = None
            outcome = None
            error = None
            request_provenance = None
            status = "failed"
            parse_status = "not_attempted"
            if mode == "C":
                try:
                    retrieved = retrieval_builder(case.code)
                    context_value = retrieved.text
                    retrieval_metadata = retrieved.metadata
                except Exception as exc:
                    error = f"retrieval {type(exc).__name__}: {exc}"
            if error is None:
                try:
                    outcome = requester(case.code, context_value)
                    if not isinstance(outcome, ModelCall):
                        raise TypeError("requester must return ModelCall")
                    if outcome.review is None:
                        status, parse_status = "invalid_response", "invalid"
                        error = outcome.parse_error or "response did not parse"
                    else:
                        status, parse_status = "completed", "valid"
                except Exception as exc:
                    error = f"request {type(exc).__name__}: {redact(exc)}"
                    request_provenance = getattr(exc, "request_provenance", None)

            vulnerable = cwes = structured = None
            if outcome and outcome.review is not None:
                vulnerable, cwes = normalize_prediction(outcome.review)
                structured = outcome.review.model_dump(mode="json")
            user_prompt = build_user_prompt(case.code, context_value)
            record = {
                "test_id": case.test_id,
                "case_index": index,
                "execution_mode": mode,
                "ground_truth_cwe": case.ground_truth_cwe,
                "category": case.category,
                "code_sha256": _sha256(case.code.encode("utf-8")),
                "predicted_vulnerable": vulnerable,
                "predicted_cwes": cwes,
                "predicted_class": ("SAFE-PYTHON" if not cwes else cwes[0] if len(cwes) == 1 else "MULTIPLE") if cwes is not None else "INVALID",
                "structured_prediction": structured,
                "raw_response": outcome.raw_response if outcome else None,
                "status": status,
                "parsing_status": parse_status,
                "error": error,
                "latency_seconds": time.perf_counter() - started,
                "llm_metadata": (outcome.usage if outcome else None),
                "request_provenance": request_provenance or ({
                    "retry_count": outcome.retry_count,
                    "key_alias": outcome.key_alias,
                    "aliases_used": list(outcome.aliases_used),
                    "failed_attempts": list(outcome.failed_attempts),
                } if outcome else None),
                "context_value": context_value,
                "context_sha256": _sha256(context_value.encode("utf-8")),
                "user_prompt_sha256": _sha256(user_prompt.encode("utf-8")),
                "retrieval_metadata": retrieval_metadata,
            }
            records.append(record)
            stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()

    metrics = _add_complete_binary_metrics(calculate_metrics(records, total_cases=len(cases)))
    write_reports(run_dir, records, metrics)
    config.update({
        "status": "complete" if len(records) == len(cases) else "incomplete",
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": time.perf_counter() - start,
        "completed_records": len(records),
        "valid_predictions": metrics["overall"]["successfully_evaluated"],
        "failed_cases": metrics["overall"]["failed_cases"],
        "invalid_response_cases": metrics["overall"]["invalid_or_unparseable"],
    })
    _write_json(run_dir / "run_config.json", config)
    return run_dir


def execute_failed_case_retry(
    *,
    source_run_id: str,
    run_id: str,
    requester: Callable[[str, str], ModelCall] | None,
    dataset_path: Path = DATASET_PATH,
    results_root: Path = OUTPUT_ROOT,
    retrieval_builder: Callable[[str], RetrievedContext] = build_rag_context,
    source_revision: str | None = None,
    key_aliases: list[str] | None = None,
) -> Path:
    """Retry only failed/invalid cases from a completed C run into a new run dir.

    This produces diagnostic retry output. It never edits or merges into the
    source run and is not an authoritative 200-case experiment by itself.
    """
    if requester is None:
        raise RuntimeError("A requester is required; live API use is only wired by the explicit CLI flag")
    if llm_service.MODEL != MODEL:
        raise RuntimeError(f"Shared service model drift: expected {MODEL}, found {llm_service.MODEL}")
    source_run_id = _safe_run_id(source_run_id)
    run_id = _safe_run_id(run_id)
    cases, dataset_info = load_controlled_dataset(dataset_path)
    case_by_id = {case.test_id: (index, case) for index, case in enumerate(cases)}

    source_dir = Path(results_root).resolve() / "C-controlled-rag-llm" / source_run_id
    config_path = source_dir / "run_config.json"
    raw_path = source_dir / "raw_results.jsonl"
    if not config_path.is_file() or not raw_path.is_file():
        raise ValueError(f"Source C run is missing required artifacts: {source_dir}")
    source_config = json.loads(config_path.read_text(encoding="utf-8"))
    if (source_config.get("experiment") != "controlled-rag-ablation"
            or source_config.get("run_id") != source_run_id
            or source_config.get("mode") != "C"
            or source_config.get("status") != "complete"):
        raise ValueError("Failed-case retry requires a completed C source run")

    dataset = source_config.get("dataset") or {}
    for key in ("file_sha256", "canonical_sha256", "case_count", "ordered_case_ids_sha256"):
        if dataset.get(key) != dataset_info.get(key):
            raise ValueError(f"Source C run dataset mismatch for {key}")
    expected_hashes = _prompt_hashes()
    expected_config = {
        "model": MODEL,
        "temperature": TEMPERATURE,
        "request_options": {"max_tokens": None, "top_p": None, "seed": None},
        "system_prompt_version": PROMPT_VERSION,
        "parser_version": PARSER_VERSION,
        "binary_decision": "bool(parsed_review.vulnerabilities)",
        "request_schema_name": SCHEMA_NAME,
        **expected_hashes,
    }
    for key, expected in expected_config.items():
        if source_config.get(key) != expected:
            raise ValueError(f"Source C run is incompatible with current settings: {key}")
    source_request_settings = source_config.get("request_settings") or {}
    for key, expected in {"concurrency": 1, "max_retries": 5, "max_rpm": 30}.items():
        if source_request_settings.get(key) != expected:
            raise ValueError(f"Source C run is incompatible with current request policy: {key}")
    expected_retrieval = {
        "enabled": True,
        "embedding_model": "all-MiniLM-L6-v2",
        "vector_store": "FAISS dynamic_index.faiss / dynamic_metadata.json",
        "candidate_k": RAG_CANDIDATE_K,
        "aggregate_top_k": RAG_CWE_TOP_K,
        "prompt_cwe_count": RAG_PROMPT_CWE_COUNT,
        "prompt_chunks_per_cwe": RAG_PROMPT_CHUNKS_PER_CWE,
        "contextual_evidence_enabled": RAG_CONTEXTUAL_EVIDENCE_ENABLED,
        "shadow_ranking_enabled": RAG_SHADOW_RANKING_ENABLED,
        "similarity_threshold": None,
    }
    source_retrieval = source_config.get("retrieval") or {}
    for key, expected in expected_retrieval.items():
        if source_retrieval.get(key) != expected:
            raise ValueError(f"Source C run is incompatible with current retrieval settings: {key}")

    source_records = []
    with raw_path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                source_records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in source raw results line {line_number}") from exc
    if len(source_records) != EXPECTED_CASE_COUNT:
        raise ValueError(f"Source C run must contain 200 records; found {len(source_records)}")
    expected_ids = [case.test_id for case in cases]
    source_ids = [row.get("test_id") for row in source_records]
    if source_ids != expected_ids:
        raise ValueError("Source C run case IDs/order do not match the pinned dataset")

    retry_cases = []
    for source_row in source_records:
        case_id = source_row["test_id"]
        index, case = case_by_id[case_id]
        if source_row.get("ground_truth_cwe") != case.ground_truth_cwe:
            raise ValueError(f"Source C run label mismatch for {case_id}")
        if source_row.get("code_sha256") != _sha256(case.code.encode("utf-8")):
            raise ValueError(f"Source C run code hash mismatch for {case_id}")
        valid = (
            source_row.get("status") == "completed"
            and source_row.get("parsing_status") == "valid"
            and isinstance(source_row.get("predicted_vulnerable"), bool)
        )
        if not valid:
            retry_cases.append((index, case, source_row))
    if not retry_cases:
        raise ValueError("Source C run has no failed or invalid cases to retry")

    verified_artifacts = _validate_retrieval_artifacts()
    source_artifact_hashes = source_config.get("retrieval_artifacts_sha256") or {}
    actual_artifact_hashes = {name: artifact["sha256"] for name, artifact in verified_artifacts.items()}
    if source_artifact_hashes != actual_artifact_hashes:
        raise ValueError("Current RAG artifact hashes differ from the source C run; retry refused")

    out_root = Path(results_root).resolve() / "C-controlled-rag-llm-retries"
    run_dir = out_root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    retry_ids = [case.test_id for _, case, _ in retry_cases]
    retry_config = {
        **{key: value for key, value in source_config.items()
           if key not in {"status", "completed_at", "elapsed_seconds", "completed_records",
                          "valid_predictions", "failed_cases", "invalid_response_cases"}},
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_revision": source_revision or _git_revision(),
        "git_commit": source_revision or _git_revision(),
        "git_dirty_worktree": _git_dirty(),
        "source_files_sha256": {
            str(path.relative_to(ROOT)): _sha256(path.read_bytes())
            for path in (
                Path(__file__),
                ROOT / "rag_int" / "llm_service.py",
                ROOT / "rag_int" / "rag_llm_integration.py",
                ROOT / "rag" / "analysis" / "ast_context.py",
                ROOT / "rag" / "retrieval" / "contextual_retrieval.py",
                ROOT / "rag" / "retrieval" / "cwe_aggregator.py",
                ROOT / "rag" / "retrieval" / "hybrid_retriever.py",
                ROOT / "rag" / "retrieval" / "security_profiles.py",
            )
        },
        "retry_run": True,
        "retry_source_run_id": source_run_id,
        "retry_source_config_sha256": _sha256(config_path.read_bytes()),
        "retry_source_raw_results_sha256": _sha256(raw_path.read_bytes()),
        "retry_case_ids": retry_ids,
        "planned_cases": len(retry_cases),
        "case_order_sha256": _sha256("\n".join(retry_ids).encode("utf-8")),
        "retrieval_artifacts": verified_artifacts,
        "retrieval_artifacts_sha256": actual_artifact_hashes,
        "request_settings": {
            **(source_config.get("request_settings") or {}),
            "key_aliases_configured": list(key_aliases or []),
        },
        "status": "running",
    }
    _write_json(run_dir / "run_config.json", retry_config)
    records = []
    start = time.perf_counter()
    retry_raw_path = run_dir / "raw_results.jsonl"
    with retry_raw_path.open("x", encoding="utf-8", newline="\n") as stream:
        for index, case, source_row in retry_cases:
            started = time.perf_counter()
            status, parse_status = "failed", "not_attempted"
            error = None
            outcome = None
            retrieved = None
            request_provenance = None
            try:
                retrieved = retrieval_builder(case.code)
                outcome = requester(case.code, retrieved.text)
                if not isinstance(outcome, ModelCall):
                    raise TypeError("requester must return ModelCall")
                if outcome.review is None:
                    status, parse_status = "invalid_response", "invalid"
                    error = outcome.parse_error or "response did not parse"
                else:
                    status, parse_status = "completed", "valid"
            except Exception as exc:
                error = f"retry {type(exc).__name__}: {redact(exc)}"
                request_provenance = getattr(exc, "request_provenance", None)
            vulnerable = cwes = structured = None
            if outcome and outcome.review is not None:
                vulnerable, cwes = normalize_prediction(outcome.review)
                structured = outcome.review.model_dump(mode="json")
            context_value = retrieved.text if retrieved else ""
            user_prompt = build_user_prompt(case.code, context_value)
            record = {
                "test_id": case.test_id,
                "case_index": index,
                "execution_mode": "C",
                "ground_truth_cwe": case.ground_truth_cwe,
                "category": case.category,
                "code_sha256": _sha256(case.code.encode("utf-8")),
                "predicted_vulnerable": vulnerable,
                "predicted_cwes": cwes,
                "predicted_class": ("SAFE-PYTHON" if not cwes else cwes[0] if len(cwes) == 1 else "MULTIPLE") if cwes is not None else "INVALID",
                "structured_prediction": structured,
                "raw_response": outcome.raw_response if outcome else None,
                "status": status,
                "parsing_status": parse_status,
                "error": error,
                "latency_seconds": time.perf_counter() - started,
                "llm_metadata": outcome.usage if outcome else None,
                "request_provenance": request_provenance or ({
                    "retry_count": outcome.retry_count,
                    "key_alias": outcome.key_alias,
                    "aliases_used": list(outcome.aliases_used),
                    "failed_attempts": list(outcome.failed_attempts),
                } if outcome else None),
                "context_value": context_value,
                "context_sha256": _sha256(context_value.encode("utf-8")),
                "user_prompt_sha256": _sha256(user_prompt.encode("utf-8")),
                "retrieval_metadata": retrieved.metadata if retrieved else None,
                "retry_of_status": source_row.get("status"),
                "retry_of_error": source_row.get("error"),
            }
            records.append(record)
            stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()
    metrics = _add_complete_binary_metrics(calculate_metrics(records, total_cases=len(retry_cases)))
    write_reports(run_dir, records, metrics)
    retry_config.update({
        "status": "complete" if len(records) == len(retry_cases) else "incomplete",
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": time.perf_counter() - start,
        "completed_records": len(records),
        "valid_predictions": metrics["overall"]["successfully_evaluated"],
        "failed_cases": metrics["overall"]["failed_cases"],
        "invalid_response_cases": metrics["overall"]["invalid_or_unparseable"],
        "unresolved_case_ids": [row["test_id"] for row in records if row["status"] != "completed" or row["parsing_status"] != "valid"],
    })
    _write_json(run_dir / "run_config.json", retry_config)
    return run_dir


def make_groq_requester(*, max_retries: int = 5, max_rpm: int = 30):
    """Build the explicit live requester. Do not call from mock-only tests."""
    keys = load_keys()
    if not keys:
        raise RuntimeError("No enabled Groq API keys configured")
    pool = GroqKeyPool(keys, max_retries=max_retries, max_rpm=max_rpm)

    def requester(code: str, context_value: str) -> ModelCall:
        failed_attempts = []
        def attempt(client):
            try:
                return invoke_model(code, context_value, client)
            except Exception as exc:
                failed_attempts.append({
                    "exception_type": type(exc).__name__,
                    "status_code": getattr(exc, "status_code", None),
                    "message": redact(exc, [key.secret for key in keys]),
                })
                raise
        try:
            result, alias, retries, aliases_used = pool.call(attempt)
        except ProviderFailure as exc:
            failed_aliases = list(getattr(exc, "aliases_used", []))
            for index, failure in enumerate(failed_attempts):
                failure["key_alias"] = failed_aliases[index] if index < len(failed_aliases) else None
            exc.request_provenance = {
                "retry_count": getattr(exc, "attempts", 0),
                "key_alias": getattr(exc, "alias", None),
                "aliases_used": list(getattr(exc, "aliases_used", [])),
                "failed_attempts": failed_attempts,
            }
            raise
        for index, failure in enumerate(failed_attempts):
            failure["key_alias"] = aliases_used[index] if index < len(aliases_used) - 1 else None
        return dataclass_replace(result, retry_count=retries, key_alias=alias,
                                 aliases_used=tuple(aliases_used),
                                 failed_attempts=tuple(failed_attempts))

    requester.key_aliases = pool.aliases  # type: ignore[attr-defined]
    return requester


def compare_modes(b_records: list[dict], c_records: list[dict]) -> dict:
    """Return an authoritative complete-pair comparison; partial runs are rejected."""
    b_ids = [row["test_id"] for row in b_records]
    c_ids = [row["test_id"] for row in c_records]
    if b_ids != c_ids:
        raise ValueError("B and C must contain exactly the same test IDs in the same order")
    for index, (b, c) in enumerate(zip(b_records, c_records)):
        if b.get("ground_truth_cwe") != c.get("ground_truth_cwe"):
            raise ValueError(f"Ground-truth mismatch for paired case {b_ids[index]}")
        if b.get("code_sha256") != c.get("code_sha256"):
            raise ValueError(f"Code mismatch for paired case {b_ids[index]}")
    if len(b_records) != EXPECTED_CASE_COUNT or len(c_records) != EXPECTED_CASE_COUNT:
        raise ValueError(f"Authoritative comparison requires exactly {EXPECTED_CASE_COUNT} cases per mode; found B={len(b_records)}, C={len(c_records)}")
    invalid = [(b.get("test_id"), b.get("status"), c.get("status"))
               for b, c in zip(b_records, c_records)
               if b.get("status") != "completed" or c.get("status") != "completed"
               or b.get("parsing_status") != "valid" or c.get("parsing_status") != "valid"
               or not isinstance(b.get("predicted_vulnerable"), bool)
               or not isinstance(c.get("predicted_vulnerable"), bool)]
    if invalid:
        raise ValueError(f"Authoritative comparison requires 200/200 valid paired predictions; {len(invalid)} cases failed or were invalid (first: {invalid[:5]})")
    pairs = list(zip(b_records, c_records))
    b_wins = c_wins = ties = 0
    for b, c in pairs:
        truth = b.get("ground_truth_cwe") is not None
        b_correct = b.get("predicted_vulnerable") is truth
        c_correct = c.get("predicted_vulnerable") is truth
        if b_correct == c_correct:
            ties += 1
        elif c_correct:
            c_wins += 1
        else:
            b_wins += 1
    return {
        "planned_cases": len(b_ids),
        "paired_valid_cases": len(pairs),
        "B_denominator": len(pairs), "C_denominator": len(pairs),
        "C_correct_only": c_wins,
        "B_correct_only": b_wins,
        "ties": ties,
        "case_disagreements": [{
            "test_id": b["test_id"], "ground_truth_label": b.get("ground_truth_cwe") or "SAFE-PYTHON",
            "B_prediction": b["predicted_vulnerable"], "C_prediction": c["predicted_vulnerable"],
            "B_CWEs": b.get("predicted_cwes", []), "C_CWEs": c.get("predicted_cwes", []),
            "B_failed_or_invalid": False, "C_failed_or_invalid": False,
        } for b, c in pairs if b.get("predicted_vulnerable") != c.get("predicted_vulnerable")
            or b.get("predicted_cwes") != c.get("predicted_cwes")],
        "exact_cwe_disagreements": [{"test_id": b["test_id"], "ground_truth_label": b.get("ground_truth_cwe") or "SAFE-PYTHON",
            "B_CWEs": b.get("predicted_cwes", []), "C_CWEs": c.get("predicted_cwes", [])}
            for b, c in pairs if b.get("predicted_cwes") != c.get("predicted_cwes")],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the isolated controlled RAG ablation")
    parser.add_argument("--mode", choices=("B", "C"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--retry-failed-from", help="Retry failed/invalid cases from a completed C run into a new isolated run")
    parser.add_argument("--live-api", action="store_true",
                        help="Required to permit Groq API calls; never used in mock tests")
    args = parser.parse_args(argv)
    if bool(args.mode) == bool(args.retry_failed_from):
        parser.error("specify either --mode B|C or --retry-failed-from SOURCE_C_RUN_ID")
    if not args.live_api:
        parser.error("execution requires --live-api; use the mock tests for local validation")
    if llm_service.MODEL != MODEL:
        parser.error(f"Configured model drift: expected {MODEL}, found {llm_service.MODEL}")
    load_dotenv(ROOT / ".env", override=False)
    load_dotenv(ROOT / "evaluation" / ".env.local", override=False)
    requester = make_groq_requester()
    if args.retry_failed_from:
        run_dir = execute_failed_case_retry(
            source_run_id=args.retry_failed_from,
            run_id=args.run_id,
            requester=requester,
            key_aliases=getattr(requester, "key_aliases", []),
        )
    else:
        run_dir = execute_mode(
            args.mode,
            run_id=args.run_id,
            requester=requester,
            key_aliases=getattr(requester, "key_aliases", []),
        )
    print(f"Controlled ablation output: {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
