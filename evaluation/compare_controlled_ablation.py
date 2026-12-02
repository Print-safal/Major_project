"""Offline, complete-pair comparison for controlled B/C runs."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from evaluation.controlled_ablation import (
    OUTPUT_ROOT, TARGET_CWES, EXPECTED_CASE_COUNT, compare_modes,
    load_controlled_dataset,
)


MATCHED_CONFIG_FIELDS = (
    "source_revision", "git_commit", "git_dirty_worktree", "source_files_sha256",
    "dataset", "case_order_sha256", "model", "temperature", "request_options",
    "request_settings",
    "system_prompt_sha256", "user_template_sha256", "response_schema_sha256",
    "system_prompt_version", "parser_version", "binary_decision", "request_schema_name",
)


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _binary_metrics(rows: list[dict], positive) -> dict:
    tp = fp = fn = tn = 0
    for row in rows:
        truth = positive(row, True)
        pred = positive(row, False)
        if truth and pred: tp += 1
        elif not truth and pred: fp += 1
        elif truth and not pred: fn += 1
        else: tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        "denominator": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": (tp + tn) / len(rows) if rows else 0.0,
        "precision": precision, "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "specificity": specificity,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
        "mcc": (tp * tn - fp * fn) / denominator if denominator else 0.0,
        "confusion_matrix": {"labels": ["negative", "positive"], "tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _exact_mcnemar(b_records: list[dict], c_records: list[dict]) -> dict:
    b_only = c_only = 0
    for b, c in zip(b_records, c_records):
        truth = b.get("ground_truth_cwe") is not None
        b_correct = b["predicted_vulnerable"] == truth
        c_correct = c["predicted_vulnerable"] == truth
        if b_correct and not c_correct: b_only += 1
        if c_correct and not b_correct: c_only += 1
    n = b_only + c_only
    tail = sum(math.comb(n, k) for k in range(min(b_only, c_only) + 1)) / (2 ** n) if n else 0.5
    return {"B_correct_only": b_only, "C_correct_only": c_only,
            "discordant_pairs": n, "two_sided_exact_p": min(1.0, 2 * tail),
            "interpretation": "Exact conditional McNemar test on paired correctness; descriptive for this fixed benchmark."}


def _per_cwe(rows: list[dict]) -> dict:
    result = {}
    for cwe in sorted(TARGET_CWES):
        result[cwe] = _binary_metrics(rows, lambda row, truth: (
            row.get("ground_truth_cwe") == cwe if truth else cwe in (row.get("predicted_cwes") or [])
        ))
    return result


def compare_run_directories(b_run_dir: Path, c_run_dir: Path, *, output_dir: Path = OUTPUT_ROOT) -> dict:
    b_run_dir, c_run_dir, output_dir = map(Path, (b_run_dir, c_run_dir, output_dir))
    b_config = _read_json(b_run_dir / "run_config.json")
    c_config = _read_json(c_run_dir / "run_config.json")
    for field in MATCHED_CONFIG_FIELDS:
        if b_config.get(field) != c_config.get(field):
            raise ValueError(f"B/C run config mismatch for {field}")
    if b_config.get("mode") != "B" or c_config.get("mode") != "C":
        raise ValueError("Run directories must contain B then C configurations")
    if (b_config.get("retrieval", {}).get("enabled") is not False
            or c_config.get("retrieval", {}).get("enabled") is not True
            or c_config.get("retrieval", {}).get("contextual_evidence_enabled") is not True
            or c_config.get("retrieval", {}).get("shadow_ranking_enabled") is not False):
        raise ValueError("B/C retrieval configuration does not match the controlled ablation design")
    for label, config in (("B", b_config), ("C", c_config)):
        if config.get("status") != "complete":
            raise ValueError(f"{label} run is not complete (status={config.get('status')!r})")
        dataset = config.get("dataset") or {}
        if dataset.get("case_count") != EXPECTED_CASE_COUNT:
            raise ValueError(f"{label} dataset must contain exactly {EXPECTED_CASE_COUNT} cases")
        if config.get("valid_predictions") != EXPECTED_CASE_COUNT:
            raise ValueError(f"{label} run has {config.get('valid_predictions')}/200 valid predictions; authoritative comparison requires 200/200")
    b_records = _read_jsonl(b_run_dir / "raw_results.jsonl")
    c_records = _read_jsonl(c_run_dir / "raw_results.jsonl")
    expected_cases, verified_dataset = load_controlled_dataset()
    expected_ids = [case.test_id for case in expected_cases]
    if b_config["dataset"] != verified_dataset or c_config["dataset"] != verified_dataset:
        raise ValueError("Run dataset hashes/identity do not match the pinned recovered 200-case dataset")
    if [row.get("test_id") for row in b_records] != expected_ids or [row.get("test_id") for row in c_records] != expected_ids:
        raise ValueError("Run records do not match the pinned dataset case IDs in canonical order")
    expected_labels = [case.ground_truth_cwe for case in expected_cases]
    if [row.get("ground_truth_cwe") for row in b_records] != expected_labels or [row.get("ground_truth_cwe") for row in c_records] != expected_labels:
        raise ValueError("Run labels do not match the pinned dataset labels in canonical order")
    paired = compare_modes(b_records, c_records)
    b_overall = _binary_metrics(b_records, lambda row, truth: (
        row.get("ground_truth_cwe") is not None if truth else row.get("predicted_vulnerable")
    ))
    c_overall = _binary_metrics(c_records, lambda row, truth: (
        row.get("ground_truth_cwe") is not None if truth else row.get("predicted_vulnerable")
    ))
    result = {
        "experiment": "controlled-rag-ablation", "authoritative": True,
        "B_run_id": b_config["run_id"], "C_run_id": c_config["run_id"],
        "dataset": b_config["dataset"], "matched_config_fields": list(MATCHED_CONFIG_FIELDS),
        "coverage": {"planned": EXPECTED_CASE_COUNT, "B_valid": len(b_records), "C_valid": len(c_records), "paired_valid": paired["paired_valid_cases"]},
        "B_metrics": b_overall, "C_metrics": c_overall,
        "B_per_cwe": _per_cwe(b_records), "C_per_cwe": _per_cwe(c_records),
        "paired": paired, "mcnemar_exact": _exact_mcnemar(b_records, c_records),
        "statistical_limitations": "McNemar tests paired binary correctness only. No bootstrap interval is reported: this is a fixed, stratified benchmark and resampling it would not establish population uncertainty.",
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path, markdown_path = output_dir / "paired_comparison.json", output_dir / "paired_comparison.md"
    if json_path.exists() or markdown_path.exists():
        raise FileExistsError(f"Comparison output already exists under {output_dir}")
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md = ["# Controlled RAG Ablation: Paired Comparison", "",
          f"- B run: `{result['B_run_id']}`", f"- C run: `{result['C_run_id']}`",
          f"- Valid paired coverage: {paired['paired_valid_cases']} / {paired['planned_cases']}",
          f"- Metric denominator: {b_overall['denominator']} cases for both modes",
          f"- C-only correct: {paired['C_correct_only']}", f"- B-only correct: {paired['B_correct_only']}",
          f"- Ties: {paired['ties']}", "", "## Overall paired binary metrics", "",
          "| Metric | B: controlled LLM-only | C: controlled RAG+LLM |", "|---|---:|---:|"]
    for key in ("tp", "fp", "fn", "tn", "accuracy", "precision", "recall", "f1", "specificity", "false_positive_rate", "false_negative_rate", "mcc"):
        md.append(f"| {key} | {b_overall[key]} | {c_overall[key]} |")
    md += ["", "## Per-CWE metrics", "", "| CWE | B TP/FP/FN/TN | B F1 | C TP/FP/FN/TN | C F1 |", "|---|---:|---:|---:|---:|"]
    for cwe in sorted(TARGET_CWES):
        bm, cm = result["B_per_cwe"][cwe], result["C_per_cwe"][cwe]
        md.append(f"| {cwe} | {bm['tp']}/{bm['fp']}/{bm['fn']}/{bm['tn']} | {bm['f1']:.4f} | {cm['tp']}/{cm['fp']}/{cm['fn']}/{cm['tn']} | {cm['f1']:.4f} |")
    md += ["", "## Case disagreements", "", "| Test ID | Truth | B prediction / CWEs | C prediction / CWEs | Failed or invalid |", "|---|---|---|---|---|"]
    for row in paired["case_disagreements"]:
        md.append(f"| {row['test_id']} | {row['ground_truth_label']} | {row['B_prediction']} / {row['B_CWEs']} | {row['C_prediction']} / {row['C_CWEs']} | B={row['B_failed_or_invalid']}, C={row['C_failed_or_invalid']} |")
    md += ["", f"Exact CWE disagreement cases: {len(paired['exact_cwe_disagreements'])}.",
           f"McNemar exact two-sided p-value: {result['mcnemar_exact']['two_sided_exact_p']} ({result['mcnemar_exact']['discordant_pairs']} discordant correctness pairs).",
           "", result["statistical_limitations"], "This comparison is descriptive for the frozen benchmark and does not establish generalization."]
    markdown_path.write_text("\n".join(md) + "\n", encoding="utf-8")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Compare completed controlled B and C runs without API calls")
    parser.add_argument("--b-run-id", required=True)
    parser.add_argument("--c-run-id", required=True)
    args = parser.parse_args(argv)
    b_dir = OUTPUT_ROOT / "B-controlled-llm-only" / args.b_run_id
    c_dir = OUTPUT_ROOT / "C-controlled-rag-llm" / args.c_run_id
    result = compare_run_directories(b_dir, c_dir)
    print(f"Paired valid cases: {result['paired']['paired_valid_cases']}/{result['paired']['planned_cases']}")
    print(f"Comparison written under {OUTPUT_ROOT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
