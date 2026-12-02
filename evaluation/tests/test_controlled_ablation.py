from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from unittest.mock import patch

from evaluation.controlled_ablation import (
    DATASET_PATH,
    EXPECTED_CANONICAL_DATASET_SHA256,
    EXPECTED_DATASET_FILE_SHA256,
    ModelCall,
    MODEL,
    NO_CONTEXT,
    RAG_ARTIFACT_PATHS,
    RAG_CONTEXTUAL_EVIDENCE_ENABLED,
    RAG_SHADOW_RANKING_ENABLED,
    RetrievedContext,
    ROOT,
    build_rag_context,
    build_request_kwargs,
    build_user_prompt,
    compare_modes,
    execute_mode,
    invoke_model,
    load_controlled_dataset,
    normalize_prediction,
    parse_model_response,
    _validate_retrieval_artifacts,
)
from evaluation.compare_controlled_ablation import compare_run_directories
from rag_int.llm_service import SecurityReview


def _safe_response():
    return json.dumps({"vulnerable": False, "vulnerabilities": []})


def _workspace_tempdir():
    # Keep all test writes inside the explicitly writable project workspace.
    return tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2])


class DatasetIdentityTests(unittest.TestCase):
    def test_recovered_benchmark_hashes_and_distribution(self):
        cases, info = load_controlled_dataset(DATASET_PATH)
        self.assertEqual(len(cases), 200)
        self.assertEqual(info["file_sha256"], EXPECTED_DATASET_FILE_SHA256)
        self.assertEqual(info["canonical_sha256"], EXPECTED_CANONICAL_DATASET_SHA256)
        self.assertEqual(info["distribution"]["CWE-22"], 30)
        self.assertEqual(info["distribution"]["CWE-78"], 30)
        self.assertEqual(info["distribution"]["CWE-79"], 30)
        self.assertEqual(info["distribution"]["CWE-89"], 30)
        self.assertEqual(info["distribution"]["CWE-798"], 30)
        self.assertEqual(info["distribution"]["SAFE-PYTHON"], 50)

    def test_file_hash_mismatch_is_rejected(self):
        with _workspace_tempdir() as folder:
            altered = Path(folder) / "altered.json"
            altered.write_bytes(DATASET_PATH.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "input SHA-256 mismatch"):
                load_controlled_dataset(altered)


class SharedRequestTests(unittest.TestCase):
    def test_only_context_value_changes_between_b_and_c(self):
        code = "def f(value):\n    return value"
        b_kwargs = build_request_kwargs(code, NO_CONTEXT)
        c_context = "CWE: CWE-79\nEvidence: example only"
        c_kwargs = build_request_kwargs(code, c_context)

        self.assertEqual(b_kwargs["model"], c_kwargs["model"])
        self.assertEqual(b_kwargs["model"], MODEL)
        self.assertEqual(b_kwargs["temperature"], c_kwargs["temperature"])
        self.assertEqual(b_kwargs["temperature"], 0)
        self.assertEqual(b_kwargs["response_format"], c_kwargs["response_format"])
        self.assertEqual(b_kwargs["messages"][0], c_kwargs["messages"][0])
        self.assertEqual(
            b_kwargs["messages"][1]["content"].replace(NO_CONTEXT, "<CONTEXT>"),
            c_kwargs["messages"][1]["content"].replace(c_context, "<CONTEXT>"),
        )
        self.assertIsNotNone(parse_model_response)
        self.assertEqual(b_kwargs["response_format"]["json_schema"]["schema"],
                         SecurityReview.model_json_schema())

    def test_model_invocation_and_parser_are_shared(self):
        request_b = Mock(return_value=SimpleNamespace(
            usage=SimpleNamespace(prompt_tokens=5, completion_tokens=2, total_tokens=7),
            choices=[SimpleNamespace(message=SimpleNamespace(content=_safe_response()))],
        ))
        request_c = Mock(return_value=SimpleNamespace(
            usage=SimpleNamespace(prompt_tokens=8, completion_tokens=2, total_tokens=10),
            choices=[SimpleNamespace(message=SimpleNamespace(content=_safe_response()))],
        ))
        client_b = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=request_b)))
        client_c = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=request_c)))
        result_b = invoke_model("pass", NO_CONTEXT, client_b)
        result_c = invoke_model("pass", "reference", client_c)
        self.assertIsInstance(result_b.review, SecurityReview)
        self.assertIsInstance(result_c.review, SecurityReview)
        self.assertEqual(request_b.call_args.kwargs["response_format"],
                         request_c.call_args.kwargs["response_format"])
        self.assertEqual(request_b.call_args.kwargs["model"], request_c.call_args.kwargs["model"])
        self.assertEqual(request_b.call_args.kwargs["temperature"], request_c.call_args.kwargs["temperature"])

    def test_binary_prediction_comes_from_validated_findings(self):
        safe = SecurityReview.model_validate({"vulnerable": False, "vulnerabilities": []})
        vulnerable = SecurityReview.model_validate({
            "vulnerable": True,
            "vulnerabilities": [{
                "cwe": "CWE-89", "vulnerability_name": "SQL injection",
                "location": "query", "explanation": "Dynamic SQL",
                "remediation": "Parameterize the query",
            }],
        })
        self.assertEqual(normalize_prediction(safe), (False, []))
        self.assertEqual(normalize_prediction(vulnerable), (True, ["CWE-89"]))


class AstFallbackTests(unittest.TestCase):
    def test_ast_failure_keeps_case_and_semantic_context(self):
        from rag.analysis.ast_context import extract_code_context
        from rag_int.rag_llm_integration import format_rag_context

        semantic = [{
            "cwe_id": "CWE-78", "source": "CWE-78.json", "section": "keywords",
            "text": "command execution security context", "semantic_score": 0.4,
        }]
        aggregate = [{
            "cwe_id": "CWE-78", "cwe_name": "OS Command Injection", "score": 0.4,
            "security_score": 0.3, "vulnerable_evidence_count": 1,
            "supporting_chunks": [{"section": "keywords", "text": "command execution security context"}],
        }]
        shadow = Mock()
        contextual = Mock()
        components = {
            "extract_code_context": extract_code_context,
            "semantic_search": Mock(return_value=semantic),
            "aggregate_cwe_results": Mock(return_value=aggregate),
            "build_shadow_retrieval": shadow,
            "match_context": contextual,
            "format_rag_context": format_rag_context,
        }

        result = build_rag_context("def broken(:", components=components)
        self.assertFalse(result.metadata["syntax_valid"])
        self.assertFalse(result.metadata["ast_context_available"])
        self.assertIsNotNone(result.metadata["ast_parse_error"])
        self.assertEqual(result.metadata["contextual_match_count"], 0)
        self.assertIn("command execution security context", result.text)
        components["semantic_search"].assert_called_once_with("def broken(:", top_k=30)
        shadow.assert_not_called()
        contextual.assert_not_called()


class IsolatedRunTests(unittest.TestCase):
    def test_b_and_c_use_same_order_denominator_and_record_context_config(self):
        cases, _ = load_controlled_dataset()
        order_b, order_c = [], []
        safe_review = SecurityReview.model_validate({"vulnerable": False, "vulnerabilities": []})

        with _workspace_tempdir() as folder:
            root = Path(folder)

            def requester_b(code, context):
                self.assertEqual(context, NO_CONTEXT)
                order_b.append(code)
                return ModelCall(safe_review, _safe_response(), {"total_tokens": 1},
                                 retry_count=1, key_alias="KEY_A", aliases_used=("KEY_A", "KEY_B"),
                                 failed_attempts=({"exception_type": "TimeoutError", "status_code": None,
                                                   "message": "mock timeout"},))

            b_dir = execute_mode("B", run_id="mock-b", requester=requester_b,
                                 results_root=root, source_revision="mock-revision")

            def retrieval(code):
                return RetrievedContext(
                    "Mock retrieved context for the code.",
                    {"syntax_valid": True, "contextual_match_count": 1,
                     "semantic_candidates": [{"cwe_id": "CWE-79", "text": "mock"}]},
                )

            def requester_c(code, context):
                self.assertIn("Mock retrieved context", context)
                order_c.append(code)
                return ModelCall(safe_review, _safe_response(), {"total_tokens": 2})

            c_dir = execute_mode("C", run_id="mock-c", requester=requester_c,
                                 retrieval_builder=retrieval, results_root=root,
                                 source_revision="mock-revision")
            self.assertEqual(order_b, order_c)
            self.assertEqual(order_b, [case.code for case in cases])

            b_rows = [json.loads(row) for row in (b_dir / "raw_results.jsonl").read_text(encoding="utf-8").splitlines()]
            c_rows = [json.loads(row) for row in (c_dir / "raw_results.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(b_rows), 200)
            self.assertEqual(len(c_rows), 200)
            self.assertEqual([r["test_id"] for r in b_rows], [r["test_id"] for r in c_rows])
            self.assertEqual(compare_modes(b_rows, c_rows)["paired_valid_cases"], 200)
            self.assertTrue(all(r["status"] == "completed" for r in b_rows + c_rows))
            self.assertEqual(b_rows[0]["context_value"], NO_CONTEXT)
            self.assertEqual(b_rows[0]["request_provenance"]["retry_count"], 1)
            self.assertEqual(b_rows[0]["request_provenance"]["aliases_used"], ["KEY_A", "KEY_B"])
            self.assertEqual(b_rows[0]["request_provenance"]["failed_attempts"][0]["message"], "mock timeout")
            self.assertEqual(c_rows[0]["context_value"], "Mock retrieved context for the code.")
            self.assertEqual(c_rows[0]["retrieval_metadata"]["contextual_match_count"], 1)
            self.assertTrue(c_rows[0]["context_sha256"])
            b_config = json.loads((b_dir / "run_config.json").read_text(encoding="utf-8"))
            c_config = json.loads((c_dir / "run_config.json").read_text(encoding="utf-8"))
            self.assertEqual(b_config["dataset"], c_config["dataset"])
            self.assertEqual(b_config["source_revision"], "mock-revision")
            self.assertEqual(c_config["source_revision"], "mock-revision")
            self.assertEqual(c_config["retrieval"]["contextual_evidence_enabled"],
                             RAG_CONTEXTUAL_EVIDENCE_ENABLED)
            self.assertEqual(c_config["retrieval"]["shadow_ranking_enabled"],
                             RAG_SHADOW_RANKING_ENABLED)
            self.assertEqual(c_config["system_prompt_sha256"], b_config["system_prompt_sha256"])
            self.assertEqual(c_config["response_schema_sha256"], b_config["response_schema_sha256"])
            self.assertEqual(set(c_config["retrieval_artifacts"]), {"faiss_index", "metadata"})
            for artifact in c_config["retrieval_artifacts"].values():
                self.assertEqual(len(artifact["sha256"]), 64)
                self.assertTrue(Path(artifact["path"]).is_file())

    def test_output_collision_refuses_overwrite_before_request(self):
        review = SecurityReview.model_validate({"vulnerable": False, "vulnerabilities": []})
        requester = Mock(return_value=ModelCall(review, _safe_response(), {}))
        with _workspace_tempdir() as folder:
            root = Path(folder)
            execute_mode("B", run_id="collision", requester=requester, results_root=root)
            call_count = requester.call_count
            with self.assertRaises(FileExistsError):
                execute_mode("B", run_id="collision", requester=requester, results_root=root)
            self.assertEqual(requester.call_count, call_count)

    def test_output_cannot_be_redirected_under_historical_runs(self):
        requester = Mock()
        with self.assertRaisesRegex(ValueError, "historical evaluation directories"):
            execute_mode(
                "B", run_id="protected", requester=requester,
                results_root=ROOT / "evaluation" / "results" / "llm_only",
            )
        requester.assert_not_called()


class RetrievalArtifactGuardTests(unittest.TestCase):
    def _artifact_files(self, root: Path):
        paths = {"faiss_index": root / "dynamic_index.faiss", "metadata": root / "dynamic_metadata.json"}
        paths["faiss_index"].write_bytes(b"mock faiss index")
        paths["metadata"].write_bytes(b"mock metadata")
        return paths

    def test_both_artifacts_present_readable_and_hashed(self):
        with _workspace_tempdir() as folder:
            verified = _validate_retrieval_artifacts(self._artifact_files(Path(folder)))
        self.assertEqual(set(verified), {"faiss_index", "metadata"})
        for artifact in verified.values():
            self.assertRegex(artifact["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(Path(artifact["path"]).is_absolute())

    def test_each_missing_artifact_is_rejected_with_its_identity(self):
        for missing_name in ("faiss_index", "metadata"):
            with self.subTest(missing=missing_name), _workspace_tempdir() as folder:
                paths = self._artifact_files(Path(folder))
                paths[missing_name].unlink()
                with self.assertRaisesRegex(RuntimeError, missing_name):
                    _validate_retrieval_artifacts(paths)

    def test_each_unreadable_artifact_is_rejected(self):
        for unreadable_name in ("faiss_index", "metadata"):
            with self.subTest(unreadable=unreadable_name), _workspace_tempdir() as folder:
                paths = self._artifact_files(Path(folder))
                def hasher(path):
                    if path == paths[unreadable_name]:
                        raise PermissionError("mock unreadable")
                    return "a" * 64
                with self.assertRaisesRegex(RuntimeError, unreadable_name):
                    _validate_retrieval_artifacts(paths, hash_function=hasher)

    def test_none_empty_and_malformed_hashes_are_rejected(self):
        for invalid_hash in (None, "", "not-a-hash", "a" * 63, "g" * 64):
            with self.subTest(hash=invalid_hash), _workspace_tempdir() as folder:
                paths = self._artifact_files(Path(folder))
                with self.assertRaisesRegex(RuntimeError, "invalid SHA-256"):
                    _validate_retrieval_artifacts(paths, hash_function=Mock(return_value=invalid_hash))

    def test_hash_exception_fails_closed(self):
        with _workspace_tempdir() as folder:
            paths = self._artifact_files(Path(folder))
            with self.assertRaisesRegex(RuntimeError, "Could not read/hash.*faiss_index"):
                _validate_retrieval_artifacts(paths, hash_function=Mock(side_effect=OSError("disk error")))

    def test_c_validation_failure_precedes_request_and_output_creation(self):
        with _workspace_tempdir() as folder:
            root = Path(folder)
            missing = root / "missing.faiss"
            paths = {"faiss_index": missing, "metadata": root / "metadata.json"}
            paths["metadata"].write_bytes(b"metadata")
            requester = Mock()
            with patch("evaluation.controlled_ablation.RAG_ARTIFACT_PATHS", paths):
                with self.assertRaisesRegex(RuntimeError, "faiss_index"):
                    execute_mode("C", run_id="must-not-run", requester=requester, results_root=root / "out")
            requester.assert_not_called()
            self.assertFalse((root / "out" / "C-controlled-rag-llm" / "must-not-run").exists())

    def test_b_mode_does_not_require_or_validate_rag_artifacts(self):
        review = SecurityReview.model_validate({"vulnerable": False, "vulnerabilities": []})
        requester = Mock(return_value=ModelCall(review, _safe_response(), {}))
        with _workspace_tempdir() as folder:
            with patch("evaluation.controlled_ablation.RAG_ARTIFACT_PATHS", {
                "faiss_index": Path(folder) / "absent.faiss",
                "metadata": Path(folder) / "absent.json",
            }), patch("evaluation.controlled_ablation._validate_retrieval_artifacts") as validator:
                execute_mode("B", run_id="b-without-rag", requester=requester,
                             results_root=Path(folder) / "out")
            validator.assert_not_called()
            self.assertEqual(requester.call_count, 200)


class PairedComparatorTests(unittest.TestCase):
    def _rows(self):
        cases, _ = load_controlled_dataset()
        rows = []
        for index, case in enumerate(cases):
            truth_cwes = [] if case.ground_truth_cwe is None else [case.ground_truth_cwe]
            rows.append({"test_id": case.test_id, "case_index": index,
                         "ground_truth_cwe": case.ground_truth_cwe,
                         "code_sha256": __import__("hashlib").sha256(case.code.encode()).hexdigest(),
                         "status": "completed", "parsing_status": "valid",
                         "predicted_vulnerable": bool(truth_cwes), "predicted_cwes": truth_cwes})
        return rows

    def test_comparator_rejects_incomplete_or_misaligned_pairs(self):
        rows = self._rows()
        with self.assertRaisesRegex(ValueError, "exactly 200 cases"):
            compare_modes(rows[:-1], rows[:-1])
        changed = [dict(row) for row in rows]
        changed[0]["test_id"] = "wrong"
        with self.assertRaisesRegex(ValueError, "same test IDs"):
            compare_modes(rows, changed)
        changed = [dict(row) for row in rows]
        changed[0]["ground_truth_cwe"] = "CWE-22"
        with self.assertRaisesRegex(ValueError, "Ground-truth mismatch"):
            compare_modes(rows, changed)
        changed = [dict(row) for row in rows]
        changed[0]["code_sha256"] = "bad"
        with self.assertRaisesRegex(ValueError, "Code mismatch"):
            compare_modes(rows, changed)
        changed = [dict(row) for row in rows]
        changed[17]["status"] = "failed"
        changed[17]["parsing_status"] = "not_attempted"
        with self.assertRaisesRegex(ValueError, "200/200 valid paired predictions"):
            compare_modes(rows, changed)

    def test_complete_report_has_paired_metrics_per_cwe_disagreements_and_fnr(self):
        b_rows = self._rows()
        c_rows = [dict(row) for row in b_rows]
        c_rows[0]["predicted_cwes"] = ["CWE-78"]
        c_rows[0]["predicted_vulnerable"] = True
        with _workspace_tempdir() as folder:
            root = Path(folder)
            bdir = root / "B" / "b1"
            cdir = root / "C" / "c1"
            out = root / "comparison"
            bdir.mkdir(parents=True)
            cdir.mkdir(parents=True)
            _, dataset_info = load_controlled_dataset()
            common = {"source_revision": "rev", "git_commit": "rev", "git_dirty_worktree": False,
                      "source_files_sha256": {"file": "hash"}, "dataset": dataset_info,
                      "case_order_sha256": "order", "model": MODEL, "temperature": 0,
                      "request_options": {}, "system_prompt_sha256": "p", "user_template_sha256": "u",
                      "response_schema_sha256": "s", "system_prompt_version": "v", "parser_version": "parser",
                      "binary_decision": "bool", "request_schema_name": "schema", "status": "complete",
                      "valid_predictions": 200}
            for directory, mode, run_id in ((bdir, "B", "b1"), (cdir, "C", "c1")):
                retrieval = {"enabled": False} if mode == "B" else {
                    "enabled": True, "contextual_evidence_enabled": True,
                    "shadow_ranking_enabled": False,
                }
                config = dict(common, mode=mode, run_id=run_id, retrieval=retrieval)
                (directory / "run_config.json").write_text(json.dumps(config), encoding="utf-8")
            for directory, rows in ((bdir, b_rows), (cdir, c_rows)):
                (directory / "raw_results.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            result = compare_run_directories(bdir, cdir, output_dir=out)
            self.assertEqual(result["coverage"], {"planned": 200, "B_valid": 200, "C_valid": 200, "paired_valid": 200})
            self.assertEqual(result["B_metrics"]["denominator"], 200)
            self.assertEqual(result["C_metrics"]["denominator"], 200)
            self.assertIn("CWE-79", result["B_per_cwe"])
            self.assertEqual(result["paired"]["exact_cwe_disagreements"][0]["test_id"], b_rows[0]["test_id"])
            md = (out / "paired_comparison.md").read_text(encoding="utf-8")
            self.assertIn("false_negative_rate", md)
            self.assertIn("Test ID", md)
            with self.assertRaises(FileExistsError):
                compare_run_directories(bdir, cdir, output_dir=out)

    def test_config_hash_mismatch_and_incomplete_run_are_rejected(self):
        rows = self._rows()
        with _workspace_tempdir() as folder:
            root = Path(folder)
            dirs = [root / "B", root / "C"]
            _, dataset_info = load_controlled_dataset()
            common = {"source_revision": "rev", "git_commit": "rev", "git_dirty_worktree": False,
                      "source_files_sha256": {}, "dataset": dataset_info,
                      "case_order_sha256": "z", "model": MODEL, "temperature": 0, "request_options": {},
                      "system_prompt_sha256": "p", "user_template_sha256": "u", "response_schema_sha256": "s",
                      "system_prompt_version": "v", "parser_version": "parser", "binary_decision": "bool",
                      "request_schema_name": "schema", "status": "complete", "valid_predictions": 200}
            for d, mode in zip(dirs, ("B", "C")):
                d.mkdir()
                retrieval = {"enabled": False} if mode == "B" else {
                    "enabled": True, "contextual_evidence_enabled": True,
                    "shadow_ranking_enabled": False,
                }
                cfg = dict(common, mode=mode, run_id=mode, retrieval=retrieval)
                (d / "run_config.json").write_text(json.dumps(cfg), encoding="utf-8")
                (d / "raw_results.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            cconfig = json.loads((dirs[1] / "run_config.json").read_text(encoding="utf-8"))
            cconfig["dataset"]["file_sha256"] = "mismatch"
            (dirs[1] / "run_config.json").write_text(json.dumps(cconfig), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "config mismatch for dataset"):
                compare_run_directories(*dirs, output_dir=root / "out")
            cconfig["dataset"]["file_sha256"] = EXPECTED_DATASET_FILE_SHA256
            cconfig["valid_predictions"] = 199
            (dirs[1] / "run_config.json").write_text(json.dumps(cconfig), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "199/200"):
                compare_run_directories(*dirs, output_dir=root / "out")


if __name__ == "__main__":
    unittest.main()
