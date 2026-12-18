"""Comprehensive stdlib unittest + pytest-compatible suite for truth-harness."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from truth_harness.bundle import get_sample_dir, run_bundle
from truth_harness.evidence import (
    GENESIS_HASH,
    EvidenceLedger,
    simulate_tamper_entries,
    verify_chain,
    verify_chain_report,
)
from truth_harness.gates import (
    GATE_ORDER,
    audit_claim_vs_code,
    audit_diff_bloat,
    audit_doc_integrity,
    audit_metric_honesty,
    check_citation_grounding,
    is_valid_china_id_checksum,
    is_valid_luhn,
    scan_secrets_pii,
)
from truth_harness.mcp_server import run_stdio_server
from truth_harness.reporter import load_dashboard_html, render_markdown_certificate, write_report_artifacts
from truth_harness.server import create_server

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_valid_china_id(prefix17: str = "11010119900101123") -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    codes = "10X98765432"
    check = codes[sum(int(prefix17[i]) * weights[i] for i in range(17)) % 11]
    return prefix17 + check


def _make_valid_luhn(prefix15: str = "622202123456789") -> str:
    for digit in range(10):
        cand = prefix15 + str(digit)
        if is_valid_luhn(cand):
            return cand
    raise AssertionError("No valid Luhn digit found")


class EvidenceLedgerTests(unittest.TestCase):
    def test_hash_chain_roundtrip_and_bom_loading(self) -> None:
        ledger = EvidenceLedger()
        e1 = ledger.append("manifest", "demo", {"v": 1}, verdict="LOADED", timestamp="2026-01-01T00:00:00Z")
        e2 = ledger.append("gate", "doc_integrity", {"score": 1.0}, verdict="VERIFIED", timestamp="2026-01-01T00:00:00Z")
        e3 = ledger.append("verdict", "demo", {"ok": True}, verdict="VERIFIED", timestamp="2026-01-01T00:00:00Z")

        self.assertEqual(e1.prev_hash, GENESIS_HASH)
        self.assertEqual(e2.prev_hash, e1.entry_hash)
        self.assertEqual(e3.prev_hash, e2.entry_hash)
        self.assertTrue(ledger.verify_chain())

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ledger.jsonl"
            ledger.save_jsonl(p)
            # Prepend UTF-8 BOM to confirm BOM-safe loading.
            raw = p.read_bytes()
            p.write_bytes(b"\xef\xbb\xbf" + raw)
            self.assertTrue(verify_chain(p))
            self.assertEqual(len(EvidenceLedger.load_jsonl(p).entries), 3)

    def test_tamper_detection_breaks_chain_and_identifies_seq(self) -> None:
        ledger = EvidenceLedger()
        ledger.append("manifest", "b", {"x": 1}, verdict="LOADED")
        ledger.append("gate", "g1", {"x": 2}, verdict="VERIFIED")
        ledger.append("gate", "g2", {"x": 3}, verdict="BLOCKED")
        ledger.append("verdict", "b", {"x": 4}, verdict="BLOCKED")

        # 1. Flip 1 character in seq 3 verdict
        tampered = simulate_tamper_entries(ledger.to_list(), seq=3)
        self.assertFalse(verify_chain(tampered))
        rep = verify_chain_report(tampered)
        self.assertFalse(rep["valid"])
        self.assertEqual(rep["broken_seq"], 3)
        self.assertEqual(rep["invalidated_seqs"], [3, 4])

        # 2. Tamper prev_hash link
        broken_link = [dict(e) for e in ledger.to_list()]
        broken_link[1]["prev_hash"] = "f" * 64
        self.assertFalse(verify_chain(broken_link))
        self.assertEqual(verify_chain_report(broken_link)["broken_seq"], 2)

        # 3. Delete entry (non-sequential seq)
        deleted = [dict(e) for e in ledger.to_list()]
        deleted.pop(1)
        self.assertFalse(verify_chain(deleted))

        # 4. Non-finite float safely hashed without crashing
        e_nan = ledger.append("metric", "m-nan", {"val": math.nan}, verdict="BLOCKED")
        self.assertEqual(len(e_nan.payload_sha256), 64)
        self.assertTrue(ledger.verify_chain())

        # 5. Malformed JSONL file
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.jsonl"
            bad.write_text("{not-json\n", encoding="utf-8")
            self.assertFalse(verify_chain(bad))


class GateTests(unittest.TestCase):
    def test_doc_integrity_clean_and_poisoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.txt").write_text("ok", encoding="utf-8")
            clean_md = root / "clean.md"
            clean_md.write_text(
                "# Title\n\n## 第 1 页 总览\n\n行内示例 `TODO` 不应误报。\n\n"
                "> 嵌套引用：\n> ```python\n> x = 1\n> ```\n\n链接 [ok](ok.txt)\n\n"
                "## 第 2 页 详情\n\n所有数据已完成核验。\n",
                encoding="utf-8",
            )
            raw = root / "raw.txt"
            raw.write_text(
                "=== PAGE 1 ===\n行内示例 不应误报。\n=== PAGE 2 ===\n所有数据已完成核验。\n",
                encoding="utf-8",
            )
            res_ok = audit_doc_integrity(
                [{"path": "clean.md", "expected_pages": 2, "raw_text_path": "raw.txt"}],
                bundle_root=root,
            )
            self.assertEqual(res_ok.status, "VERIFIED")

            bad_md = root / "bad.md"
            bad_md.write_text(
                "## 第 1 页 开始\n\nTODO 待补全\n\n[broken](nope.md)\n\n"
                "> ```python\n> print(1)\n\n## 第 3 页 跳页\n\n短\n",
                encoding="utf-8",
            )
            res_bad = audit_doc_integrity(
                [{"path": "bad.md", "expected_pages": 3, "raw_text_path": "raw.txt"}],
                bundle_root=root,
            )
            self.assertEqual(res_bad.status, "BLOCKED")
            codes = {f.code for f in res_bad.findings}
            self.assertTrue({"UNCLOSED_FENCE", "PLACEHOLDER_TOKEN", "BROKEN_LINK", "MISSING_PAGES"} <= codes)

            # Path traversal must be blocked
            res_trav = audit_doc_integrity([{"path": "../escape.md"}], bundle_root=root)
            self.assertEqual(res_trav.status, "BLOCKED")
            self.assertEqual(res_trav.findings[0].code, "PATH_TRAVERSAL")

    def test_doc_integrity_invalid_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin.md").write_bytes(b"\xff\xfe\x00invalid")
            res = audit_doc_integrity([{"path": "bin.md"}], bundle_root=root)
            self.assertEqual(res.status, "BLOCKED")
            self.assertIn("INVALID_UTF8", {f.code for f in res.findings})

    def test_citation_grounding_bilingual(self) -> None:
        chunks = {
            "c1": "系统支持 SHA-256 哈希链验证，防止任意历史记录篡改。",
            "c2": "Exact ROC-AUC uses tie-aware Wilcoxon-Mann-Whitney rank-sum statistic.",
        }
        good_claims = [
            {"claim_id": "a", "cited_chunk_id": "c1", "quote": "SHA-256 哈希链验证"},
            {"claim_id": "b", "cited_chunk_id": "c2", "quote": "tie-aware Wilcoxon-Mann-Whitney rank-sum"},
        ]
        res_ok = check_citation_grounding(good_claims, chunks)
        self.assertEqual(res_ok.status, "VERIFIED")
        self.assertEqual(res_ok.metrics["grounding_rate"], 1.0)

        bad_claims = [
            {"claim_id": "bad1", "cited_chunk_id": "c2", "quote": "ROC-AUC reached 99% using deep magic"},
            {"claim_id": "bad2", "cited_chunk_id": "missing", "quote": "x"},
            {"claim_id": "bad3", "cited_chunk_id": None, "quote": ""},
            {"claim_id": "bad4", "cited_chunk_id": "c1", "quote": ""},
        ]
        res_bad = check_citation_grounding(bad_claims, chunks)
        self.assertEqual(res_bad.status, "BLOCKED")
        codes = {f.code for f in res_bad.findings}
        self.assertEqual(codes, {"HALLUCINATED_QUOTE", "UNKNOWN_CHUNK_ID", "UNCITED_CLAIM", "MISSING_QUOTE"})

    def test_secret_pii_scan_masks_values_and_avoids_hash_false_positives(self) -> None:
        fake_sk = "sk-" + "TESTONLY" + "0123456789ab"
        fake_ghp = "ghp_" + "AbCdEf123456" * 3
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_aiza = "AIza" + "XyZ_123456" * 3
        fake_bearer = "Bearer " + "tok_secret_value_12345"
        fake_pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
        fake_id = _make_valid_china_id()
        fake_card = _make_valid_luhn()
        fake_phone = "139" + "12345678"
        fake_email = "alice.secret@example.invalid"

        self.assertTrue(is_valid_china_id_checksum(fake_id))
        self.assertTrue(is_valid_luhn(fake_card))

        blob = "\n".join(
            [fake_sk, fake_ghp, fake_aws, fake_aiza, fake_bearer, fake_pem, fake_id, fake_card, fake_phone, fake_email]
        )
        res = scan_secrets_pii([{"name": "leak.txt", "content": blob}])
        self.assertEqual(res.status, "BLOCKED")
        self.assertEqual(res.metrics["counts_by_type"]["api_key"], 4)
        self.assertEqual(res.metrics["counts_by_type"]["bearer_token"], 1)
        self.assertEqual(res.metrics["counts_by_type"]["private_key"], 1)
        self.assertEqual(res.metrics["counts_by_type"]["id_card"], 1)
        self.assertEqual(res.metrics["counts_by_type"]["bank_card"], 1)
        self.assertEqual(res.metrics["counts_by_type"]["phone"], 1)
        self.assertEqual(res.metrics["counts_by_type"]["email"], 1)

        serialized = json.dumps(res.to_dict(), ensure_ascii=False)
        for raw_secret in (fake_sk, fake_ghp, fake_aws, fake_aiza, "tok_secret_value_12345", fake_id, fake_card, fake_phone, fake_email):
            self.assertNotIn(raw_secret, serialized)

        # Clean placeholders & SHA-256 hex digest with long digit run must NOT trigger false positives
        hex_digest = "a1b2" + "13800138000123456789" + "deadbeef"
        clean_res = scan_secrets_pii([{"name": "clean.md", "content": f"key=[API_KEY] phone=[PHONE] sha={hex_digest}"}])
        self.assertEqual(clean_res.status, "VERIFIED")

        # Strict checksum mode ignores invalid ID/Luhn
        invalid_id = fake_id[:-1] + ("0" if fake_id[-1] != "0" else "1")
        strict_res = scan_secrets_pii(
            [{"name": "s.txt", "content": invalid_id}],
            strict_id_checksum=True,
            strict_luhn=True,
        )
        self.assertEqual(strict_res.status, "VERIFIED")

    def test_metric_honesty_leakage_impossible_and_regression(self) -> None:
        clean = {
            "split_mode": "user",
            "train_interactions": [{"user_id": "u1", "item_id": "i1"}],
            "test_interactions": [{"user_id": "u2", "item_id": "i2"}],
            "feature_audit": {"uses_test_labels": False, "train_only_popularity": True, "loo_subtraction": True},
            "baseline_metrics": {"recsys.auc": 0.80, "robotics.collisions": 0, "llm.token_f1": 0.82},
            "candidate_metrics": {"recsys.auc": 0.83, "robotics.collisions": 0, "llm.token_f1": 0.85},
        }
        self.assertEqual(audit_metric_honesty(clean).status, "VERIFIED")

        # WARN drift inside tolerance..regression band
        drift = {
            "baseline_metrics": {"recsys.auc": 0.80},
            "candidate_metrics": {"recsys.auc": 0.77},
        }
        self.assertEqual(audit_metric_honesty(drift).status, "WARN")

        # Time-split future timestamp leak + impossible metrics + trajectory mismatch
        poisoned = {
            "split_mode": "time",
            "train_interactions": [{"user_id": "u1", "item_id": "i1", "timestamp": 500}],
            "test_interactions": [{"user_id": "u1", "item_id": "i1", "timestamp": 100}],
            "feature_audit": {"uses_test_labels": True, "train_only_popularity": False, "loo_subtraction": False},
            "baseline_metrics": {"llm.rouge_l": 0.80, "robotics.min_clearance_m": 0.25},
            "candidate_metrics": {
                "recsys.ndcg_at_k": 1.25,
                "recsys.auc": 1.04,
                "rag.recall_at_k": math.nan,
                "robotics.collisions": -1,
                "llm.rouge_l": 0.65,
            },
            "missions": [
                {"mission_id": "m1", "min_clearance_m": 0.25, "collisions": 0, "trajectory": [{"clearance": 0.05}]}
            ],
        }
        res = audit_metric_honesty(poisoned)
        self.assertEqual(res.status, "BLOCKED")
        codes = {f.code for f in res.findings}
        self.assertTrue(
            {
                "PAIR_OVERLAP_LEAK",
                "FUTURE_TIMESTAMP_LEAK",
                "USES_TEST_LABELS",
                "GLOBAL_POPULARITY_LEAK",
                "MISSING_LOO_SUBTRACTION",
                "IMPOSSIBLE_METRIC_RANGE",
                "METRIC_REGRESSION",
                "TRAJECTORY_MISMATCH",
            }
            <= codes
        )

    def test_claim_vs_code_and_diff_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "real.json").write_text("{}", encoding="utf-8")
            res_ok = audit_claim_vs_code(
                readme_texts=[{"path": "README.md", "content": "通过 6/6，准确率 95.0%，0 errors，见 `real.json`"}],
                artifact_data={"passed": 6, "acc": 0.95, "errors": 0},
                metric_claims=[
                    {"claim_id": "g", "token": "6/6", "claimed_value": 6, "json_key": "passed"},
                    {"claim_id": "a", "token": "95.0%", "claimed_value": 0.95, "json_key": "acc"},
                    {"claim_id": "e", "token": "0 errors", "claimed_value": 0, "json_key": "errors"},
                ],
                bundle_root=root,
            )
            self.assertEqual(res_ok.status, "VERIFIED")

            res_bad = audit_claim_vs_code(
                readme_texts=[{"path": "README.md", "content": "宣称 99.9% 与 12/12，缺失 `ghost.json`"}],
                artifact_data={"acc": 0.70},
                metric_claims=[{"claim_id": "p", "claimed_value": 0.999, "json_key": "missing_key"}],
                bundle_root=root,
            )
            self.assertEqual(res_bad.status, "BLOCKED")
            codes = {f.code for f in res_bad.findings}
            self.assertTrue({"PHANTOM_METRIC", "MISSING_REFERENCED_PATH"} <= codes)

        # diff_bloat: clean, truncated, bloated
        v1 = "# Doc\n\n## Intro\n\n" + ("alpha " * 30) + "\n\n## Safety\n\n" + ("beta " * 30)
        v2_ok = v1 + "\n\nAdded small note."
        v2_drop = "# Doc\n\n## Intro\n\nshort"
        v2_bloat = v1 + ("\n\nextra" * 200)
        self.assertEqual(audit_diff_bloat([{"label": "ok", "v1_text": v1, "v2_text": v2_ok}]).status, "VERIFIED")
        r_drop = audit_diff_bloat([{"label": "drop", "v1_text": v1, "v2_text": v2_drop}])
        self.assertEqual(r_drop.status, "BLOCKED")
        self.assertTrue({"DROPPED_HEADINGS", "SILENT_TRUNCATION"} <= {f.code for f in r_drop.findings})
        r_bloat = audit_diff_bloat([{"label": "bloat", "v1_text": v1, "v2_text": v2_bloat}])
        self.assertEqual(r_bloat.status, "WARN")
        self.assertIn("UNREVIEWED_BLOAT", {f.code for f in r_bloat.findings})


class BundleReporterAndCLITests(unittest.TestCase):
    def test_honest_vs_slop_samples_and_artifacts(self) -> None:
        honest = run_bundle(get_sample_dir("honest") / "truth_manifest.json")
        slop = run_bundle(get_sample_dir("slop") / "truth_manifest.json")

        self.assertEqual(honest.verdict, "VERIFIED")
        self.assertEqual(honest.exit_code, 0)
        self.assertTrue(honest.ledger_valid)
        self.assertEqual([g.gate for g in honest.gates], list(GATE_ORDER))
        for g in honest.gates:
            self.assertEqual(g.status, "VERIFIED", f"Expected honest {g.gate} VERIFIED, got {g.findings}")

        self.assertEqual(slop.verdict, "BLOCKED")
        self.assertEqual(slop.exit_code, 1)
        self.assertTrue(slop.ledger_valid)
        for g in slop.gates:
            self.assertEqual(g.status, "BLOCKED", f"Expected slop {g.gate} BLOCKED, got {g.status}")

        diff_codes = {f.code for f in slop.get_gate("diff_bloat").findings}
        self.assertTrue({"DROPPED_HEADINGS", "SILENT_TRUNCATION"} <= diff_codes)

        # Ensure raw dummy API key from slop README never appears in report JSON, cert MD, or ledger
        cert = render_markdown_certificate(slop)
        self.assertIn("🔴 BLOCKED", cert)
        self.assertIn("verify-chain ledger.jsonl", cert)
        self.assertNotIn("sk-FAKE00DEMO00NOTREAL01", cert)
        self.assertNotIn("sk-FAKE00DEMO00NOTREAL01", json.dumps(slop.to_dict(), ensure_ascii=False))

        with tempfile.TemporaryDirectory() as tmp:
            files = write_report_artifacts(honest, tmp)
            for key in ("certificate_md", "report_json", "ledger_jsonl"):
                self.assertTrue(files[key].is_file())
            self.assertTrue(verify_chain(files["ledger_jsonl"]))

    def test_zero_cdn_dashboard_and_xss_escaping(self) -> None:
        html = load_dashboard_html()
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIn("function esc(", html)

    def test_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r_demo = subprocess.run(
                [sys.executable, "-m", "truth_harness.cli", "demo", "--output-dir", tmp],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_demo.returncode, 0, r_demo.stdout + r_demo.stderr)

            r_honest = subprocess.run(
                [sys.executable, "-m", "truth_harness.cli", "audit", str(get_sample_dir("honest") / "truth_manifest.json")],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_honest.returncode, 0)

            r_slop = subprocess.run(
                [sys.executable, "-m", "truth_harness.cli", "audit", str(get_sample_dir("slop") / "truth_manifest.json")],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_slop.returncode, 1)

            ledger_path = Path(tmp) / "honest" / "ledger.jsonl"
            r_ok = subprocess.run(
                [sys.executable, "-m", "truth_harness.cli", "verify-chain", str(ledger_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_ok.returncode, 0)

            tampered_path = Path(tmp) / "tampered.jsonl"
            entries = simulate_tamper_entries(EvidenceLedger.load_jsonl(ledger_path).to_list(), seq=2)
            tampered_path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
            r_bad = subprocess.run(
                [sys.executable, "-m", "truth_harness.cli", "verify-chain", str(tampered_path)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(r_bad.returncode, 1)


class MCPAndServerTests(unittest.TestCase):
    def test_mcp_stdio_bom_safe_all_five_tools(self) -> None:
        fake_sk = "sk-" + "MCPTESTKEY" + "1234567890"
        honest = run_bundle(get_sample_dir("honest") / "truth_manifest.json")
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "truth_audit_bundle", "arguments": {"manifest_path": str(get_sample_dir("honest") / "truth_manifest.json")}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "truth_check_citation", "arguments": {"chunks": {"c1": "hello world"}, "claims": [{"claim_id": "x", "cited_chunk_id": "c1", "quote": "fake quote"}]}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "truth_scan_secrets", "arguments": {"text": f"token={fake_sk}"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "truth_audit_metrics", "arguments": {"spec": {"candidate_metrics": {"recsys.ndcg_at_k": 1.5}}}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "truth_verify_chain", "arguments": {"entries": simulate_tamper_entries(honest.ledger.to_list(), seq=2)}}},
            {"jsonrpc": "2.0", "id": 9, "method": "unknown/method"},
        ]
        # Prepend UTF-8 BOM to first line + send invalid JSON line
        raw_lines = [b"\xef\xbb\xbf" + (json.dumps(m).encode("utf-8") + b"\n") for m in msgs]
        raw_lines.append(b"{broken-json\n")
        in_buf = io.BytesIO(b"".join(raw_lines))
        out_buf = io.BytesIO()
        rc = run_stdio_server(in_buf, out_buf)
        self.assertEqual(rc, 0)

        responses = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
        by_id = {r.get("id"): r for r in responses}
        # Notification produces no response; 9 id'd requests + 1 parse error = 10 responses
        self.assertEqual(len(responses), 10)
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "truth-harness")
        tool_names = [t["name"] for t in by_id[3]["result"]["tools"]]
        self.assertEqual(
            tool_names,
            ["truth_audit_bundle", "truth_check_citation", "truth_scan_secrets", "truth_audit_metrics", "truth_verify_chain"],
        )
        self.assertEqual(by_id[4]["result"]["structuredContent"]["verdict"], "VERIFIED")
        self.assertEqual(by_id[5]["result"]["structuredContent"]["status"], "BLOCKED")
        self.assertEqual(by_id[6]["result"]["structuredContent"]["status"], "BLOCKED")
        self.assertNotIn(fake_sk, out_buf.getvalue().decode("utf-8"))
        self.assertEqual(by_id[7]["result"]["structuredContent"]["status"], "BLOCKED")
        self.assertFalse(by_id[8]["result"]["structuredContent"]["valid"])
        self.assertEqual(by_id[9]["error"]["code"], -32601)
        self.assertEqual(by_id[None]["error"]["code"], -32700)

    def test_http_dashboard_smoke_and_xss_headers(self) -> None:
        server = create_server(host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            with urlopen(f"{base}/") as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
                body = resp.read().decode("utf-8")
                self.assertIn("证据链质检墙", body)
                self.assertNotIn("https://", body)

            with urlopen(f"{base}/api/sample/honest") as resp:
                honest = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(honest["verdict"], "VERIFIED")

            with urlopen(f"{base}/api/sample/slop") as resp:
                slop = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(slop["verdict"], "BLOCKED")
                self.assertEqual(slop["summary"]["gates_blocked"], 6)

            # Inline audit with XSS payload & verify-chain tamper test
            xss_payload = json.dumps(
                {
                    "bundle_name": "<script>alert(1)</script>",
                    "sources": {"s1": "safe text"},
                    "claims": [{"claim_id": "c1", "cited_chunk_id": "s1", "quote": "<img src=x onerror=alert(1)>"}],
                }
            ).encode("utf-8")
            req_inline = Request(f"{base}/api/audit-inline", data=xss_payload, headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(req_inline) as resp:
                self.assertIn("application/json", resp.headers.get("Content-Type", ""))
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["verdict"], "BLOCKED")
                self.assertEqual(data["bundle_name"], "<script>alert(1)</script>")

            tampered = simulate_tamper_entries(honest["ledger_entries"], seq=3)
            req_chain = Request(
                f"{base}/api/verify-chain",
                data=json.dumps({"entries": tampered}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req_chain) as resp:
                cres = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(cres["valid"])
                self.assertEqual(cres["broken_seq"], 3)

            # Malformed JSON returns 400
            req_bad = Request(f"{base}/api/verify-chain", data=b"{bad", headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req_bad)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
