"""CLI for truth-harness: demo, audit, verify-chain, serve, and mcp-stdio."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .bundle import BundleReport, get_sample_dir, run_bundle
from .evidence import simulate_tamper_entries, verify_chain_report
from .mcp_server import run_stdio_server
from .reporter import render_markdown_certificate, write_report_artifacts
from .server import serve_forever


def _ensure_utf8_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def _print_report_table(report: BundleReport) -> None:
    icon = {"VERIFIED": "🟢", "WARN": "🟡", "BLOCKED": "🔴"}.get(report.verdict, "•")
    print(f"\n{icon} Bundle: {report.bundle_name}  |  Verdict: {report.verdict}  |  Exit: {report.exit_code}")
    print(f"   Manifest SHA-256 : {report.manifest_sha256[:16]}...")
    print(f"   Ledger Head Hash : {report.ledger_head_hash[:16]}...  (valid={report.ledger_valid}, entries={len(report.ledger.entries)})")
    print("-" * 78)
    print(f"   {'Gate':<20} {'Status':<10} {'Score':>7} {'Blk/Wrn':>9}  {'Evidence SHA-256'}")
    print("-" * 78)
    for g in report.gates:
        print(
            f"   {g.gate:<20} {g.status:<10} {g.score * 100:>6.1f}% "
            f"{g.block_count:>3}/{g.warn_count:<4}  {g.evidence_sha256[:16]}"
        )
    print("-" * 78)


def _cmd_demo(args: argparse.Namespace) -> int:
    out_root = Path(args.output_dir)
    honest_manifest = get_sample_dir("honest") / "truth_manifest.json"
    slop_manifest = get_sample_dir("slop") / "truth_manifest.json"

    honest_report = run_bundle(honest_manifest)
    slop_report = run_bundle(slop_manifest)

    honest_files = write_report_artifacts(honest_report, out_root / "honest")
    slop_files = write_report_artifacts(slop_report, out_root / "slop")

    _print_report_table(honest_report)
    _print_report_table(slop_report)

    # Tamper-evident hash-chain test (in-memory copy only)
    tampered = simulate_tamper_entries(honest_report.ledger.to_list(), seq=3)
    tamper_res = verify_chain_report(tampered)
    tamper_detected = not tamper_res["valid"]

    print(
        f"\n⚡ Tamper Test (1-char flip at seq={tamper_res.get('broken_seq')}): "
        f"chain_valid={tamper_res['valid']}  reason={tamper_res['reason']}"
    )

    slop_blocked_gates = [g.gate for g in slop_report.gates if g.status == "BLOCKED"]
    all_six_caught = len(slop_blocked_gates) == 6
    honest_ok = honest_report.verdict == "VERIFIED" and honest_report.ledger_valid
    slop_ok = slop_report.verdict == "BLOCKED" and all_six_caught

    summary = {
        "honest_verdict": honest_report.verdict,
        "honest_exit_code": honest_report.exit_code,
        "honest_ledger_valid": honest_report.ledger_valid,
        "honest_artifacts": {k: str(v) for k, v in honest_files.items()},
        "slop_verdict": slop_report.verdict,
        "slop_exit_code": slop_report.exit_code,
        "slop_blocked_gates": slop_blocked_gates,
        "slop_block_findings": slop_report.summary["block_findings"],
        "slop_artifacts": {k: str(v) for k, v in slop_files.items()},
        "tamper_detected": tamper_detected,
        "tamper_broken_seq": tamper_res.get("broken_seq"),
        "tamper_reason": tamper_res.get("reason"),
    }
    summary_path = out_root / "demo_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"📦 Artifacts written to: {out_root}")
    return 0 if (honest_ok and slop_ok and tamper_detected) else 1


def _cmd_audit(args: argparse.Namespace) -> int:
    report = run_bundle(
        args.manifest,
        ledger_out=args.ledger_out,
        fail_on_warn=args.fail_on_warn,
    )
    if args.out_dir:
        write_report_artifacts(report, args.out_dir)
    if args.md_out:
        p = Path(args.md_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_markdown_certificate(report), encoding="utf-8", newline="\n")
    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    _print_report_table(report)
    return report.exit_code


def _cmd_verify_chain(args: argparse.Namespace) -> int:
    res = verify_chain_report(args.ledger)
    if res["valid"]:
        print(f"🟢 CHAIN INTACT: {res['entries']} entries verified | head={res['head_hash'][:16]}...")
        return 0
    print(
        f"🔴 CHAIN BROKEN at seq={res['broken_seq']}: {res['reason']} "
        f"| invalidated={res['invalidated_seqs']}"
    )
    return 1


def _cmd_serve(args: argparse.Namespace) -> int:
    serve_forever(host=args.host, port=args.port)
    return 0


def _cmd_mcp_stdio(_args: argparse.Namespace) -> int:
    return run_stdio_server()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="truth-harness",
        description="反幻觉 AI 交付质检台 — 证据链账本、六维门禁、PR 证明书、零 CDN 质检墙与 MCP stdio 服务",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run honest vs slop release demo and 1-char tamper test")
    p_demo.add_argument("--output-dir", default="var/demo_report")
    p_demo.set_defaults(func=_cmd_demo)

    p_audit = sub.add_parser("audit", help="Audit a truth_manifest.json bundle")
    p_audit.add_argument("manifest", help="Path to truth_manifest.json")
    p_audit.add_argument("--out-dir", help="Write certificate.md, report.json, ledger.jsonl")
    p_audit.add_argument("--ledger-out", help="Write JSONL evidence ledger to path")
    p_audit.add_argument("--md-out", help="Write PR Markdown certificate to path")
    p_audit.add_argument("--json-out", help="Write JSON report to path")
    p_audit.add_argument("--fail-on-warn", action="store_true", help="Exit 2 on WARN")
    p_audit.set_defaults(func=_cmd_audit)

    p_verify = sub.add_parser("verify-chain", help="Verify a hash-chained JSONL evidence ledger")
    p_verify.add_argument("ledger", help="Path to ledger.jsonl")
    p_verify.set_defaults(func=_cmd_verify_chain)

    p_serve = sub.add_parser("serve", help="Start the zero-CDN interactive web dashboard")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.set_defaults(func=_cmd_serve)

    p_mcp = sub.add_parser("mcp-stdio", help="Start the zero-dep BOM-safe MCP stdio JSON-RPC 2.0 server")
    p_mcp.set_defaults(func=_cmd_mcp_stdio)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_stdout()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
