"""Zero-dependency BOM-safe MCP stdio JSON-RPC 2.0 server for truth-harness."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from .bundle import run_bundle
from .evidence import parse_jsonl_entries, verify_chain_report
from .gates import audit_metric_honesty, check_citation_grounding, scan_secrets_pii

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "truth_audit_bundle",
        "description": "Audit a truth_manifest.json bundle across all 6 anti-hallucination gates and return SHA-256 ledger proof.",
        "inputSchema": {
            "type": "object",
            "required": ["manifest_path"],
            "properties": {
                "manifest_path": {"type": "string", "description": "Path to truth_manifest.json"},
                "ledger_out": {"type": "string", "description": "Optional output path for JSONL ledger"},
            },
        },
    },
    {
        "name": "truth_check_citation",
        "description": "Verify verbatim claim quotes against cited source chunks to catch fabricated or uncited assertions.",
        "inputSchema": {
            "type": "object",
            "required": ["claims", "chunks"],
            "properties": {
                "claims": {"type": "array", "description": "List of {claim_id, statement, cited_chunk_id, quote}"},
                "chunks": {"type": ["object", "array"], "description": "Map chunk_id->text or list of {chunk_id, text}"},
            },
        },
    },
    {
        "name": "truth_scan_secrets",
        "description": "Scan deliverable text for unredacted API keys, private keys, tokens, phones, emails, China IDs, and bank cards (never returns raw secrets).",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string"},
                "name": {"type": "string"},
                "strict_id_checksum": {"type": "boolean"},
                "strict_luhn": {"type": "boolean"},
            },
        },
    },
    {
        "name": "truth_audit_metrics",
        "description": "Audit ML/RecSys/LLM/RAG/Robotics metrics for train/test leakage, impossible bounds, and baseline regressions.",
        "inputSchema": {
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {"type": "object", "description": "Evaluation spec with train/test interactions, feature_audit, baseline_metrics, candidate_metrics, optional missions"},
            },
        },
    },
    {
        "name": "truth_verify_chain",
        "description": "Verify integrity of a tamper-evident SHA-256 hash-chained JSONL evidence ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ledger_path": {"type": "string"},
                "entries": {"type": "array"},
                "jsonl": {"type": "string"},
            },
        },
    },
]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_text(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "truth_audit_bundle":
            manifest_path = args.get("manifest_path")
            if not manifest_path:
                return _tool_text({"error": "missing manifest_path"}, is_error=True)
            report = run_bundle(str(manifest_path), ledger_out=args.get("ledger_out"))
            return _tool_text(
                {
                    "bundle_name": report.bundle_name,
                    "verdict": report.verdict,
                    "exit_code": report.exit_code,
                    "manifest_sha256": report.manifest_sha256,
                    "ledger_valid": report.ledger_valid,
                    "ledger_head_hash": report.ledger_head_hash,
                    "summary": report.summary,
                    "gates": [
                        {
                            "gate": g.gate,
                            "status": g.status,
                            "score": g.score,
                            "block_count": g.block_count,
                            "warn_count": g.warn_count,
                            "evidence_sha256": g.evidence_sha256,
                            "findings": [f.to_dict() for f in g.findings],
                        }
                        for g in report.gates
                    ],
                }
            )
        if name == "truth_check_citation":
            res = check_citation_grounding(list(args.get("claims") or []), args.get("chunks") or {})
            return _tool_text(res.to_dict())
        if name == "truth_scan_secrets":
            res = scan_secrets_pii(
                [{"name": str(args.get("name") or "inline_text"), "content": str(args.get("text") or "")}],
                bundle_root=None,
                strict_id_checksum=bool(args.get("strict_id_checksum", False)),
                strict_luhn=bool(args.get("strict_luhn", False)),
            )
            return _tool_text(res.to_dict())
        if name == "truth_audit_metrics":
            spec = args.get("spec")
            if not isinstance(spec, dict):
                return _tool_text({"error": "spec must be an object"}, is_error=True)
            res = audit_metric_honesty(spec)
            return _tool_text(res.to_dict())
        if name == "truth_verify_chain":
            if args.get("ledger_path"):
                return _tool_text(verify_chain_report(str(args["ledger_path"])))
            if "entries" in args:
                return _tool_text(verify_chain_report(args["entries"]))
            if "jsonl" in args:
                return _tool_text(verify_chain_report(parse_jsonl_entries(str(args["jsonl"]))))
            return _tool_text({"error": "provide ledger_path, entries, or jsonl"}, is_error=True)
        return _tool_text({"error": f"Unknown tool: {name}"}, is_error=True)
    except Exception as exc:  # noqa: BLE001
        return _tool_text({"error": str(exc)}, is_error=True)


def handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one parsed JSON-RPC 2.0 MCP message."""
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return _jsonrpc_error(request.get("id") if isinstance(request, dict) else None, -32600, "Invalid JSON-RPC 2.0 request")

    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}

    if method == "notifications/initialized":
        return None
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None
    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "truth-harness", "version": "1.0.0"},
            },
        )
    if method == "ping":
        return _jsonrpc_result(req_id, {})
    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        if not isinstance(params, dict) or not params.get("name"):
            return _jsonrpc_error(req_id, -32602, "tools/call requires params.name")
        t_args = params.get("arguments") or {}
        if not isinstance(t_args, dict):
            return _jsonrpc_error(req_id, -32602, "tools/call params.arguments must be an object")
        return _jsonrpc_result(req_id, _dispatch_tool(str(params["name"]), t_args))
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def run_stdio_server(in_stream: BinaryIO | None = None, out_stream: BinaryIO | None = None) -> int:
    """Serve BOM-safe newline-delimited JSON-RPC 2.0 MCP messages over stdio."""
    reader = in_stream if in_stream is not None else sys.stdin.buffer
    writer = out_stream if out_stream is not None else sys.stdout.buffer

    for raw_line in reader:
        cleaned = raw_line.lstrip(b"\xef\xbb\xbf").strip()
        if not cleaned:
            continue
        try:
            text = cleaned.decode("utf-8-sig", errors="strict")
            msg = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err_resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            writer.write((json.dumps(err_resp, ensure_ascii=False) + "\n").encode("utf-8"))
            writer.flush()
            continue

        resp = handle_request(msg)
        if resp is not None:
            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            writer.flush()
    return 0
