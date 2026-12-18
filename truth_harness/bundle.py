"""Unified bundle runner loading truth_manifest.json or inline JSON payloads."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from .evidence import EvidenceLedger, sha256_digest, sha256_file, utc_now_iso
from .gates import (
    GateResult,
    audit_claim_vs_code,
    audit_diff_bloat,
    audit_doc_integrity,
    audit_metric_honesty,
    check_citation_grounding,
    resolve_inside_bundle,
    scan_secrets_pii,
)


def get_sample_dir(kind: str) -> Path:
    """Return path to a built-in sample bundle ('honest' or 'slop')."""
    base = Path(__file__).resolve().parent / "samples"
    mapping = {
        "honest": base / "sample_honest_release",
        "slop": base / "sample_slop_release",
    }
    key = kind.strip().lower()
    if key not in mapping:
        raise ValueError(f"Unknown sample kind {kind!r}; expected 'honest' or 'slop'")
    return mapping[key]


@dataclass
class BundleReport:
    """Complete verification outcome across all six gates and the evidence ledger."""

    bundle_name: str
    manifest_path: str
    manifest_sha256: str
    verdict: str  # "VERIFIED" | "WARN" | "BLOCKED"
    exit_code: int
    gates: list[GateResult]
    ledger: EvidenceLedger
    ledger_valid: bool
    ledger_head_hash: str
    summary: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def get_gate(self, name: str) -> GateResult:
        for gate in self.gates:
            if gate.gate == name:
                return gate
        raise KeyError(f"Gate {name!r} not found in report")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "bundle_name": self.bundle_name,
            "manifest_path": self.manifest_path,
            "manifest_sha256": self.manifest_sha256,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "ledger_valid": self.ledger_valid,
            "ledger_head_hash": self.ledger_head_hash,
            "ledger_entries_count": len(self.ledger.entries),
            "created_at": self.created_at,
            "summary": dict(self.summary),
            "gates": [g.to_dict() for g in self.gates],
            "ledger_entries": self.ledger.to_list(),
        }


def _load_json_inside(bundle_root: Path, rel_path: str) -> Any:
    target = resolve_inside_bundle(bundle_root, rel_path)
    return json.loads(target.read_text(encoding="utf-8-sig", errors="strict"))


def _finalize_bundle(
    *,
    bundle_name: str,
    manifest_path: str,
    manifest_sha256: str,
    gates: list[GateResult],
    fail_on_warn: bool,
    ledger_out: str | Path | None = None,
) -> BundleReport:
    verified_count = sum(1 for g in gates if g.status == "VERIFIED")
    warn_count = sum(1 for g in gates if g.status == "WARN")
    blocked_count = sum(1 for g in gates if g.status == "BLOCKED")
    total_findings = sum(len(g.findings) for g in gates)
    total_blocks = sum(g.block_count for g in gates)
    total_warns = sum(g.warn_count for g in gates)

    if blocked_count > 0:
        verdict = "BLOCKED"
        exit_code = 1
    elif warn_count > 0:
        verdict = "WARN"
        exit_code = 2 if fail_on_warn else 0
    else:
        verdict = "VERIFIED"
        exit_code = 0

    ts = utc_now_iso()
    ledger = EvidenceLedger()
    ledger.append(
        "manifest",
        bundle_name,
        payload_sha256=manifest_sha256,
        verdict="LOADED",
        summary={"manifest_path": manifest_path, "gates_total": len(gates)},
        timestamp=ts,
    )

    for gate in gates:
        ledger.append(
            "gate",
            gate.gate,
            payload_sha256=gate.evidence_sha256,
            verdict=gate.status,
            summary={
                "title": gate.title,
                "score": gate.score,
                "block_count": gate.block_count,
                "warn_count": gate.warn_count,
            },
            timestamp=ts,
        )
        if gate.gate == "citation_grounding":
            for item in gate.items:
                ledger.append(
                    "claim",
                    str(item.get("id", "claim")),
                    payload_sha256=str(item.get("evidence_sha256") or sha256_digest(item)),
                    verdict=str(item.get("status", "UNKNOWN")),
                    summary={
                        "cited_chunk_id": item.get("cited_chunk_id"),
                        "token_overlap": item.get("token_overlap"),
                    },
                    timestamp=ts,
                )

    summary = {
        "gates_total": len(gates),
        "gates_verified": verified_count,
        "gates_warn": warn_count,
        "gates_blocked": blocked_count,
        "total_findings": total_findings,
        "block_findings": total_blocks,
        "warn_findings": total_warns,
        "avg_score": round(sum(g.score for g in gates) / len(gates), 4) if gates else 1.0,
    }
    ledger.append(
        "verdict",
        bundle_name,
        payload={"verdict": verdict, "summary": summary, "manifest_sha256": manifest_sha256},
        verdict=verdict,
        summary=summary,
        timestamp=ts,
    )

    if ledger_out is not None:
        ledger.save_jsonl(ledger_out)

    chain_ok = ledger.verify_chain()
    return BundleReport(
        bundle_name=bundle_name,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha256,
        verdict=verdict,
        exit_code=exit_code,
        gates=gates,
        ledger=ledger,
        ledger_valid=chain_ok,
        ledger_head_hash=ledger.head_hash,
        summary=summary,
        created_at=ts,
    )


def run_bundle(
    manifest_path: str | Path,
    *,
    ledger_out: str | Path | None = None,
    fail_on_warn: bool = False,
) -> BundleReport:
    """Load a ``truth_manifest.json`` bundle, run all 6 gates, and seal the JSONL ledger."""
    mpath = Path(manifest_path).resolve()
    if not mpath.is_file():
        raise FileNotFoundError(f"Manifest not found: {mpath}")
    bundle_root = mpath.parent
    manifest_sha = sha256_file(mpath)
    manifest = json.loads(mpath.read_text(encoding="utf-8-sig", errors="strict"))
    if not isinstance(manifest, Mapping):
        raise ValueError("truth_manifest.json must be a JSON object")

    bundle_name = str(manifest.get("bundle_name") or bundle_root.name)

    # 1. doc_integrity
    doc_cfg = manifest.get("doc_integrity") or {}
    docs = list(doc_cfg.get("docs") or [])
    g_doc = audit_doc_integrity(
        docs,
        bundle_root=bundle_root,
        recall_warn_threshold=float(doc_cfg.get("recall_warn_threshold", 0.60)),
        recall_block_threshold=float(doc_cfg.get("recall_block_threshold", 0.40)),
    )

    # 2. citation_grounding
    cit_cfg = manifest.get("citation_grounding") or {}
    if cit_cfg.get("sources_path"):
        raw_sources = _load_json_inside(bundle_root, str(cit_cfg["sources_path"]))
        chunks = raw_sources.get("chunks", raw_sources) if isinstance(raw_sources, Mapping) else raw_sources
    else:
        chunks = cit_cfg.get("chunks") or {}
    if cit_cfg.get("claims_path"):
        raw_claims = _load_json_inside(bundle_root, str(cit_cfg["claims_path"]))
        claims = raw_claims.get("claims", raw_claims) if isinstance(raw_claims, Mapping) else raw_claims
    else:
        claims = cit_cfg.get("claims") or []
    g_cit = check_citation_grounding(list(claims), chunks)

    # 3. secret_pii_scan
    sec_cfg = manifest.get("secret_pii_scan") or {}
    scan_targets = [{"path": str(p)} if isinstance(p, str) else dict(p) for p in (sec_cfg.get("files") or [])]
    g_sec = scan_secrets_pii(
        scan_targets,
        bundle_root=bundle_root,
        strict_id_checksum=bool(sec_cfg.get("strict_id_checksum", False)),
        strict_luhn=bool(sec_cfg.get("strict_luhn", False)),
    )

    # 4. metric_honesty
    met_cfg = manifest.get("metric_honesty") or {}
    if met_cfg.get("eval_path"):
        met_spec = _load_json_inside(bundle_root, str(met_cfg["eval_path"]))
    else:
        met_spec = met_cfg
    g_met = audit_metric_honesty(met_spec)

    # 5. claim_vs_code
    cvc_cfg = manifest.get("claim_vs_code") or {}
    readme_texts: list[dict[str, Any]] = []
    for rp in cvc_cfg.get("readmes") or []:
        if isinstance(rp, str):
            p = resolve_inside_bundle(bundle_root, rp)
            content = p.read_text(encoding="utf-8-sig", errors="strict") if p.is_file() else ""
            readme_texts.append({"path": rp, "content": content})
        elif isinstance(rp, Mapping):
            readme_texts.append(dict(rp))

    artifact_data: dict[str, Any] = {}
    for ap in cvc_cfg.get("artifact_paths") or []:
        loaded = _load_json_inside(bundle_root, str(ap))
        if isinstance(loaded, Mapping):
            artifact_data.update(loaded)
    if cvc_cfg.get("artifact_path"):
        loaded = _load_json_inside(bundle_root, str(cvc_cfg["artifact_path"]))
        if isinstance(loaded, Mapping):
            artifact_data.update(loaded)

    g_cvc = audit_claim_vs_code(
        readme_texts=readme_texts,
        artifact_data=artifact_data,
        metric_claims=list(cvc_cfg.get("metric_claims") or []),
        required_paths=list(cvc_cfg.get("required_paths") or []),
        bundle_root=bundle_root,
        check_paths_on_disk=True,
    )

    # 6. diff_bloat
    diff_cfg = manifest.get("diff_bloat") or {}
    pairs = list(diff_cfg.get("pairs") or [])
    g_diff = audit_diff_bloat(
        pairs,
        bundle_root=bundle_root,
        truncation_block_ratio=float(diff_cfg.get("truncation_block_ratio", 0.60)),
        similarity_warn_threshold=float(diff_cfg.get("similarity_warn_threshold", 0.50)),
        bloat_warn_ratio=float(diff_cfg.get("bloat_warn_ratio", 2.50)),
    )

    return _finalize_bundle(
        bundle_name=bundle_name,
        manifest_path=str(mpath),
        manifest_sha256=manifest_sha,
        gates=[g_doc, g_cit, g_sec, g_met, g_cvc, g_diff],
        fail_on_warn=fail_on_warn,
        ledger_out=ledger_out,
    )


def run_inline_bundle(payload: Mapping[str, Any], *, fail_on_warn: bool = False) -> BundleReport:
    """Run all 6 gates strictly in memory from a pasted JSON payload (no disk access)."""
    bundle_name = str(payload.get("bundle_name") or "inline-audit")
    manifest_sha = sha256_digest(payload)

    doc_cfg = payload.get("doc_integrity") or {}
    docs = list(doc_cfg.get("docs") or [])
    if not docs and payload.get("doc_text") is not None:
        docs = [{"label": "inline_doc.md", "content": str(payload["doc_text"]), "raw_text": str(payload.get("raw_text") or ""), "expected_pages": int(payload.get("expected_pages") or 0)}]
    g_doc = audit_doc_integrity(docs, bundle_root=None)

    cit_cfg = payload.get("citation_grounding") or {}
    chunks = cit_cfg.get("chunks") or payload.get("sources") or {}
    claims = cit_cfg.get("claims") or payload.get("claims") or []
    g_cit = check_citation_grounding(list(claims), chunks)

    sec_cfg = payload.get("secret_pii_scan") or {}
    scan_targets = [{"name": str(t.get("name", "inline")), "content": str(t.get("content", ""))} for t in (sec_cfg.get("texts") or [])]
    if not scan_targets and payload.get("scan_text") is not None:
        scan_targets = [{"name": "inline_text", "content": str(payload["scan_text"])}]
    elif not scan_targets and payload.get("readme_text") is not None:
        scan_targets = [{"name": "README.md", "content": str(payload["readme_text"])}]
    g_sec = scan_secrets_pii(scan_targets, bundle_root=None)

    met_spec = payload.get("metric_honesty") or payload.get("metrics") or {}
    g_met = audit_metric_honesty(met_spec if isinstance(met_spec, Mapping) else {})

    cvc_cfg = payload.get("claim_vs_code") or {}
    readmes = list(cvc_cfg.get("readmes") or [])
    if not readmes and payload.get("readme_text") is not None:
        readmes = [{"name": "README.md", "content": str(payload["readme_text"])}]
    artifact_data = cvc_cfg.get("artifact_data") or payload.get("evidence_json") or {}
    g_cvc = audit_claim_vs_code(
        readme_texts=readmes,
        artifact_data=artifact_data if isinstance(artifact_data, Mapping) else {},
        metric_claims=list(cvc_cfg.get("metric_claims") or []),
        required_paths=[],
        bundle_root=None,
        check_paths_on_disk=False,
    )

    diff_cfg = payload.get("diff_bloat") or {}
    pairs = list(diff_cfg.get("pairs") or [])
    if not pairs and (payload.get("v1_text") is not None or payload.get("v2_text") is not None):
        pairs = [{"label": "inline_diff", "v1_text": str(payload.get("v1_text") or ""), "v2_text": str(payload.get("v2_text") or "")}]
    g_diff = audit_diff_bloat(pairs, bundle_root=None)

    return _finalize_bundle(
        bundle_name=bundle_name,
        manifest_path="<inline>",
        manifest_sha256=manifest_sha,
        gates=[g_doc, g_cit, g_sec, g_met, g_cvc, g_diff],
        fail_on_warn=fail_on_warn,
    )
