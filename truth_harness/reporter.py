"""PR-ready Markdown proof certificate, JSON artifact writer, and zero-CDN dashboard loader."""

from __future__ import annotations

import json
from pathlib import Path
import re

from .bundle import BundleReport

_BADGE_MAP = {
    "VERIFIED": "🟢 VERIFIED",
    "WARN": "🟡 WARN",
    "BLOCKED": "🔴 BLOCKED",
}

_EXTERNAL_ASSET_RE = re.compile(
    r"""(?:src|href)\s*=\s*["']https?://|@import\s+url\(\s*["']?https?://""",
    re.IGNORECASE,
)


def _escape_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown_certificate(report: BundleReport) -> str:
    """Render a PR-ready GitHub-flavored Markdown Proof Certificate."""
    s = report.summary
    badge = _BADGE_MAP.get(report.verdict, report.verdict)
    chain_badge = "🟢 INTACT" if report.ledger_valid else "🔴 BROKEN"

    lines: list[str] = [
        f"# truth-harness 交付证据链证明书 — {badge}",
        "",
        f"> **Bundle**: `{report.bundle_name}` ｜ **总判决**: `{report.verdict}` ｜ "
        f"**通过门禁**: `{s['gates_verified']}/{s['gates_total']}` ｜ "
        f"**阻断项**: `{s['block_findings']}` ｜ **警告项**: `{s['warn_findings']}`",
        "",
        "## 密码学锚点与账本摘要",
        "",
        "| 字段 | 值 |",
        "| :--- | :--- |",
        f"| Manifest SHA-256 | `{report.manifest_sha256[:12]}` (`{report.manifest_sha256}`) |",
        f"| Evidence Ledger Head | `{report.ledger_head_hash[:12]}` (`{report.ledger_head_hash}`) |",
        f"| Hash-Chain 状态 | {chain_badge}（共 `{len(report.ledger.entries)}` 条链式记录） |",
        f"| 门禁平均得分 | `{s['avg_score']:.1%}` |",
        f"| 签发时间 (UTC) | `{report.created_at}` |",
        "",
        "## 六维反幻觉门禁结果",
        "",
        "| Gate | 门禁名称 | 状态 | 得分 | 阻断 / 警告 | Evidence SHA-256 |",
        "| :--- | :--- | :---: | ---: | :---: | :--- |",
    ]

    for gate in report.gates:
        g_badge = _BADGE_MAP.get(gate.status, gate.status)
        lines.append(
            f"| `{gate.gate}` | {_escape_md_cell(gate.title)} | {g_badge} | "
            f"{gate.score:.1%} | {gate.block_count} / {gate.warn_count} | "
            f"`{gate.evidence_sha256[:12]}` |"
        )

    all_findings = [f for g in report.gates for f in g.findings]
    lines.extend(["", "## 拦截与告警明细", ""])
    if not all_findings:
        lines.append("六维门禁全部通过，零阻断、零警告，所有已审计主张均已锚定 SHA-256 证据戳。")
    else:
        lines.extend(
            [
                "| Gate | 级别 | 代码 | 目标 | 说明 | 证据戳 |",
                "| :--- | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in all_findings:
            loc = f"{f.target}:{f.line}" if f.line else f.target
            stamp = f"`{f.evidence_sha256[:10]}`" if f.evidence_sha256 else "-"
            lines.append(
                f"| `{f.gate}` | `{f.severity}` | `{f.code}` | "
                f"`{_escape_md_cell(loc)}` | {_escape_md_cell(f.message)} | {stamp} |"
            )

    lines.extend(
        [
            "",
            "## 独立复核命令",
            "",
            "```bash",
            "python -m truth_harness.cli verify-chain ledger.jsonl",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def write_report_artifacts(report: BundleReport, out_dir: str | Path) -> dict[str, Path]:
    """Write ``certificate.md``, ``report.json``, and ``ledger.jsonl`` under *out_dir*."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    cert_path = target / "certificate.md"
    json_path = target / "report.json"
    ledger_path = target / "ledger.jsonl"

    cert_path.write_text(render_markdown_certificate(report), encoding="utf-8", newline="\n")
    json_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    report.ledger.save_jsonl(ledger_path)
    return {
        "certificate_md": cert_path,
        "report_json": json_path,
        "ledger_jsonl": ledger_path,
    }


def load_dashboard_html() -> str:
    """Load the self-contained zero-CDN dashboard HTML and enforce zero external assets."""
    html_path = Path(__file__).resolve().parent / "static" / "index.html"
    html = html_path.read_text(encoding="utf-8", errors="strict")
    if _EXTERNAL_ASSET_RE.search(html):
        raise RuntimeError("Dashboard HTML violates zero-CDN policy (external URL asset detected)")
    return html
