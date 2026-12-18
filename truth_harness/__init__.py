"""truth-harness: Anti-hallucination AI delivery verification engine."""

from .bundle import BundleReport, get_sample_dir, run_bundle
from .evidence import (
    GENESIS_HASH,
    EvidenceLedger,
    LedgerEntry,
    canonical_json_bytes,
    proof_stamp,
    sha256_digest,
    sha256_file,
    verify_chain,
    verify_chain_report,
)
from .gates import (
    GATE_ORDER,
    Finding,
    GateResult,
    audit_claim_vs_code,
    audit_diff_bloat,
    audit_doc_integrity,
    audit_metric_honesty,
    check_citation_grounding,
    scan_secrets_pii,
)
from .reporter import render_markdown_certificate, write_report_artifacts

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "GENESIS_HASH",
    "GATE_ORDER",
    "BundleReport",
    "EvidenceLedger",
    "Finding",
    "GateResult",
    "LedgerEntry",
    "audit_claim_vs_code",
    "audit_diff_bloat",
    "audit_doc_integrity",
    "audit_metric_honesty",
    "canonical_json_bytes",
    "check_citation_grounding",
    "get_sample_dir",
    "proof_stamp",
    "render_markdown_certificate",
    "run_bundle",
    "scan_secrets_pii",
    "sha256_digest",
    "sha256_file",
    "verify_chain",
    "verify_chain_report",
    "write_report_artifacts",
]
