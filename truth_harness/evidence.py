"""Tamper-evident hash-chained JSONL evidence ledger and SHA-256 proof stamps."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import copy
import hashlib
import json
import math
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    """Return current UTC timestamp in compact ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sanitize_for_json(obj: Any) -> Any:
    """Convert non-finite floats (NaN/Inf) into deterministic string tokens for hashing."""
    if isinstance(obj, float) and not math.isfinite(obj):
        if math.isnan(obj):
            return "__NON_FINITE__:NaN"
        return "__NON_FINITE__:Infinity" if obj > 0 else "__NON_FINITE__:-Infinity"
    if isinstance(obj, Mapping):
        return {str(k): sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitize_for_json(v) for v in obj]
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 JSON bytes (sorted keys, no NaN/Inf)."""
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_digest(data: Any) -> str:
    """Compute SHA-256 hex digest over bytes, str, or JSON-serializable object."""
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_json_bytes(sanitize_for_json(data))
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest of a file's raw bytes."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def proof_stamp(payload: Any, *, prefix_len: int = 12) -> dict[str, str]:
    """Return full SHA-256 hex digest and compact display prefix for *payload*."""
    digest = sha256_digest(payload)
    return {"sha256": digest, "prefix": digest[:prefix_len]}


def _entry_hash_body(
    *,
    seq: int,
    timestamp: str,
    kind: str,
    subject_id: str,
    payload_sha256: str,
    verdict: str,
    summary: dict[str, Any],
    prev_hash: str,
) -> dict[str, Any]:
    return {
        "seq": seq,
        "timestamp": timestamp,
        "kind": kind,
        "subject_id": subject_id,
        "payload_sha256": payload_sha256,
        "verdict": verdict,
        "summary": summary,
        "prev_hash": prev_hash,
    }


def compute_entry_hash(entry_fields: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 entry hash over all entry fields excluding ``entry_hash``."""
    body = _entry_hash_body(
        seq=int(entry_fields["seq"]),
        timestamp=str(entry_fields["timestamp"]),
        kind=str(entry_fields["kind"]),
        subject_id=str(entry_fields["subject_id"]),
        payload_sha256=str(entry_fields["payload_sha256"]),
        verdict=str(entry_fields["verdict"]),
        summary=dict(entry_fields.get("summary") or {}),
        prev_hash=str(entry_fields["prev_hash"]),
    )
    return sha256_digest(body)


@dataclass(frozen=True)
class LedgerEntry:
    """Single immutable hash-chained record inside an ``EvidenceLedger``."""

    seq: int
    timestamp: str
    kind: str
    subject_id: str
    payload_sha256: str
    verdict: str
    summary: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "kind": self.kind,
            "subject_id": self.subject_id,
            "payload_sha256": self.payload_sha256,
            "verdict": self.verdict,
            "summary": dict(self.summary),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LedgerEntry":
        required = ("seq", "timestamp", "kind", "subject_id", "payload_sha256", "verdict", "prev_hash", "entry_hash")
        for key in required:
            if key not in data:
                raise ValueError(f"Ledger entry missing required key {key!r}")
        summary = data.get("summary") or {}
        if not isinstance(summary, Mapping):
            raise ValueError("Ledger entry 'summary' must be an object")
        return cls(
            seq=int(data["seq"]),
            timestamp=str(data["timestamp"]),
            kind=str(data["kind"]),
            subject_id=str(data["subject_id"]),
            payload_sha256=str(data["payload_sha256"]),
            verdict=str(data["verdict"]),
            summary=dict(summary),
            prev_hash=str(data["prev_hash"]),
            entry_hash=str(data["entry_hash"]),
        )


class EvidenceLedger:
    """Append-only SHA-256 hash-chained JSONL ledger linking every proof artifact."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path: Path | None = Path(path) if path is not None else None
        self.entries: list[LedgerEntry] = []

    @property
    def head_hash(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS_HASH

    def append(
        self,
        kind: str,
        subject_id: str,
        payload: Any = None,
        *,
        payload_sha256: str | None = None,
        verdict: str = "RECORDED",
        summary: Mapping[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> LedgerEntry:
        """Hash *payload* (or use explicit *payload_sha256*) and append a chained record."""
        digest = payload_sha256 if payload_sha256 is not None else sha256_digest(payload)
        seq = len(self.entries) + 1
        ts = timestamp or utc_now_iso()
        prev_hash = self.head_hash
        safe_summary = sanitize_for_json(dict(summary or {}))
        entry_hash = compute_entry_hash(
            {
                "seq": seq,
                "timestamp": ts,
                "kind": kind,
                "subject_id": subject_id,
                "payload_sha256": digest,
                "verdict": verdict,
                "summary": safe_summary,
                "prev_hash": prev_hash,
            }
        )
        entry = LedgerEntry(
            seq=seq,
            timestamp=ts,
            kind=str(kind),
            subject_id=str(subject_id),
            payload_sha256=str(digest),
            verdict=str(verdict),
            summary=safe_summary,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self.entries.append(entry)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            line = canonical_json_bytes(entry.to_dict()).decode("utf-8") + "\n"
            with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
        return entry

    def to_list(self) -> list[dict[str, Any]]:
        return [entry.to_dict() for entry in self.entries]

    def save_jsonl(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = [canonical_json_bytes(entry.to_dict()).decode("utf-8") for entry in self.entries]
        target.write_text(("\n".join(lines) + "\n") if lines else "", encoding="utf-8", newline="\n")
        return target

    @classmethod
    def load_jsonl(cls, path: str | Path) -> "EvidenceLedger":
        ledger_path = Path(path)
        ledger = cls()
        raw_text = ledger_path.read_text(encoding="utf-8-sig", errors="strict")
        for lineno, line in enumerate(raw_text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed JSONL at line {lineno}: {exc.msg}") from exc
            if not isinstance(data, Mapping):
                raise ValueError(f"Ledger line {lineno} must be a JSON object")
            ledger.entries.append(LedgerEntry.from_dict(data))
        return ledger

    def verify_chain_detail(self) -> dict[str, Any]:
        return verify_chain_report(self.entries)

    def verify_chain(self) -> bool:
        return bool(self.verify_chain_detail()["valid"])


def _coerce_entries(
    source: EvidenceLedger | str | Path | Sequence[LedgerEntry | Mapping[str, Any]],
) -> tuple[list[dict[str, Any]] | None, str | None]:
    if isinstance(source, EvidenceLedger):
        return source.to_list(), None
    if isinstance(source, (str, Path)):
        try:
            loaded = EvidenceLedger.load_jsonl(source)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return None, str(exc)
        return loaded.to_list(), None
    rows: list[dict[str, Any]] = []
    for idx, item in enumerate(source, start=1):
        if isinstance(item, LedgerEntry):
            rows.append(item.to_dict())
        elif isinstance(item, Mapping):
            rows.append(dict(item))
        else:
            return None, f"Entry #{idx} is not a mapping or LedgerEntry"
    return rows, None


def verify_chain_report(
    source: EvidenceLedger | str | Path | Sequence[LedgerEntry | Mapping[str, Any]],
) -> dict[str, Any]:
    """Verify hash-chain integrity and return exact diagnostic details on any tampering."""
    rows, err = _coerce_entries(source)
    if err is not None or rows is None:
        return {
            "valid": False,
            "entries": 0,
            "head_hash": "",
            "broken_seq": 1,
            "expected_prev": GENESIS_HASH,
            "actual_prev": None,
            "expected_hash": None,
            "actual_hash": None,
            "invalidated_seqs": [],
            "reason": err or "failed_to_load_ledger",
        }

    if not rows:
        return {
            "valid": True,
            "entries": 0,
            "head_hash": GENESIS_HASH,
            "broken_seq": None,
            "expected_prev": None,
            "actual_prev": None,
            "expected_hash": None,
            "actual_hash": None,
            "invalidated_seqs": [],
            "reason": "empty_chain_valid",
        }

    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows, start=1):
        try:
            entry = LedgerEntry.from_dict(row)
        except (ValueError, TypeError) as exc:
            invalidated = list(range(idx, len(rows) + 1))
            return {
                "valid": False,
                "entries": len(rows),
                "head_hash": str(rows[-1].get("entry_hash", "")),
                "broken_seq": idx,
                "expected_prev": expected_prev,
                "actual_prev": row.get("prev_hash"),
                "expected_hash": None,
                "actual_hash": row.get("entry_hash"),
                "invalidated_seqs": invalidated,
                "reason": f"invalid_entry_schema: {exc}",
            }

        if entry.seq != idx:
            return {
                "valid": False,
                "entries": len(rows),
                "head_hash": str(rows[-1].get("entry_hash", "")),
                "broken_seq": idx,
                "expected_prev": expected_prev,
                "actual_prev": entry.prev_hash,
                "expected_hash": None,
                "actual_hash": entry.entry_hash,
                "invalidated_seqs": [r.get("seq", i) for i, r in enumerate(rows[idx - 1 :], start=idx)],
                "reason": f"non_sequential_seq: expected {idx}, got {entry.seq}",
            }

        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "entries": len(rows),
                "head_hash": str(rows[-1].get("entry_hash", "")),
                "broken_seq": entry.seq,
                "expected_prev": expected_prev,
                "actual_prev": entry.prev_hash,
                "expected_hash": None,
                "actual_hash": entry.entry_hash,
                "invalidated_seqs": [r.get("seq", i) for i, r in enumerate(rows[idx - 1 :], start=idx)],
                "reason": f"prev_hash_mismatch at seq {entry.seq}",
            }

        recomputed = compute_entry_hash(entry.to_dict())
        if entry.entry_hash != recomputed:
            return {
                "valid": False,
                "entries": len(rows),
                "head_hash": str(rows[-1].get("entry_hash", "")),
                "broken_seq": entry.seq,
                "expected_prev": expected_prev,
                "actual_prev": entry.prev_hash,
                "expected_hash": recomputed,
                "actual_hash": entry.entry_hash,
                "invalidated_seqs": [r.get("seq", i) for i, r in enumerate(rows[idx - 1 :], start=idx)],
                "reason": f"entry_hash_mismatch at seq {entry.seq} (content tampered)",
            }

        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "entries": len(rows),
        "head_hash": expected_prev,
        "broken_seq": None,
        "expected_prev": None,
        "actual_prev": None,
        "expected_hash": None,
        "actual_hash": None,
        "invalidated_seqs": [],
        "reason": "ok",
    }


def verify_chain(
    source: EvidenceLedger | str | Path | Sequence[LedgerEntry | Mapping[str, Any]],
) -> bool:
    """Return ``True`` iff every record in *source* has an intact SHA-256 hash chain."""
    return bool(verify_chain_report(source)["valid"])


def parse_jsonl_entries(jsonl_text: str) -> list[dict[str, Any]]:
    """Parse BOM-safe JSONL ledger text into a list of dicts."""
    cleaned = jsonl_text.lstrip("\ufeff")
    entries: list[dict[str, Any]] = []
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise ValueError(f"JSONL line {lineno} must be an object")
        entries.append(parsed)
    return entries


def simulate_tamper_entries(
    entries: Sequence[Mapping[str, Any]],
    *,
    seq: int | None = None,
) -> list[dict[str, Any]]:
    """Return a deep-copied ledger list with one character altered for tamper testing."""
    copied = [copy.deepcopy(dict(e)) for e in entries]
    if not copied:
        raise ValueError("Cannot simulate tampering on an empty ledger")
    target_idx = 0
    if seq is not None:
        for i, row in enumerate(copied):
            if int(row.get("seq", -1)) == seq:
                target_idx = i
                break
    else:
        target_idx = min(2, len(copied) - 1)
    row = copied[target_idx]
    orig_verdict = str(row.get("verdict", "VERIFIED"))
    row["verdict"] = orig_verdict[:-1] + ("X" if orig_verdict[-1:] != "X" else "Y")
    return copied
