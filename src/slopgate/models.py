"""Structured data models, SHA-256 fingerprinting, and tamper-evident proof receipts."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

SCHEMA_VERSION = "1.0.0"

DOMAIN_LABELS: Dict[str, str] = {
    "M1": "Reward Hacking",
    "M2": "Test Tampering",
    "M3": "Silent Fallback",
    "M4": "Lazy Stubbing",
    "M5": "Host-Env Drift",
    "M6": "Zero-Test Proof",
}

UNSUPPRESSIBLE_DOMAINS = frozenset({"M0", "M1", "M2", "M6"})

HASHABLE_EXTENSIONS = frozenset({
    ".py",
    ".ts",
    ".tsx",
    ".jsx",
    ".mjs",
    ".cjs",
    "." + "js",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
})


@dataclass(frozen=True)
class Finding:
    """Single deterministic audit finding."""

    severity: str  # BLOCKER | WARN | INFO
    rule: str
    domain: str  # M0..M6
    file: str
    line: int
    message: str
    snippet: str = ""
    language: str = "python"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AllowOverride:
    """Audited inline suppression recorded for non-critical domains (M3/M4/M5)."""

    rule: str
    domain: str
    file: str
    line: int
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of running an external verification command."""

    cmd: str
    clean_env: bool
    exit_code: int
    elapsed_seconds: float
    detected_tests_passed: Optional[int]
    framework: str = "unknown"
    output_tail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DimensionStatus:
    """Aggregated defense status for one failure-mode domain (M1..M6)."""

    domain: str
    name: str
    blockers: int
    warns: int
    status: str  # PASS | WARN | FAIL | N/A

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProofSummary:
    """Immutable, tamper-evident verification receipt with SHA-256 source fingerprint."""

    schema_version: str
    tool_version: str
    target: str
    timestamp_utc: str
    source_tree_sha256: str
    verdict: str  # PASS | FAIL
    grade: str  # A+ | A | B | C | F
    files_scanned: int
    py_files: int
    js_ts_files: int
    blocker_count: int
    warn_count: int
    override_count: int
    elapsed_ms: float
    dimensions: List[Dict[str, Any]] = field(default_factory=list)
    allow_overrides: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    verify_result: Optional[Dict[str, Any]] = None
    proof_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


@dataclass
class AuditReport:
    """Full in-memory audit report returned by scan/diff/verify pipelines."""

    summary: ProofSummary
    findings: List[Finding]
    allow_overrides: List[AllowOverride]
    dimensions: List[DimensionStatus]
    verify_result: Optional[VerifyResult] = None

    @property
    def passed(self) -> bool:
        return self.summary.verdict == "PASS"

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1

    def to_dict(self) -> Dict[str, Any]:
        return self.summary.to_dict()

    def to_json(self, indent: int = 2) -> str:
        return self.summary.to_json(indent=indent)


@dataclass(frozen=True)
class BenchmarkCaseResult:
    """Single adversarial or clean-control benchmark outcome."""

    case_id: str
    domain: str
    language: str
    kind: str  # ADVERSARIAL | CLEAN
    naive_blocked: bool
    slopgate_blocked: bool
    blocker_count: int
    top_rule: str
    elapsed_ms: float
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BenchmarkReport:
    """Quantitative reproducible benchmark summary."""

    timestamp_utc: str
    total_cases: int
    adversarial_cases: int
    clean_cases: int
    naive_caught: int
    slopgate_caught: int
    false_positives: int
    precision: float
    recall: float
    f1: float
    fpr: float
    total_elapsed_ms: float
    results: List[BenchmarkCaseResult]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["results"] = [r.to_dict() for r in self.results]
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def compute_tree_sha256(root: Path, files: Sequence[Path]) -> str:
    """Compute a deterministic SHA-256 digest over relevant source files."""
    digest = hashlib.sha256()
    sorted_files = sorted(files, key=lambda p: p.as_posix())
    for path in sorted_files:
        if path.suffix.lower() not in HASHABLE_EXTENSIONS:
            continue
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def compute_proof_sha256(
    source_tree_sha256: str,
    verdict: str,
    blocker_count: int,
    warn_count: int,
    findings: Sequence[Dict[str, Any]],
    verify_result: Optional[Dict[str, Any]],
) -> str:
    """Compute tamper-evident SHA-256 over the canonical receipt payload."""
    canonical = json.dumps(
        {
            "source_tree_sha256": source_tree_sha256,
            "verdict": verdict,
            "blocker_count": blocker_count,
            "warn_count": warn_count,
            "findings": list(findings),
            "verify_result": verify_result,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_dimensions(
    findings: Sequence[Finding],
    verify_executed: bool,
) -> List[DimensionStatus]:
    """Build per-domain defense statuses across M1..M6."""
    statuses: List[DimensionStatus] = []
    for domain, label in DOMAIN_LABELS.items():
        dom_findings = [f for f in findings if f.domain == domain]
        blockers = sum(1 for f in dom_findings if f.severity == "BLOCKER")
        warns = sum(1 for f in dom_findings if f.severity == "WARN")
        if domain == "M6" and not verify_executed and blockers == 0 and warns == 0:
            st = "N/A"
        elif blockers > 0:
            st = "FAIL"
        elif warns > 0:
            st = "WARN"
        else:
            st = "PASS"
        statuses.append(DimensionStatus(domain=domain, name=label, blockers=blockers, warns=warns, status=st))
    return statuses


def compute_grade(blockers: int, warns: int, overrides: int) -> str:
    """Compute a deterministic letter grade from audit metrics."""
    if blockers > 0:
        return "F"
    if warns == 0 and overrides == 0:
        return "A+"
    if warns <= 2 and overrides <= 2:
        return "A"
    if warns <= 5:
        return "B"
    return "C"
