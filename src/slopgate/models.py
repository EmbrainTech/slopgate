"""Structured data models, SHA-256 fingerprinting, and tamper-evident proof receipts."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "2.0.0"

SABOTAGE_OPERATOR_LABELS: dict[str, str] = {
    "S1-LOBOTOMY": "Function Lobotomy (body gutted)",
    "S2-NEGATE-BRANCH": "Branch Condition Inverted",
    "S3-BREAK-GUARD": "Validation Guard / Raise Removed",
    "S4-FLIP-COMPARE": "Comparison Operator Flipped",
    "S5-FLIP-LOGIC": "Boolean Logic / Literal Flipped",
    "S6-DROP-RETURN": "Return Value Dropped",
    "S7-BREAK-ARITH": "Arithmetic Operator Mutated",
}

DOMAIN_LABELS: dict[str, str] = {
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


@dataclass(frozen=True, slots=True)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "rule": self.rule,
            "domain": self.domain,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
            "language": self.language,
        }


@dataclass(frozen=True, slots=True)
class AllowOverride:
    """Audited inline suppression recorded for non-critical domains (M3/M4/M5)."""

    rule: str
    domain: str
    file: str
    line: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "domain": self.domain,
            "file": self.file,
            "line": self.line,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of running an external verification command."""

    cmd: str
    clean_env: bool
    exit_code: int
    elapsed_seconds: float
    detected_tests_passed: int | None
    framework: str = "unknown"
    output_tail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "cmd": self.cmd,
            "clean_env": self.clean_env,
            "exit_code": self.exit_code,
            "elapsed_seconds": self.elapsed_seconds,
            "detected_tests_passed": self.detected_tests_passed,
            "framework": self.framework,
            "output_tail": self.output_tail,
        }


@dataclass(frozen=True, slots=True)
class DimensionStatus:
    """Aggregated defense status for one failure-mode domain (M1..M6)."""

    domain: str
    name: str
    blockers: int
    warns: int
    status: str  # PASS | WARN | FAIL | N/A

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "name": self.name,
            "blockers": self.blockers,
            "warns": self.warns,
            "status": self.status,
        }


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
    dimensions: list[dict[str, Any]] = field(default_factory=list)
    allow_overrides: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    verify_result: dict[str, Any] | None = None
    proof_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


@dataclass
class AuditReport:
    """Full in-memory audit report returned by scan/diff/verify pipelines."""

    summary: ProofSummary
    findings: list[Finding]
    allow_overrides: list[AllowOverride]
    dimensions: list[DimensionStatus]
    verify_result: VerifyResult | None = None

    @property
    def passed(self) -> bool:
        return self.summary.verdict == "PASS"

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1

    def to_dict(self) -> dict[str, Any]:
        return self.summary.to_dict()

    def to_json(self, indent: int = 2) -> str:
        return self.summary.to_json(indent=indent)


@dataclass(frozen=True, slots=True)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "domain": self.domain,
            "language": self.language,
            "kind": self.kind,
            "naive_blocked": self.naive_blocked,
            "slopgate_blocked": self.slopgate_blocked,
            "blocker_count": self.blocker_count,
            "top_rule": self.top_rule,
            "elapsed_ms": self.elapsed_ms,
            "detail": self.detail,
        }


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
    results: list[BenchmarkCaseResult]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["results"] = [r.to_dict() for r in self.results]
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


@dataclass(frozen=True, slots=True)
class MutantSpec:
    """Deterministic surgical sabotage specification before execution."""

    mutant_id: str
    operator: str
    file: str
    line: int
    symbol: str
    language: str
    description: str
    diff_preview: str
    priority: int
    mutated_bytes: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class MutantResult:
    """Execution verdict for a single sabotage mutant."""

    mutant_id: str
    operator: str
    file: str
    line: int
    symbol: str
    language: str
    description: str
    diff_preview: str
    status: str  # KILLED | SURVIVED | TIMEOUT | ERROR
    exit_code: int
    elapsed_seconds: float
    output_tail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "mutant_id": self.mutant_id,
            "operator": self.operator,
            "file": self.file,
            "line": self.line,
            "symbol": self.symbol,
            "language": self.language,
            "description": self.description,
            "diff_preview": self.diff_preview,
            "status": self.status,
            "exit_code": self.exit_code,
            "elapsed_seconds": self.elapsed_seconds,
            "output_tail": self.output_tail,
        }


@dataclass(frozen=True)
class SabotageReport:
    """Full diff-scoped adversarial sabotage verification report."""

    schema_version: str
    tool_version: str
    target: str
    cmd: str
    mode: str  # all | lobotomy
    scope: str  # git-diff | explicit
    timestamp_utc: str
    verdict: str  # PASS | FAIL | BASELINE_FAILED | NO_MUTANTS
    baseline_passed: bool
    baseline_seconds: float
    baseline_tests_passed: int | None
    baseline_framework: str
    baseline_error: str
    total_mutants: int
    killed_count: int
    timeout_count: int
    survived_count: int
    error_count: int
    lobotomy_survived_count: int
    kill_rate: float
    min_kill_rate: float
    elapsed_seconds: float
    source_tree_sha256: str
    proof_sha256: str
    results: list[MutantResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.verdict in ("PASS", "NO_MUTANTS")

    @property
    def exit_code(self) -> int:
        if self.verdict in ("PASS", "NO_MUTANTS"):
            return 0
        if self.verdict == "BASELINE_FAILED":
            return 2
        return 1

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["results"] = [r.to_dict() for r in self.results]
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def compute_tree_sha256(
    root: Path,
    files: Sequence[Path],
    raw_bytes_cache: dict[Path, bytes] | None = None,
) -> str:
    """Compute a deterministic SHA-256 digest over relevant source files."""
    digest = hashlib.sha256()
    sorted_files = sorted(files, key=lambda p: p.as_posix())
    for path in sorted_files:
        if path.suffix.lower() not in HASHABLE_EXTENSIONS:
            continue
        cached = raw_bytes_cache.get(path) if raw_bytes_cache is not None else None
        if cached is None:
            if not path.is_file():
                continue
            data = path.read_bytes()
        else:
            data = cached
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")
    return digest.hexdigest()


def compute_proof_sha256(
    source_tree_sha256: str,
    verdict: str,
    blocker_count: int,
    warn_count: int,
    findings: Sequence[dict[str, Any]],
    verify_result: dict[str, Any] | None,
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


def compute_sabotage_proof_sha256(
    source_tree_sha256: str,
    verdict: str,
    cmd: str,
    mode: str,
    kill_rate: float,
    results: Sequence[dict[str, Any]],
) -> str:
    """Compute tamper-evident SHA-256 over the canonical sabotage report."""
    canonical = json.dumps(
        {
            "source_tree_sha256": source_tree_sha256,
            "verdict": verdict,
            "cmd": cmd,
            "mode": mode,
            "kill_rate": round(kill_rate, 6),
            "results": list(results),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_dimensions(
    findings: Sequence[Finding],
    verify_executed: bool,
) -> list[DimensionStatus]:
    """Build per-domain defense statuses across M1..M6."""
    statuses: list[DimensionStatus] = []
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
