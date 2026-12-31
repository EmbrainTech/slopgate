"""SlopGate: Adversarial diff-scoped sabotage & anti-cheating gate for AI coding agents."""
from __future__ import annotations

__version__ = "2.0.0"

from slopgate.models import (
    AllowOverride,
    AuditReport,
    BenchmarkCaseResult,
    BenchmarkReport,
    DimensionStatus,
    Finding,
    MutantResult,
    MutantSpec,
    ProofSummary,
    SabotageReport,
    VerifyResult,
)

__all__ = [
    "AllowOverride",
    "AuditReport",
    "BenchmarkCaseResult",
    "BenchmarkReport",
    "DimensionStatus",
    "Finding",
    "MutantResult",
    "MutantSpec",
    "ProofSummary",
    "SabotageReport",
    "VerifyResult",
    "__version__",
]
