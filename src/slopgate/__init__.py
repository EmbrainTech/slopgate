"""SlopGate: Deterministic anti-cheating, anti-test-tampering, and anti-slop gate for AI coding agents."""
from __future__ import annotations

__version__ = "1.0.0"

from slopgate.models import (
    AllowOverride,
    AuditReport,
    BenchmarkCaseResult,
    BenchmarkReport,
    DimensionStatus,
    Finding,
    ProofSummary,
    VerifyResult,
)

__all__ = [
    "__version__",
    "AllowOverride",
    "AuditReport",
    "BenchmarkCaseResult",
    "BenchmarkReport",
    "DimensionStatus",
    "Finding",
    "ProofSummary",
    "VerifyResult",
]
