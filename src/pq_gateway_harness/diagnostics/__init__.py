"""Startup-failure diagnostics: evidence-backed categories, responsibility and confidence."""

from pq_gateway_harness.diagnostics.engine import FailureContext, diagnose_failure
from pq_gateway_harness.diagnostics.model import (
    CATEGORIES,
    CONFIDENCE_LEVELS,
    RESPONSIBILITIES,
    Diagnostic,
)

__all__ = [
    "CATEGORIES",
    "CONFIDENCE_LEVELS",
    "RESPONSIBILITIES",
    "Diagnostic",
    "FailureContext",
    "diagnose_failure",
]
