"""Domain models for compliance evaluation and reconciliation."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity labels for policy outcomes and conflicts."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class PolicyStatus(str, Enum):
    """Status for policy execution outcomes."""

    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class ConflictType(str, Enum):
    """Known conflict categories between frameworks."""

    RETENTION_MISMATCH = "retention_mismatch"
    ENCRYPTION_DISAGREEMENT = "encryption_disagreement"
    SCOPE_DISAGREEMENT = "scope_disagreement"
    DATA_MINIMIZATION_CONFLICT = "data_minimization_conflict"


class ConflictSeverity(str, Enum):
    """Severity for conflict findings."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass(frozen=True)
class PolicyMetadata:
    """Metadata describing a single policy control."""

    id: str
    framework: str
    control_id: str
    title: str
    component: str
    severity: Severity
    description: str


@dataclass(frozen=True)
class PolicyResult:
    """Result emitted by a policy after evaluation."""

    policy_id: str
    framework: str
    control_id: str
    title: str
    component: str
    severity: Severity
    status: PolicyStatus
    evidence: str
    measured_value: Any = None
    expected_value: Any = None


@dataclass(frozen=True)
class Conflict:
    """Cross-framework conflict detected between policy outcomes."""

    id: str
    component: str
    conflict_type: ConflictType
    severity: ConflictSeverity
    frameworks: tuple[str, str]
    summary: str
    evidence: tuple[str, str]
    involved_controls: tuple[str, str]


@dataclass(frozen=True)
class Recommendation:
    """Suggested reconciliation strategy for a conflict."""

    conflict_id: str
    strategy: str
    rationale: str
    implementation_guidance: str


@dataclass
class EngineReport:
    """Aggregated report produced by the reconciliation engine."""

    policy_results: list[PolicyResult] = field(default_factory=list)
    conflicts: list[Conflict] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)

    @property
    def framework_summary(self) -> dict[str, float]:
        """Return percentage of compliant controls per framework."""
        totals: dict[str, int] = {}
        compliant: dict[str, int] = {}
        for result in self.policy_results:
            totals[result.framework] = totals.get(result.framework, 0) + 1
            if result.status == PolicyStatus.COMPLIANT:
                compliant[result.framework] = compliant.get(result.framework, 0) + 1

        summary: dict[str, float] = {}
        for framework, total in totals.items():
            summary[framework] = round((compliant.get(framework, 0) / total) * 100, 2)
        return summary
