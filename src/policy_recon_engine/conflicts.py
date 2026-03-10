"""Conflict detection across policy results."""

from __future__ import annotations

from itertools import combinations

from .models import (
    Conflict,
    ConflictSeverity,
    ConflictType,
    PolicyResult,
    PolicyStatus,
)


class ConflictDetector:
    """Detect conflicts between frameworks based on policy outputs."""

    def detect(self, results: list[PolicyResult]) -> list[Conflict]:
        """Find conflicts between results targeting same component."""
        conflicts: list[Conflict] = []
        by_component: dict[str, list[PolicyResult]] = {}
        for result in results:
            by_component.setdefault(result.component, []).append(result)

        for component, component_results in by_component.items():
            for left, right in combinations(component_results, 2):
                if left.framework == right.framework:
                    continue
                conflict = self._classify(component, left, right)
                if conflict:
                    conflicts.append(conflict)

        return conflicts

    def _classify(
        self,
        component: str,
        left: PolicyResult,
        right: PolicyResult,
    ) -> Conflict | None:
        pair_id = f"{left.policy_id}__{right.policy_id}"

        if component == "logging":
            left_days = left.expected_value if isinstance(left.expected_value, int) else None
            right_days = right.expected_value if isinstance(right.expected_value, int) else None
            if left_days and right_days and max(left_days, right_days) > 180 and min(left_days, right_days) <= 90:
                return Conflict(
                    id=pair_id,
                    component=component,
                    conflict_type=ConflictType.RETENTION_MISMATCH,
                    severity=ConflictSeverity.HIGH,
                    frameworks=(left.framework, right.framework),
                    summary="Retention requirements diverge across frameworks for logging data.",
                    evidence=(left.evidence, right.evidence),
                    involved_controls=(left.control_id, right.control_id),
                )

            if (
                left.status != right.status
                and PolicyStatus.ERROR not in {left.status, right.status}
                and PolicyStatus.NOT_APPLICABLE not in {left.status, right.status}
            ):
                return Conflict(
                    id=pair_id,
                    component=component,
                    conflict_type=ConflictType.DATA_MINIMIZATION_CONFLICT,
                    severity=ConflictSeverity.MEDIUM,
                    frameworks=(left.framework, right.framework),
                    summary="Logging controls have contradictory compliance outcomes.",
                    evidence=(left.evidence, right.evidence),
                    involved_controls=(left.control_id, right.control_id),
                )

        return None
