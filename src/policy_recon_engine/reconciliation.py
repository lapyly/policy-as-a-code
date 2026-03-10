"""Reconciliation strategy suggestions for detected conflicts."""

from __future__ import annotations

from .models import Conflict, ConflictType, Recommendation


class ReconciliationEngine:
    """Map conflicts to practical remediation recommendations."""

    def recommend(self, conflicts: list[Conflict]) -> list[Recommendation]:
        recommendations: list[Recommendation] = []
        for conflict in conflicts:
            if conflict.conflict_type == ConflictType.RETENTION_MISMATCH:
                recommendations.append(
                    Recommendation(
                        conflict_id=conflict.id,
                        strategy="Regional segmentation + log anonymization",
                        rationale=(
                            "Preserve auditability while reducing privacy risk by limiting identifiable data over time."
                        ),
                        implementation_guidance=(
                            "Keep raw logs for 90 days, then anonymize PII fields and retain anonymized records "
                            "up to 365 days. Apply GDPR-specific handling in EU regions."
                        ),
                    )
                )
            elif conflict.conflict_type == ConflictType.DATA_MINIMIZATION_CONFLICT:
                recommendations.append(
                    Recommendation(
                        conflict_id=conflict.id,
                        strategy="Risk-based exception with compensating controls",
                        rationale="Controls can coexist if risk acceptance and safeguards are clearly documented.",
                        implementation_guidance=(
                            "Document lawful basis for retention, enforce strict RBAC on logs, and run quarterly reviews."
                        ),
                    )
                )
        return recommendations
