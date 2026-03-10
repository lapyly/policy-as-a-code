"""Report rendering utilities (JSON and Markdown)."""

from __future__ import annotations

import json
from dataclasses import asdict

from .models import EngineReport


class ReportRenderer:
    """Render engine reports into auditor-friendly formats."""

    @staticmethod
    def to_json(report: EngineReport) -> str:
        """Serialize report as pretty JSON."""
        payload = {
            "framework_summary": report.framework_summary,
            "policy_results": [asdict(item) for item in report.policy_results],
            "conflicts": [asdict(item) for item in report.conflicts],
            "recommendations": [asdict(item) for item in report.recommendations],
        }
        return json.dumps(payload, indent=2, default=str)

    @staticmethod
    def to_markdown(report: EngineReport) -> str:
        """Render a markdown report suitable for audit artifacts."""
        lines = ["# Compliance Reconciliation Report", "", "## Framework Summary", ""]
        for framework, score in report.framework_summary.items():
            lines.append(f"- **{framework}**: {score}% compliant")

        lines.extend(["", "## Per-Control Results", ""])
        for result in report.policy_results:
            lines.append(
                f"- `{result.framework} {result.control_id}` ({result.title}): "
                f"**{result.status.value}** — {result.evidence}"
            )

        lines.extend(["", "## Conflicts", ""])
        if not report.conflicts:
            lines.append("- No conflicts detected.")
        else:
            for conflict in report.conflicts:
                lines.append(
                    f"- **{conflict.id}** [{conflict.severity.value}] {conflict.summary} "
                    f"({conflict.frameworks[0]} vs {conflict.frameworks[1]})"
                )

        lines.extend(["", "## Reconciliation Recommendations", ""])
        if not report.recommendations:
            lines.append("- No recommendations generated.")
        else:
            for rec in report.recommendations:
                lines.append(f"- **{rec.strategy}** ({rec.conflict_id}): {rec.implementation_guidance}")

        return "\n".join(lines)
