"""Core orchestration for policy evaluation and reconciliation."""

from __future__ import annotations

import logging
from typing import Any

from .conflicts import ConflictDetector
from .models import EngineReport
from .policies import default_policies
from .policy import PolicyRegistry
from .reconciliation import ReconciliationEngine
from .state import StateValidator

logger = logging.getLogger(__name__)


class PolicyReconciliationEngine:
    """Coordinates state validation, policy evaluation, and conflict handling."""

    def __init__(self, registry: PolicyRegistry | None = None) -> None:
        self.registry = registry or PolicyRegistry()
        if not registry:
            for policy in default_policies():
                self.registry.register(policy)
        self.conflict_detector = ConflictDetector()
        self.reconciliation_engine = ReconciliationEngine()

    def run(self, state: dict[str, Any]) -> EngineReport:
        """Execute the full compliance and conflict reconciliation pipeline."""
        normalized_state = StateValidator.validate(state)
        logger.info("State validated; evaluating %d policies", len(self.registry.all()))

        policy_results = [policy.evaluate(normalized_state) for policy in self.registry.all()]
        conflicts = self.conflict_detector.detect(policy_results)
        recommendations = self.reconciliation_engine.recommend(conflicts)

        return EngineReport(
            policy_results=policy_results,
            conflicts=conflicts,
            recommendations=recommendations,
        )
