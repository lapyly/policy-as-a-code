"""Policy abstractions and registry management."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from .exceptions import PolicyRegistrationError
from .models import PolicyMetadata, PolicyResult, PolicyStatus


class PolicyCallable(Protocol):
    """Callable interface for a policy implementation."""

    def __call__(self, state: dict[str, Any]) -> PolicyResult:
        ...


@dataclass(frozen=True)
class Policy:
    """Policy wrapper containing metadata and evaluator logic."""

    metadata: PolicyMetadata
    evaluator: PolicyCallable

    def evaluate(self, state: dict[str, Any]) -> PolicyResult:
        """Execute policy and guarantee metadata consistency in result."""
        try:
            result = self.evaluator(state)
        except Exception as exc:  # noqa: BLE001 - containment for policy failures
            return PolicyResult(
                policy_id=self.metadata.id,
                framework=self.metadata.framework,
                control_id=self.metadata.control_id,
                title=self.metadata.title,
                component=self.metadata.component,
                severity=self.metadata.severity,
                status=PolicyStatus.ERROR,
                evidence=f"Policy execution failed: {exc}",
            )

        return PolicyResult(
            policy_id=self.metadata.id,
            framework=self.metadata.framework,
            control_id=self.metadata.control_id,
            title=self.metadata.title,
            component=self.metadata.component,
            severity=self.metadata.severity,
            status=result.status,
            evidence=result.evidence,
            measured_value=result.measured_value,
            expected_value=result.expected_value,
        )


class PolicyRegistry:
    """Registry for discovered and configured policies."""

    def __init__(self) -> None:
        self._policies: dict[str, Policy] = {}

    def register(self, policy: Policy) -> None:
        """Register a policy by unique id."""
        if policy.metadata.id in self._policies:
            raise PolicyRegistrationError(f"Duplicate policy id: {policy.metadata.id}")
        self._policies[policy.metadata.id] = policy

    def all(self) -> list[Policy]:
        """Return all policies in deterministic order."""
        return [self._policies[key] for key in sorted(self._policies.keys())]
