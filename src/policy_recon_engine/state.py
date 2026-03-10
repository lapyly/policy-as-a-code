"""Infrastructure state validation and normalization."""

from __future__ import annotations

from typing import Any

from .exceptions import StateValidationError


class StateValidator:
    """Validate and normalize infrastructure state input."""

    REQUIRED_TOP_LEVEL_KEYS = {"logging", "encryption", "access_control", "data"}

    @classmethod
    def validate(cls, state: dict[str, Any]) -> dict[str, Any]:
        """Validate input state and return safe normalized structure.

        Raises:
            StateValidationError: If input is malformed.
        """
        if not isinstance(state, dict):
            raise StateValidationError("Infrastructure state must be a JSON object.")

        missing = cls.REQUIRED_TOP_LEVEL_KEYS.difference(state.keys())
        if missing:
            raise StateValidationError(f"Missing required state sections: {sorted(missing)}")

        for section in cls.REQUIRED_TOP_LEVEL_KEYS:
            if not isinstance(state.get(section), dict):
                raise StateValidationError(f"State section '{section}' must be an object.")

        normalized = {
            "logging": {
                "retention_days": int(state["logging"].get("retention_days", 0)),
                "contains_personal_data": bool(
                    state["logging"].get("contains_personal_data", True)
                ),
            },
            "encryption": {
                "at_rest": bool(state["encryption"].get("at_rest", False)),
                "algorithm": str(state["encryption"].get("algorithm", "")),
            },
            "access_control": {
                "mfa_enabled": bool(state["access_control"].get("mfa_enabled", False)),
            },
            "data": {
                "retention_days": int(state["data"].get("retention_days", 0)),
                "regional_segmentation": bool(state["data"].get("regional_segmentation", False)),
            },
        }
        return normalized
