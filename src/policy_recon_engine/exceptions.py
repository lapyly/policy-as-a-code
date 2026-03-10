"""Custom exception types for the policy reconciliation engine."""


class PolicyEngineError(Exception):
    """Base exception for engine errors."""


class StateValidationError(PolicyEngineError):
    """Raised when infrastructure state is malformed."""


class PolicyRegistrationError(PolicyEngineError):
    """Raised when a policy cannot be registered."""
