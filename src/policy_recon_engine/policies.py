"""Built-in compliance policies for multiple frameworks."""

from __future__ import annotations

from typing import Any

from .models import PolicyMetadata, PolicyResult, PolicyStatus, Severity
from .policy import Policy


def _build_result(
    metadata: PolicyMetadata,
    status: PolicyStatus,
    evidence: str,
    measured_value: Any,
    expected_value: Any,
) -> PolicyResult:
    return PolicyResult(
        policy_id=metadata.id,
        framework=metadata.framework,
        control_id=metadata.control_id,
        title=metadata.title,
        component=metadata.component,
        severity=metadata.severity,
        status=status,
        evidence=evidence,
        measured_value=measured_value,
        expected_value=expected_value,
    )


def pci_log_retention_policy() -> Policy:
    metadata = PolicyMetadata(
        id="pci_log_retention_365",
        framework="PCI DSS",
        control_id="10.7",
        title="Retain audit logs for at least one year",
        component="logging",
        severity=Severity.HIGH,
        description="PCI DSS requires retaining log history for at least 365 days.",
    )

    def evaluator(state: dict[str, Any]) -> PolicyResult:
        retention = state["logging"]["retention_days"]
        status = PolicyStatus.COMPLIANT if retention >= 365 else PolicyStatus.NON_COMPLIANT
        return _build_result(
            metadata,
            status,
            evidence=f"Logging retention is {retention} days; expected >=365.",
            measured_value=retention,
            expected_value=365,
        )

    return Policy(metadata=metadata, evaluator=evaluator)


def gdpr_data_minimization_policy() -> Policy:
    metadata = PolicyMetadata(
        id="gdpr_data_retention_min",
        framework="GDPR",
        control_id="5(1)(c)",
        title="Personal data retention should be minimized",
        component="logging",
        severity=Severity.HIGH,
        description="GDPR principle mandates minimizing retained personal data.",
    )

    def evaluator(state: dict[str, Any]) -> PolicyResult:
        retention = state["logging"]["retention_days"]
        contains_personal_data = state["logging"]["contains_personal_data"]
        compliant = retention <= 90 or not contains_personal_data
        status = PolicyStatus.COMPLIANT if compliant else PolicyStatus.NON_COMPLIANT
        return _build_result(
            metadata,
            status,
            evidence=(
                "Log retention is "
                f"{retention} days, personal_data={contains_personal_data}; expected <=90 when personal data exists."
            ),
            measured_value=retention,
            expected_value=90,
        )

    return Policy(metadata=metadata, evaluator=evaluator)


def iso_encryption_at_rest_policy() -> Policy:
    metadata = PolicyMetadata(
        id="iso_encryption_at_rest",
        framework="ISO 27001",
        control_id="A.10.1",
        title="Sensitive data should be encrypted at rest",
        component="encryption",
        severity=Severity.MEDIUM,
        description="ISO 27001 recommends cryptographic controls for data protection.",
    )

    def evaluator(state: dict[str, Any]) -> PolicyResult:
        at_rest = state["encryption"]["at_rest"]
        status = PolicyStatus.COMPLIANT if at_rest else PolicyStatus.NON_COMPLIANT
        return _build_result(
            metadata,
            status,
            evidence=f"Encryption at rest enabled={at_rest}; expected True.",
            measured_value=at_rest,
            expected_value=True,
        )

    return Policy(metadata=metadata, evaluator=evaluator)


def soc2_mfa_policy() -> Policy:
    metadata = PolicyMetadata(
        id="soc2_mfa_required",
        framework="SOC 2",
        control_id="CC6.3",
        title="MFA should be enabled for privileged access",
        component="access_control",
        severity=Severity.HIGH,
        description="SOC 2 common criteria expects strong access controls including MFA.",
    )

    def evaluator(state: dict[str, Any]) -> PolicyResult:
        mfa = state["access_control"]["mfa_enabled"]
        status = PolicyStatus.COMPLIANT if mfa else PolicyStatus.NON_COMPLIANT
        return _build_result(
            metadata,
            status,
            evidence=f"MFA enabled={mfa}; expected True.",
            measured_value=mfa,
            expected_value=True,
        )

    return Policy(metadata=metadata, evaluator=evaluator)


def default_policies() -> list[Policy]:
    """Return built-in policy set for the MVP."""
    return [
        pci_log_retention_policy(),
        gdpr_data_minimization_policy(),
        iso_encryption_at_rest_policy(),
        soc2_mfa_policy(),
    ]
