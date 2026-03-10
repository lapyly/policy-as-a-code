from policy_recon_engine.engine import PolicyReconciliationEngine
from policy_recon_engine.exceptions import StateValidationError


def test_engine_detects_retention_conflict() -> None:
    state = {
        "logging": {"retention_days": 365, "contains_personal_data": True},
        "encryption": {"at_rest": True, "algorithm": "AES-256"},
        "access_control": {"mfa_enabled": True},
        "data": {"retention_days": 180, "regional_segmentation": True},
    }

    report = PolicyReconciliationEngine().run(state)

    assert len(report.policy_results) == 4
    assert any(c.conflict_type.value == "retention_mismatch" for c in report.conflicts)
    assert report.framework_summary["PCI DSS"] == 100.0


def test_engine_handles_non_compliance_and_recommendation() -> None:
    state = {
        "logging": {"retention_days": 30, "contains_personal_data": True},
        "encryption": {"at_rest": False, "algorithm": ""},
        "access_control": {"mfa_enabled": False},
        "data": {"retention_days": 30, "regional_segmentation": False},
    }

    report = PolicyReconciliationEngine().run(state)

    assert any(r.status.value == "NON_COMPLIANT" for r in report.policy_results)
    assert isinstance(report.recommendations, list)


def test_state_validation_error_on_missing_sections() -> None:
    state = {"logging": {"retention_days": 30}}

    try:
        PolicyReconciliationEngine().run(state)
    except StateValidationError:
        assert True
        return

    assert False, "Expected StateValidationError"
