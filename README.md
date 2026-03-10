# Policy-as-Code Reconciliation Engine

Production-oriented Python engine for evaluating infrastructure state against multiple compliance frameworks (PCI DSS, GDPR, ISO 27001, SOC 2), detecting cross-framework conflicts, and generating reconciliation recommendations.

## Features

- Multi-framework policy evaluation via typed Python policies.
- Cross-framework conflict detection (e.g., retention mismatch).
- Reconciliation recommendation generation.
- Auditor-friendly reporting in Markdown and JSON.
- CLI for CI/CD integration.

## Architecture

```
Infrastructure JSON
    -> State Validator
    -> Policy Registry + Evaluator
    -> Conflict Detector
    -> Reconciliation Engine
    -> Report Renderer (Markdown/JSON)
```

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
policy-recon --input examples/sample_state.json --format markdown
```

## Example Input

See `examples/sample_state.json`.

## Output

- Framework compliance summary
- Per-control results with evidence
- Conflict list
- Reconciliation recommendations

## Security Notes

- Input state is schema-validated before policy execution.
- Policy execution exceptions are contained and reported as policy `ERROR` outcomes.
- No dynamic execution of untrusted policy code is performed by default.

## Extending with New Policies

1. Add a new `PolicyMetadata` + evaluator function in `policies.py`.
2. Return it from `default_policies()` or register it at runtime through `PolicyRegistry`.
3. Add tests for compliant, non-compliant, and conflict scenarios.
