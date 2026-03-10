"""Command line interface for the policy reconciliation engine."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from .engine import PolicyReconciliationEngine
from .reporting import ReportRenderer


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Policy-as-Code Reconciliation Engine")
    parser.add_argument("--input", required=True, help="Path to infrastructure state JSON file")
    parser.add_argument(
        "--format",
        default="markdown",
        choices=["markdown", "json"],
        help="Output report format",
    )
    parser.add_argument("--output", help="Optional output file; prints to stdout when omitted")
    parser.add_argument("--log-level", default="INFO", help="Python logging level")
    return parser.parse_args()


def main() -> None:
    """CLI entrypoint."""
    args = _parse_args()
    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO))

    input_path = Path(args.input)
    state = json.loads(input_path.read_text(encoding="utf-8"))

    engine = PolicyReconciliationEngine()
    report = engine.run(state)

    rendered = ReportRenderer.to_markdown(report) if args.format == "markdown" else ReportRenderer.to_json(report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
