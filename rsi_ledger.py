#!/usr/bin/env python3
"""Validate and summarize append-only RSI_LEDGER.jsonl files."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REQUIRED_FIELDS = (
    "iteration",
    "objective",
    "observed_state",
    "hypothesis",
    "alternative_explanations",
    "planned_test",
    "acceptance_criteria",
    "implementation_changes",
    "test_results",
    "remaining_risks",
    "decision",
    "next_iteration",
)


def validate_ledger(path: Path) -> list[str]:
    if not path.exists():
        return [f"Ledger not found: {path}"]
    errors: list[str] = []
    prev_iter = -1
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return [f"Ledger is empty: {path}"]
    for lineno, raw in enumerate(lines, start=1):
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {lineno}: invalid JSON: {exc}")
            continue
        missing = [k for k in REQUIRED_FIELDS if k not in rec]
        if missing:
            errors.append(f"Line {lineno}: missing required fields {missing}")
            continue
        if not isinstance(rec["iteration"], int) or rec["iteration"] != prev_iter + 1:
            errors.append(f"Line {lineno}: expected iteration={prev_iter + 1}, got {rec['iteration']!r}")
        prev_iter = rec["iteration"] if isinstance(rec["iteration"], int) else prev_iter
        for list_field in ("alternative_explanations", "implementation_changes", "remaining_risks"):
            if not isinstance(rec[list_field], list):
                errors.append(f"Line {lineno}: {list_field} must be a list")
        for dict_field in ("acceptance_criteria", "test_results"):
            if not isinstance(rec[dict_field], dict):
                errors.append(f"Line {lineno}: {dict_field} must be an object")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Kairyu Compute RSI_LEDGER.jsonl.")
    parser.add_argument("action", choices=["validate", "summary"])
    parser.add_argument("ledger", type=Path)
    args = parser.parse_args()
    errors = validate_ledger(args.ledger)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    rows = [json.loads(ln) for ln in args.ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if args.action == "summary":
        for r in rows:
            print(f"[{r['iteration']}] {r['decision']}: {r['objective']}")
    else:
        print(f"RSI ledger valid: {len(rows)} iteration(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
