#!/usr/bin/env python3
"""Controlled benchmark runner with fcntl.flock locking, held-out guard, and frontier metadata."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

VALID_MEMORY_TIERS = ("unconstrained", "8GiB", "16GiB", "32GiB", "64GiB")
VALID_BUDGET_MODES = ("none", "advisory", "accounted", "enforced")
TIER_LIMIT_BYTES = {
    "8GiB": 8 * (1024**3),
    "16GiB": 16 * (1024**3),
    "32GiB": 32 * (1024**3),
    "64GiB": 64 * (1024**3),
}


def percentile_linear(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * p
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return float(sorted_vals[f])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


def summarize_series(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0, "min": 0.0, "q1": 0.0, "median": 0.0, "q3": 0.0, "max": 0.0, "iqr": 0.0, "mean": 0.0, "stdev": 0.0}
    s = sorted(float(v) for v in values)
    q1 = percentile_linear(s, 0.25)
    med = statistics.median(s)
    q3 = percentile_linear(s, 0.75)
    return {
        "count": len(s),
        "min": s[0],
        "q1": q1,
        "median": float(med),
        "q3": q3,
        "max": s[-1],
        "iqr": q3 - q1,
        "mean": statistics.fmean(s),
        "stdev": statistics.stdev(s) if len(s) >= 2 else 0.0,
    }


def evaluate_frontier_point(
    speedup_vs_baseline: float,
    peak_memory_bytes: int,
    baseline_memory_bytes: int | None = None,
    memory_tier: str = "unconstrained",
) -> dict[str, Any]:
    """Evaluate a runtime-memory frontier point without rejecting memory-enabling runs."""
    if memory_tier not in VALID_MEMORY_TIERS:
        raise ValueError(f"Unsupported memory_tier: {memory_tier!r}")
    tier_limit = TIER_LIMIT_BYTES.get(memory_tier)
    within_tier = True if tier_limit is None else (peak_memory_bytes <= tier_limit)
    mem_reduction = (
        float(baseline_memory_bytes) / float(peak_memory_bytes)
        if baseline_memory_bytes and peak_memory_bytes > 0
        else None
    )
    enables_lower_memory = bool(mem_reduction is not None and mem_reduction >= 1.25)
    frontier_qualified = within_tier and (speedup_vs_baseline > 1.0 or enables_lower_memory)
    return {
        "memory_tier": memory_tier,
        "tier_limit_bytes": tier_limit,
        "within_tier_limit": within_tier,
        "speedup_vs_baseline": speedup_vs_baseline,
        "memory_reduction_factor": mem_reduction,
        "enables_lower_memory": enables_lower_memory,
        "frontier_qualified": frontier_qualified,
    }


def check_heldout_guard(command: list[str], manifest_path: Path | None, allow_heldout_final: bool) -> None:
    if allow_heldout_final or manifest_path is None or not manifest_path.exists():
        return
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    cmd_joined = " ".join(command)
    for ds in data.get("datasets", []):
        p = ds.get("path", "")
        if p and p in cmd_joined:
            raise RuntimeError(f"Blocked access to sealed held-out dataset {p!r}; pass --allow-heldout-final only for final verification.")


def run_benchmark(
    command: list[str],
    lock_file: Path,
    repeats: int = 3,
    warmup: int = 1,
    non_blocking_lock: bool = False,
    heldout_manifest: Path | None = None,
    allow_heldout_final: bool = False,
    monitor_bin: Path | None = None,
    memory_tier: str = "unconstrained",
    memory_budget_mode: str = "none",
    storage_medium: str = "unspecified",
    cache_state: str = "warm",
    virtualized_guest: bool = False,
) -> dict[str, Any]:
    if memory_tier not in VALID_MEMORY_TIERS:
        raise ValueError(f"Invalid memory_tier {memory_tier!r}; expected one of {VALID_MEMORY_TIERS}")
    if memory_budget_mode not in VALID_BUDGET_MODES:
        raise ValueError(f"Invalid memory_budget_mode {memory_budget_mode!r}; expected one of {VALID_BUDGET_MODES}")

    check_heldout_guard(command, heldout_manifest, allow_heldout_final)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_file, "a+", encoding="utf-8") as lf:
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if non_blocking_lock else 0)
        try:
            fcntl.flock(lf.fileno(), flags)
        except BlockingIOError as exc:
            raise RuntimeError(f"Benchmark lock {lock_file} is held by another run") from exc
        try:
            for _ in range(warmup):
                subprocess.run(command, check=True)
            trials: list[dict[str, Any]] = []
            for idx in range(repeats):
                if monitor_bin and monitor_bin.exists():
                    out = subprocess.run(
                        [str(monitor_bin), "--", *command],
                        capture_output=True,
                        text=True,
                        check=True,
                    )
                    trials.append(json.loads(out.stdout))
                else:
                    t0 = time.monotonic()
                    res = subprocess.run(command, check=True)
                    trials.append({
                        "trial": idx,
                        "wall_time_s": time.monotonic() - t0,
                        "exit_code": res.returncode,
                    })
            walls = [float(t["wall_time_s"]) for t in trials]
            summary: dict[str, Any] = {"wall_time_s": summarize_series(walls)}
            disk_reads = [float(t["disk_bytes_read"]) for t in trials if "disk_bytes_read" in t]
            if disk_reads:
                summary["disk_bytes_read"] = summarize_series(disk_reads)
            return {
                "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                "command": command,
                "warmup": warmup,
                "repeats": repeats,
                "qualification_context": {
                    "memory_tier": memory_tier,
                    "memory_budget_mode": memory_budget_mode,
                    "storage_medium": storage_medium,
                    "cache_state": cache_state,
                    "virtualized_guest": virtualized_guest,
                    "performance_claim_eligible": not virtualized_guest,
                },
                "summary": summary,
                "trials": trials,
            }
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def main() -> int:
    parser = argparse.ArgumentParser(description="Kairyu Lab serialized benchmark runner.")
    parser.add_argument("--lock-file", type=Path, default=Path(".kairyu_bench.lock"))
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--non-blocking-lock", action="store_true")
    parser.add_argument("--heldout-manifest", type=Path)
    parser.add_argument("--allow-heldout-final", action="store_true")
    parser.add_argument("--monitor-bin", type=Path)
    parser.add_argument("--memory-tier", choices=VALID_MEMORY_TIERS, default="unconstrained")
    parser.add_argument("--memory-budget-mode", choices=VALID_BUDGET_MODES, default="none")
    parser.add_argument("--storage-medium", default="unspecified")
    parser.add_argument("--cache-state", choices=["cold", "warm", "mixed"], default="warm")
    parser.add_argument("--virtualized-guest", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    cmd = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not cmd:
        parser.error("Provide command after --")
    try:
        report = run_benchmark(
            cmd,
            lock_file=args.lock_file,
            repeats=args.repeats,
            warmup=args.warmup,
            non_blocking_lock=args.non_blocking_lock,
            heldout_manifest=args.heldout_manifest,
            allow_heldout_final=args.allow_heldout_final,
            monitor_bin=args.monitor_bin,
            memory_tier=args.memory_tier,
            memory_budget_mode=args.memory_budget_mode,
            storage_medium=args.storage_medium,
            cache_state=args.cache_state,
            virtualized_guest=args.virtualized_guest,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    text = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
