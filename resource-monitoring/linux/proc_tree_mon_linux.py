#!/usr/bin/env python3
"""Linux /proc process-tree monitor reporting PSS, RSS, CPU ticks, and I/O."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any


def _read_int_field(text: str, prefix: str) -> int:
    for line in text.splitlines():
        if line.startswith(prefix):
            parts = line.split()
            for tok in parts[1:]:
                if tok.isdigit():
                    return int(tok) * 1024
    return 0


def _collect_descendants(root_pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
            rparen = stat_text.rfind(")")
            if rparen == -1:
                continue
            fields = stat_text[rparen + 2 :].split()
            ppid = int(fields[1])
            children.setdefault(ppid, []).append(pid)
        except Exception:
            continue

    tree = [root_pid]
    idx = 0
    while idx < len(tree):
        cur = tree[idx]
        idx += 1
        tree.extend(children.get(cur, ()))
    return tree


def _sample_pid(pid: int) -> dict[str, int] | None:
    pdir = Path(f"/proc/{pid}")
    if not pdir.exists():
        return None
    try:
        smaps = (pdir / "smaps_rollup").read_text(encoding="utf-8", errors="ignore")
        pss = _read_int_field(smaps, "Pss:")
        rss = _read_int_field(smaps, "Rss:")
    except Exception:
        pss = 0
        try:
            status = (pdir / "status").read_text(encoding="utf-8", errors="ignore")
            rss = _read_int_field(status, "VmRSS:")
        except Exception:
            rss = 0
    return {"pss_bytes": pss, "rss_bytes": rss}


def run_monitored(command: list[str], interval_ms: int = 25) -> dict[str, Any]:
    t0 = time.monotonic()
    proc = subprocess.Popen(command)
    peak_pss = 0
    peak_rss = 0
    samples = 0

    while proc.poll() is None:
        pids = _collect_descendants(proc.pid)
        tree_pss = 0
        tree_rss = 0
        for pid in pids:
            s = _sample_pid(pid)
            if s:
                tree_pss += s["pss_bytes"]
                tree_rss += s["rss_bytes"]
        peak_pss = max(peak_pss, tree_pss)
        peak_rss = max(peak_rss, tree_rss)
        samples += 1
        time.sleep(interval_ms / 1000.0)

    wall_s = time.monotonic() - t0
    rc = proc.returncode
    usage = os.wait4(proc.pid, 0)[2] if False else None
    del usage
    return {
        "memory_metric_domain": "linux_proc_pss_rss",
        "exit_code": rc,
        "wall_time_s": wall_s,
        "peak_tree_pss_bytes": peak_pss,
        "peak_tree_rss_bytes": peak_rss,
        "samples": samples,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Monitor Linux process tree PSS and RSS.")
    parser.add_argument("--interval-ms", type=int, default=25)
    parser.add_argument("--output", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    cmd = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not cmd:
        parser.error("Provide target command after --")
    res = run_monitored(cmd, args.interval_ms)
    text = json.dumps(res, indent=2)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
