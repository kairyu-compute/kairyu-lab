#!/usr/bin/env python3
"""Inspect host OS, CPU architecture, Rosetta status, storage capacity, and toolchain."""

from __future__ import annotations

import argparse
import ctypes.util
import datetime as dt
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


def _run(cmd: list[str]) -> str | None:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        return res.stdout.strip() if res.returncode == 0 else None
    except Exception:
        return None


def inspect_environment() -> dict[str, Any]:
    system = platform.system()
    machine = platform.machine()
    info: dict[str, Any] = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "os": system,
        "os_release": platform.release(),
        "machine": machine,
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "cpu_count_logical": os.cpu_count(),
        "disk_free_bytes": shutil.disk_usage(Path.cwd()).free,
        "disk_total_bytes": shutil.disk_usage(Path.cwd()).total,
        "compilers": {},
        "tools": {},
    }

    if system == "Darwin":
        info["macos_product_version"] = _run(["sw_vers", "-productVersion"])
        info["macos_build_version"] = _run(["sw_vers", "-buildVersion"])
        info["cpu_brand"] = _run(["sysctl", "-n", "machdep.cpu.brand_string"])
        mem = _run(["sysctl", "-n", "hw.memsize"])
        info["ram_bytes"] = int(mem) if mem and mem.isdigit() else None
        rosetta = _run(["sysctl", "-n", "sysctl.proc_translated"])
        info["rosetta_translated"] = rosetta == "1"
    elif system == "Linux":
        info["kernel_version"] = platform.version()
        meminfo = Path("/proc/meminfo")
        if meminfo.exists():
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        info["ram_bytes"] = int(parts[1]) * 1024
                    break

    for tool in ("clang", "gcc", "git", "uv", "limactl", "colima", "docker", "samtools", "htsfile"):
        path = shutil.which(tool)
        if path:
            ver = _run([tool, "--version"])
            first_line = ver.splitlines()[0] if ver else None
            if tool in ("clang", "gcc"):
                info["compilers"][tool] = {"path": path, "version": first_line}
            else:
                info["tools"][tool] = {"path": path, "version": first_line}

    info["htslib_shared_library"] = ctypes.util.find_library("hts")
    info["deflate_shared_library"] = ctypes.util.find_library("deflate")
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect host compute environment.")
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()
    data = inspect_environment()
    rendered = json.dumps(data, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
