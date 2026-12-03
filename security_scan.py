#!/usr/bin/env python3
"""Operational security and content hygiene scanner for public-bound Kairyu repositories."""

from __future__ import annotations

import argparse
import os
import re
import socket
import sys
from pathlib import Path

SECRET_PATTERNS = [
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

PRIVACY_REGEXES = [
    ("em_dash", re.compile(r"\u2014")),
    ("external_volume_path", re.compile(r"/Volumes/")),
]

EXTRA_ENV_VAR = "KAIRYU_SCAN_EXTRA_SUBSTRINGS"

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".hypothesis", "dist"}
TEXT_SUFFIXES = {
    ".md", ".py", ".c", ".h", ".sh", ".yml", ".yaml", ".json",
    ".html", ".css", ".js", ".svg", ".toml", ".cff", ".txt", "",
}


def _runtime_private_tokens() -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    home = Path.home()
    home_str = str(home)
    user = home.name
    if home_str and len(user) >= 2:
        tokens.append(("current_home_path", home_str))
        tokens.append(("macos_current_user_path", f"/Users/{user}"))
        tokens.append(("linux_current_user_path", f"/home/{user}"))
    host = socket.gethostname().split(".")[0]
    if host and host.lower() not in {"localhost", "mac", "linux", "runner"} and len(host) >= 4:
        tokens.append(("current_hostname", host))
    for tok in os.environ.get(EXTRA_ENV_VAR, "").split(","):
        cleaned = tok.strip()
        if cleaned:
            tokens.append(("extra_blocked_substring", cleaned))
    return tokens


def scan_paths(paths: list[Path]) -> list[str]:
    runtime_tokens = _runtime_private_tokens()
    findings: list[str] = []
    for root in paths:
        if root.is_file():
            files = [root]
        else:
            files = [
                p for p in root.rglob("*")
                if p.is_file()
                and not any(part in SKIP_DIRS or part.startswith(".venv") or part == "venv" for part in p.parts)
            ]
        for path in sorted(files):
            if path.name == "security_scan.py" or path.name == "validate.py":
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for label, pat in SECRET_PATTERNS:
                if pat.search(text):
                    findings.append(f"{path}: matched {label}")
            for label, pat in PRIVACY_REGEXES:
                m = pat.search(text)
                if m:
                    findings.append(f"{path}: matched {label} ({m.group(0)!r})")
            for label, sub in runtime_tokens:
                if sub in text:
                    findings.append(f"{path}: contains {label} ({sub!r})")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan files for secrets, private paths, unpublished data, and em dashes.")
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args()
    findings = scan_paths(args.paths)
    if findings:
        for f in findings:
            print(f"FINDING: {f}", file=sys.stderr)
        return 1
    print(f"Security scan clean across {len(args.paths)} target(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
