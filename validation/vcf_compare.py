#!/usr/bin/env python3
"""Strict semantic VCF comparator for scientific equivalence verification."""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ALWAYS_IGNORED_HEADER_PREFIXES = (
    "##fileDate=",
    "##command=",
    "##genotypeFileDate=",
    "##genotypeCommand=",
)
VERSION_HEADER_PREFIXES = ("##source=", "##genotypeSource=")


def open_text(path: Path):
    if path.suffix in (".gz", ".bgz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, "rt", encoding="utf-8")


def parse_info(info_str: str, strict_rnames_order: bool = False) -> dict[str, Any]:
    if info_str in (".", ""):
        return {}
    parsed: dict[str, Any] = {}
    for item in info_str.split(";"):
        if not item:
            continue
        if "=" in item:
            key, val = item.split("=", 1)
            if key == "RNAMES" and not strict_rnames_order:
                val = ",".join(sorted(val.split(",")))
            parsed[key] = val
        else:
            parsed[item] = True
    return parsed


def load_vcf(path: Path, ignore_version_header: bool = False, strict_rnames_order: bool = False) -> dict[str, Any]:
    headers: list[str] = []
    chrom_line = ""
    records: list[tuple[Any, ...]] = []
    with open_text(path) as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("##"):
                if line.startswith(ALWAYS_IGNORED_HEADER_PREFIXES):
                    continue
                if ignore_version_header and line.startswith(VERSION_HEADER_PREFIXES):
                    continue
                headers.append(line)
            elif line.startswith("#CHROM"):
                chrom_line = line
            else:
                cols = line.split("\t")
                if len(cols) < 8:
                    raise ValueError(f"Malformed VCF record in {path}: {line[:80]}")
                info_items = tuple(sorted(parse_info(cols[7], strict_rnames_order).items()))
                records.append((
                    cols[0],
                    int(cols[1]),
                    cols[2],
                    cols[3],
                    cols[4],
                    cols[5],
                    cols[6],
                    info_items,
                    tuple(cols[8:]),
                ))
    return {"headers": sorted(headers), "chrom_line": chrom_line, "records": records}


def compare_vcfs(
    baseline_path: Path,
    candidate_path: Path,
    ignore_version_header: bool = False,
    strict_rnames_order: bool = False,
) -> dict[str, Any]:
    base = load_vcf(baseline_path, ignore_version_header, strict_rnames_order)
    cand = load_vcf(candidate_path, ignore_version_header, strict_rnames_order)
    header_match = base["headers"] == cand["headers"] and base["chrom_line"] == cand["chrom_line"]
    base_counts = Counter(base["records"])
    cand_counts = Counter(cand["records"])
    missing = sum((base_counts - cand_counts).values())
    extra = sum((cand_counts - base_counts).values())
    exact = header_match and missing == 0 and extra == 0
    return {
        "exact_match": exact,
        "header_match": header_match,
        "baseline_records": len(base["records"]),
        "candidate_records": len(cand["records"]),
        "missing_or_mismatched_records": missing,
        "extra_or_mismatched_records": extra,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Strict semantic VCF comparator.")
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--ignore-version-header", action="store_true")
    parser.add_argument("--strict-rnames-order", action="store_true")
    args = parser.parse_args()
    result = compare_vcfs(args.baseline, args.candidate, args.ignore_version_header, args.strict_rnames_order)
    print(json.dumps(result, indent=2))
    return 0 if result["exact_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
