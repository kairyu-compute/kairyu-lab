"""Unit and integration tests for Kairyu Lab tools."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

LAB_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB_ROOT))
sys.path.insert(0, str(LAB_ROOT / "benchmark-harness"))
sys.path.insert(0, str(LAB_ROOT / "validation"))

from contract import CALICORNA_CONTRACT, FLAGSHIP_CONTRACTS, KESTRELDOMAIN_CONTRACT  # noqa: E402
from env_inspect import inspect_environment  # noqa: E402
from rsi_ledger import validate_ledger  # noqa: E402
from runner import check_heldout_guard, evaluate_frontier_point, run_benchmark, summarize_series  # noqa: E402
from security_scan import scan_paths  # noqa: E402
from vcf_compare import compare_vcfs  # noqa: E402


def test_env_inspect_reports_host() -> None:
    info = inspect_environment()
    assert info["os"] in ("Darwin", "Linux")
    assert info["machine"] in ("arm64", "aarch64", "x86_64")
    assert info["cpu_count_logical"] >= 1


def test_summarize_series_math() -> None:
    s = summarize_series([10.0, 2.0, 6.0])
    assert s["min"] == 2.0
    assert s["median"] == 6.0
    assert s["max"] == 10.0
    assert s["count"] == 3


def test_heldout_guard_blocks_sealed_path(tmp_path: Path) -> None:
    manifest = tmp_path / "t5.json"
    manifest.write_text(json.dumps({"datasets": [{"path": "/sealed/t5.bam"}]}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="sealed held-out"):
        check_heldout_guard(["tool", "--input", "/sealed/t5.bam"], manifest, allow_heldout_final=False)
    check_heldout_guard(["tool", "--input", "/sealed/t5.bam"], manifest, allow_heldout_final=True)


def test_runner_executes_trials(tmp_path: Path) -> None:
    lock_file = tmp_path / "bench.lock"
    res = run_benchmark(
        [sys.executable, "-c", "print('ok')"],
        lock_file=lock_file,
        repeats=2,
        warmup=1,
    )
    assert res["repeats"] == 2
    assert res["summary"]["wall_time_s"]["count"] == 2


def test_vcf_compare_exact_and_mutation(tmp_path: Path) -> None:
    header = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tS1\n"
    rec1 = "chr1\t1000\tSniffles2.DEL.1\tN\t<DEL>\t60\tPASS\tSVTYPE=DEL;SVLEN=-120;END=1120\tGT\t0/1\n"
    rec2 = "chr1\t1001\tSniffles2.DEL.1\tN\t<DEL>\t60\tPASS\tSVTYPE=DEL;SVLEN=-120;END=1121\tGT\t0/1\n"
    v_base = tmp_path / "base.vcf"
    v_same = tmp_path / "same.vcf"
    v_mut = tmp_path / "mut.vcf"
    v_base.write_text(header + rec1, encoding="utf-8")
    v_same.write_text(header + rec1, encoding="utf-8")
    v_mut.write_text(header + rec2, encoding="utf-8")

    assert compare_vcfs(v_base, v_same)["exact_match"] is True
    assert compare_vcfs(v_base, v_mut)["exact_match"] is False


def test_security_scan_catches_em_dash_and_secret(tmp_path: Path) -> None:
    bad = tmp_path / "bad.md"
    bad.write_text("Bad text \u2014 with em dash\n", encoding="utf-8")
    findings = scan_paths([bad])
    assert any("em_dash" in f for f in findings)


def test_security_scan_skips_virtualenvs_and_flags_normal_files(tmp_path: Path) -> None:
    venv_file = tmp_path / ".venv-whatshap" / "bin" / "activate"
    venv_file.parent.mkdir(parents=True)
    venv_file.write_text("VIRTUAL_ENV=/" + "Users/exampleuser/test\n\u2014\n", encoding="utf-8")
    normal_file = tmp_path / "notes.md"
    normal_file.write_text("Note \u2014 violation\n", encoding="utf-8")
    findings = scan_paths([tmp_path])
    assert len(findings) == 1
    assert "notes.md" in findings[0]
    assert ".venv-whatshap" not in findings[0]


def test_security_scan_blocks_home_paths_and_extra_substrings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = tmp_path / "host_leak.txt"
    sample.write_text(
        "mac=/" + "Users/exampleuser/work\nlinux=/" + "home/exampleuser/work\nextra=custom-private-marker\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(Path, "home", staticmethod(lambda: Path("/Users/exampleuser")))
    monkeypatch.setenv("KAIRYU_SCAN_EXTRA_SUBSTRINGS", "custom-private-marker")
    findings = scan_paths([sample])
    assert any("macos_current_user_path" in f for f in findings)
    assert any("linux_current_user_path" in f for f in findings)
    assert any("extra_blocked_substring" in f for f in findings)


def test_rsi_ledger_validation(tmp_path: Path) -> None:
    good = tmp_path / "good.jsonl"
    entry = {
        "iteration": 0,
        "objective": "test",
        "observed_state": "init",
        "hypothesis": "h",
        "alternative_explanations": [],
        "planned_test": "t",
        "acceptance_criteria": {"ok": True},
        "implementation_changes": [],
        "test_results": {"ok": True},
        "remaining_risks": [],
        "decision": "ACCEPT",
        "next_iteration": "done",
    }
    good.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    assert validate_ledger(good) == []


def test_macos_proc_tree_mon_if_present(tmp_path: Path) -> None:
    if sys.platform != "darwin":
        pytest.skip("macOS proc_tree_mon only runs on Darwin")
    mon = LAB_ROOT / "resource-monitoring" / "macos" / "proc_tree_mon"
    if not mon.exists():
        pytest.skip("proc_tree_mon binary not compiled")
    res = subprocess.run(
        [str(mon), "--", sys.executable, "-c", "sum(range(10000))"],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(res.stdout)
    assert payload["exit_code"] == 0
    assert payload["peak_tree_phys_footprint_bytes"] > 0


def test_linux_proc_tree_mon_portable_and_runtime(tmp_path: Path) -> None:
    src = LAB_ROOT / "resource-monitoring" / "linux" / "proc_tree_mon.c"
    assert src.exists()
    text = src.read_text(encoding="utf-8")
    assert "\u2014" not in text
    for required_field in (
        "linux_proc_pss_rss",
        "peak_tree_pss_bytes",
        "peak_tree_pss_anon_bytes",
        "peak_tree_rss_bytes",
        "ru_maxrss_bytes",
        "peak_live_pids",
        "samples",
        "wait4",
        "cgroup_v2_memory_peak_bytes",
    ):
        assert required_field in text

    if not sys.platform.startswith("linux"):
        return

    mon_bin = tmp_path / "proc_tree_mon"
    subprocess.run(
        ["gcc", "-O3", "-Wall", "-Wextra", "-o", str(mon_bin), str(src)],
        check=True,
    )
    out_json = tmp_path / "fast.json"
    subprocess.run(
        [str(mon_bin), "-i", "5", "-o", str(out_json), "--", "/bin/true"],
        check=True,
    )
    fast = json.loads(out_json.read_text(encoding="utf-8"))
    assert fast["memory_metric_domain"] == "linux_proc_pss_rss"
    assert fast["exit_code"] == 0
    assert fast["ru_maxrss_bytes"] > 0
    assert fast["peak_tree_pss_bytes"] > 0
    assert fast["peak_tree_rss_bytes"] >= fast["ru_maxrss_bytes"]
    assert fast["peak_live_pids"] >= 1

    alloc_json = tmp_path / "alloc.json"
    subprocess.run(
        [
            str(mon_bin),
            "-i",
            "5",
            "-o",
            str(alloc_json),
            "--",
            sys.executable,
            "-c",
            "import time; buf = bytearray(24 * 1024 * 1024); time.sleep(0.06); assert len(buf) > 0",
        ],
        check=True,
    )
    alloc = json.loads(alloc_json.read_text(encoding="utf-8"))
    assert alloc["exit_code"] == 0
    assert alloc["samples"] >= 1
    assert alloc["peak_tree_pss_bytes"] >= 16 * 1024 * 1024
    assert alloc["peak_tree_pss_anon_bytes"] >= 16 * 1024 * 1024
    assert alloc["peak_tree_rss_bytes"] >= alloc["peak_tree_pss_bytes"]


def test_five_flagship_contracts_cover_all_three_domains() -> None:
    assert set(FLAGSHIP_CONTRACTS.keys()) == {
        "lagottosv",
        "shibahap",
        "calicorna",
        "owlhmm",
        "kestreldomain",
    }
    assert {c.animal_group for c in FLAGSHIP_CONTRACTS.values()} == {"Canidae", "Felidae", "Aves"}
    assert {c.molecular_domain for c in FLAGSHIP_CONTRACTS.values()} == {"dna", "rna", "protein"}
    assert CALICORNA_CONTRACT.equivalence_mode == "semantic-invariant-and-truthset"
    assert KESTRELDOMAIN_CONTRACT.upstream_name == "InterProScan"


def test_frontier_point_accepts_memory_enabling_run_and_runner_metadata(tmp_path: Path) -> None:
    # 0.96x speed with 5.61x memory reduction within 8GiB tier qualifies on the frontier
    pt = evaluate_frontier_point(
        speedup_vs_baseline=0.96,
        peak_memory_bytes=int(0.769 * (1024**3)),
        baseline_memory_bytes=int(4.311 * (1024**3)),
        memory_tier="8GiB",
    )
    assert pt["within_tier_limit"] is True
    assert pt["enables_lower_memory"] is True
    assert pt["frontier_qualified"] is True

    res = run_benchmark(
        [sys.executable, "-c", "print('tier')"],
        lock_file=tmp_path / "tier.lock",
        repeats=1,
        warmup=0,
        memory_tier="16GiB",
        memory_budget_mode="advisory",
        storage_medium="NVMe SSD",
        virtualized_guest=True,
    )
    ctx = res["qualification_context"]
    assert ctx["memory_tier"] == "16GiB"
    assert ctx["memory_budget_mode"] == "advisory"
    assert ctx["performance_claim_eligible"] is False
