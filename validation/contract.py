#!/usr/bin/env python3
"""Correctness contract descriptors for Kairyu Bio flagship applications."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CorrectnessContract:
    project: str
    animal_group: str
    molecular_domain: str
    tool_family: str
    upstream_name: str
    upstream_version: str
    upstream_commit: str | None
    equivalence_mode: str
    required_invariants: tuple[str, ...]
    known_upstream_nondeterminism: tuple[str, ...]
    external_benchmark_standard: str | None = None


LAGOTTOSV_CONTRACT = CorrectnessContract(
    project="lagottosv",
    animal_group="Canidae",
    molecular_domain="dna",
    tool_family="structural-variant-caller",
    upstream_name="Sniffles2",
    upstream_version="2.8.1",
    upstream_commit="684c7cb2f2f1d0a6dfe794617c661b1b7018c8c3",
    equivalence_mode="strict-deterministic",
    required_invariants=(
        "Exact VCF headers (excluding fileDate and command metadata)",
        "Exact CHROM, POS, ID, REF, ALT, QUAL, FILTER, INFO, FORMAT, and sample genotypes",
        "Exact BND mate orientation and coordinate strings",
        "Exact duplicate record multiplicity and SV support counts",
        "Bidirectional SNF S2_rc4 header and block interoperability",
    ),
    known_upstream_nondeterminism=(
        "INFO/RNAMES order varies with PYTHONHASHSEED in upstream set iteration; compared as exact multiset by default.",
    ),
    external_benchmark_standard="GA4GH / GIAB structural variant truth-set evaluation (Truvari)",
)

SHIBAHAP_CONTRACT = CorrectnessContract(
    project="shibahap",
    animal_group="Canidae",
    molecular_domain="dna",
    tool_family="haplotype-phaser-and-haplotagger",
    upstream_name="WhatsHap",
    upstream_version="2.8",
    upstream_commit="f07423a7ba0c7609e7d4d5c73fb5e4e240057830",
    equivalence_mode="strict-deterministic",
    required_invariants=(
        "Exact phased genotypes (GT), phase set identifiers (PS), and phase qualities (PQ)",
        "Equivalent haplotype block boundaries and switch-error parity under whatshap compare",
        "Exact read-level HP, PS, and PC auxiliary tags across BAM and CRAM alignments",
        "Drop-in downstream compatibility with phased SV callers (LagottoSV --phase)",
    ),
    known_upstream_nondeterminism=(
        "Output BAM/CRAM @PG header ID intentionally records shibahap rather than whatshap for provenance.",
    ),
    external_benchmark_standard="GIAB phased truth VCF switch/flip error evaluation (whatshap compare / GA4GH)",
)

CALICORNA_CONTRACT = CorrectnessContract(
    project="calicorna",
    animal_group="Felidae",
    molecular_domain="rna",
    tool_family="de-novo-transcriptome-assembler",
    upstream_name="Trinity",
    upstream_version="pending-phase0-pin",
    upstream_commit=None,
    equivalence_mode="semantic-invariant-and-truthset",
    required_invariants=(
        "Deterministic Inchworm k-mer abundance and Chrysalis graph component partitioning where unthreaded",
        "Equivalent Butterfly splice-graph traversal, isoform recovery, and paired read-support conservation",
        "Non-degraded reference transcript recall, precision, and BUSCO completeness across benchmark RNA-seq sets",
    ),
    known_upstream_nondeterminism=(
        "Parallel graph assembly and tie-breaking heuristics can alter transcript ID numbering and FASTA record order; naive file hashes are invalid.",
    ),
    external_benchmark_standard="Reference transcriptome isoform recall (gffcompare / SQANTI-style metrics) and Spike-In (ERCC/SIRV) recovery",
)

OWLHMM_CONTRACT = CorrectnessContract(
    project="owlhmm",
    animal_group="Aves",
    molecular_domain="protein",
    tool_family="profile-hmm-search",
    upstream_name="HMMER",
    upstream_version="pending-phase0-pin",
    upstream_commit=None,
    equivalence_mode="strict-deterministic",
    required_invariants=(
        "Bit-score and log-odds agreement within documented IEEE-754 SIMD rounding tolerance",
        "Exact E-value ranking, bias-composition filter status, and inclusion threshold decisions",
        "Exact alignment and envelope domain coordinates across tblout and domtblout outputs",
    ),
    known_upstream_nondeterminism=(
        "Multi-threaded worker queue scheduling can reorder hit output unless sorted canonically by target/query.",
    ),
    external_benchmark_standard="Pfam seed/full benchmark sensitivity and false-positive calibration",
)

KESTRELDOMAIN_CONTRACT = CorrectnessContract(
    project="kestreldomain",
    animal_group="Aves",
    molecular_domain="protein",
    tool_family="protein-domain-annotator",
    upstream_name="InterProScan",
    upstream_version="pending-phase0-pin",
    upstream_commit=None,
    equivalence_mode="strict-deterministic",
    required_invariants=(
        "Exact member-database release versions and signature accessions",
        "Exact domain match start/end coordinates, scores/E-values, and InterPro entry mappings",
        "Exact Gene Ontology (GO) and pathway cross-reference annotations across TSV, XML, JSON, and GFF3 outputs",
    ),
    known_upstream_nondeterminism=(
        "Optional proprietary third-party plugins (SignalP, TMHMM, Phobius) are excluded unless supplied externally by licensed users.",
    ),
    external_benchmark_standard="UniProtKB / Swiss-Prot curated InterPro domain annotation parity",
)

FLAGSHIP_CONTRACTS: dict[str, CorrectnessContract] = {
    c.project: c
    for c in (
        LAGOTTOSV_CONTRACT,
        SHIBAHAP_CONTRACT,
        CALICORNA_CONTRACT,
        OWLHMM_CONTRACT,
        KESTRELDOMAIN_CONTRACT,
    )
}
