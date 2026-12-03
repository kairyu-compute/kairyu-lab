# Validation standard pairs application-specific upstream equivalence with biological truth-set checks

Optimizing established bioinformatics software must preserve the scientific behavior of the upstream reference while clearly distinguishing **upstream computational equivalence** from **biological accuracy**.

## 1. Per-application scientific invariants across the five flagships

Different molecular domains require different correctness contracts (`lab/validation/contract.py`):

| Flagship (`animal_group`) | Upstream origin | Required scientific invariants | Nondeterminism & truth-set handling |
| :--- | :--- | :--- | :--- |
| `LagottoSV` (`Canidae` DNA) | `Sniffles2` | Variant coordinates, alleles, genotypes, filters, read support, BND mates, and bidirectional `SNF S2_rc4` blocks | `RNAMES` multiset normalization; pair upstream equivalence with GA4GH `Truvari` GIAB SV truth checks |
| `ShibaHap` (`Canidae` DNA) | `WhatsHap` | Phased genotypes (`GT`), phase blocks (`PS`), `PQ` scores, and read `HP`/`PS`/`PC` tags across BAM and CRAM | `@PG ID:shibahap` provenance header; pair with `whatshap compare` switch/flip error checks on GIAB trios |
| `CalicoRNA` (`Felidae` RNA) | `Trinity` | Assembled transcript sequences, splice-graph behavior, isoform recovery, and read-support conservation | Parallel heuristics alter contig order/IDs, so raw file hashes are invalid; verify semantic isoform recall (`gffcompare`, ERCC/SIRV spike-ins, BUSCO) |
| `OwlHMM` (`Aves` Protein) | `HMMER` | Profile bit scores, E-values, bias corrections, domain envelope coordinates, and inclusion threshold decisions | Canonical hit-order sorting across threads; verify floating-point SIMD bounds on Pfam benchmarks |
| `KestrelDomain` (`Aves` Protein) | `InterProScan` | Member-database versions, signature accessions, match coordinates, InterPro entries, and GO/pathway annotations | Proprietary DTU member binaries (`SignalP`, `TMHMM`, `Phobius`) stay unbundled user-supplied paths |

## 2. Eight mandatory validation gates

1. **Pinned upstream reference**: Compare against an exact upstream release tag and 40-character commit SHA.
2. **Identical inputs and parameters**: Run both upstream baseline and Kairyu flavor on identical inputs and flags.
3. **Synthetic and edge-case suites**: Maintain deterministic unit tests covering boundary coordinates, extreme depth, malformed tags, and automatic fallback paths.
4. **Domain-matched comparators**: Enforce the application's `CorrectnessContract` (`strict-deterministic` column comparators where deterministic; `semantic-invariant-and-truthset` evaluators for heuristic graph assemblers).
5. **Documented upstream nondeterminism**: Characterize exact upstream nondeterminism rather than silently widening tolerances.
6. **Negative controls**: Maintain synthetic mutation or broken-variant tests proving comparators catch real biological drift.
7. **Native memory safety**: Compile and test C, C++, Cython, and FFI extensions under AddressSanitizer (`ASan`), UndefinedBehaviorSanitizer (`UBSan`), or Miri/cargo checks where applicable.
8. **Sealed held-out confirmation**: Keep held-out datasets (`check_heldout_guard`) sealed during iterative tuning and evaluate them once on frozen release candidates.
