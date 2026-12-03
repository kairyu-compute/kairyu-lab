# Benchmark standard requires five evidence classes, resource-performance frontiers, and four memory tiers

Every Kairyu Compute qualification report records five classes of evidence across defined hardware and memory constraints so researchers can evaluate whether an analysis will complete reliably on their own machine.

## 1. Five required classes of qualification evidence

| Evidence class | Required measurements |
| :--- | :--- |
| **Correctness** | Upstream differential parity under `VALIDATION_STANDARD.md`, synthetic edge cases, negative controls, and held-out truth-set checks |
| **Time** | End-to-end wall time, user and kernel CPU time, and `N >= 3` repeated trials (median, min, max, IQR) after warmup under exclusive `fcntl.flock` serialization |
| **Memory** | OS-specific peak footprint (`ri_phys_footprint` on macOS; `/proc` `PSS` and `RSS` on Linux, never equated numerically), swap activity, live PID count, declared `memory_budget` mode (`none`, `advisory`, `accounted`, `enforced`), and completion status under defined memory limits |
| **I/O** | Bytes read and written, peak temporary scratch disk usage, storage medium (`NVMe SSD`, `external SSD`, `HDD`), cold vs warm page-cache state, and concurrent storage-contention observations |
| **Portability** | Clean compilation and scientific parity on explicitly tested OS/CPU combinations; virtualized Linux ARM64 guests on Apple Silicon verify functional portability only, while Linux ARM64 performance claims require dedicated physical ARM server hardware |

## 2. Resource-performance frontier over throughput-only gates

Kairyu characterizes the **resource-performance frontier** (best verified runtime and scientific parity at each memory constraint) rather than rejecting memory-saving designs that trade minor CPU overhead:

- A configuration running at `< 1.0x` upstream speed is a **valid improvement** when it substantially reduces resident memory and enables completion within a smaller hardware tier (for example, `LagottoSV 0.2.0rc1` on `C02 chr1 -t 1` at `0.96x` speed with `5.61x` lower physical memory: `4.311 -> 0.769 GiB`).
- Separate **matched-configuration** comparisons (same threads and flags as upstream `B0`) from **budgeted/tuned** comparisons (`--memory-budget`).

## 3. Four hardware memory qualification tiers

Qualification runs target four standardized memory tiers across macOS ARM64, Linux ARM64, and Linux x86-64:

| Qualification tier | Target environment class | Required qualification outcome |
| :--- | :--- | :--- |
| `8GiB` | Entry laptop or constrained container | Complete workload within `8 GiB`, preserve scientific contract, and record runtime, peak RAM, scratch I/O, and any spill/OOM failures |
| `16GiB` | Conventional research laptop | Complete full chromosome or standard WGS/RNA/protein workload within `16 GiB` without swap thrashing |
| `32GiB` | Personal workstation | Characterize multi-threaded scaling and `Advisory`/`Accounted` budget fidelity within `32 GiB` |
| `64GiB` | Shared lab node or cloud instance | Measure high-concurrency throughput ceiling and I/O bandwidth saturation |

Tiers remain marked `planned` or `not-tested` in `kairyu-registry` until empirical runs under that memory ceiling complete.
