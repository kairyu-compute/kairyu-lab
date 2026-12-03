# Resource monitoring metrics are OS-specific and non-interchangeable

| Metric | OS domain | Source | What it measures | What it does NOT measure |
| :--- | :--- | :--- | :--- | :--- |
| `ri_phys_footprint` | macOS XNU | `proc_pid_rusage(RUSAGE_INFO_V4)` | Dirty anonymous pages, compressed anonymous pages, and private wired memory without double-counting shared clean file-backed pages across `fork()` | Not equivalent to Linux `RSS` or `PSS`; subtracting `RSS` does not yield compressed bytes because `RSS` counts shared clean pages while `phys_footprint` counts private dirty + compressed pages |
| `ri_lifetime_max_phys_footprint` | macOS XNU | `proc_pid_rusage(RUSAGE_INFO_V4)` | Kernel-tracked per-PID lifetime peak footprint (bounds sub-interval spikes between 25 ms polls) | Sum across PIDs can overstate simultaneous tree peak if workers do not peak concurrently |
| `PSS` (Proportional Set Size) | Linux `/proc` | `/proc/<pid>/smaps_rollup` | Private pages plus shared pages divided evenly across sharing processes | Not identical to macOS `ri_phys_footprint` (ignores swap/zram differently and depends on kernel page-table accounting) |
| `RSS` (`VmRSS`) | Linux & macOS | `/proc/<pid>/status` or `ri_resident_size` | Resident pages mapped into a process; summing across forked workers double-counts copy-on-write shared pages | Overstates multi-worker RAM under copy-on-write sharing; ignores swapped or compressed pages |
