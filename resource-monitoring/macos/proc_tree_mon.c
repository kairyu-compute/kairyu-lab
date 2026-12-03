/*
 * proc_tree_mon.c - macOS Apple Silicon process-tree resource monitor
 *
 * Polls a target root PID and all of its descendants via <libproc.h>
 * (proc_listpids, proc_pidinfo(PROC_PIDTBSDINFO), proc_pid_rusage(RUSAGE_INFO_V4))
 * and outputs a JSON summary including simultaneous peak tree physical footprint,
 * simultaneous peak tree RSS, live + reaped user/system CPU time, tree-wide disk I/O,
 * per-PID stats for worker load balance, and pre/post vm_stat + memory_pressure snapshots.
 *
 * Build:
 *   /usr/bin/clang -O3 -arch arm64 -Wall -Wextra -o scripts/proc_tree_mon scripts/proc_tree_mon.c
 */

#include <errno.h>
#include <libproc.h>
#include <mach/mach_time.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#ifndef SZOMB
#define SZOMB 5
#endif
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    pid_t pid;
    pid_t ppid;
    uint64_t start_sec;
    uint64_t start_usec;
    char comm[MAXCOMLEN + 1];
    uint32_t status;
    bool in_tree;
} SnapProc;

typedef struct {
    pid_t pid;
    pid_t ppid;
    uint64_t start_sec;
    uint64_t start_usec;
    char comm[MAXCOMLEN + 1];
    bool is_root;
    uint64_t sample_count;
    uint64_t last_seen_poll;
    uint64_t last_user_ticks;
    uint64_t last_system_ticks;
    uint64_t last_child_user_ticks;
    uint64_t last_child_system_ticks;
    uint64_t peak_phys_footprint;
    uint64_t lifetime_max_phys_footprint;
    uint64_t peak_rss;
    uint64_t peak_wired;
    uint64_t max_diskio_read;
    uint64_t max_diskio_written;
    uint64_t max_pageins;
    uint64_t max_instructions;
    uint64_t max_cycles;
} TrackedProc;

typedef struct {
    TrackedProc *items;
    size_t len;
    size_t cap;
} TrackedList;

typedef struct {
    char key[96];
    uint64_t value;
} KVItem;

typedef struct {
    uint64_t page_size;
    KVItem items[64];
    size_t count;
} VmStatSnap;

typedef struct {
    uint64_t total_bytes;
    uint64_t total_pages;
    uint64_t page_size;
    int free_percent;
    char raw_summary[256];
} MemPressureSnap;

static volatile sig_atomic_t g_child_pid = 0;

static void forward_signal(int sig) {
    pid_t p = (pid_t)g_child_pid;
    if (p > 0) {
        kill(p, sig);
    }
}

static double monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static double ticks_to_seconds(uint64_t ticks, const mach_timebase_info_data_t *tb) {
    return (double)ticks * ((double)tb->numer / (double)tb->denom) * 1e-9;
}

static TrackedProc *tracked_find(TrackedList *list, pid_t pid, uint64_t start_sec, uint64_t start_usec) {
    for (size_t i = 0; i < list->len; i++) {
        if (list->items[i].pid == pid &&
            list->items[i].start_sec == start_sec &&
            list->items[i].start_usec == start_usec) {
            return &list->items[i];
        }
    }
    return NULL;
}

static TrackedProc *tracked_get_or_add(TrackedList *list, const SnapProc *sp, pid_t root_pid) {
    TrackedProc *tp = tracked_find(list, sp->pid, sp->start_sec, sp->start_usec);
    if (tp != NULL) {
        if (sp->comm[0] != '\0') {
            strncpy(tp->comm, sp->comm, MAXCOMLEN);
            tp->comm[MAXCOMLEN] = '\0';
        }
        tp->ppid = sp->ppid;
        return tp;
    }
    if (list->len == list->cap) {
        size_t new_cap = list->cap == 0 ? 64 : list->cap * 2;
        TrackedProc *grown = (TrackedProc *)realloc(list->items, new_cap * sizeof(TrackedProc));
        if (grown == NULL) {
            return NULL;
        }
        list->items = grown;
        list->cap = new_cap;
    }
    tp = &list->items[list->len++];
    memset(tp, 0, sizeof(*tp));
    tp->pid = sp->pid;
    tp->ppid = sp->ppid;
    tp->start_sec = sp->start_sec;
    tp->start_usec = sp->start_usec;
    strncpy(tp->comm, sp->comm, MAXCOMLEN);
    tp->comm[MAXCOMLEN] = '\0';
    tp->is_root = (sp->pid == root_pid);
    return tp;
}

static int compare_tracked(const void *a, const void *b) {
    const TrackedProc *pa = (const TrackedProc *)a;
    const TrackedProc *pb = (const TrackedProc *)b;
    if (pa->is_root != pb->is_root) {
        return pa->is_root ? -1 : 1;
    }
    if (pa->start_sec != pb->start_sec) {
        return (pa->start_sec < pb->start_sec) ? -1 : 1;
    }
    if (pa->start_usec != pb->start_usec) {
        return (pa->start_usec < pb->start_usec) ? -1 : 1;
    }
    if (pa->pid != pb->pid) {
        return (pa->pid < pb->pid) ? -1 : 1;
    }
    return 0;
}

static void json_write_escaped(FILE *out, const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", out); break;
            case '\\': fputs("\\\\", out); break;
            case '\b': fputs("\\b", out); break;
            case '\f': fputs("\\f", out); break;
            case '\n': fputs("\\n", out); break;
            case '\r': fputs("\\r", out); break;
            case '\t': fputs("\\t", out); break;
            default:
                if (*p < 0x20) {
                    fprintf(out, "\\u%04x", *p);
                } else {
                    fputc(*p, out);
                }
                break;
        }
    }
    fputc('"', out);
}

static void normalize_vm_key(const char *src, char *dst, size_t dst_size) {
    size_t j = 0;
    bool prev_underscore = false;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_size; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"') {
            continue;
        }
        if ((c >= 'A' && c <= 'Z')) {
            dst[j++] = (char)(c - 'A' + 'a');
            prev_underscore = false;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            dst[j++] = (char)c;
            prev_underscore = false;
        } else {
            if (!prev_underscore && j > 0) {
                dst[j++] = '_';
                prev_underscore = true;
            }
        }
    }
    while (j > 0 && dst[j - 1] == '_') {
        j--;
    }
    dst[j] = '\0';
}

static void capture_vm_stat(VmStatSnap *snap) {
    memset(snap, 0, sizeof(*snap));
    FILE *fp = popen("/usr/bin/vm_stat", "r");
    if (fp == NULL) {
        return;
    }
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        const char *ps = strstr(line, "page size of ");
        if (ps != NULL) {
            snap->page_size = strtoull(ps + strlen("page size of "), NULL, 10);
            continue;
        }
        char *colon = strchr(line, ':');
        if (colon == NULL) {
            continue;
        }
        *colon = '\0';
        const char *val_str = colon + 1;
        while (*val_str == ' ' || *val_str == '\t') {
            val_str++;
        }
        char *endptr = NULL;
        unsigned long long val = strtoull(val_str, &endptr, 10);
        if (endptr == val_str) {
            continue;
        }
        if (snap->count < 64) {
            normalize_vm_key(line, snap->items[snap->count].key, sizeof(snap->items[snap->count].key));
            snap->items[snap->count].value = (uint64_t)val;
            snap->count++;
        }
    }
    pclose(fp);
}

static void capture_memory_pressure(MemPressureSnap *snap) {
    memset(snap, 0, sizeof(*snap));
    snap->free_percent = -1;
    FILE *fp = popen("/usr/bin/memory_pressure -Q", "r");
    if (fp == NULL) {
        return;
    }
    char line[512];
    size_t raw_pos = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len > 0 && raw_pos + len + 4 < sizeof(snap->raw_summary)) {
            if (raw_pos > 0) {
                snap->raw_summary[raw_pos++] = ';';
                snap->raw_summary[raw_pos++] = ' ';
            }
            memcpy(snap->raw_summary + raw_pos, line, len);
            raw_pos += len;
            snap->raw_summary[raw_pos] = '\0';
        }
        const char *has_p = strstr(line, "The system has ");
        if (has_p != NULL) {
            unsigned long long total_b = 0, total_p = 0, pg_sz = 0;
            if (sscanf(has_p, "The system has %llu (%llu pages with a page size of %llu).",
                       &total_b, &total_p, &pg_sz) == 3) {
                snap->total_bytes = (uint64_t)total_b;
                snap->total_pages = (uint64_t)total_p;
                snap->page_size = (uint64_t)pg_sz;
            }
        }
        const char *fp_str = strstr(line, "System-wide memory free percentage:");
        if (fp_str != NULL) {
            int pct = -1;
            if (sscanf(fp_str, "System-wide memory free percentage: %d%%", &pct) == 1) {
                snap->free_percent = pct;
            }
        }
    }
    pclose(fp);
}

static void write_vm_stat_json(FILE *out, const VmStatSnap *snap) {
    fputs("{\n", out);
    fprintf(out, "    \"page_size_bytes\": %llu", (unsigned long long)snap->page_size);
    for (size_t i = 0; i < snap->count; i++) {
        fputs(",\n    ", out);
        json_write_escaped(out, snap->items[i].key);
        fprintf(out, ": %llu", (unsigned long long)snap->items[i].value);
    }
    fputs("\n  }", out);
}

static void write_mem_pressure_json(FILE *out, const MemPressureSnap *snap) {
    fputs("{\n", out);
    fprintf(out, "    \"total_bytes\": %llu,\n", (unsigned long long)snap->total_bytes);
    fprintf(out, "    \"total_pages\": %llu,\n", (unsigned long long)snap->total_pages);
    fprintf(out, "    \"page_size_bytes\": %llu,\n", (unsigned long long)snap->page_size);
    fprintf(out, "    \"system_wide_memory_free_percent\": %d,\n", snap->free_percent);
    fputs("    \"raw\": ", out);
    json_write_escaped(out, snap->raw_summary);
    fputs("\n  }", out);
}

typedef struct {
    uint64_t poll_count;
    uint64_t peak_tree_phys_footprint_bytes;
    uint64_t peak_tree_rss_bytes;
    uint64_t peak_tree_wired_bytes;
    uint32_t peak_live_pids;
    uint32_t peak_phys_footprint_live_pids;
    double peak_phys_footprint_time_s;
    double peak_rss_time_s;
    bool root_alive;
} MonitorStats;

static void poll_process_tree(
    pid_t root_pid,
    double t_start,
    TrackedList *tracked,
    MonitorStats *stats
) {
    stats->poll_count++;
    stats->root_alive = false;

    int est_bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (est_bytes <= 0) {
        return;
    }
    int buf_bytes = est_bytes + (int)(256 * sizeof(pid_t));
    pid_t *pids = (pid_t *)malloc((size_t)buf_bytes);
    if (pids == NULL) {
        return;
    }
    int actual_bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, buf_bytes);
    if (actual_bytes <= 0) {
        free(pids);
        return;
    }
    int n_pids = actual_bytes / (int)sizeof(pid_t);
    SnapProc *snaps = (SnapProc *)calloc((size_t)n_pids, sizeof(SnapProc));
    if (snaps == NULL) {
        free(pids);
        return;
    }

    size_t n_snaps = 0;
    for (int i = 0; i < n_pids; i++) {
        pid_t p = pids[i];
        if (p <= 0) {
            continue;
        }
        struct proc_bsdinfo bsd;
        int ret = proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd));
        if (ret != (int)sizeof(bsd)) {
            continue;
        }
        SnapProc *sp = &snaps[n_snaps++];
        sp->pid = (pid_t)bsd.pbi_pid;
        sp->ppid = (pid_t)bsd.pbi_ppid;
        sp->start_sec = bsd.pbi_start_tvsec;
        sp->start_usec = bsd.pbi_start_tvusec;
        sp->status = bsd.pbi_status;
        memcpy(sp->comm, bsd.pbi_comm, MAXCOMLEN);
        sp->comm[MAXCOMLEN] = '\0';
        sp->in_tree = false;

        if (sp->pid == root_pid) {
            sp->in_tree = true;
            if (sp->status != SZOMB) {
                stats->root_alive = true;
            }
        } else if (tracked_find(tracked, sp->pid, sp->start_sec, sp->start_usec) != NULL) {
            /* Retain previously identified descendant even if reparented */
            sp->in_tree = true;
        }
    }

    /* Fixed-point expansion over ppid -> pid links */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0; i < n_snaps; i++) {
            if (snaps[i].in_tree) {
                continue;
            }
            if (snaps[i].ppid == root_pid) {
                snaps[i].in_tree = true;
                changed = true;
                continue;
            }
            for (size_t j = 0; j < n_snaps; j++) {
                if (snaps[j].in_tree && snaps[j].pid == snaps[i].ppid) {
                    snaps[i].in_tree = true;
                    changed = true;
                    break;
                }
            }
        }
    }

    uint64_t cur_phys_footprint = 0;
    uint64_t cur_rss = 0;
    uint64_t cur_wired = 0;
    uint32_t live_count = 0;

    for (size_t i = 0; i < n_snaps; i++) {
        if (!snaps[i].in_tree) {
            continue;
        }
        struct rusage_info_v4 ri;
        memset(&ri, 0, sizeof(ri));
        if (proc_pid_rusage(snaps[i].pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0) {
            continue;
        }

        live_count++;
        cur_phys_footprint += ri.ri_phys_footprint;
        cur_rss += ri.ri_resident_size;
        cur_wired += ri.ri_wired_size;

        TrackedProc *tp = tracked_get_or_add(tracked, &snaps[i], root_pid);
        if (tp != NULL) {
            tp->sample_count++;
            tp->last_seen_poll = stats->poll_count;
            if (ri.ri_user_time > tp->last_user_ticks) {
                tp->last_user_ticks = ri.ri_user_time;
            }
            if (ri.ri_system_time > tp->last_system_ticks) {
                tp->last_system_ticks = ri.ri_system_time;
            }
            if (ri.ri_child_user_time > tp->last_child_user_ticks) {
                tp->last_child_user_ticks = ri.ri_child_user_time;
            }
            if (ri.ri_child_system_time > tp->last_child_system_ticks) {
                tp->last_child_system_ticks = ri.ri_child_system_time;
            }
            if (ri.ri_phys_footprint > tp->peak_phys_footprint) {
                tp->peak_phys_footprint = ri.ri_phys_footprint;
            }
            if (ri.ri_lifetime_max_phys_footprint > tp->lifetime_max_phys_footprint) {
                tp->lifetime_max_phys_footprint = ri.ri_lifetime_max_phys_footprint;
            }
            if (ri.ri_resident_size > tp->peak_rss) {
                tp->peak_rss = ri.ri_resident_size;
            }
            if (ri.ri_wired_size > tp->peak_wired) {
                tp->peak_wired = ri.ri_wired_size;
            }
            if (ri.ri_diskio_bytesread > tp->max_diskio_read) {
                tp->max_diskio_read = ri.ri_diskio_bytesread;
            }
            if (ri.ri_diskio_byteswritten > tp->max_diskio_written) {
                tp->max_diskio_written = ri.ri_diskio_byteswritten;
            }
            if (ri.ri_pageins > tp->max_pageins) {
                tp->max_pageins = ri.ri_pageins;
            }
            if (ri.ri_instructions > tp->max_instructions) {
                tp->max_instructions = ri.ri_instructions;
            }
            if (ri.ri_cycles > tp->max_cycles) {
                tp->max_cycles = ri.ri_cycles;
            }
        }
    }

    double elapsed = monotonic_seconds() - t_start;
    if (live_count > stats->peak_live_pids) {
        stats->peak_live_pids = live_count;
    }
    if (cur_phys_footprint > stats->peak_tree_phys_footprint_bytes) {
        stats->peak_tree_phys_footprint_bytes = cur_phys_footprint;
        stats->peak_phys_footprint_live_pids = live_count;
        stats->peak_phys_footprint_time_s = elapsed;
    }
    if (cur_rss > stats->peak_tree_rss_bytes) {
        stats->peak_tree_rss_bytes = cur_rss;
        stats->peak_rss_time_s = elapsed;
    }
    if (cur_wired > stats->peak_tree_wired_bytes) {
        stats->peak_tree_wired_bytes = cur_wired;
    }

    free(snaps);
    free(pids);
}

static void print_usage(FILE *stream) {
    fprintf(stream,
            "Usage:\n"
            "  proc_tree_mon [-i|--interval-ms N] [-o|--output PATH] [--] <command> [args...]\n"
            "  proc_tree_mon [-i|--interval-ms N] [-o|--output PATH] -p|--pid <PID>\n");
}

int main(int argc, char **argv) {
    int interval_ms = 25;
    const char *output_path = NULL;
    pid_t attach_pid = -1;
    int cmd_start = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_start = i + 1;
            break;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else if ((strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--interval-ms") == 0) && i + 1 < argc) {
            interval_ms = atoi(argv[++i]);
            if (interval_ms < 1) {
                interval_ms = 1;
            }
        } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
            output_path = argv[++i];
        } else if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--pid") == 0) && i + 1 < argc) {
            attach_pid = (pid_t)atoi(argv[++i]);
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "proc_tree_mon: unknown option: %s\n", argv[i]);
            print_usage(stderr);
            return 2;
        } else {
            cmd_start = i;
            break;
        }
    }

    bool spawn_mode = (attach_pid <= 0);
    if (spawn_mode && (cmd_start < 0 || cmd_start >= argc)) {
        print_usage(stderr);
        return 2;
    }

    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);

    VmStatSnap vm_pre, vm_post;
    MemPressureSnap mp_pre, mp_post;
    capture_vm_stat(&vm_pre);
    capture_memory_pressure(&mp_pre);

    TrackedList tracked = {0};
    MonitorStats stats = {0};

    pid_t root_pid = attach_pid;
    int exit_code = 0;
    int term_signal = 0;
    bool have_wait4 = false;
    struct rusage wait_ru;
    memset(&wait_ru, 0, sizeof(wait_ru));

    double t_start = monotonic_seconds();

    if (spawn_mode) {
        pid_t child = fork();
        if (child < 0) {
            fprintf(stderr, "proc_tree_mon: fork failed: %s\n", strerror(errno));
            return 2;
        }
        if (child == 0) {
            execvp(argv[cmd_start], &argv[cmd_start]);
            fprintf(stderr, "proc_tree_mon: execvp(%s) failed: %s\n", argv[cmd_start], strerror(errno));
            _exit(127);
        }
        root_pid = child;
        g_child_pid = child;
        signal(SIGINT, forward_signal);
        signal(SIGTERM, forward_signal);

        struct timespec sleep_ts;
        sleep_ts.tv_sec = interval_ms / 1000;
        sleep_ts.tv_nsec = (long)(interval_ms % 1000) * 1000000L;

        int status = 0;
        for (;;) {
            poll_process_tree(root_pid, t_start, &tracked, &stats);
            pid_t w = wait4(root_pid, &status, WNOHANG, &wait_ru);
            if (w == root_pid) {
                have_wait4 = true;
                if (WIFEXITED(status)) {
                    exit_code = WEXITSTATUS(status);
                } else if (WIFSIGNALED(status)) {
                    term_signal = WTERMSIG(status);
                    exit_code = 128 + term_signal;
                }
                break;
            } else if (w < 0 && errno != EINTR) {
                break;
            }
            nanosleep(&sleep_ts, NULL);
        }
        g_child_pid = 0;
    } else {
        struct timespec sleep_ts;
        sleep_ts.tv_sec = interval_ms / 1000;
        sleep_ts.tv_nsec = (long)(interval_ms % 1000) * 1000000L;

        for (;;) {
            poll_process_tree(root_pid, t_start, &tracked, &stats);
            if (!stats.root_alive) {
                break;
            }
            nanosleep(&sleep_ts, NULL);
        }
    }

    double t_end = monotonic_seconds();
    double wall_time_s = t_end - t_start;
    if (wall_time_s < 0.0) {
        wall_time_s = 0.0;
    }

    capture_vm_stat(&vm_post);
    capture_memory_pressure(&mp_post);

    /* Reconcile CPU time and disk I/O across live and reaped children */
    double observed_own_user_s = 0.0;
    double observed_own_sys_s = 0.0;
    double root_ri_total_user_s = 0.0;
    double root_ri_total_sys_s = 0.0;
    double orphan_alive_user_s = 0.0;
    double orphan_alive_sys_s = 0.0;
    uint64_t total_diskio_read = 0;
    uint64_t total_diskio_written = 0;
    uint64_t total_pageins = 0;
    uint64_t sum_lifetime_max_fp = 0;

    for (size_t i = 0; i < tracked.len; i++) {
        TrackedProc *tp = &tracked.items[i];
        double u = ticks_to_seconds(tp->last_user_ticks, &tb);
        double s = ticks_to_seconds(tp->last_system_ticks, &tb);
        observed_own_user_s += u;
        observed_own_sys_s += s;
        total_diskio_read += tp->max_diskio_read;
        total_diskio_written += tp->max_diskio_written;
        total_pageins += tp->max_pageins;
        sum_lifetime_max_fp += tp->lifetime_max_phys_footprint;

        if (tp->is_root) {
            root_ri_total_user_s = ticks_to_seconds(tp->last_user_ticks + tp->last_child_user_ticks, &tb);
            root_ri_total_sys_s = ticks_to_seconds(tp->last_system_ticks + tp->last_child_system_ticks, &tb);
        } else {
            /* Check if non-root child is still alive after root exited (unreaped orphan) */
            if (kill(tp->pid, 0) == 0) {
                struct rusage_info_v4 ri;
                memset(&ri, 0, sizeof(ri));
                if (proc_pid_rusage(tp->pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) == 0) {
                    if (ri.ri_user_time > tp->last_user_ticks) {
                        tp->last_user_ticks = ri.ri_user_time;
                    }
                    if (ri.ri_system_time > tp->last_system_ticks) {
                        tp->last_system_ticks = ri.ri_system_time;
                    }
                }
                orphan_alive_user_s += ticks_to_seconds(tp->last_user_ticks, &tb);
                orphan_alive_sys_s += ticks_to_seconds(tp->last_system_ticks, &tb);
            }
        }
    }

    double wait4_user_s = 0.0;
    double wait4_sys_s = 0.0;
    if (have_wait4) {
        wait4_user_s = (double)wait_ru.ru_utime.tv_sec + (double)wait_ru.ru_utime.tv_usec * 1e-6;
        wait4_sys_s = (double)wait_ru.ru_stime.tv_sec + (double)wait_ru.ru_stime.tv_usec * 1e-6;
    }

    /*
     * Total CPU accounting:
     * - On macOS XNU, wait4() rusage includes root's own CPU plus all reaped descendants
     *   (even short-lived ones that finished between 25 ms polls).
     * - Adding any still-live unreaped non-root descendants avoids missing orphans.
     * - Taking max against observed_own_sum and root_ri_total also covers attach (-p) mode
     *   and ensures monotonic consistency if any descendant died without being reaped by root.
     */
    double total_user_time_s = fmax(observed_own_user_s,
                                    fmax(root_ri_total_user_s, wait4_user_s + orphan_alive_user_s));
    double total_system_time_s = fmax(observed_own_sys_s,
                                      fmax(root_ri_total_sys_s, wait4_sys_s + orphan_alive_sys_s));

    /* Fallback if root finished before the very first poll returned rusage */
    if (stats.peak_tree_phys_footprint_bytes == 0 && tracked.len == 1) {
        stats.peak_tree_phys_footprint_bytes = tracked.items[0].lifetime_max_phys_footprint;
    }

    if (tracked.len > 1) {
        qsort(tracked.items, tracked.len, sizeof(TrackedProc), compare_tracked);
    }

    /* Worker load balance stats (non-root processes) */
    size_t worker_count = 0;
    double worker_user_min = 0.0, worker_user_max = 0.0, worker_user_sum = 0.0;
    for (size_t i = 0; i < tracked.len; i++) {
        if (tracked.items[i].is_root) {
            continue;
        }
        double u = ticks_to_seconds(tracked.items[i].last_user_ticks, &tb);
        if (worker_count == 0) {
            worker_user_min = u;
            worker_user_max = u;
        } else {
            if (u < worker_user_min) worker_user_min = u;
            if (u > worker_user_max) worker_user_max = u;
        }
        worker_user_sum += u;
        worker_count++;
    }

    FILE *out = stdout;
    if (output_path != NULL) {
        out = fopen(output_path, "w");
        if (out == NULL) {
            fprintf(stderr, "proc_tree_mon: failed to open output '%s': %s\n", output_path, strerror(errno));
            free(tracked.items);
            return 2;
        }
    }

    fputs("{\n", out);
    fprintf(out, "  \"root_pid\": %d,\n", (int)root_pid);
    fprintf(out, "  \"mode\": \"%s\",\n", spawn_mode ? "spawn" : "attach");
    fprintf(out, "  \"poll_interval_ms\": %d,\n", interval_ms);
    fprintf(out, "  \"poll_count\": %llu,\n", (unsigned long long)stats.poll_count);
    fprintf(out, "  \"exit_code\": %d,\n", exit_code);
    fprintf(out, "  \"term_signal\": %d,\n", term_signal);
    if (spawn_mode) {
        fputs("  \"command\": [", out);
        for (int i = cmd_start; i < argc; i++) {
            if (i > cmd_start) fputs(", ", out);
            json_write_escaped(out, argv[i]);
        }
        fputs("],\n", out);
    }
    fprintf(out, "  \"mach_timebase\": {\"numer\": %u, \"denom\": %u},\n", tb.numer, tb.denom);
    fprintf(out, "  \"wall_time_s\": %.6f,\n", wall_time_s);
    fprintf(out, "  \"peak_tree_phys_footprint_bytes\": %llu,\n",
            (unsigned long long)stats.peak_tree_phys_footprint_bytes);
    fprintf(out, "  \"peak_tree_rss_bytes\": %llu,\n",
            (unsigned long long)stats.peak_tree_rss_bytes);
    fprintf(out, "  \"peak_tree_wired_bytes\": %llu,\n",
            (unsigned long long)stats.peak_tree_wired_bytes);
    fprintf(out, "  \"sum_per_pid_lifetime_max_phys_footprint_bytes\": %llu,\n",
            (unsigned long long)sum_lifetime_max_fp);
    fprintf(out, "  \"peak_live_pids\": %u,\n", stats.peak_live_pids);
    fprintf(out, "  \"peak_phys_footprint_live_pids\": %u,\n", stats.peak_phys_footprint_live_pids);
    fprintf(out, "  \"peak_phys_footprint_time_s\": %.6f,\n", stats.peak_phys_footprint_time_s);
    fprintf(out, "  \"peak_rss_time_s\": %.6f,\n", stats.peak_rss_time_s);
    fprintf(out, "  \"total_user_time_s\": %.6f,\n", total_user_time_s);
    fprintf(out, "  \"total_system_time_s\": %.6f,\n", total_system_time_s);
    fprintf(out, "  \"cpu_accounting_detail\": {\n");
    fprintf(out, "    \"observed_own_user_time_s\": %.6f,\n", observed_own_user_s);
    fprintf(out, "    \"observed_own_system_time_s\": %.6f,\n", observed_own_sys_s);
    fprintf(out, "    \"root_ri_plus_reaped_user_time_s\": %.6f,\n", root_ri_total_user_s);
    fprintf(out, "    \"root_ri_plus_reaped_system_time_s\": %.6f,\n", root_ri_total_sys_s);
    fprintf(out, "    \"wait4_user_time_s\": %.6f,\n", wait4_user_s);
    fprintf(out, "    \"wait4_system_time_s\": %.6f,\n", wait4_sys_s);
    fprintf(out, "    \"orphan_alive_user_time_s\": %.6f,\n", orphan_alive_user_s);
    fprintf(out, "    \"orphan_alive_system_time_s\": %.6f\n", orphan_alive_sys_s);
    fprintf(out, "  },\n");
    fprintf(out, "  \"total_diskio_bytesread\": %llu,\n", (unsigned long long)total_diskio_read);
    fprintf(out, "  \"total_diskio_byteswritten\": %llu,\n", (unsigned long long)total_diskio_written);
    fprintf(out, "  \"total_pageins\": %llu,\n", (unsigned long long)total_pageins);
    fprintf(out, "  \"worker_load_balance\": {\n");
    fprintf(out, "    \"observed_worker_count\": %zu,\n", worker_count);
    fprintf(out, "    \"worker_user_time_min_s\": %.6f,\n", worker_user_min);
    fprintf(out, "    \"worker_user_time_max_s\": %.6f,\n", worker_user_max);
    fprintf(out, "    \"worker_user_time_mean_s\": %.6f,\n",
            worker_count > 0 ? (worker_user_sum / (double)worker_count) : 0.0);
    fprintf(out, "    \"imbalance_ratio_max_to_mean\": %.6f\n",
            (worker_count > 0 && worker_user_sum > 0.0)
                ? (worker_user_max / (worker_user_sum / (double)worker_count))
                : 1.0);
    fprintf(out, "  },\n");

    fputs("  \"per_pid_stats\": [\n", out);
    for (size_t i = 0; i < tracked.len; i++) {
        const TrackedProc *tp = &tracked.items[i];
        fputs("    {\n", out);
        fprintf(out, "      \"pid\": %d,\n", (int)tp->pid);
        fprintf(out, "      \"ppid\": %d,\n", (int)tp->ppid);
        fputs("      \"comm\": ", out);
        json_write_escaped(out, tp->comm);
        fputs(",\n", out);
        fprintf(out, "      \"is_root\": %s,\n", tp->is_root ? "true" : "false");
        fprintf(out, "      \"sample_count\": %llu,\n", (unsigned long long)tp->sample_count);
        fprintf(out, "      \"user_time_s\": %.6f,\n", ticks_to_seconds(tp->last_user_ticks, &tb));
        fprintf(out, "      \"system_time_s\": %.6f,\n", ticks_to_seconds(tp->last_system_ticks, &tb));
        fprintf(out, "      \"child_user_time_s\": %.6f,\n", ticks_to_seconds(tp->last_child_user_ticks, &tb));
        fprintf(out, "      \"child_system_time_s\": %.6f,\n", ticks_to_seconds(tp->last_child_system_ticks, &tb));
        fprintf(out, "      \"peak_phys_footprint_bytes\": %llu,\n",
                (unsigned long long)tp->peak_phys_footprint);
        fprintf(out, "      \"lifetime_max_phys_footprint_bytes\": %llu,\n",
                (unsigned long long)tp->lifetime_max_phys_footprint);
        fprintf(out, "      \"peak_rss_bytes\": %llu,\n", (unsigned long long)tp->peak_rss);
        fprintf(out, "      \"peak_wired_bytes\": %llu,\n", (unsigned long long)tp->peak_wired);
        fprintf(out, "      \"diskio_bytesread\": %llu,\n", (unsigned long long)tp->max_diskio_read);
        fprintf(out, "      \"diskio_byteswritten\": %llu,\n", (unsigned long long)tp->max_diskio_written);
        fprintf(out, "      \"pageins\": %llu,\n", (unsigned long long)tp->max_pageins);
        fprintf(out, "      \"instructions\": %llu,\n", (unsigned long long)tp->max_instructions);
        fprintf(out, "      \"cycles\": %llu\n", (unsigned long long)tp->max_cycles);
        fprintf(out, "    }%s\n", (i + 1 < tracked.len) ? "," : "");
    }
    fputs("  ],\n", out);

    fputs("  \"vm_stat_pre\": ", out);
    write_vm_stat_json(out, &vm_pre);
    fputs(",\n", out);
    fputs("  \"vm_stat_post\": ", out);
    write_vm_stat_json(out, &vm_post);
    fputs(",\n", out);
    fputs("  \"memory_pressure_pre\": ", out);
    write_mem_pressure_json(out, &mp_pre);
    fputs(",\n", out);
    fputs("  \"memory_pressure_post\": ", out);
    write_mem_pressure_json(out, &mp_post);
    fputs("\n}\n", out);

    if (output_path != NULL) {
        fclose(out);
    }
    free(tracked.items);
    return exit_code;
}
