/*
 * proc_tree_mon.c - Native C11 Linux /proc process-tree resource monitor
 *
 * Polls a target root PID and all descendants via /proc/<pid>/{stat,smaps_rollup,status},
 * reaps the root child via wait4() to capture accurate ru_utime, ru_stime, and ru_maxrss
 * even for sub-5ms processes, and reads cgroup v2 memory.peak when running inside a cgroup v2 scope.
 *
 * Build on Linux:
 *   gcc -O3 -Wall -Wextra -o proc_tree_mon proc_tree_mon.c
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int open_pidfd(pid_t pid) {
#ifdef SYS_pidfd_open
    return (int)syscall(SYS_pidfd_open, pid, 0U);
#else
    (void)pid;
    errno = ENOSYS;
    return -1;
#endif
}

typedef struct {
    pid_t pid;
    pid_t ppid;
    char state;
    uint64_t utime_ticks;
    uint64_t stime_ticks;
    int64_t cutime_ticks;
    int64_t cstime_ticks;
    uint64_t starttime;
    char comm[64];
    bool in_tree;
} ProcSnap;

typedef struct {
    pid_t pid;
    pid_t ppid;
    uint64_t starttime;
    char comm[64];
    bool is_root;
    uint64_t sample_count;
    uint64_t last_utime_ticks;
    uint64_t last_stime_ticks;
    int64_t last_cutime_ticks;
    int64_t last_cstime_ticks;
    uint64_t peak_pss_bytes;
    uint64_t peak_pss_anon_bytes;
    uint64_t peak_rss_bytes;
    uint64_t peak_vmhwm_bytes;
} TrackedProc;

typedef struct {
    TrackedProc *items;
    size_t len;
    size_t cap;
} TrackedList;

typedef struct {
    uint64_t poll_count;
    uint64_t samples;
    uint64_t peak_tree_pss_bytes;
    uint64_t peak_tree_pss_anon_bytes;
    uint64_t peak_tree_rss_bytes;
    uint32_t peak_live_pids;
    bool root_alive;
} MonitorStats;

typedef struct {
    bool has_path;
    char path[PATH_MAX];
    bool has_memory_peak;
    uint64_t memory_peak_bytes;
    bool has_memory_max;
    char memory_max[64];
    bool has_oom_kills;
    uint64_t oom_kills;
} CgroupV2Info;

static volatile sig_atomic_t g_child_pid = 0;

static void forward_signal(int sig) {
    pid_t p = (pid_t)g_child_pid;
    if (p > 0) {
        kill(p, sig);
    }
}

static double dmax(double a, double b) {
    return a > b ? a : b;
}

static uint64_t u64max(uint64_t a, uint64_t b) {
    return a > b ? a : b;
}

static double monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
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

static bool is_all_digits(const char *s) {
    if (s == NULL || *s == '\0') {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (!isdigit(*p)) {
            return false;
        }
    }
    return true;
}

static bool read_file_small(const char *path, char *buf, size_t buf_sz, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    size_t total = 0;
    while (total + 1 < buf_sz) {
        ssize_t n = read(fd, buf + total, buf_sz - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    if (out_len != NULL) {
        *out_len = total;
    }
    return true;
}

static bool parse_proc_stat(pid_t pid, ProcSnap *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    char buf[4096];
    size_t len = 0;
    if (!read_file_small(path, buf, sizeof(buf), &len) || len == 0) {
        return false;
    }
    char *lparen = strchr(buf, '(');
    char *rparen = strrchr(buf, ')');
    if (lparen == NULL || rparen == NULL || rparen <= lparen) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->pid = pid;
    size_t comm_len = (size_t)(rparen - lparen - 1);
    if (comm_len >= sizeof(out->comm)) {
        comm_len = sizeof(out->comm) - 1;
    }
    memcpy(out->comm, lparen + 1, comm_len);
    out->comm[comm_len] = '\0';

    char *p = rparen + 1;
    while (*p == ' ') {
        p++;
    }
    if (*p == '\0') {
        return false;
    }
    out->state = *p;

    /* Tokenize fields starting at state (field 3 = index 0). */
    char *saveptr = NULL;
    char *tok = strtok_r(p, " \t\n", &saveptr);
    int idx = 0;
    while (tok != NULL) {
        switch (idx) {
            case 0:
                out->state = tok[0];
                break;
            case 1:
                out->ppid = (pid_t)strtol(tok, NULL, 10);
                break;
            case 11:
                out->utime_ticks = strtoull(tok, NULL, 10);
                break;
            case 12:
                out->stime_ticks = strtoull(tok, NULL, 10);
                break;
            case 13:
                out->cutime_ticks = strtoll(tok, NULL, 10);
                break;
            case 14:
                out->cstime_ticks = strtoll(tok, NULL, 10);
                break;
            case 19:
                out->starttime = strtoull(tok, NULL, 10);
                return true;
            default:
                break;
        }
        tok = strtok_r(NULL, " \t\n", &saveptr);
        idx++;
    }
    return idx > 14;
}

static bool parse_kib_field(const char *line, const char *prefix, uint64_t *out_bytes) {
    size_t plen = strlen(prefix);
    if (strncmp(line, prefix, plen) != 0) {
        return false;
    }
    const char *p = line + plen;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    char *endptr = NULL;
    unsigned long long val_kib = strtoull(p, &endptr, 10);
    if (endptr == p) {
        return false;
    }
    *out_bytes = (uint64_t)val_kib * 1024ULL;
    return true;
}

static bool read_smaps_rollup(pid_t pid, uint64_t *pss_bytes, uint64_t *pss_anon_bytes, uint64_t *rss_bytes) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", (int)pid);
    char buf[8192];
    size_t len = 0;
    if (!read_file_small(path, buf, sizeof(buf), &len) || len == 0) {
        return false;
    }
    bool got_any = false;
    uint64_t pss = 0, pss_anon = 0, rss = 0;
    char *line = buf;
    while (line != NULL && *line != '\0') {
        char *nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }
        if (parse_kib_field(line, "Rss:", &rss)) {
            got_any = true;
        } else if (parse_kib_field(line, "Pss:", &pss)) {
            got_any = true;
        } else if (parse_kib_field(line, "Pss_Anon:", &pss_anon)) {
            got_any = true;
        }
        line = (nl != NULL) ? (nl + 1) : NULL;
    }
    if (!got_any) {
        return false;
    }
    *pss_bytes = pss;
    *pss_anon_bytes = pss_anon;
    *rss_bytes = rss;
    return true;
}

static bool read_proc_status_mem(pid_t pid, uint64_t *vmhwm_bytes, uint64_t *vmrss_bytes) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    char buf[16384];
    size_t len = 0;
    if (!read_file_small(path, buf, sizeof(buf), &len) || len == 0) {
        return false;
    }
    bool got_hwm = false, got_rss = false;
    uint64_t hwm = 0, rss = 0;
    char *line = buf;
    while (line != NULL && *line != '\0') {
        char *nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }
        if (parse_kib_field(line, "VmHWM:", &hwm)) {
            got_hwm = true;
        } else if (parse_kib_field(line, "VmRSS:", &rss)) {
            got_rss = true;
        }
        if (got_hwm && got_rss) {
            break;
        }
        line = (nl != NULL) ? (nl + 1) : NULL;
    }
    *vmhwm_bytes = hwm;
    *vmrss_bytes = rss;
    return got_hwm || got_rss;
}

static TrackedProc *tracked_get_or_add(TrackedList *list, const ProcSnap *sp, pid_t root_pid) {
    for (size_t i = 0; i < list->len; i++) {
        if (list->items[i].pid == sp->pid && list->items[i].starttime == sp->starttime) {
            if (sp->comm[0] != '\0') {
                strncpy(list->items[i].comm, sp->comm, sizeof(list->items[i].comm) - 1);
                list->items[i].comm[sizeof(list->items[i].comm) - 1] = '\0';
            }
            list->items[i].ppid = sp->ppid;
            return &list->items[i];
        }
    }
    if (list->len == list->cap) {
        size_t new_cap = (list->cap == 0) ? 64 : list->cap * 2;
        TrackedProc *grown = (TrackedProc *)realloc(list->items, new_cap * sizeof(TrackedProc));
        if (grown == NULL) {
            return NULL;
        }
        list->items = grown;
        list->cap = new_cap;
    }
    TrackedProc *tp = &list->items[list->len++];
    memset(tp, 0, sizeof(*tp));
    tp->pid = sp->pid;
    tp->ppid = sp->ppid;
    tp->starttime = sp->starttime;
    strncpy(tp->comm, sp->comm, sizeof(tp->comm) - 1);
    tp->comm[sizeof(tp->comm) - 1] = '\0';
    tp->is_root = (sp->pid == root_pid);
    return tp;
}

static void poll_process_tree(pid_t root_pid, TrackedList *tracked, MonitorStats *stats) {
    stats->poll_count++;
    stats->root_alive = false;

    DIR *dir = opendir("/proc");
    if (dir == NULL) {
        return;
    }

    size_t cap = 256;
    size_t count = 0;
    ProcSnap *snaps = (ProcSnap *)malloc(cap * sizeof(ProcSnap));
    if (snaps == NULL) {
        closedir(dir);
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!is_all_digits(ent->d_name)) {
            continue;
        }
        pid_t pid = (pid_t)strtol(ent->d_name, NULL, 10);
        if (pid <= 0) {
            continue;
        }
        if (count == cap) {
            cap *= 2;
            ProcSnap *grown = (ProcSnap *)realloc(snaps, cap * sizeof(ProcSnap));
            if (grown == NULL) {
                break;
            }
            snaps = grown;
        }
        if (parse_proc_stat(pid, &snaps[count])) {
            count++;
        }
    }
    closedir(dir);

    for (size_t i = 0; i < count; i++) {
        if (snaps[i].pid == root_pid) {
            snaps[i].in_tree = true;
            if (snaps[i].state != 'Z' && snaps[i].state != 'X') {
                stats->root_alive = true;
            }
        }
    }

    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0; i < count; i++) {
            if (snaps[i].in_tree) {
                continue;
            }
            for (size_t j = 0; j < count; j++) {
                if (snaps[j].in_tree && snaps[i].ppid == snaps[j].pid) {
                    snaps[i].in_tree = true;
                    changed = true;
                    break;
                }
            }
        }
    }

    uint64_t cur_pss = 0;
    uint64_t cur_pss_anon = 0;
    uint64_t cur_rss = 0;
    uint32_t live_pids = 0;
    bool got_mem_sample = false;

    for (size_t i = 0; i < count; i++) {
        if (!snaps[i].in_tree) {
            continue;
        }
        TrackedProc *tp = tracked_get_or_add(tracked, &snaps[i], root_pid);
        if (tp != NULL) {
            tp->sample_count++;
            if (snaps[i].utime_ticks > tp->last_utime_ticks) {
                tp->last_utime_ticks = snaps[i].utime_ticks;
            }
            if (snaps[i].stime_ticks > tp->last_stime_ticks) {
                tp->last_stime_ticks = snaps[i].stime_ticks;
            }
            if (snaps[i].cutime_ticks > tp->last_cutime_ticks) {
                tp->last_cutime_ticks = snaps[i].cutime_ticks;
            }
            if (snaps[i].cstime_ticks > tp->last_cstime_ticks) {
                tp->last_cstime_ticks = snaps[i].cstime_ticks;
            }
        }

        if (snaps[i].state == 'Z' || snaps[i].state == 'X') {
            continue;
        }

        uint64_t pss = 0, pss_anon = 0, smaps_rss = 0;
        uint64_t vmhwm = 0, vmrss = 0;
        bool ok_smaps = read_smaps_rollup(snaps[i].pid, &pss, &pss_anon, &smaps_rss);
        bool ok_status = read_proc_status_mem(snaps[i].pid, &vmhwm, &vmrss);
        if (!ok_smaps && !ok_status) {
            continue;
        }

        uint64_t pid_rss = u64max(smaps_rss, vmrss);
        uint64_t pid_pss = ok_smaps ? pss : vmrss;
        uint64_t pid_pss_anon = ok_smaps ? pss_anon : 0;

        if (pid_pss > 0 || pid_rss > 0) {
            got_mem_sample = true;
        }
        cur_pss += pid_pss;
        cur_pss_anon += pid_pss_anon;
        cur_rss += pid_rss;
        live_pids++;

        if (tp != NULL) {
            if (pid_pss > tp->peak_pss_bytes) tp->peak_pss_bytes = pid_pss;
            if (pid_pss_anon > tp->peak_pss_anon_bytes) tp->peak_pss_anon_bytes = pid_pss_anon;
            if (pid_rss > tp->peak_rss_bytes) tp->peak_rss_bytes = pid_rss;
            if (vmhwm > tp->peak_vmhwm_bytes) tp->peak_vmhwm_bytes = vmhwm;
        }
    }

    if (live_pids > stats->peak_live_pids) {
        stats->peak_live_pids = live_pids;
    }
    if (got_mem_sample) {
        stats->samples++;
        if (cur_pss > stats->peak_tree_pss_bytes) {
            stats->peak_tree_pss_bytes = cur_pss;
        }
        if (cur_pss_anon > stats->peak_tree_pss_anon_bytes) {
            stats->peak_tree_pss_anon_bytes = cur_pss_anon;
        }
        if (cur_rss > stats->peak_tree_rss_bytes) {
            stats->peak_tree_rss_bytes = cur_rss;
        }
    }

    free(snaps);
}

static void read_cgroup_v2_info(CgroupV2Info *info) {
    memset(info, 0, sizeof(*info));
    char buf[4096];
    size_t len = 0;
    if (!read_file_small("/proc/self/cgroup", buf, sizeof(buf), &len) || len == 0) {
        return;
    }
    char *line = buf;
    while (line != NULL && *line != '\0') {
        char *nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }
        if (strncmp(line, "0::", 3) == 0) {
            const char *rel = line + 3;
            if (*rel != '\0') {
                strncpy(info->path, rel, sizeof(info->path) - 1);
                info->path[sizeof(info->path) - 1] = '\0';
                info->has_path = true;
            }
            break;
        }
        line = (nl != NULL) ? (nl + 1) : NULL;
    }
    if (!info->has_path) {
        return;
    }

    char fpath[PATH_MAX + 64];
    char fbuf[1024];

    snprintf(fpath, sizeof(fpath), "/sys/fs/cgroup%s/memory.peak", info->path);
    if (read_file_small(fpath, fbuf, sizeof(fbuf), &len) && len > 0) {
        char *endptr = NULL;
        unsigned long long v = strtoull(fbuf, &endptr, 10);
        if (endptr != fbuf) {
            info->has_memory_peak = true;
            info->memory_peak_bytes = (uint64_t)v;
        }
    }

    snprintf(fpath, sizeof(fpath), "/sys/fs/cgroup%s/memory.max", info->path);
    if (read_file_small(fpath, fbuf, sizeof(fbuf), &len) && len > 0) {
        while (len > 0 && (fbuf[len - 1] == '\n' || fbuf[len - 1] == '\r' || fbuf[len - 1] == ' ')) {
            fbuf[--len] = '\0';
        }
        if (len > 0) {
            strncpy(info->memory_max, fbuf, sizeof(info->memory_max) - 1);
            info->memory_max[sizeof(info->memory_max) - 1] = '\0';
            info->has_memory_max = true;
        }
    }

    snprintf(fpath, sizeof(fpath), "/sys/fs/cgroup%s/memory.events", info->path);
    if (read_file_small(fpath, fbuf, sizeof(fbuf), &len) && len > 0) {
        char *eline = fbuf;
        while (eline != NULL && *eline != '\0') {
            char *nl = strchr(eline, '\n');
            if (nl != NULL) {
                *nl = '\0';
            }
            if (strncmp(eline, "oom_kill ", 9) == 0) {
                info->oom_kills = strtoull(eline + 9, NULL, 10);
                info->has_oom_kills = true;
                break;
            }
            eline = (nl != NULL) ? (nl + 1) : NULL;
        }
    }
}

static void print_usage(FILE *stream) {
    fprintf(stream,
            "Usage:\n"
            "  proc_tree_mon [-i|--interval-ms N] [-o|--output PATH] [--] <command> [args...]\n"
            "  proc_tree_mon [-i|--interval-ms N] [-o|--output PATH] -p|--pid <PID>\n");
}

int main(int argc, char **argv) {
    int interval_ms = 5;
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

    long clk_tck_raw = sysconf(_SC_CLK_TCK);
    double clk_tck = (clk_tck_raw > 0) ? (double)clk_tck_raw : 100.0;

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
        int sync_pipe[2];
        if (pipe2(sync_pipe, O_CLOEXEC) != 0) {
            fprintf(stderr, "proc_tree_mon: pipe2 failed: %s\n", strerror(errno));
            return 2;
        }

        pid_t child = fork();
        if (child < 0) {
            fprintf(stderr, "proc_tree_mon: fork failed: %s\n", strerror(errno));
            close(sync_pipe[0]);
            close(sync_pipe[1]);
            return 2;
        }
        if (child == 0) {
            close(sync_pipe[0]);
            execvp(argv[cmd_start], &argv[cmd_start]);
            int err = errno;
            ssize_t ignored = write(sync_pipe[1], &err, sizeof(err));
            (void)ignored;
            close(sync_pipe[1]);
            fprintf(stderr, "proc_tree_mon: execvp(%s) failed: %s\n", argv[cmd_start], strerror(err));
            _exit(127);
        }

        close(sync_pipe[1]);
        int exec_err = 0;
        ssize_t rn = read(sync_pipe[0], &exec_err, sizeof(exec_err));
        close(sync_pipe[0]);
        (void)rn;

        root_pid = child;
        g_child_pid = child;
        signal(SIGINT, forward_signal);
        signal(SIGTERM, forward_signal);

        int pidfd = open_pidfd(root_pid);
        struct timespec sleep_ts;
        sleep_ts.tv_sec = interval_ms / 1000;
        sleep_ts.tv_nsec = (long)(interval_ms % 1000) * 1000000L;

        int status = 0;
        for (;;) {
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

            poll_process_tree(root_pid, &tracked, &stats);

            if (pidfd >= 0) {
                struct pollfd pfd;
                pfd.fd = pidfd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int pr = poll(&pfd, 1, interval_ms);
                if (pr > 0 && (pfd.revents & POLLIN)) {
                    pid_t w2 = wait4(root_pid, &status, 0, &wait_ru);
                    if (w2 == root_pid) {
                        have_wait4 = true;
                        if (WIFEXITED(status)) {
                            exit_code = WEXITSTATUS(status);
                        } else if (WIFSIGNALED(status)) {
                            term_signal = WTERMSIG(status);
                            exit_code = 128 + term_signal;
                        }
                    }
                    break;
                }
            } else {
                nanosleep(&sleep_ts, NULL);
            }
        }
        if (pidfd >= 0) {
            close(pidfd);
        }
        g_child_pid = 0;
    } else {
        struct timespec sleep_ts;
        sleep_ts.tv_sec = interval_ms / 1000;
        sleep_ts.tv_nsec = (long)(interval_ms % 1000) * 1000000L;

        for (;;) {
            poll_process_tree(root_pid, &tracked, &stats);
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

    double observed_own_user_s = 0.0;
    double observed_own_sys_s = 0.0;
    double root_plus_reaped_user_s = 0.0;
    double root_plus_reaped_sys_s = 0.0;
    uint64_t sum_per_pid_vmhwm_bytes = 0;

    for (size_t i = 0; i < tracked.len; i++) {
        TrackedProc *tp = &tracked.items[i];
        observed_own_user_s += (double)tp->last_utime_ticks / clk_tck;
        observed_own_sys_s += (double)tp->last_stime_ticks / clk_tck;
        sum_per_pid_vmhwm_bytes += tp->peak_vmhwm_bytes;
        if (tp->is_root) {
            double cu = tp->last_cutime_ticks > 0 ? (double)tp->last_cutime_ticks : 0.0;
            double cs = tp->last_cstime_ticks > 0 ? (double)tp->last_cstime_ticks : 0.0;
            root_plus_reaped_user_s = ((double)tp->last_utime_ticks + cu) / clk_tck;
            root_plus_reaped_sys_s = ((double)tp->last_stime_ticks + cs) / clk_tck;
        }
    }

    double wait4_user_s = 0.0;
    double wait4_sys_s = 0.0;
    uint64_t ru_maxrss_bytes = 0;
    if (have_wait4) {
        wait4_user_s = (double)wait_ru.ru_utime.tv_sec + (double)wait_ru.ru_utime.tv_usec * 1e-6;
        wait4_sys_s = (double)wait_ru.ru_stime.tv_sec + (double)wait_ru.ru_stime.tv_usec * 1e-6;
        if (wait_ru.ru_maxrss > 0) {
            /* On Linux, struct rusage.ru_maxrss is reported in KiB. */
            ru_maxrss_bytes = (uint64_t)wait_ru.ru_maxrss * 1024ULL;
        }
    }

    double total_user_time_s = dmax(wait4_user_s, dmax(observed_own_user_s, root_plus_reaped_user_s));
    double total_system_time_s = dmax(wait4_sys_s, dmax(observed_own_sys_s, root_plus_reaped_sys_s));

    uint64_t peak_tree_rss_bytes = u64max(stats.peak_tree_rss_bytes, ru_maxrss_bytes);
    uint64_t peak_tree_pss_bytes = stats.peak_tree_pss_bytes;
    bool pss_fallback = false;
    if (stats.samples < 1 || peak_tree_pss_bytes == 0) {
        peak_tree_pss_bytes = ru_maxrss_bytes;
        pss_fallback = true;
    }
    uint32_t peak_live_pids = stats.peak_live_pids;
    if (peak_live_pids == 0 && have_wait4) {
        peak_live_pids = 1;
    }

    CgroupV2Info cg;
    read_cgroup_v2_info(&cg);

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
    fputs("  \"memory_metric_domain\": \"linux_proc_pss_rss\",\n", out);
    fprintf(out, "  \"root_pid\": %d,\n", (int)root_pid);
    fprintf(out, "  \"mode\": \"%s\",\n", spawn_mode ? "spawn" : "attach");
    fprintf(out, "  \"poll_interval_ms\": %d,\n", interval_ms);
    fprintf(out, "  \"exit_code\": %d,\n", exit_code);
    fprintf(out, "  \"term_signal\": %d,\n", term_signal);
    fprintf(out, "  \"wall_time_s\": %.6f,\n", wall_time_s);
    fprintf(out, "  \"total_user_time_s\": %.6f,\n", total_user_time_s);
    fprintf(out, "  \"total_system_time_s\": %.6f,\n", total_system_time_s);
    fprintf(out, "  \"peak_tree_pss_bytes\": %" PRIu64 ",\n", peak_tree_pss_bytes);
    fprintf(out, "  \"peak_tree_pss_anon_bytes\": %" PRIu64 ",\n", stats.peak_tree_pss_anon_bytes);
    fprintf(out, "  \"peak_tree_rss_bytes\": %" PRIu64 ",\n", peak_tree_rss_bytes);
    fprintf(out, "  \"ru_maxrss_bytes\": %" PRIu64 ",\n", ru_maxrss_bytes);
    fprintf(out, "  \"sum_per_pid_vmhwm_bytes\": %" PRIu64 ",\n", sum_per_pid_vmhwm_bytes);
    fprintf(out, "  \"pss_fallback_to_ru_maxrss\": %s,\n", pss_fallback ? "true" : "false");
    fprintf(out, "  \"peak_live_pids\": %u,\n", peak_live_pids);
    fprintf(out, "  \"samples\": %" PRIu64 ",\n", stats.samples);
    fprintf(out, "  \"poll_count\": %" PRIu64 ",\n", stats.poll_count);
    if (cg.has_path) {
        fputs("  \"cgroup_v2_path\": ", out);
        json_write_escaped(out, cg.path);
        fputs(",\n", out);
    } else {
        fputs("  \"cgroup_v2_path\": null,\n", out);
    }
    if (cg.has_memory_peak) {
        fprintf(out, "  \"cgroup_v2_memory_peak_bytes\": %" PRIu64 ",\n", cg.memory_peak_bytes);
    } else {
        fputs("  \"cgroup_v2_memory_peak_bytes\": null,\n", out);
    }
    if (cg.has_memory_max) {
        fputs("  \"cgroup_v2_memory_max\": ", out);
        json_write_escaped(out, cg.memory_max);
        fputs(",\n", out);
    } else {
        fputs("  \"cgroup_v2_memory_max\": null,\n", out);
    }
    if (cg.has_oom_kills) {
        fprintf(out, "  \"cgroup_v2_oom_kills\": %" PRIu64 "\n", cg.oom_kills);
    } else {
        fputs("  \"cgroup_v2_oom_kills\": null\n", out);
    }
    fputs("}\n", out);

    if (output_path != NULL) {
        fclose(out);
    }
    free(tracked.items);
    return exit_code;
}
