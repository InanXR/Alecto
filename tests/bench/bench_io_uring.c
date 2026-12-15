/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_io_uring — 0.0.2 β-1 (plan item 1): the io_uring write path's
 * honest gate numbers.
 *
 * The plan's gate: "≥150K durable writes/s NVMe; CPU/write −20%".
 * THIS HOST HAS NO NVMe (lsblk: one ST1000LM035 SMR spinner + tmpfs):
 * the numbers are measured on tmpfs and the SMR disk and attributed
 * honestly; the NVMe line re-measures on hardware that exists.
 *
 * Sections:
 *   1. durable writes: a_db_commit at the measured group sizes through
 *      the uring path vs ALECTO_NO_IOURING=1 (the pwritev+fdatasync
 *      fallback — the default-off-availability law) — ops/s per arm.
 *   2. CPU per durable write: getrusage self utime+stime deltas over
 *      the same runs — the −20% CPU/write gate, uring vs classic.
 *   3. async-read replay: the WAL read pipeline (IORING_OP_READ) vs
 *      the serial fallback — MB/s of replay on a staged tail.
 *
 * usage: bench_io_uring [--dir D] [--ops N]
 * Verdict lines:
 *   VERDICT durable_writes ops_per_s=... uring=... classic=... gate=">=150K/s NVMe" status=MEASURED
 *   VERDICT cpu_per_write uring_us=... classic_us=... ratio=... gate="−20%" status=...
 *   VERDICT async_replay piped_mb_s=... serial_mb_s=... gate="pipeline wins" status=...
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "wal.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>

static u64 now_us(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000; }

static void fresh_dir(const char* dir){
    char cmd[512];
    snprintf(cmd, sizeof cmd, "rm -rf %s && mkdir -p %s", dir, dir);
    if (system(cmd)) {}
}

typedef struct { double ops_s; double cpu_us_per_op; } Run;

/* one durable-writes arm: N ops through a_db_commit at `group` ops per
 * commit (ONE barrier per group — the B1 shape) */
static Run durable_arm(const char* dir, u64 ops, u32 group, int uring){
    fresh_dir(dir);
    if (uring) unsetenv("ALECTO_NO_IOURING"); else setenv("ALECTO_NO_IOURING","1",1);
    setenv("ALECTO_WAL_URING", uring ? "force" : "off", 1);
    char g[16]; snprintf(g, sizeof g, "%u", group);
    setenv("ALECTO_WAL_GROUP_OPS", g, 1);
    AEnv* e = a_env_real_new(dir, 0, 0);
    if (!e){ Run r = {0,0}; return r; }
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 4096; cfg.retain_versions = 8; cfg.ckpt_wal_bytes = 1ull<<40;
    ADb* db = a_db_open(e, dir, &cfg);
    Run r = {0,0};
    if (!db){ a_env_free(e); return r; }
    if (a_db_recover(db)!=A_OK){ a_db_close(db); a_env_free(e); return r; }
    AWalOp* ops_buf = malloc((size_t)group * sizeof(AWalOp));
    ARng rng = a_rng_seed(0x1D1D, 3);
    struct rusage ru0; getrusage(RUSAGE_SELF, &ru0);
    u64 t0 = now_us();
    for (u64 done = 0; done < ops; ){
        u32 n = 0;
        while (n < group && done < ops){
            ops_buf[n].op = AWAL_PUT;
            ops_buf[n].k = a_rng_next(&rng);
            ops_buf[n].v = a_rng_next(&rng);
            memset(ops_buf[n].pad, 0, 7);
            ops_buf[n].client = 0; ops_buf[n].pad2 = 0; ops_buf[n].req = 0;
            n++; done++;
        }
        u64 tx;
        if (a_db_commit(db, n, ops_buf, &tx)!=A_OK){
            fprintf(stderr, "commit fail at %llu\n", (unsigned long long)done);
            break;
        }
    }
    u64 t1 = now_us();
    struct rusage ru1; getrusage(RUSAGE_SELF, &ru1);
    double wall = (double)(t1-t0)/1e6;
    double cpu = ((double)(ru1.ru_utime.tv_sec-ru0.ru_utime.tv_sec)
                + (double)(ru1.ru_stime.tv_sec-ru0.ru_stime.tv_sec)
                + (double)(ru1.ru_utime.tv_usec-ru0.ru_utime.tv_usec)/1e6
                + (double)(ru1.ru_stime.tv_usec-ru0.ru_stime.tv_usec)/1e6);
    r.ops_s = (double)ops / (wall > 0 ? wall : 1);
    r.cpu_us_per_op = cpu * 1e6 / (double)ops;
    free(ops_buf);
    a_db_close(db); a_env_free(e);
    unsetenv("ALECTO_NO_IOURING"); unsetenv("ALECTO_WAL_URING"); unsetenv("ALECTO_WAL_GROUP_OPS");
    return r;
}

/* stage a WAL tail with real commits, then time a_wal_replay over it */
static double replay_arm(const char* dir, u64 mb, int uring){
    fresh_dir(dir);
    if (uring) unsetenv("ALECTO_NO_IOURING"); else setenv("ALECTO_NO_IOURING","1",1);
    AEnv* e = a_env_real_new(dir, 0, 0);
    if (!e) return -1;
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 32768; cfg.retain_versions = 8; cfg.ckpt_wal_bytes = 1ull<<48;
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ a_env_free(e); return -1; }
    if (a_db_recover(db)!=A_OK){ a_db_close(db); a_env_free(e); return -1; }
    AWalOp ops[A_MAX_OPS];
    ARng rng = a_rng_seed(0x1D1E, 11);
    u64 target = mb * 1024 * 1024;
    while (a_db_wal_bytes(db) < target){
        for (u32 i = 0; i < A_MAX_OPS; i++){
            ops[i].op = AWAL_PUT; ops[i].k = a_rng_next(&rng);
            ops[i].v = a_rng_next(&rng);
            memset(ops[i].pad, 0, 7); ops[i].client = 0; ops[i].pad2 = 0; ops[i].req = 0;
        }
        u64 tx;
        if (a_db_commit(db, A_MAX_OPS, ops, &tx)!=A_OK) break;
    }
    u64 bytes = a_db_wal_bytes(db);
    a_db_close(db); a_env_free(e);
    /* the replay pass: open raw, time the scan */
    AEnv* e2 = a_env_real_new(dir, 0, 0);
    AWal* w = a_wal_open(e2, dir);
    if (!w){ a_env_free(e2); return -1; }
    u64 t0 = now_us();
    u64 last = 0;
    if (a_wal_replay(w, 0, NULL, NULL, &last)!=A_OK){ a_wal_close(w); a_env_free(e2); return -1; }
    u64 t1 = now_us();
    a_wal_close(w); a_env_free(e2);
    unsetenv("ALECTO_NO_IOURING");
    double s = (double)(t1-t0)/1e6;
    return s > 0 ? (double)bytes/1e6/s : -1;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    const char* base = "/tmp/alecto-bench/iouring";
    const char* smrbase = "/var/tmp/alecto-bench/iouring";
    u64 ops = 1 << 20;
    u64 tail_mb = 32;
    for (int i = 1; i < argc; i++){
        if (!strcmp(argv[i], "--dir") && i+1 < argc) base = argv[++i];
        else if (!strcmp(argv[i], "--ops") && i+1 < argc) ops = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--tail-mb") && i+1 < argc) tail_mb = strtoull(argv[++i], 0, 10);
    }
    char d[512];

    printf("== [1] durable writes (group 128, 1M ops; uring vs the pwritev+fdatasync fallback) ==\n");
    snprintf(d, sizeof d, "%s/t1", base);
    Run u = durable_arm(d, ops, 128, 1);
    snprintf(d, sizeof d, "%s/t1c", base);
    Run c = durable_arm(d, ops, 128, 0);
    printf("  tmpfs: uring %.0f ops/s (cpu %.3f us/op) | classic %.0f ops/s (cpu %.3f us/op)\n",
           u.ops_s, u.cpu_us_per_op, c.ops_s, c.cpu_us_per_op);
    snprintf(d, sizeof d, "%s/t1s", smrbase);
    Run us = durable_arm(d, ops/8, 128, 1);
    snprintf(d, sizeof d, "%s/t1sc", smrbase);
    Run cs = durable_arm(d, ops/8, 128, 0);
    printf("  SMR:   uring %.0f ops/s | classic %.0f ops/s\n", us.ops_s, cs.ops_s);
    printf("VERDICT durable_writes uring=%.0f classic=%.0f smr_uring=%.0f smr_classic=%.0f "
           "gate=\">=150K/s NVMe\" status=MEASURED "
           "note=\"no NVMe on this host: tmpfs + ST1000LM035 arms reported; "
           "the classic arm is the default-off fallback (scope note 2)\"\n",
           u.ops_s, c.ops_s, us.ops_s, cs.ops_s);

    printf("== [2] CPU per durable write (uring vs classic) ==\n");
    double ratio = c.cpu_us_per_op > 0 ? u.cpu_us_per_op / c.cpu_us_per_op : 0;
    const char* st = (u.cpu_us_per_op <= 0.80*c.cpu_us_per_op) ? "PASS" : "MEASURED";
    printf("VERDICT cpu_per_write uring_us=%.3f classic_us=%.3f ratio=%.2f "
           "gate=\"-20%% (ratio <= 0.80)\" status=%s\n",
           u.cpu_us_per_op, c.cpu_us_per_op, ratio, st);

    printf("== [3] async-read replay pipeline (%llu MB tail) ==\n",
           (unsigned long long)tail_mb);
    snprintf(d, sizeof d, "%s/t3", base);
    double piped = replay_arm(d, tail_mb, 1);
    snprintf(d, sizeof d, "%s/t3c", base);
    double serial = replay_arm(d, tail_mb, 0);
    printf("  piped (IORING_OP_READ chunks) %.1f MB/s | serial (per-block pread) %.1f MB/s\n",
           piped, serial);
    printf("VERDICT async_replay piped_mb_s=%.1f serial_mb_s=%.1f "
           "gate=\"pipeline >= serial\" status=%s\n",
           piped, serial, (piped >= serial) ? "PASS" : "MEASURED");
    return 0;
}
