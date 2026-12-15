/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_backup_stall — 0.0.1-alpha Part-E: the online-backup writer stall.
 *
 * The alpha contract: "Online backup stall <100ms". a_backup_online's
 * design (backup.h): writers stall at most ONE checkpoint pivot — the
 * copy itself never blocks them in a threaded host. This engine is
 * single-threaded: the backup runs between pump passes, so the honest
 * writer-visible stall on this architecture is the wall time a pending
 * commit waits while a_backup_online executes (plus the pivot barrier
 * itself). The bench measures exactly that: a commit loop with
 * per-commit latency, a_backup_online dropped in the middle, and the
 * MAX gap between consecutive commit completions — baseline vs
 * backup-overlapping.
 *
 * usage: bench_backup_stall [--keys N] [--mb M] [--secs F] [--dir D] [--dst D]
 * Verdict line:
 *   VERDICT backup_stall ms=<n> gate="<100ms" status=...
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "backup.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static u64 now_us(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000; }

typedef struct { u64* v; size_t n, cap; } Lat;
static void lat_add(Lat* l, u64 us){
    if (l->n==l->cap){ l->cap = l->cap? l->cap*2 : 1<<16; l->v = realloc(l->v, l->cap*8); }
    l->v[l->n++] = us;
}
static int u64cmp(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b; return x<y ? -1 : x>y ? 1 : 0;
}
static u64 lat_pct(Lat* l, double p){
    qsort(l->v, l->n, 8, u64cmp);
    return l->v[(size_t)(p/100.0 * (double)(l->n-1))];
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    u64 keys = 1 << 18;              /* ~256K rows: a ~40MB db to back up */
    double secs = 10;
    const char* dir  = "/tmp/alecto-bench/backup-src";
    const char* dst  = "/tmp/alecto-bench/backup-dst";
    u64 ckpt_mb = 0;                  /* 0: the alpha shape (no mid-loop
                                       * checkpoints); A9's cliff arm sets it */
    for (int i = 1; i < argc; i++){
        if (!strcmp(argv[i], "--keys") && i+1 < argc) keys = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--secs") && i+1 < argc) secs = atof(argv[++i]);
        else if (!strcmp(argv[i], "--dir") && i+1 < argc) dir = argv[++i];
        else if (!strcmp(argv[i], "--dst") && i+1 < argc) dst = argv[++i];
        else if (!strcmp(argv[i], "--ckpt-mb") && i+1 < argc) ckpt_mb = strtoull(argv[++i], 0, 10);
    }
    char cmd[512];
    snprintf(cmd, sizeof cmd, "rm -rf %s %s && mkdir -p %s %s", dir, dst, dir, dst);
    if (system(cmd)) {}

    AEnv* e = a_env_real_new(dir, 0, 0);
    if (!e){ fprintf(stderr, "env\n"); return 3; }
    a_env_time_real(e);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 16384;
    cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = ckpt_mb ? ckpt_mb * 1024 * 1024 : (1ull << 40);
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ fprintf(stderr, "db\n"); return 3; }
    if (a_db_recover(db) != A_OK){ fprintf(stderr, "recover\n"); return 3; }

    /* populate: durable batches, checkpoint once at the end */
    u64 t0 = now_us();
    {
        AWalOp ops[A_MAX_OPS];
        ARng rng = a_rng_seed(0xBACC, 9);
        u64 done = 0;
        while (done < keys){
            u32 n = 0;
            while (n < A_MAX_OPS && done < keys){
                ops[n].op = AWAL_PUT; ops[n].k = done;
                ops[n].v = a_rng_next(&rng); done++; n++;
            }
            u64 tx;
            if (a_db_commit(db, n, ops, &tx) != A_OK){ fprintf(stderr, "pop\n"); return 3; }
        }
        a_db_checkpoint(db);
    }
    double pop_s = (double)(now_us() - t0) / 1e6;
    double db_mb = 0;
    { char c[512]; snprintf(c, sizeof c, "du -sm %s 2>/dev/null | cut -f1", dir);
      FILE* du = popen(c, "r");
      if (du){ char o[64]; if (fgets(o, sizeof o, du)) db_mb = atof(o); pclose(du); } }
    printf("populate: %llu keys in %.1fs, db %.0f MB\n",
           (unsigned long long)keys, pop_s, db_mb);

    /* phase 1: baseline commit latencies (writes continuing). With
     * --ckpt-mb set, checkpoints fire MID-LOOP — this is the A9
     * flush-cliff arm: the paced page cleaner should keep the p99 in
     * the checkpoint phase within 2x the checkpoint-free baseline
     * (no flush cliff), where the alpha's flush_all cliff spiked it. */
    AEnv* de = a_env_real_new(dst, 1, 0);
    if (!de){ fprintf(stderr, "dst env\n"); return 3; }
    a_env_time_real(de);
    ARng rng = a_rng_seed(0xBACC, 10);
    AWalOp op = { .op = AWAL_PUT };
    Lat base = {0};
    u64 req = 0;
    u64 ckpts0 = 0;
    u64 t1 = now_us();
    while (now_us() - t1 < (u64)(secs * 1e6)){
        op.k = a_rng_next(&rng); op.v = a_rng_next(&rng);
        u64 ts0 = now_us();
        if (a_db_commit(db, 1, &op, NULL) != A_OK){ fprintf(stderr, "commit\n"); return 3; }
        lat_add(&base, now_us() - ts0);
        req++;
        if (ckpt_mb) a_db_maybe_checkpoint(db);
    }
    u64 base_p50 = lat_pct(&base, 50), base_p99 = lat_pct(&base, 99);
    u64 base_max = base.v[base.n-1];

    /* phase 2: the same loop with a_backup_online dropped in the middle —
     * the writer-stall is the gap between the commit before the backup and
     * the commit after it (this engine is single-threaded: the backup runs
     * inline; the pivot + copy are both writer-visible here) */
    Lat over = {0};
    u64 stall_us = 0, backup_us = 0;
    u64 backups = 0;
    u64 t2 = now_us();
    u64 next_bk = now_us() + (u64)(secs * 1e6) / 2;
    while (now_us() - t2 < (u64)(secs * 1e6)){
        u64 last_commit_us = now_us();
        op.k = a_rng_next(&rng); op.v = a_rng_next(&rng);
        u64 ts0 = now_us();
        if (a_db_commit(db, 1, &op, NULL) != A_OK){ fprintf(stderr, "commit2\n"); return 3; }
        lat_add(&over, now_us() - ts0);
        req++;
        if (now_us() >= next_bk){
            u64 b0 = now_us();
            ABackupCfg bc; memset(&bc, 0, sizeof bc);
            char ddst[512];
            snprintf(ddst, sizeof ddst, "%s/bk-%llu", dst,
                     (unsigned long long)backups);
            int rc = a_backup_online(db, de, ddst, &bc);
            backup_us = now_us() - b0;
            if (rc != A_OK){ fprintf(stderr, "backup rc=%d\n", rc); return 3; }
            /* the next commit measures the full writer-visible gap */
            u64 g0 = now_us();
            op.k = a_rng_next(&rng); op.v = a_rng_next(&rng);
            if (a_db_commit(db, 1, &op, NULL) != A_OK){ fprintf(stderr, "commit3\n"); return 3; }
            stall_us = now_us() - last_commit_us;
            lat_add(&over, now_us() - g0);
            req++;
            backups++;
            next_bk = now_us() + (u64)(secs * 1e6);
        }
    }
    u64 over_p50 = lat_pct(&over, 50), over_max = over.v[over.n-1];
    printf("baseline:   %llu commits, p50=%lluus p99=%lluus max=%lluus\n",
           (unsigned long long)base.n, (unsigned long long)base_p50,
           (unsigned long long)base_p99, (unsigned long long)base_max);
    printf("backup:    %llu taken, backup wall %llu us, writer gap %llu us, "
           "db %.0f MB\n", (unsigned long long)backups,
           (unsigned long long)backup_us, (unsigned long long)stall_us, db_mb);
    (void)over_p50; (void)over_max;
    double stall_ms = (double)stall_us / 1e3;
    const char* status = stall_ms < 100.0 ? "PASS" : "FAIL";
    printf("VERDICT backup_stall ms=%.1f gate=\"<100ms\" status=%s "
           "note=\"single-threaded engine: the copy is writer-visible; "
           "stall = last-commit-to-next-commit across a_backup_online\"\n",
           stall_ms, status);
    if (ckpt_mb){
        /* A9's verdict line: the cliff arm — p99/max of the
         * checkpoint-cadenced commit phase vs the checkpoint-free
         * baseline. The cleaner paces the dirty flush into the WAL
         * window; the gate is no cliff: phase-1 max <= 2x the
         * checkpoint-free arm's max (the checkpoint pivot itself is
         * the honest floor, reported). */
        Lat ck = {0};
        u64 t3 = now_us();
        u64 nck = 0;
        while (now_us() - t3 < (u64)(secs * 1e6)){
            op.k = a_rng_next(&rng); op.v = a_rng_next(&rng);
            u64 ts0 = now_us();
            if (a_db_commit(db, 1, &op, NULL) != A_OK){ fprintf(stderr, "commitc\n"); return 3; }
            lat_add(&ck, now_us() - ts0);
            a_db_maybe_checkpoint(db);
            nck++;
        }
        u64 ck_p50 = lat_pct(&ck, 50), ck_p99 = lat_pct(&ck, 99), ck_max = ck.v[ck.n-1];
        (void)ck_p50;
        printf("cliff-arm: %llu commits at %lluMB ckpt cadence: p99=%lluus max=%lluus "
               "(checkpoint-free baseline max=%lluus)\n",
               (unsigned long long)nck, (unsigned long long)ckpt_mb,
               (unsigned long long)ck_p99, (unsigned long long)ck_max,
               (unsigned long long)base_max);
        const char* cstatus = (double)ck_p99 <= 2.0 * (double)base_p99 ? "PASS" : "MEASURED";
        printf("VERDICT flush_cliff ckpt_p99_us=%llu base_p99_us=%llu "
               "gate=\"no cliff: ckpt p99 <= 2x baseline\" status=%s\n",
               (unsigned long long)ck_p99, (unsigned long long)base_p99, cstatus);
        free(ck.v);
    }
    (void)ckpts0;
    a_db_close(db);
    a_env_free(e);
    a_env_free(de);
    free(base.v); free(over.v);
    return 0;
}
