/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_alpha_read — 0.0.1-alpha Part-E: point-read QPS/latency baseline.
 *
 * Drives reads through the CLIENT surface (a_db_get — the same API the
 * sim/bench/pgwire stack serves), so it measures whatever read path is
 * wired at HEAD. The alpha gate (>=100K QPS, p50<10us, p99<50us hot;
 * >=10K QPS cold on NVMe) names the A1 LEASE path as the serving
 * mechanism — this bench records the PRE-LEASE baseline and the
 * re-measure happens when Agent L's lease reads land at the merge.
 *
 * Modes:
 *   hot  --keys 65536 --secs 10 --dir D   keyspace fully pool-resident:
 *         the snapshot-walk read path at memory speed. D on tmpfs keeps
 *         checkpoint noise out (label the dir you ran).
 *   cold --keys 2000000 --secs 10 --dir D --pool-mb 8
 *         keyspace ~two orders above the pool: every leaf walk misses.
 *         THE SMR LAW (measured): populating by COW apply pays ~4 dirty
 *         4KB pages per op in RANDOM writes — the SMR worst case
 *         (~1.3 MB/s measured live). So the tree is BUILT on a tmpfs
 *         populate dir (fast COW), checkpointed, and shipped to the
 *         real dir as ONE SEQUENTIAL copy (the SMR happy path); the
 *         read loop then runs against the real drive. The shipped
 *         checkpoint is reused across runs (the populate is one-time).
 *
 * Verdict line (one line, machine-readable):
 *   VERDICT read_hot qps=<n> p50_us=<n> p99_us=<n> gate="..." status=... note=...
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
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
    if (l->n==l->cap){ l->cap = l->cap? l->cap*2 : 1<<20; l->v = realloc(l->v, l->cap*8); }
    l->v[l->n++] = us;
}
static int u64cmp(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b; return x<y ? -1 : x>y ? 1 : 0;
}
static u64 lat_pct(Lat* l, double p){
    qsort(l->v, l->n, 8, u64cmp);
    size_t i = (size_t)(p/100.0 * (double)l->n);
    if (i >= l->n) i = l->n-1;
    return l->v[i];
}

/* closed-loop read phase: random keys, per-op latency, duration-bound */
static void read_loop(ADb* db, u64 keys, double secs, const char* label,
                      const char* gate, const char* note){
    Lat l = {0};
    ARng rng = a_rng_seed(0xA1FA, 2);
    u64 ops = 0, miss = 0;
    u64 t0 = now_us();
    u64 deadline = t0 + (u64)(secs * 1e6);
    while (now_us() < deadline){
        for (u32 i = 0; i < 256; i++){
            u64 k = a_rng_next(&rng) % keys;
            u64 t1 = now_us();
            u64 v = 0;
            int rc = a_db_get(db, k, &v, 0);
            u64 t2 = now_us();
            if (rc != A_OK) miss++;
            lat_add(&l, t2 - t1);
            ops++;
        }
    }
    double dt = (double)(now_us() - t0) / 1e6;
    double qps = (double)ops / dt;
    u64 p50 = lat_pct(&l, 50), p99 = lat_pct(&l, 99);
    printf("%s: %llu reads in %.2fs (%.0f QPS), miss=%llu\n",
           label, (unsigned long long)ops, dt, qps, (unsigned long long)miss);
    printf("VERDICT read_%s qps=%.0f p50_us=%llu p99_us=%llu gate=\"%s\" "
           "status=MEASURED note=\"%s\"\n",
           label, qps, (unsigned long long)p50, (unsigned long long)p99,
           gate, note);
    free(l.v);
}

/* build the cold tree on tmpfs and ship it to `dir` as one copy */
static int cold_ship(const char* dir, u64 keys){
    char ppath[512];
    snprintf(ppath, sizeof ppath, "%s/db.alog", dir);
    if (access(ppath, F_OK) == 0) return 0;      /* already shipped */
    const char* pdir = getenv("ALECTO_ALPHA_COLD_POPULATE_DIR");
    if (!pdir || !pdir[0]) pdir = "/tmp/alecto-bench/read-cold-populate";
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "rm -rf %s && mkdir -p %s", pdir, pdir);
    if (system(cmd)) return 1;
    AEnv* pe = a_env_real_new(pdir, 0, 0);
    if (!pe){ fprintf(stderr, "populate env\n"); return 1; }
    a_env_time_real(pe);
    ADbCfg pcfg;
    memset(&pcfg, 0, sizeof pcfg);
    pcfg.pool_pages = 32768;
    pcfg.retain_versions = 8;
    pcfg.ckpt_wal_bytes = 1ull << 40;
    pcfg.raft_mode = 1;         /* apply: no per-commit fsync (scaffolding) */
    pcfg.gc_manual = 1;
    ADb* pdb = a_db_open(pe, pdir, &pcfg);
    if (!pdb){ fprintf(stderr, "populate db\n"); return 1; }
    AWalOp ops[A_MAX_OPS];
    ARng rng = a_rng_seed(0x5EED, 3);
    u64 done = 0;
    u64 t0 = now_us();
    while (done < keys){
        u32 n = 0;
        while (n < A_MAX_OPS && done < keys){
            ops[n].op = AWAL_PUT; ops[n].k = done;
            ops[n].v = a_rng_next(&rng); done++; n++;
        }
        int arc = a_db_apply(pdb, done, n, ops);
        if (arc != A_OK){ fprintf(stderr, "populate apply rc=%d at done=%llu\n", arc, (unsigned long long)done); return 1; }
        /* THE RECLAIM CADENCE (measured law): mid-run a_db_gc alone
         * reclaims NOTHING below ckpt_top (the freeze discipline) —
         * without checkpoints the COW file grows ~16KB/op without bound
         * (3.6GB and BUSY at 234K ops, the measured failure). Pair the
         * checkpoint (advances ckpt_top) with the full sweep, the same
         * forced-GC + checkpoint churn the sim harnesses drive: the
         * 32K window holds ~512MB high-water on the tmpfs budget. */
        /* (done is a multiple of 32: the ==0x7FFF form NEVER fires —
         * the off-by-alignment bug that made every cadence before it a
         * no-op; the measured wedge followed) */
        if (done && (done & 0x7FFFu) == 0u){
            a_db_checkpoint(pdb);
            a_db_gc(pdb);
        }
    }
    a_db_gc(pdb);
    a_db_checkpoint(pdb);
    a_db_close(pdb);
    a_env_free(pe);
    snprintf(cmd, sizeof cmd, "mkdir -p %s && cp %s/db.alog %s/db.alog && rm -rf %s",
             dir, pdir, dir, pdir);
    if (system(cmd)){ fprintf(stderr, "ship copy\n"); return 1; }
    printf("cold tree: built on tmpfs in %.1fs, shipped to %s (%llu keys)\n",
           (double)(now_us() - t0) / 1e6, dir, (unsigned long long)keys);
    return 0;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2 || (strcmp(argv[1], "hot") && strcmp(argv[1], "cold"))){
        fprintf(stderr,
            "usage: bench_alpha_read hot|cold [--keys N] [--secs F] "
            "[--dir D] [--pool-mb M]\n");
        return 2;
    }
    int hot = !strcmp(argv[1], "hot");
    u64 keys = hot ? 65536 : 2000000;
    double secs = 10;
    u32 pool_mb = hot ? 64 : 8;
    const char* dir = hot ? "/tmp/alecto-bench/read-hot"
                          : ".bench-data/read-cold";
    for (int i = 2; i < argc; i++){
        if (!strcmp(argv[i], "--keys") && i+1 < argc) keys = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--secs") && i+1 < argc) secs = atof(argv[++i]);
        else if (!strcmp(argv[i], "--dir") && i+1 < argc) dir = argv[++i];
        else if (!strcmp(argv[i], "--pool-mb") && i+1 < argc) pool_mb = (u32)strtoul(argv[++i], 0, 10);
    }
    char cmd[512];
    if (hot){
        snprintf(cmd, sizeof cmd, "rm -rf %s && mkdir -p %s", dir, dir);
        if (system(cmd)) {}
    } else {
        /* cold: keep the dir — the shipped checkpoint is reused */
        snprintf(cmd, sizeof cmd, "mkdir -p %s", dir);
        if (system(cmd)) {}
        if (cold_ship(dir, keys)) return 3;
    }

    AEnv* e = a_env_real_new(dir, 0, 0);
    if (!e){ fprintf(stderr, "env\n"); return 3; }
    a_env_time_real(e);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = pool_mb * 256;
    cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = 1ull << 40;
    cfg.raft_mode = !hot;
    cfg.gc_manual = !hot;
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ fprintf(stderr, "db open\n"); return 3; }

    u64 t0 = now_us();
    if (hot){
        if (a_db_recover(db) != A_OK){ fprintf(stderr, "recover\n"); return 3; }
        AWalOp ops[A_MAX_OPS];
        ARng rng = a_rng_seed(0x5EED, 3);
        u64 done = 0;
        while (done < keys){
            u32 n = 0;
            while (n < A_MAX_OPS && done < keys){
                ops[n].op = AWAL_PUT; ops[n].k = done;
                ops[n].v = a_rng_next(&rng); done++; n++;
            }
            u64 tx;
            if (a_db_commit(db, n, ops, &tx) != A_OK){ fprintf(stderr, "populate commit\n"); return 3; }
        }
        a_db_checkpoint(db);
    } else {
        u64 ck = 0;
        if (a_db_load_checkpoint(db, &ck) != A_OK || ck != keys){
            fprintf(stderr, "shipped checkpoint not loadable (ck=%llu want %llu)\n",
                    (unsigned long long)ck, (unsigned long long)keys);
            return 3;
        }
    }
    printf("populate: %llu keys in %.1fs (dir %s, pool %u MB)\n",
           (unsigned long long)keys, (double)(now_us() - t0) / 1e6, dir, pool_mb);

    if (hot)
        read_loop(db, keys, secs, "hot",
                  ">=100K QPS p50<10us p99<50us (LEASE-READ GATE)",
                  "pre-A1 snapshot-path baseline; re-measure at the lease merge");
    else
        read_loop(db, keys, secs, "cold",
                  ">=10K QPS (NVMe)",
                  "SMR-backed cold reads: the NVMe gate cannot be met on this drive; the number is the drive's");

    a_db_close(db);
    a_env_free(e);
    return 0;
}
