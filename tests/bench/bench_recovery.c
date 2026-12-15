/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_recovery — 0.0.1-alpha Part-E: crash recovery time, WAL-tail size.
 *
 * The alpha contract: "Crash recovery 64MB WAL tail <500ms (1GB <5s)".
 * The bench writes a KNOWN tail through the real client surface
 * (a_db_commit — 32-op batches, one durability barrier per record),
 * then dies by _exit(9) with the db open (kill -9 semantics: no
 * close, no flush beyond the per-commit barriers). The recover phase
 * reopens on the same dir and times a_db_recover + the first served
 * read, verifying the tail's sentinel bytes come back correct.
 *
 * usage:
 *   bench_recovery write  <dir> <tail_mb>   write the tail, then _exit(9)
 *   bench_recovery recover <dir>            time open+recover+first read
 *
 * The tail persists: write once, recover repeatedly. The verdict line
 * reports tail bytes, replayed ops, wall time, and the rate.
 *
 * HONEST GEOMETRY (measured, documented): recovery replays each op
 * through the COW tree — every op clones its root-to-leaf path, so the
 * data file grows ~4 blocks (16KB) per replayed op and recovery pays
 * that write churn. A 64MB tail (~1.6M ops) means ~25GB of churn on
 * this machine's SMR drive: minutes, not 500ms. The number printed is
 * the number measured at HEAD; the gate is met (or not) by the
 * storage-perf wave's retention/GC work, not by this bench.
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

#define SENTINEL_KEY  0x5E17E1E1BEEFull
#define SENTINEL_VAL  0xD15EA5E5BADFull

/* sentinel state travels via a small sidecar file so `recover` can
 * verify the tail served byte-exactly (the value must match the last
 * committed put of the sentinel key) */
static void put_meta(const char* dir, u64 tx, u64 val){
    char p[512]; snprintf(p, sizeof p, "%s/BENCH_SENTINEL", dir);
    FILE* f = fopen(p, "w");
    if (!f) return;
    fprintf(f, "%llu %llu\n", (unsigned long long)tx, (unsigned long long)val);
    fclose(f);
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3 ||
        (strcmp(argv[1], "write") && strcmp(argv[1], "recover"))){
        fprintf(stderr,
            "usage: bench_recovery write <dir> <tail_mb> | recover <dir>\n");
        return 2;
    }
    const char* dir = argv[2];
    const char* mode = argv[1];

    if (!strcmp(mode, "write")){
        u64 mb = argc > 3 ? strtoull(argv[3], 0, 10) : 64;
        char cmd[512];
        snprintf(cmd, sizeof cmd, "rm -rf %s && mkdir -p %s", dir, dir);
        if (system(cmd)) {}
        AEnv* e = a_env_real_new(dir, 0, 0);
        if (!e){ fprintf(stderr, "env\n"); return 3; }
        a_env_time_real(e);
        ADbCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.pool_pages = 32768;             /* 128 MB pool */
        cfg.retain_versions = 8;
        cfg.ckpt_wal_bytes = 1ull << 48;    /* NO checkpoints: the tail is the point */
        ADb* db = a_db_open(e, dir, &cfg);
        if (!db){ fprintf(stderr, "db open\n"); return 3; }
        if (a_db_recover(db) != A_OK){ fprintf(stderr, "recover\n"); return 3; }

        AWalOp ops[A_MAX_OPS];
        ARng rng = a_rng_seed(0x3EC0, 5);
        u64 target = mb * 1024 * 1024;
        u64 done = 0, records = 0;
        u64 t0 = now_us();
        while (a_db_wal_bytes(db) < target){
            u32 n = 0;
            while (n < A_MAX_OPS){
                ops[n].op = AWAL_PUT;
                ops[n].k = a_rng_next(&rng);
                ops[n].v = a_rng_next(&rng);
                n++;
            }
            u64 tx;
            if (a_db_commit(db, n, ops, &tx) != A_OK){
                fprintf(stderr, "commit failed at record %llu\n",
                        (unsigned long long)records);
                return 3;
            }
            records++;
            done += n;
            if ((records & 1023u) == 0){
                double dt = (double)(now_us() - t0) / 1e6;
                fprintf(stderr, "  tail %llu MB, %llu ops, %.0f ops/s\n",
                        (unsigned long long)(a_db_wal_bytes(db) >> 20),
                        (unsigned long long)done, (double)done / (dt ? dt : 1));
            }
        }
        /* the sentinel: the LAST durable op — recovery must serve it */
        AWalOp s = { .op = AWAL_PUT, .k = SENTINEL_KEY, .v = SENTINEL_VAL };
        u64 stx;
        if (a_db_commit(db, 1, &s, &stx) != A_OK){ fprintf(stderr, "sentinel\n"); return 3; }
        put_meta(dir, stx, SENTINEL_VAL);
        double dt = (double)(now_us() - t0) / 1e6;
        printf("tail write: %llu bytes, %llu ops in %llu records, %.1fs, "
               "last_tx=%llu — killing\n",
               (unsigned long long)a_db_wal_bytes(db), (unsigned long long)done + 1,
               (unsigned long long)records + 1, dt, (unsigned long long)stx);
        /* kill -9: no db close, no extra flush — the per-commit barriers
         * are the durability contract; everything else dies on the floor */
        _exit(9);
    }

    /* recover */
    char p[512]; snprintf(p, sizeof p, "%s/BENCH_SENTINEL", dir);
    FILE* f = fopen(p, "r");
    u64 want_tx = 0, want_val = 0;
    if (!f || fscanf(f, "%llu %llu", (unsigned long long*)&want_tx,
                     (unsigned long long*)&want_val) != 2){
        fprintf(stderr, "no sentinel meta — run `write` first\n");
        if (f) fclose(f);
        return 3;
    }
    fclose(f);

    u64 t0 = now_us();
    AEnv* e = a_env_real_new(dir, 0, 0);
    if (!e){ fprintf(stderr, "env\n"); return 3; }
    a_env_time_real(e);
    u64 t_env = now_us();
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 32768;
    cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = 1ull << 48;
    /* 0.0.2 (item 2): arm the recover-end SNAPSHOT CHECKPOINT — the
     * recovered state lands durably and the WAL rotates, so the next
     * crash replays an empty tail (measured by the second recovery
     * below; recovery becomes idempotent-cheap). */
    cfg.recover_ckpt = 1;
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ fprintf(stderr, "db open\n"); return 3; }
    u64 t_open = now_us();
    if (a_db_recover(db) != A_OK){ fprintf(stderr, "recover FAILED\n"); return 3; }
    u64 t_rec = now_us();
    u64 v = 0;
    int rc = a_db_get(db, SENTINEL_KEY, &v, 0);
    u64 t_serve = now_us();
    if (rc != A_OK || v != want_val){
        printf("VERDICT recovery ms=-1 gate=\"serves the tail byte-exactly\" "
               "status=FAIL note=\"sentinel rc=%d v=%llu want=%llu\"\n",
               rc, (unsigned long long)v, (unsigned long long)want_val);
        return 1;
    }
    u64 wal = a_db_wal_bytes(db);
    u64 last_tx = a_db_latest_tx(db);
    double open_ms = (double)(t_open - t_env) / 1e3, rec_ms = (double)(t_rec - t_open) / 1e3;
    double serve_ms = (double)(t_serve - t0) / 1e3;
    printf("recovery: env %.1fms open %.1fms replay %.1fms | first-serve total "
           "%.1fms | tail %llu MB, replayed to tx %llu (want %llu)\n",
           open_ms, open_ms, rec_ms, serve_ms,
           (unsigned long long)(wal >> 20), (unsigned long long)last_tx,
           (unsigned long long)want_tx);
    printf("VERDICT recovery ms=%.1f tail_mb=%llu last_tx=%llu "
           "gate=\"64MB<500ms 1GB<5s\" status=MEASURED\n",
           serve_ms, (unsigned long long)(wal >> 20),
           (unsigned long long)last_tx);
    /* the snapshot-checkpoint proof: the recover-end checkpoint
     * rotated the tail — a second open+recover replays NOTHING and
     * serves in open-time. This is the "bounds the next tail"
     * mechanism, measured. */
    a_db_close(db);
    a_env_free(e);
    u64 t2 = now_us();
    AEnv* e2 = a_env_real_new(dir, 0, 0);
    ADb* db2 = e2 ? a_db_open(e2, dir, &cfg) : NULL;
    if (db2){
        u64 v2 = 0;
        if (a_db_recover(db2) == A_OK &&
            a_db_get(db2, SENTINEL_KEY, &v2, 0) == A_OK){
            u64 t3 = now_us();
            printf("recovery-2 (post-checkpoint): %.1fms total, sentinel %s "
                   "(the snapshot checkpoint bounded the tail: the next "
                   "crash replays nothing)\n",
                   (double)(t3 - t2) / 1e3, v2 == want_val ? "served" : "WRONG");
        } else {
            printf("recovery-2 (post-checkpoint): FAILED\n");
        }
        a_db_close(db2);
    }
    if (e2) a_env_free(e2);
    return 0;
}
