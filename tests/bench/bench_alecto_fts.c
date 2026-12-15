/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_alecto_fts — Alecto "BMW" full-text index benchmark.
 * usage: bench_alecto_fts <corpusdir> <dbdir> [gcevery]
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "fts.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (double)ts.tv_sec*1e3 + (double)ts.tv_nsec/1e6; }
static u64 now_us(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000; }
typedef struct { u64* v; size_t n, cap; } Lat;
static void lat_add(Lat* l, u64 us){
    if (l->n==l->cap){ l->cap = l->cap? l->cap*2 : 1024; l->v = realloc(l->v, l->cap*8); }
    l->v[l->n++] = us;
}
static int cmp64(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b; return x < y ? -1 : x > y ? 1 : 0;
}
static u64 pct(Lat* l, double p){ if (!l->n) return 0;
    qsort(l->v, l->n, 8, cmp64); return l->v[(size_t)(p*(double)(l->n-1))]; }

#define MAXGT 200000
static u64 gt_ids[MAXGT]; static u32 gt_n;

static int gt_load(const char* gtfile, u32 qid){
    FILE* f = fopen(gtfile, "r");
    if (!f) return -1;
    char line[700000];
    u32 cur;
    gt_n = 0;
    while (fgets(line, sizeof line, f)){
        char* p = line;
        cur = (u32)strtoul(p, &p, 10);
        if (cur != qid) continue;
        while (*p == ' '){
            gt_ids[gt_n++] = strtoull(p+1, &p, 10);
            if (gt_n >= MAXGT) break;
        }
        fclose(f);
        return 0;
    }
    fclose(f);
    return 0;
}
static int gt_has(u64 id){
    u32 lo = 0, hi = gt_n;
    while (lo < hi){ u32 m = (lo+hi)/2; if (gt_ids[m] < id) lo = m+1; else hi = m; }
    return lo < gt_n && gt_ids[lo] == id;
}

int main(int argc, char** argv){
    if (argc < 3){ fprintf(stderr,
        "usage: bench_alecto_fts <corpusdir> <dbdir> [gcevery]\n"); return 1; }
    const char* cd = argv[1], *dbdir = argv[2];
    u32 gcevery = argc > 3 ? (u32)strtoul(argv[3], 0, 10) : 2048;
    /* v2.1.2 B23 repro shape (wave 4B): ALECTO_BENCH_NOCKPT=1 disarms the
     * harness's own per-4096 checkpoint — the operator's no-checkpoint
     * shape that walked into the WAL segment wall. With the B23 law at
     * HEAD the run stays alive via the FORCED checkpoints at the
     * segment watermark (ALECTO_WAL_SEG_MAX, default 2GiB; shrink it for
     * a bounded repro). Default (unset): the historical cadence, byte
     * for byte. */
    int nockpt = getenv("ALECTO_BENCH_NOCKPT") != NULL;
    char p[512];

    /* load docs */
    snprintf(p, sizeof p, "%s/docs.txt", cd);
    FILE* df = fopen(p, "r");
    if (!df){ perror(p); return 2; }
    static char line[700000];
    u64 ndocs = 0;
    double t0 = now_ms();

    AEnv* e = a_env_real_new(dbdir, 0, 0);
    if (!e){ fprintf(stderr, "env\n"); return 2; }
    ADbCfg cfg = { .pool_pages = 32768, .retain_versions = 8, .ckpt_wal_bytes = 64ull<<20 };
    ADb* db = a_db_open(e, dbdir, &cfg);
    if (!db){ fprintf(stderr, "db open\n"); return 2; }
    if (a_db_recover(db) != 0){ fprintf(stderr, "recover\n"); return 2; }
    AFtsIdx* idx = NULL;
    if (a_fts_open(db, NULL, 42, &idx) != 0){ fprintf(stderr, "fts open\n"); return 2; }

    while (fgets(line, sizeof line, df)){
        u32 len = (u32)strlen(line);
        while (len && (line[len-1] == '\n' || line[len-1] == ' ')) len--;
        if (a_fts_put(idx, ndocs, line, len) != 0){
            fprintf(stderr, "put %llu rc=%d\n", (unsigned long long)ndocs,
                    a_fts_put(idx, ndocs, line, len));
            return 2; }
        ndocs++;
        if ((ndocs % 10000) == 0)
            fprintf(stderr, "  ...%llu docs, %.0f docs/s\n",
                    (unsigned long long)ndocs, (double)ndocs/((now_ms()-t0)/1e3));
        if ((ndocs % gcevery) == 0) a_db_gc(db);
        if (!nockpt && (ndocs % 4096) == 0) a_db_checkpoint(db);   /* WAL rotation */
    }
    fclose(df);
    a_db_gc(db);
    double build_ms = now_ms() - t0;
    u64 count = (u64)a_fts_count(idx);
    /* v2.1.2 B22 (wave 4B): the write-amplification instrumentation —
     * cumulative WAL bytes land in the report so the per-doc number is
     * measured, not estimated (the ~70x family: WAL + page churn per
     * doc of text). */
    u64 wal_bytes = a_db_wal_bytes(db);
    /* db size on disk */
    double db_mb = 0;
    { char cmd[512]; snprintf(cmd, sizeof cmd,
        "du -sm %s 2>/dev/null | cut -f1", dbdir);
      FILE* du = popen(cmd, "r");
      if (du){ char out[64]; if (fgets(out, sizeof out, du)) db_mb = atof(out); pclose(du); } }

    /* queries */
    snprintf(p, sizeof p, "%s/queries.txt", cd);
    FILE* qf = fopen(p, "r");
    snprintf(p, sizeof p, "%s/gt.txt", cd);
    Lat l = {0};
    double precision = 0; u64 nq = 0, empty_q = 0, scored = 0;
    char qline[256];
    double ts0 = now_ms();
    u32 qid = 0;
    while (fgets(qline, sizeof qline, qf)){
        char* terms[8]; u32 nt = 0;
        char* save = NULL;
        for (char* t = strtok_r(qline, " \n", &save); t && nt < 8;
             t = strtok_r(NULL, " \n", &save)) terms[nt++] = t;
        if (!nt){ qid++; continue; }
        gt_load(p, qid);
        AFtsHit hits[10];
        u32 n = 0;
        u64 t1 = now_us();
        int rc = a_fts_search(idx, (const char* const*)terms, nt, 10, hits, &n);
        u64 t2 = now_us();
        if (rc != 0){ fprintf(stderr, "search rc=%d\n", rc); return 2; }
        lat_add(&l, t2 - t1);
        if (n == 0) empty_q++;
        u32 good = 0;
        for (u32 i = 0; i < n; i++) if (gt_has(hits[i].doc_id)) good++;
        if (n && gt_n){ precision += (double)good / (double)n; scored++; }
        nq++; qid++;
    }
    double search_ms = now_ms() - ts0;
    u64 p50 = pct(&l, 0.50), p99 = pct(&l, 0.99), mx = l.v[l.n-1];
    printf("alecto-fts dim=synth N=%llu Q=%llu (gc every %u)\n",
           (unsigned long long)ndocs, (unsigned long long)nq, gcevery);
    printf("  indexed docs: %llu (build %.0f ms, %.0f docs/s) | db size: %.0f MB\n",
           (unsigned long long)count, build_ms, (double)ndocs/(build_ms/1e3), db_mb);
    printf("  wal: %llu bytes cumulative, %.0f per doc | segment cap: %s\n",
           (unsigned long long)wal_bytes,
           ndocs ? (double)wal_bytes / (double)ndocs : 0.0,
           getenv("ALECTO_WAL_SEG_MAX")
               ? getenv("ALECTO_WAL_SEG_MAX") : "default 2GiB");
    printf("  search: %.0f QPS, p50=%llu us p99=%llu us max=%llu us\n",
           (double)nq/(search_ms/1e3), (unsigned long long)p50,
           (unsigned long long)p99, (unsigned long long)mx);
    printf("  precision@10: %.4f | empty-result queries: %llu\n",
           precision/(double)(scored ? scored : 1),
           (unsigned long long)empty_q);
    return 0;
}
