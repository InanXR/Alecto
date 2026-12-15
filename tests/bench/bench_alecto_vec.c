/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_alecto_vec — Alecto vector index benchmark (standalone real env).
 * Identical corpora/queries/GT as the other engines: v<Dim>.f32 etc.
 * usage: bench_alecto_vec <datadir> <dbdir> <dim> <N> <Q> [rank_bits] [sim] [diag]
 *
 * v2.1.2 wave 4A (B19): the est/rerank counters print per query — the
 * first instrument for the dim>=512 recall break. `diag` (any 8th arg)
 * additionally reports, for the first 8 queries: the per-query counter
 * deltas and the returned hits' distance error against exact fp32 L2
 * (a rerank that reports honest distances over a full pool cannot
 * return random rows — the two numbers split "broken rerank distances"
 * from "truncated walk" in one run). The default output's original
 * lines are byte-identical to the operator's harness; the counters
 * append after them.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "catalog.h"
#include "cluster.h"
#include "raft.h"
#include "vector.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>

/* vector.c diagnostics (the wave-3 extern pattern; headers frozen) */
extern u64 a_vec_stat_est(AVecIdx*);
extern u64 a_vec_stat_rerank(AVecIdx*);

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
static u64 pct(Lat* l, double p){
    if (!l->n) return 0;
    qsort(l->v, l->n, 8, cmp64);
    return l->v[(size_t)(p*(double)(l->n-1))];
}

static f32* load_f32(const char* path, u64 n, u32 dim){
    FILE* f = fopen(path, "rb");
    if (!f){ perror(path); exit(2); }
    f32* v = malloc((size_t)n * dim * sizeof(f32));
    if (fread(v, sizeof(f32) * dim, n, f) != n){ fprintf(stderr, "short read %s\n", path); exit(2); }
    fclose(f);
    return v;
}

/* ---- single-node stack (the graph needs the catalog; the catalog needs
 * a node) — pump discipline identical to bench_realtime ---- */
static AEnv* g_env;
static ANode* g_node;
static ACatalog* g_cat;
static u64 g_vnow;
static void drain_udp(void){
    u8 buf[65536];
    for (;;){
        struct sockaddr_in6 sa; socklen_t sl = sizeof sa;
        ssize_t n = recvfrom(g_env->udp_fd, buf, sizeof buf, MSG_DONTWAIT,
                             (struct sockaddr*)&sa, &sl);
        if (n <= 0) break;
        AFrame f;
        if (a_frame_decode(buf, (u32)n, &f) == A_OK)
            a_node_input(g_node, f.src, buf, (u32)n);
    }
}
static void pump_pass(void){
    g_vnow += 2000;
    g_env->now_us = g_vnow;
    a_node_tick(g_node);
    drain_udp();
}

int main(int argc, char** argv){
    if (argc < 6){ fprintf(stderr,
        "usage: bench_alecto_vec <datadir> <dbdir> <dim> <N> <Q> [rank_bits]\n");
        return 1; }
    const char* dd = argv[1], *dbdir = argv[2];
    u32 dim = (u32)strtoul(argv[3], 0, 10);
    u64 N = strtoull(argv[4], 0, 10);
    u64 Q = strtoull(argv[5], 0, 10);
    u32 rank = argc > 6 ? (u32)strtoul(argv[6], 0, 10) : 4;

    char p[512];
    snprintf(p, sizeof p, "%s/v%u.f32", dd, dim);   f32* vecs = load_f32(p, N, dim);
    snprintf(p, sizeof p, "%s/q%u.f32", dd, dim);    f32* qs   = load_f32(p, Q, dim);
    snprintf(p, sizeof p, "%s/gt%u.i64", dd, dim);
    u64* gt = malloc((size_t)Q * 10 * sizeof(u64));
    { FILE* f = fopen(p, "rb"); if (!f){ perror(p); return 2; }
      if (fread(gt, 8, Q*10, f) != Q*10){ fprintf(stderr,"gt short\n"); return 2; }
      fclose(f); }

    int use_sim = argc > 7 && !strcmp(argv[7], "sim");
    AEnv* e;
    ADb* db;
    (void)0;
    if (use_sim){
        /* the test_vector_v2 path verbatim: sim env, standalone db, cat=NULL */
        e = a_env_sim_new(0xBEEF, 7105);
        if (!e){ fprintf(stderr, "sim env\n"); return 2; }
        ADbCfg cfg = { .pool_pages = 4096, .retain_versions = 8, .ckpt_wal_bytes = 64ull<<20 };
        db = a_db_open(e, "/vecsim", &cfg);
        if (!db){ fprintf(stderr, "db open\n"); return 2; }
        if (a_db_recover(db) != 0){ fprintf(stderr, "recover\n"); return 2; }
    } else {
    e = a_env_real_new(dbdir, 0, 0);
    if (!e){ fprintf(stderr, "env\n"); return 2; }
    {   /* single-node stack: the vector index's ACORN adjacency lives in
         * catalog band rows, and the catalog needs a node (the B15 fixes
         * make a lone node elect + commit) */
        int sz = 1 << 20;
        setsockopt(e->udp_fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
        AClusterCfg cc; memset(&cc, 0, sizeof cc);
        cc.self_id = 0; cc.n_nodes = 1; cc.n_groups = 1;
        cc.election_us = 150000; cc.heartbeat_us = 40000;
        cc.snap_threshold = 1u << 20;
        cc.db.pool_pages = 32768; cc.db.retain_versions = 8;
        cc.db.ckpt_wal_bytes = 64ull << 20;
        g_node = a_node_open(e, dbdir, &cc);
        if (!g_node){ fprintf(stderr, "node open\n"); return 2; }
        g_env = e;
        g_cat = a_catalog_open(g_node);
        if (!g_cat){ fprintf(stderr, "catalog open\n"); return 2; }
    }
    /* leader + media table (raft-committed via the pump) */
    {
        u64 end = now_us() + 30000000ull;
        while (now_us() < end){
            pump_pass();
            if (a_node_is_leader_of(g_node, 0)) break;
            usleep(200);
        }
        if (!a_node_is_leader_of(g_node, 0)){ fprintf(stderr, "no leader\n"); return 2; }
        ATableDef d; memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "media");
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
        u64 tid = 0;
        (void)a_catalog_create_table(g_cat, &d, &tid);
        end = now_us() + 20000000ull;
        while (now_us() < end){
            pump_pass();
            ATableDef chk;
            if (a_catalog_lookup(g_cat, "media", &chk) == A_OK) break;
            usleep(500);
        }
        ATableDef chk;
        if (a_catalog_lookup(g_cat, "media", &chk) != A_OK){
            fprintf(stderr, "media table not committed\n"); return 2; }
    }
    db = a_node_db(g_node);
    }   /* end real-env setup (else) */

    AVecIdx* x = NULL;
    if (a_vec_open(db, use_sim ? NULL : g_cat, 1, dim, rank, N, 0xBEEF, &x) != 0){
        fprintf(stderr, "vec open\n"); return 2; }

    /* ---- build ---- */
    double t0 = now_ms();
    f32* v = malloc((size_t)dim * sizeof(f32));
    int prc_hint = 0;
    for (u64 i = 0; i < N; i++){
        memcpy(v, vecs + (size_t)i * dim, (size_t)dim * sizeof(f32));
        prc_hint = a_vec_put(x, i, v, 0);
        if (prc_hint != 0){ fprintf(stderr, "put %llu rc=%d\n", (unsigned long long)i, prc_hint); return 2; }
        if ((i & 511u) == 511u) a_db_gc(db);
    }
    a_db_gc(db);
    double build_ms = now_ms() - t0;
    u32 npages = 0; u64 run = a_vec_page_run(x, &npages);
    (void)run;

    /* ---- search ---- */
    Lat l = {0};
    double recall = 0; u64 nq = 0;
    int diag = argc > 8;               /* any 8th arg: the deep instrument */
    u64 est_q_min = A_U64_MAX, est_q_max = 0, est_q_sum = 0;
    u64 rr_q_min = A_U64_MAX, rr_q_max = 0, rr_q_sum = 0;
    double ts0 = now_ms();
    for (u64 qi = 0; qi < Q; qi++){
        AVecHit hits[10];
        u32 n = 0;
        u64 t1 = now_us();
        u64 est0 = a_vec_stat_est(x), rr0 = a_vec_stat_rerank(x);
        int rc = a_vec_search(x, qs + (size_t)qi * dim, 10, NULL, hits, &n);
        u64 t2 = now_us();
        if (rc < 0){ fprintf(stderr, "search rc=%d\n", rc); return 2; }
        u64 est_d = a_vec_stat_est(x) - est0;
        u64 rr_d  = a_vec_stat_rerank(x) - rr0;
        if (est_d < est_q_min) est_q_min = est_d;
        if (est_d > est_q_max) est_q_max = est_d;
        est_q_sum += est_d;
        if (rr_d < rr_q_min) rr_q_min = rr_d;
        if (rr_d > rr_q_max) rr_q_max = rr_d;
        rr_q_sum += rr_d;
        if (diag && qi < 8){
            /* distance truth: the rerank kernel must report the stored
             * FP16 L2^2 of (row, q) — compare against exact fp32 L2^2
             * (fp16 rounding is ~1e-7 on unit vectors at these dims) */
            double max_err = 0; u32 in_gt = 0;
            for (u32 i = 0; i < n; i++){
                const f32* rv = vecs + (size_t)hits[i].row_id * dim;
                f32 acc = 0;
                for (u32 d = 0; d < dim; d++){
                    f32 dv = rv[d] - qs[(size_t)qi*dim + d];
                    acc += dv*dv;
                }
                double err = fabs((double)hits[i].dist - (double)acc);
                if (err > max_err) max_err = err;
                for (int k = 0; k < 10; k++)
                    if (hits[i].row_id == gt[qi*10 + (u64)k]){ in_gt++; break; }
            }
            printf("  q%llu: est=%llu rerank=%llu n=%u max|dist-true|=%.3e "
                   "gt_overlap=%u/10\n",
                   (unsigned long long)qi, (unsigned long long)est_d,
                   (unsigned long long)rr_d, n, max_err, in_gt);
        }
        lat_add(&l, t2 - t1);
        u32 inter = 0;
        for (u32 i = 0; i < n; i++)
            for (int k = 0; k < 10; k++)
                if (hits[i].row_id == gt[qi*10 + (u32)k]){ inter++; break; }
        recall += (f32)inter / 10.0f;
        nq++;
    }
    double search_ms = now_ms() - ts0;
    u64 p50 = pct(&l, 0.50), p99 = pct(&l, 0.99), mx = l.v[l.n-1];

    printf("alecto dim=%u N=%llu Q=%llu rank=%u\n", dim,
           (unsigned long long)N, (unsigned long long)Q, rank);
    printf("  build: %.0f ms (%.0f vecs/s)\n", build_ms, (double)N/(build_ms/1e3));
    printf("  index size: %u pages = %.1f MB\n", npages, npages*4.0/1024.0);
    printf("  search: %.0f QPS, latency p50=%llu us p99=%llu us max=%llu us\n",
           (double)nq/(search_ms/1e3),
           (unsigned long long)p50, (unsigned long long)p99,
           (unsigned long long)mx);
    printf("  recall@10: %.4f\n", recall/(f32)nq);
    printf("  est/query: min=%llu avg=%llu max=%llu (of N=%llu live)\n",
           (unsigned long long)est_q_min,
           (unsigned long long)(est_q_sum/nq),
           (unsigned long long)est_q_max, (unsigned long long)N);
    printf("  rerank/query: min=%llu avg=%llu max=%llu\n",
           (unsigned long long)rr_q_min,
           (unsigned long long)(rr_q_sum/nq),
           (unsigned long long)rr_q_max);
    a_vec_close(x);
    return 0;
}
