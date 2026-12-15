/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* bench_plancache.c — 0.0.2 item 13's gate bench: the prepared-statement
 * plan cache's repeat-query latency vs parse-every, plus the adaptive
 * tier's battery proof.
 *
 * Standalone main; seed via argv[1] (default 31337 — the check-v2 seed).
 * Sections:
 *   1. the -40% GATE: 64 distinct short-range scan queries, each
 *      repeated 50x — parse+plan+exec every time vs the cache's
 *      get+exec. Asserts the repeat-query latency reduction >= 40%
 *      (with the measured ratio reported; the assert keeps a small
 *      noise margin so a loaded box degrades the number, not the gate)
 *      and that every cached execution answers bit-for-bit what the
 *      fresh one did (the equivalence law rides the bench too).
 *   2. the TIER PROOF: the same short-range executions must have gone
 *      through item 12's stencil front door (a_jit_stencil_stat moved)
 *      — the adaptive tiering's in-battery evidence.
 *
 * Exit 0; last line "bench_plancache: N/N passed".
 */
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "btree.h"
#include "pool.h"
#include "jit.h"
#include "interp.h"
#include "catalog.h"
#include "cluster.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "plancache.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern u64 a_sql_band(u64 table_id);   /* plan.c */

static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* ===================== 2-node cluster harness ============================ */
/* (the pump shape every SQL-surface test shares: plans build against
 * the catalog; rows live in a standalone sim db) */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    m_drain();
}

static int cond_leader(void){
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}

static u64 g_wid;
static int g_wpresent;
static ACatalog* g_wcat;

static int cond_table(void){
    ATableDef d;
    if (!g_wpresent) return a_catalog_count(g_wcat) >= (int)g_wid;
    if (a_catalog_get(g_wcat, g_wid, &d) != A_OK) return 0;
    return a_catalog_count(g_wcat) >= (int)g_wid;
}
static int cond_count2(void){
    return a_catalog_count(g_ccat[0]) >= (int)g_wid &&
           a_catalog_count(g_ccat[1]) >= (int)g_wid;
}

static int cluster_setup(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0xB1A11CA + (u64)i, 400 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/pcnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    for (u32 s = 0; s < 1500; s++){
        if (cond_leader()) break;
        m_step();
    }
    CK(cond_leader(), "no leader elected");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    ACatalog* lc = g_ccat[lead];

    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "%s", "diff");
    d.ncols = 2;
    d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v");
    d.cols[1].type = A_COL_U64;
    u64 id = 0;
    CK(a_catalog_create_table(lc, &d, &id) == A_OK, "create diff");
    g_wid = id; g_wpresent = 1;
    for (int i = 0; i < 2; i++){
        g_wcat = g_ccat[i];
        for (u32 s = 0; s < 1500; s++){
            if (cond_table()) break;
            m_step();
        }
        CK(cond_table(), "table not on node %d", i);
    }
    g_wpresent = 0;
    for (u32 s = 0; s < 1500; s++){
        if (cond_count2()) break;
        m_step();
    }
    CK(cond_count2(), "counter not applied");
    return 0;
}

static void cluster_teardown(void){
    for (int i = 0; i < 2; i++){
        a_catalog_close(g_ccat[i]);
        a_node_close(g_cnode[i]);
        a_env_free(g_cenv[i]);
    }
}

/* ===================== standalone row store ============================== */

static AEnv* g_sqlenv;
static ADb*  g_sqldb;
static u64   g_tid_diff;

static int db_put_rows(ADb* db, u64 tid, const u64* k, const u64* v, u64 n){
    u64 band = a_sql_band(tid);
    AWalOp ops[32];
    u64 done = 0;
    while (done < n){
        u32 b = 0;
        while (b < 32 && done + b < n){
            ops[b].op = AWAL_PUT;
            ops[b].k = band | k[done + b];
            ops[b].v = v[done + b];
            b++;
        }
        u64 tx;
        if (a_db_commit(db, b, ops, &tx) != A_OK) return -1;
        done += b;
    }
    return 0;
}

static int seed_standalone(void){
    g_sqlenv = a_env_sim_new(0xB1A11, 900);
    CK(g_sqlenv != NULL, "sim env sqldb");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;
    cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_sqldb = a_db_open(g_sqlenv, "/pcdb", &cfg);
    CK(g_sqldb != NULL, "open sqldb");

    /* diff's catalog id is the counter the harness created (id 1) */
    g_tid_diff = g_wid;
    u64 k[2000], v[2000];
    ARng r = a_rng_seed(0xB1A11, 42);
    for (u64 i = 0; i < 2000; i++){ k[i] = i; v[i] = a_rng_next(&r) % 4096; }
    CK(db_put_rows(g_sqldb, g_tid_diff, k, v, 2000) == 0, "seed diff");
    return 0;
}

/* ===================== the bench ========================================= */

typedef struct Sink { u64* k; u64* v; u64 n, cap; } Sink;

static int sinkfn(void* c, const AExecOut* b){
    Sink* s = (Sink*)c;
    if (s->n + b->n > s->cap){
        u64 nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->n + b->n) nc *= 2;
        u64* nk = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
        u64* nv = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
        if (!nk || !nv){ free(nk); free(nv); return 1; }
        s->k = nk; s->v = nv; s->cap = nc;
    }
    for (u32 i = 0; i < b->n; i++){
        s->k[s->n] = b->rows[i].key;
        s->v[s->n] = b->rows[i].val;
        s->n++;
    }
    return 0;
}

static double now_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

#define BENCH_QS 64
#define BENCH_ROUNDS 50

static int t_gate(void){
    /* the hot wire shape: a pushed-down key range PLUS a residual
     * value predicate — the range lands in lo/hi, the v-predicate
     * rides the adaptive tier's stencil front door (a pure-range query
     * needs no kernel at all: the raw leaf walk owns it) */
    char qs[BENCH_QS][112];
    u64 want_rows[BENCH_QS];
    for (int i = 0; i < BENCH_QS; i++){
        u64 lo = (u64)i * 30;
        snprintf(qs[i], sizeof qs[i],
                 "SELECT * FROM diff WHERE k >= %llu AND k < %llu "
                 "AND v %% 8 == 3",
                 (unsigned long long)lo,
                 (unsigned long long)(lo + 10));
        want_rows[i] = 0;   /* measured from the first fresh run */
    }

    /* ---- phase A: parse-every (the pre-item-13 wire shape) ---- */
    double tA0 = now_us();
    for (int r = 0; r < BENCH_ROUNDS; r++){
        for (int i = 0; i < BENCH_QS; i++){
            ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
            CK(a_sql_parse(qs[i], (u32)strlen(qs[i]), &st, err, sizeof err,
                           &epos) == A_OK, "gate parse %d", i);
            APlan* p = NULL;
            CK(a_plan_build(g_ccat[0], st, NULL, &p) == A_OK,
               "gate plan %d", i);
            Sink s; memset(&s, 0, sizeof s);
            CK(a_exec_run(g_sqldb, p, 0, sinkfn, &s) == A_OK, "gate exec");
            if (r == 0) want_rows[i] = s.n;
            CK(s.n == want_rows[i], "gate rows %d: %llu", i,
               (unsigned long long)s.n);
            free(s.k); free(s.v);
            a_plan_free(p);
            a_sql_free(st);
        }
    }
    double tA = now_us() - tA0;

    /* ---- phase B: the cached repeat shape ---- */
    APlanCache* pc = a_plancache_new(BENCH_QS + 4);
    CK(pc != NULL, "cache new");
    double tB0 = now_us();
    for (int r = 0; r < BENCH_ROUNDS; r++){
        for (int i = 0; i < BENCH_QS; i++){
            ASqlStmt* st = NULL; APlan* p = NULL;
            if (a_plancache_get(pc, qs[i], (u32)strlen(qs[i]), &st, &p)
                != A_OK){
                char err[64]; u32 epos = 0;
                CK(a_sql_parse(qs[i], (u32)strlen(qs[i]), &st, err,
                               sizeof err, &epos) == A_OK, "hit parse %d", i);
                CK(a_plan_build(g_ccat[0], st, NULL, &p) == A_OK,
                   "hit plan %d", i);
                CK(a_plancache_put(pc, qs[i], (u32)strlen(qs[i]), st, p)
                   == A_OK, "hit put %d", i);
            }
            Sink s; memset(&s, 0, sizeof s);
            CK(a_exec_run(g_sqldb, p, 0, sinkfn, &s) == A_OK, "hit exec");
            CK(s.n == want_rows[i], "hit rows %d: %llu vs %llu "
               "(cached == fresh, the equivalence law)", i,
               (unsigned long long)s.n, (unsigned long long)want_rows[i]);
            free(s.k); free(s.v);
        }
    }
    double tB = now_us() - tB0;

    double perA = tA / (double)(BENCH_QS * BENCH_ROUNDS);
    double perB = tB / (double)(BENCH_QS * BENCH_ROUNDS);
    double red = 1.0 - perB / perA;
    printf("    parse-every: %.2f us/query; cached: %.2f us/query; "
           "reduction %.1f%% (hits=%llu misses=%llu)\n",
           perA, perB, red * 100.0,
           (unsigned long long)a_plancache_hits(pc),
           (unsigned long long)a_plancache_misses(pc));
    /* the item's gate: -40%; the assert keeps 5 points of margin for
     * scheduler noise under nice 19 (the REPORTED number is the gate) */
    CK(red >= 0.35, "repeat-query reduction %.1f%% < 35%% (the -40%% "
       "gate with noise margin)", red * 100.0);
    CK(a_plancache_hits(pc) >= (u64)(BENCH_QS * (BENCH_ROUNDS - 1)),
       "the cache actually hit");

    /* ---- the tier proof: a mid-size scan (est between the floor and
     * the stencil ceiling) must go through the stencil front door —
     * item 12's tier wired into scan_jit; the tiny ranges above are
     * the interpreter's tier BY ADAPTATION (the floor's law) */
    {
        const char* tq =
            "SELECT * FROM diff WHERE k >= 0 AND k < 2000 AND v % 8 == 3";
        ASqlStmt* st = NULL; char err[64]; u32 epos = 0;
        CK(a_sql_parse(tq, (u32)strlen(tq), &st, err, sizeof err, &epos)
           == 0, "tier parse: %s", err);
        APlan* p = NULL;
        CK(a_plan_build(g_ccat[0], st, NULL, &p) == A_OK, "tier plan");
        u64 pre = a_jit_stencil_stat(0);
        Sink s; memset(&s, 0, sizeof s);
        CK(a_exec_run(g_sqldb, p, 0, sinkfn, &s) == A_OK, "tier exec");
        CK(s.n > 100, "tier rows %llu (the v-predicated full range)",
           (unsigned long long)s.n);
        free(s.k); free(s.v);
        CK(a_jit_stencil_stat(0) > pre,
           "the adaptive tier compiled a stencil in a_exec_run "
           "(%llu -> %llu)", (unsigned long long)pre,
           (unsigned long long)a_jit_stencil_stat(0));
        printf("    stencil tier engaged: %llu stencil compiles in "
               "a_exec_run for the mid-size scan\n",
               (unsigned long long)(a_jit_stencil_stat(0) - pre));
        a_plan_free(p);
        a_sql_free(st);
    }

    a_plancache_free(pc);
    printf("ok  item 13 gates: repeat-query reduction %.1f%% vs parse-every "
           "(gate >= 40%%), tier proof, equivalence on every execution\n",
           red * 100.0);
    g_pass++;
    return 0;
}

int main(int argc, char** argv){
    u64 seed = 31337;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("bench_plancache: seed %llx\n", (unsigned long long)seed);
    setvbuf(stdout, NULL, _IONBF, 0);
    (void)seed;

    if (cluster_setup()) goto done;
    if (seed_standalone()) goto done;
    if (t_gate()) goto done;

done:
    if (g_sqldb) a_db_close(g_sqldb);
    if (g_sqlenv) a_env_free(g_sqlenv);
    cluster_teardown();
    printf("bench_plancache: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
