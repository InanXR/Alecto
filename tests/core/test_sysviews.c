/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2.1.1 wave 4B battery: system views (sys.stats / sys.txns /
 * sys.gc) over the catalog.
 *
 * Standalone main. Deterministic: the sim env + the seed drive every
 * schedule; timing-derived counters (parallel shard us) are compared
 * view-vs-accessor at the same instant and never printed. Exit 0 iff
 * zero failures; last line "test_sysviews: N/N passed".
 *
 * GATES (the 4B brief):
 *   1. every rendered number == the direct accessor call it summarizes:
 *      the harness reads every accessor before and after the statement
 *      and diffs both against the row. A pure-read statement faults no
 *      node-db pages after its warm pass, so pre == row == post exactly.
 *   2. RLS on a system view behaves like RLS on a user table: a tenant
 *      policy over sys.txns (auth.tenant_id() = key) is put through the
 *      ordinary catalog meta path, replicated, and enforced per row by
 *      the same executor; select-visibility verified under vs outside
 *      the policy, plus fail-closed with no session, plus the policy
 *      lifecycle (delete -> rows return).
 *   3. scan-time freshness: commit 100 txs, nsnaps moves; the next
 *      SELECT sees the new number (the refresh runs inside the
 *      statement's plan build — no stale epoch).
 *   4. registration law: fixed ids outside the counter range, canonical
 *      + dialect-alias names, kind-6 registration rows, idempotent
 *      re-register, unknown names still NOTFOUND, a_catalog_count
 *      unchanged by registration.
 *   5. determinism: the whole run derives from argv[1].
 *
 * Vehicle (frozen in include/catalog.h's sysview block): rows live in
 * the catalog's per-node store (a_catalog_sysview_db); the embedder
 * plans against the node catalog and executes view scans against that
 * store — a_exec_run's db is a run argument, the same indirection
 * every caller already uses.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "pool.h"
#include "wal.h"
#include "catalog.h"
#include "audit.h"
#include <sys/stat.h>
#include "cluster.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "rls.h"
#include "parallel.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* non-frozen sibling surfaces (the declaration law every test uses) */
extern u64 a_jit_xstat(u32 idx);          /* src/query/jit.c */
extern u64 a_sql_band(u64 table_id);      /* src/query/plan.c */
enum { AJS_ATTEMPTS = 0, AJS_COMPILED };  /* jit.c's documented indices */

#define VID A_SYSVIEW_VID_BASE

static u64 g_seed = 42;
static u32 g_pass, g_fail;
static int g_ready;                /* S1 completed: the cluster is usable */
static u64 g_tid_kv, g_band_kv;    /* the scratch user table */

#define CK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)
#define CKV(cond, ...) do{ \
    if (!(cond)){ g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); return 1; } \
    g_pass++; }while(0)

/* ===================== 2-node cluster harness ==========================
 * (the test_sim_sec part-B pattern: deterministic zero-latency loopback
 * + a hand-driven 2 ms tick pump; two nodes is the smallest legal
 * catalog — a single-node raft cluster can never commit.)             */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_env[2];
static ANode* g_node[2];
static ACatalog* g_cat[2];
static u64 g_ctnow;
static int g_lead;
static AParallel* g_par;

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id;
    e->dst = dst;
    e->buf = cp;
    e->len = (u32)len;
    g_mqt++;
    return A_OK;
}
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_node[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_env[i]->now_us = g_ctnow;
        a_node_tick(g_node[i]);
    }
    m_drain();
}
static int m_pump(int (*cond)(void), u32 max_steps){
    for (u32 s = 0; s < max_steps; s++){
        if (cond && cond()) return 0;
        m_step();
    }
    return (cond && cond()) ? 0 : -1;
}
static int cond_leader(void){
    return a_node_is_leader_of(g_node[0], 0) ||
           a_node_is_leader_of(g_node[1], 0);
}
static void seed_cb(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* ===================== view metadata (the frozen sets) ================ */

static const char* M_NAMES[3][9] = {
    { "pool_hit_rate_pct", "evictions", "loads", "reads", "writes",
      "wal_bytes", "jit_kernels", "jit_coverage_pct", "parallel_shard_us" },
    { "last_tx", "ver_seq", "nsnaps", "ckpt_tx", NULL, NULL, NULL, NULL, NULL },
    { "alloc_top", "freelist_n", "gc_next", "corruptions", NULL, NULL, NULL, NULL, NULL },
};
static const u32 M_N[3] = { 9, 4, 4 };
static const char* V_NAME[3]  = { "sys.stats", "sys.txns", "sys.gc" };
static const char* V_ALIAS[3] = { "sys_stats", "sys_txns", "sys_gc" };

/* every accessor the views summarize — the harness's "direct call" side
 * of gate 1, mirroring include/catalog.h's accessor map exactly */
enum {
    F_HITPCT, F_EVICT, F_LOADS, F_IO_R, F_IO_W, F_WAL, F_JITK, F_JITCOV,
    F_PARUS, F_LASTTX, F_VERSEQ, F_NSNAPS, F_CKPT, F_ATOP, F_FLIST,
    F_GCNEXT, F_CORR, F__N
};
static const u32 F_OF[3][9] = {
    { F_HITPCT, F_EVICT, F_LOADS, F_IO_R, F_IO_W, F_WAL, F_JITK, F_JITCOV, F_PARUS },
    { F_LASTTX, F_VERSEQ, F_NSNAPS, F_CKPT, 0, 0, 0, 0, 0 },
    { F_ATOP, F_FLIST, F_GCNEXT, F_CORR, 0, 0, 0, 0, 0 },
};
typedef struct Snap { u64 v[F__N]; } Snap;

static void snap_node(int ni, Snap* s){
    ADb* db = a_node_db(g_node[ni]);
    APool* p = a_db_tree(db)->pool;
    u64 hits = a_pool_stat_ra_hits(p), ld = a_pool_stat_load(p);
    u64 att = a_jit_xstat(AJS_ATTEMPTS);
    u64 ck = 0;
    memset(s, 0, sizeof *s);
    s->v[F_HITPCT] = (hits + ld) ? hits * 100 / (hits + ld) : 0;
    s->v[F_EVICT]  = a_pool_stat_evict(p);
    s->v[F_LOADS]  = ld;
    s->v[F_IO_R]   = a_db_env(db)->io.reads;
    s->v[F_IO_W]   = a_db_env(db)->io.writes;
    s->v[F_WAL]    = a_db_wal_bytes(db);
    s->v[F_JITK]   = a_jit_xstat(AJS_COMPILED);
    s->v[F_JITCOV] = att ? a_jit_xstat(AJS_COMPILED) * 100 / att : 0;
    s->v[F_PARUS]  = a_parallel_shard_us(g_par);
    s->v[F_LASTTX] = a_db_latest_tx(db);
    s->v[F_VERSEQ] = a_debug_ver_seq(db);
    s->v[F_NSNAPS] = a_db_nsnaps(db);
    (void)a_db_load_checkpoint(db, &ck);
    s->v[F_CKPT]   = ck;
    s->v[F_ATOP]   = a_pool_alloc_top(p);
    s->v[F_FLIST]  = a_db_freelist_n(db);
    s->v[F_GCNEXT] = a_db_gc_next(db);
    s->v[F_CORR]   = a_db_corruptions(db);
}

/* ===================== statement runner =============================== */

typedef struct ColCtx { AExecRow* rows; u32 cap; u32 n; int over; } ColCtx;
static int col_sink(void* ctx, const AExecOut* b){
    ColCtx* cc = (ColCtx*)ctx;
    for (u32 i = 0; i < b->n; i++){
        if (cc->n < cc->cap) cc->rows[cc->n++] = b->rows[i];
        else cc->over = 1;
    }
    return 0;
}

/* plan against the node's catalog (the refresh fires inside the plan's
 * a_catalog_lookup), execute against the node's view store */
static int run_select(int ni, const char* sql, const ARlsClaims* claims,
                      AExecRow* rows, u32 cap, u32* n_out){
    *n_out = 0;
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    if (a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos) != A_OK){
        printf("FAIL parse: %s (%s)\n", sql, err);
        g_fail++;
        return 1;
    }
    APlan* plan = NULL;
    int rc = a_plan_build(g_cat[ni], st, claims, &plan);
    a_sql_free(st);
    if (rc != A_OK){
        printf("FAIL plan rc=%d: %s\n", rc, sql);
        g_fail++;
        return 1;
    }
    ADb* edb = a_catalog_sysview_db(g_cat[ni]);
    if (!edb){
        printf("FAIL no sysview db: %s\n", sql);
        g_fail++;
        a_plan_free(plan);
        return 1;
    }
    ColCtx cc;
    cc.rows = rows; cc.cap = cap; cc.n = 0; cc.over = 0;
    rc = a_exec_run(edb, plan, 0, col_sink, &cc);
    a_plan_free(plan);
    if (rc != A_OK){
        printf("FAIL exec rc=%d: %s\n", rc, sql);
        g_fail++;
        return 1;
    }
    if (cc.over){
        printf("FAIL row overflow: %s\n", sql);
        g_fail++;
        return 1;
    }
    *n_out = cc.n;
    return 0;
}

static u64 row_val(const AExecRow* rows, u32 n, u64 kexp, int* found){
    *found = 0;
    for (u32 j = 0; j < n; j++)
        if (rows[j].key == kexp){ *found = 1; return rows[j].val; }
    return 0;
}

/* the gate-1 sweep for one (node, view): warm pass (fault every page the
 * statement touches so the measured pass pins only resident pages),
 * then pre-snap, statement, post-snap, and the exact three-way diff */
static int sweep_node_view(int ni, u32 vi){
    AExecRow rows[16];
    u32 n = 0;
    char sql[64];
    int found = 0;
    snprintf(sql, sizeof sql, "SELECT * FROM %s", V_ALIAS[vi]);
    if (run_select(ni, sql, NULL, rows, 16, &n) != 0) return 1;   /* warm */
    Snap pre, post;
    snap_node(ni, &pre);
    if (run_select(ni, sql, NULL, rows, 16, &n) != 0) return 1;
    snap_node(ni, &post);
    CKV(n == M_N[vi], "S: %s node %d: %u rows want %u",
        V_NAME[vi], ni, n, M_N[vi]);
    for (u32 i = 0; i < M_N[vi]; i++){
        u64 kexp = a_catalog_sysview_key(VID + vi, M_NAMES[vi][i]);
        u64 val = row_val(rows, n, kexp, &found);
        CKV(found, "S: %s node %d: metric %s (k=%llu) absent",
            V_NAME[vi], ni, M_NAMES[vi][i], (unsigned long long)kexp);
        if (!found) return 1;
        CKV(val == pre.v[F_OF[vi][i]] && val == post.v[F_OF[vi][i]],
            "S: %s node %d: %s row=%llu pre=%llu post=%llu",
            V_NAME[vi], ni, M_NAMES[vi][i],
            (unsigned long long)val,
            (unsigned long long)pre.v[F_OF[vi][i]],
            (unsigned long long)post.v[F_OF[vi][i]]);
    }
    for (u32 i = 0; i < n; i++)
        for (u32 j = i + 1; j < n; j++)
            CKV(rows[i].key != rows[j].key,
                "S: %s node %d: dup row key", V_NAME[vi], ni);
    return 0;
}

static int sweep_all(void){
    for (int ni = 0; ni < 2; ni++)
        for (u32 vi = 0; vi < 3; vi++)
            if (sweep_node_view(ni, vi) != 0) return 1;
    return 0;
}

/* ===================== conditions (side-effect-free) ================== */

static int cond_views(void){
    ATableDef d;
    u8 b[512];                       /* >= the largest kind-6 blob (215):
                                      * a short buffer reads TOOBIG, not
                                      * NOTFOUND, and would hang the cond */
    u32 l = 0;
    for (int i = 0; i < 2; i++)
        for (u32 vi = 0; vi < 3; vi++)
            if (a_catalog_get(g_cat[i], VID + vi, &d) != A_OK) return 0;
    /* the kind-6 registration rows are submitted AFTER the descriptors
     * (one ordered stream): waiting on the descriptors alone races the
     * last blob — poll both or a follower register hits BUSY */
    for (int i = 0; i < 2; i++)
        for (u32 vi = 0; vi < 3; vi++)
            if (a_catalog_get_meta(g_cat[i], VID + vi, A_CAT_META_SYSVIEW, 0,
                                  b, sizeof b, &l) != A_OK) return 0;
    return 1;
}
static int cond_table_both(void){
    ATableDef d;
    for (int i = 0; i < 2; i++)
        if (a_catalog_get(g_cat[i], g_tid_kv, &d) != A_OK) return 0;
    return 1;
}
static int cond_seed40(void){
    u64 v = 0;
    for (int i = 0; i < 2; i++)
        if (a_db_get(a_node_db(g_node[i]), g_band_kv | 40ull, &v, 0) != A_OK ||
            v != 118)
            return 0;
    return 1;
}
static int cond_probe_last(void){
    u64 v = 0;
    for (int i = 0; i < 2; i++)
        if (a_db_get(a_node_db(g_node[i]), g_band_kv | 5099ull, &v, 0) != A_OK ||
            v != 99)
            return 0;
    return 1;
}
static int cond_rls_meta(void){
    u8 b[512];
    u32 l = 0;
    for (int i = 0; i < 2; i++)
        if (a_catalog_get_meta(g_cat[i], VID + 1, A_CAT_META_RLS, 0,
                              b, sizeof b, &l) != A_OK || l == 0) return 0;
    return 1;
}
static int cond_rls_gone(void){
    u8 b[512];
    u32 l = 0;
    for (int i = 0; i < 2; i++)
        if (a_catalog_get_meta(g_cat[i], VID + 1, A_CAT_META_RLS, 0,
                              b, sizeof b, &l) != A_ERR_NOTFOUND) return 0;
    return 1;
}

/* ===================== S1: registration law ============================ */

static int s1_register(void){
    for (int i = 0; i < 2; i++){
        g_env[i] = a_env_sim_new(g_seed, 400 + (u64)i);
        CKV(g_env[i] != NULL, "S1: env %d", i);
        g_env[i]->self_id = (u32)i;
        g_env[i]->send = m_send;
    }
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;                 /* catalog band lands in group 0 */
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/sv4bnode-%d", i);
        g_node[i] = a_node_open(g_env[i], dir, &cc);
        CKV(g_node[i] != NULL, "S1: node %d", i);
        g_cat[i] = a_catalog_open(g_node[i]);
        CKV(g_cat[i] != NULL, "S1: catalog %d", i);
    }
    CKV(m_pump(cond_leader, 1500) == 0, "S1: no leader elected");
    g_lead = a_node_is_leader_of(g_node[0], 0) ? 0 : 1;

    /* register on the leader (DDL through raft), pump to both replicas */
    CKV(a_catalog_sysview_register(g_cat[g_lead], VID) == A_OK,
        "S1: register leader");
    CKV(m_pump(cond_views, 1500) == 0, "S1: view descriptors not committed");
    /* the follower registers read-only (rows already replicated). The
     * wave-3 fourth view widened the replication tail: when the leader's
     * register returns, its rows are committed but the follower applies
     * them on a later tick — a follower register inside that window
     * hits the documented mid-DDL BUSY (alpha-storage-28's pump-and-
     * re-poll law). Pump and retry until the rows land. */
    {
        int frc = A_ERR_BUSY;
        for (u32 tries = 0; tries < 40 && frc == A_ERR_BUSY; tries++){
            (void)m_pump(NULL, 50);
            frc = a_catalog_sysview_register(g_cat[1 - g_lead], VID);
        }
        CKV(frc == A_OK, "S1: register follower (idempotent) rc=%d", frc);
    }

    /* descriptors: names, ids, the frozen (key TEXT, value INT) layout */
    static const u64 want_id[3] = { VID, VID + 1, VID + 2 };
    for (u32 vi = 0; vi < 3; vi++){
        ATableDef d;
        CKV(a_catalog_get(g_cat[g_lead], VID + vi, &d) == A_OK &&
            d.id == want_id[vi] && strcmp(d.name, V_NAME[vi]) == 0 &&
            d.ncols == 2 && d.nkeycols == 1 &&
            strcmp(d.cols[0].name, "key") == 0 && d.cols[0].type == A_COL_STR &&
            strcmp(d.cols[1].name, "value") == 0 && d.cols[1].type == A_COL_I64,
            "S1: descriptor %s", V_NAME[vi]);
    }

    /* lookup: canonical names + dialect aliases; unknown still NOTFOUND */
    ATableDef d;
    CKV(a_catalog_lookup(g_cat[g_lead], "sys.txns", &d) == A_OK && d.id == VID + 1,
        "S1: lookup canonical sys.txns");
    CKV(a_catalog_lookup(g_cat[g_lead], "sys_txns", &d) == A_OK && d.id == VID + 1,
        "S1: lookup alias sys_txns");
    CKV(a_catalog_lookup(g_cat[g_lead], "sys.stats", &d) == A_OK && d.id == VID,
        "S1: lookup sys.stats");
    CKV(a_catalog_lookup(g_cat[g_lead], "sys.gc", &d) == A_OK && d.id == VID + 2,
        "S1: lookup sys.gc");
    CKV(a_catalog_lookup(g_cat[g_lead], "nope", &d) == A_ERR_NOTFOUND,
        "S1: unknown name still NOTFOUND");

    /* fixed-id law: registration does not touch the table counter */
    CKV(a_catalog_count(g_cat[g_lead]) == 0,
        "S1: count=%d (views must sit outside the counter range)",
        a_catalog_count(g_cat[g_lead]));

    /* kind-6 registration rows: present on both replicas, ASYS-magic */
    for (int i = 0; i < 2; i++){
        for (u32 vi = 0; vi < 3; vi++){
            u8 b[512];
            u32 l = 0;
            CKV(a_catalog_get_meta(g_cat[i], VID + vi, A_CAT_META_SYSVIEW, 0,
                                   b, sizeof b, &l) == A_OK &&
                l >= 12 &&
                a_get_le32(b) == 0x41535953u,   /* 'ASYS' magic (LE) */
                "S1: kind-6 row node %d %s", i, V_NAME[vi]);
        }
    }

    /* band + fold collision law (registration refuses; assert the frozen
     * ids actually satisfy it for this build) */
    for (u32 vi = 0; vi < 3; vi++)
        for (u32 j = vi + 1; j < 3; j++)
            CKV(a_sql_band(VID + vi) != a_sql_band(VID + j),
                "S1: view band collision %u vs %u", vi, j);
    for (u32 vi = 0; vi < 3; vi++)
        for (u32 i = 0; i < M_N[vi]; i++)
            for (u32 j = i + 1; j < M_N[vi]; j++)
                CKV(a_catalog_sysview_key(VID + vi, M_NAMES[vi][i]) !=
                    a_catalog_sysview_key(VID + vi, M_NAMES[vi][j]),
                    "S1: metric fold collision in %s", V_NAME[vi]);

    /* idempotent re-register (leader): descriptors already match */
    CKV(a_catalog_sysview_register(g_cat[g_lead], VID) == A_OK,
        "S1: re-register idempotent");

    /* the SELECT path end-to-end: alias + column resolution by name */
    AExecRow rows[16];
    u32 n = 0;
    CKV(run_select(g_lead, "SELECT key, value FROM sys_txns",
                   NULL, rows, 16, &n) == 0 && n == 4,
        "S1: SELECT key, value FROM sys_txns -> 4 rows");

    g_ready = 1;
    return 0;
}

/* ===================== S2: gate 1 — every number exact =============== */

static int s2_gate1(void){
    if (!g_ready) return 1;
    /* a scratch user table (band asserted disjoint from the views below:
     * it is created AFTER registration, so the register-time check could
     * not see it) */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "kv");
    d.ncols = 2;
    d.nkeycols = 1;
    snprintf(d.cols[0].name, sizeof d.cols[0].name, "k");
    d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, sizeof d.cols[1].name, "v");
    d.cols[1].type = A_COL_U64;
    CKV(a_catalog_create_table(g_cat[g_lead], &d, &g_tid_kv) == A_OK,
        "S2: create kv");
    CKV(m_pump(cond_table_both, 1500) == 0, "S2: kv not committed");
    g_band_kv = a_sql_band(g_tid_kv);
    for (u32 vi = 0; vi < 3; vi++)
        CKV(g_band_kv != a_sql_band(VID + vi),
            "S2: kv band collides with view %u", vi);

    /* seed 40 rows through the leader's raft client path */
    u64 req = 1;
    for (u32 i = 0; i < 40; i++){
        int rc = a_node_client_submit(g_node[g_lead], 0x4B4D, req++,
                                      CL_OP_PUT, g_band_kv | (i + 1),
                                      (u64)i * 3 + 1, NULL, seed_cb, NULL);
        CKV(rc == A_OK, "S2: submit %u rc=%d", i, rc);
        if ((i & 7) == 7) m_step();
    }
    CKV(m_pump(cond_seed40, 4000) == 0, "S2: seeds not replicated");

    /* the parallel pool: live handle through the setter, one sharded
     * count over the scratch table (workers=1 keeps the sim's
     * single-thread law; the us value is never printed) */
    AParallelCfg pc;
    memset(&pc, 0, sizeof pc);
    pc.workers = 1;
    pc.queue_depth = 16;
    g_par = a_parallel_init(&pc);
    CKV(g_par != NULL, "S2: parallel init");
    a_catalog_sysview_set_parallel(g_cat[0], g_par);
    a_catalog_sysview_set_parallel(g_cat[1], g_par);
    {
        ASqlStmt* st = NULL;
        char err[128];
        u32 epos = 0;
        const char* sql = "SELECT COUNT(*) FROM kv WHERE k >= 5 AND k < 25";
        CKV(a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &epos)
                == A_OK, "S2: parse count sql (%s)", err);
        if (st){
            APlan* plan = NULL;
            CKV(a_plan_build(g_cat[g_lead], st, NULL, &plan) == A_OK,
                "S2: plan count sql");
            a_sql_free(st);
            if (plan){
                plan->kind = (APlanKind)((int)plan->kind | A_PLAN_HINT);
                ColCtx cc;
                AExecRow rows[16];
                cc.rows = rows; cc.cap = 16; cc.n = 0; cc.over = 0;
                int rc = a_parallel_exec(g_par, a_node_db(g_node[g_lead]), plan,
                                        0, col_sink, &cc);
                a_plan_free(plan);
                CKV(rc == A_OK, "S2: parallel exec rc=%d", rc);
                CKV(cc.n == 1 && cc.rows[0].val == 20,
                    "S2: parallel count=%llu want 20",
                    cc.n ? (unsigned long long)cc.rows[0].val : 0ull);
            }
        }
    }

    /* the exact sweep: both nodes, all three views, every number */
    CKV(sweep_all() == 0, "S2: exact sweep failed");
    printf("ok  S2: gate 1 — every number == accessor (pre==row==post, both nodes)\n");
    g_pass++;
    return 0;
}

/* ===================== S3: gate 3 — scan-time freshness ============== */

static int s3_freshness(void){
    if (!g_ready) return 1;
    AExecRow rows[16];
    u32 n = 0;
    int found = 0;
    u64 nsn0 = 0, nsn1 = 0, lt0 = 0, lt1 = 0, vs0 = 0, vs1 = 0, ck0 = 0, ck1 = 0;
    Snap pre, post;
    u64 k_nsn = a_catalog_sysview_key(VID + 1, "nsnaps");

    /* baseline: warm + measured read of sys.txns on the leader */
    if (run_select(g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
        return 1;                                                    /* warm */
    snap_node(g_lead, &pre);
    if (run_select(g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
        return 1;
    snap_node(g_lead, &post);
    CKV(n == 4, "S3: baseline rows=%u", n);
    nsn0 = row_val(rows, n, k_nsn, &found);
    CKV(found, "S3: baseline nsnaps row");
    CKV(nsn0 == pre.v[F_NSNAPS] && nsn0 == post.v[F_NSNAPS],
        "S3: baseline nsnaps row=%llu live=%llu",
        (unsigned long long)nsn0, (unsigned long long)post.v[F_NSNAPS]);
    lt0 = row_val(rows, n, a_catalog_sysview_key(VID + 1, "last_tx"), &found);
    CKV(found, "S3: baseline last_tx row");
    vs0 = row_val(rows, n, a_catalog_sysview_key(VID + 1, "ver_seq"), &found);
    CKV(found, "S3: baseline ver_seq row");
    ck0 = row_val(rows, n, a_catalog_sysview_key(VID + 1, "ckpt_tx"), &found);
    CKV(found, "S3: baseline ckpt_tx row");

    /* follower baseline (its own counters, its own store) */
    u64 fnsn0 = 0, fnsn1 = 0;
    if (run_select(1 - g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
        return 1;
    fnsn0 = row_val(rows, n, k_nsn, &found);
    CKV(found, "S3: follower baseline nsnaps row");

    /* commit 100 txs through the leader's client path (one raft entry
     * each), pump until the last key is applied on both replicas */
    u64 req = 1000;
    for (u32 i = 0; i < 100; i++){
        int rc = a_node_client_submit(g_node[g_lead], 0x4B4D, req++,
                                      CL_OP_PUT, g_band_kv | (5000ull + i),
                                      (u64)i, NULL, seed_cb, NULL);
        CKV(rc == A_OK, "S3: submit %u rc=%d", i, rc);
        if ((i & 7) == 7) m_step();
    }
    CKV(m_pump(cond_probe_last, 4000) == 0,
        "S3: 100 commits not applied (cond_probe_last)");

    /* the next SELECT sees the new numbers — no stale epoch. Warm first:
     * the burst churned the pool, the measured pass must be quiet. */
    if (run_select(g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
        return 1;                                                    /* warm */
    snap_node(g_lead, &pre);
    if (run_select(g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
        return 1;
    snap_node(g_lead, &post);
    CKV(n == 4, "S3: post rows=%u", n);
    nsn1 = row_val(rows, n, k_nsn, &found);
    CKV(found, "S3: post nsnaps row");
    CKV(nsn1 == pre.v[F_NSNAPS] && nsn1 == post.v[F_NSNAPS],
        "S3: post nsnaps row=%llu pre=%llu post=%llu",
        (unsigned long long)nsn1,
        (unsigned long long)pre.v[F_NSNAPS],
        (unsigned long long)post.v[F_NSNAPS]);
    CKV(nsn1 >= nsn0 + 100,
        "S3: nsnaps moved %llu -> %llu (want >= +100)",
        (unsigned long long)nsn0, (unsigned long long)nsn1);
    lt1 = row_val(rows, n, a_catalog_sysview_key(VID + 1, "last_tx"), &found);
    CKV(found && lt1 > lt0, "S3: last_tx moved %llu -> %llu",
        (unsigned long long)lt0, (unsigned long long)lt1);
    vs1 = row_val(rows, n, a_catalog_sysview_key(VID + 1, "ver_seq"), &found);
    CKV(found && vs1 > vs0, "S3: ver_seq moved %llu -> %llu",
        (unsigned long long)vs0, (unsigned long long)vs1);
    ck1 = row_val(rows, n, a_catalog_sysview_key(VID + 1, "ckpt_tx"), &found);
    CKV(found && ck1 == ck0,
        "S3: ckpt_tx moved without a checkpoint (%llu -> %llu)",
        (unsigned long long)ck0, (unsigned long long)ck1);

    /* the follower's own view moved too (its applies landed) and stays
     * exact against ITS OWN counters — the per-node law */
    {
        if (run_select(1 - g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
            return 1;                                                /* warm */
        snap_node(1 - g_lead, &pre);
        if (run_select(1 - g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
            return 1;
        snap_node(1 - g_lead, &post);
        fnsn1 = row_val(rows, n, k_nsn, &found);
        CKV(found, "S3: follower nsnaps row");
        CKV(fnsn1 == pre.v[F_NSNAPS] && fnsn1 == post.v[F_NSNAPS],
            "S3: follower nsnaps row=%llu live=%llu",
            (unsigned long long)fnsn1, (unsigned long long)post.v[F_NSNAPS]);
        CKV(fnsn1 >= fnsn0 + 100, "S3: follower nsnaps moved %llu -> %llu",
            (unsigned long long)fnsn0, (unsigned long long)fnsn1);
    }
    printf("ok  S3: gate 3 — 100 commits: nsnaps %llu -> %llu on the next SELECT\n",
           (unsigned long long)nsn0, (unsigned long long)nsn1);
    g_pass++;
    return 0;
}

/* ===================== S4: gate 2 — RLS composes ===================== */

static int s4_rls(void){
    if (!g_ready) return 1;
    AExecRow rows[16];
    u32 n = 0;
    ARlsClaims cl;
    memset(&cl, 0, sizeof cl);
    cl.uid = 7;
    u64 k_nsn  = a_catalog_sysview_key(VID + 1, "nsnaps");
    u64 k_ver  = a_catalog_sysview_key(VID + 1, "ver_seq");
    u64 k_ckpt = a_catalog_sysview_key(VID + 1, "ckpt_tx");
    u64 k_ltx  = a_catalog_sysview_key(VID + 1, "last_tx");
    u64 k_bogus = k_nsn ^ 0x5A5A0000ull;
    CKV(k_bogus != k_nsn && k_bogus != k_ver && k_bogus != k_ckpt &&
        k_bogus != k_ltx, "S4: bogus tenant must not alias a row key");

    /* control: no policy yet — a session sees every row */
    cl.tenant_id = k_nsn;
    if (run_select(g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;
    CKV(n == 4, "S4: control rows=%u want 4", n);

    /* attach the tenant policy through the ordinary catalog meta path */
    ARlsPolicy* pol = NULL;
    CKV(a_rls_parse("auth.tenant_id() = key", &pol) == A_OK && pol,
        "S4: parse policy");
    if (pol){
        u8 blob[512];
        u32 len = a_rls_encode(pol, blob, sizeof blob);
        CKV(len > 0 && len < sizeof blob, "S4: encode policy");
        CKV(a_catalog_put_meta(g_cat[g_lead], VID + 1, A_CAT_META_RLS, 0,
                               blob, len) == A_OK,
            "S4: put policy meta");
        a_rls_free(pol);
    }
    CKV(m_pump(cond_rls_meta, 1500) == 0, "S4: policy not replicated");

    /* UNDER the policy: the tenant matching the nsnaps row key sees
     * exactly that row — and its value is the live counter */
    if (run_select(g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;                                                    /* warm */
    {
        Snap post;
        if (run_select(g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
            return 1;
        snap_node(g_lead, &post);
        CKV(n == 1 && rows[0].key == k_nsn,
            "S4: tenant-match rows=%u key=%llu want key=%llu",
            n, n ? (unsigned long long)rows[0].key : 0ull,
            (unsigned long long)k_nsn);
        if (n == 1)
            CKV(rows[0].val == post.v[F_NSNAPS],
                "S4: nsnaps under policy row=%llu live=%llu",
                (unsigned long long)rows[0].val,
                (unsigned long long)post.v[F_NSNAPS]);
    }

    /* a different tenant keys to a different row: per-row keying */
    cl.tenant_id = k_ver;
    if (run_select(g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;
    CKV(n == 1 && rows[0].key == k_ver,
        "S4: second tenant rows=%u", n);

    /* OUTSIDE the policy: a tenant matching no row key sees nothing */
    cl.tenant_id = k_bogus;
    if (run_select(g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;
    CKV(n == 0, "S4: outside-tenant rows=%u want 0", n);

    /* fail-closed: no session at all sees nothing (the user-table law) */
    if (run_select(g_lead, "SELECT * FROM sys_txns", NULL, rows, 16, &n) != 0)
        return 1;
    CKV(n == 0, "S4: no-session rows=%u want 0", n);

    /* the follower: same policy, its own per-node counters */
    cl.tenant_id = k_nsn;
    if (run_select(1 - g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;
    CKV(n == 1 && rows[0].key == k_nsn, "S4: follower tenant rows=%u", n);
    cl.tenant_id = k_bogus;
    if (run_select(1 - g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;
    CKV(n == 0, "S4: follower outside rows=%u", n);

    /* lifecycle: drop the policy the ordinary way — rows return */
    CKV(a_catalog_del_meta(g_cat[g_lead], VID + 1, A_CAT_META_RLS, 0) == A_OK,
        "S4: del policy meta");
    CKV(m_pump(cond_rls_gone, 1500) == 0, "S4: policy delete not replicated");
    cl.tenant_id = k_bogus;
    if (run_select(g_lead, "SELECT * FROM sys_txns", &cl, rows, 16, &n) != 0)
        return 1;
    CKV(n == 4, "S4: post-delete rows=%u want 4", n);
    printf("ok  S4: gate 2 — RLS on sys.txns: under=1 row, outside=0, "
           "no-session=0, delete restores\n");
    g_pass++;
    return 0;
}

/* ===================== S5: post-churn exactness ====================== */

static int s5_resweep(void){
    if (!g_ready) return 1;
    CKV(sweep_all() == 0, "S5: post-churn exact sweep failed");
    printf("ok  S5: post-churn re-sweep — every number still exact on both nodes\n");
    g_pass++;
    return 0;
}

/* ===================== main =========================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_sysviews: seed=%llu (wave 4B)\n", (unsigned long long)g_seed);

    if (s1_register() == 0){
        printf("ok  S1: registration — fixed ids, canonical+alias names, "
               "kind-6 rows, idempotent, count untouched\n");
        g_pass++;
    }
    if (s2_gate1() != 0){ /* failures already counted */ }
    if (s3_freshness() != 0){ }
    if (s4_rls() != 0){ }
    if (s5_resweep() != 0){ }
    /* w-sec item 70 union gate: sys.audit_digest reads the live store —
     * entries >= 1 and verify_ok = 1 after one appended event */
    if (g_ready){
        mkdir("/tmp/alecto-test-sysviews-audit", 0755);
        AAudit* au = a_audit_open("/tmp/alecto-test-sysviews-audit");
        if (au){
            a_audit_set_default(au);
            a_audit_event(au, 1, 42, 0, 1000, "sysviews union gate");
            AExecRow arows[16]; u32 an = 0;
            if (run_select(g_lead, "SELECT * FROM sys_audit_digest", NULL,
                           arows, 16, &an) == 0){
                int fe = 0, fv = 0;
                u64 e = row_val(arows, an, a_catalog_sysview_key(VID + 4,
                               "entries"), &fe);
                u64 v = row_val(arows, an, a_catalog_sysview_key(VID + 4,
                               "verify_ok"), &fv);
                CKV(an == 5, "audit_digest: 5 metric rows (got %u)", an);
                CKV(fe && e >= 1, "audit_digest: entries >= 1 (got %llu)",
                    (unsigned long long)e);
                CKV(fv && v == 1, "audit_digest: verify_ok = 1 (got %llu)",
                    (unsigned long long)v);
            } else {
                g_fail++;
            }
            a_audit_set_default(NULL);
            a_audit_close(au);
        } else {
            printf("FAIL audit_digest: store open\n");
            g_fail++;
        }
    }

    /* teardown (partial-setup safe) */
    if (g_par) a_parallel_free(g_par);
    for (int i = 0; i < 2; i++){
        if (g_cat[i]) a_catalog_close(g_cat[i]);
        if (g_node[i]) a_node_close(g_node[i]);
        if (g_env[i]) a_env_free(g_env[i]);
    }
    while (g_mqh < g_mqt){ free(g_mq[g_mqh % MQ].buf); g_mqh++; }

    printf("test_sysviews: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
