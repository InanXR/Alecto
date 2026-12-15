/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* oracle_probe.c — the β-3 oracle's first-run forensics (qa-probes:
 * not a battery binary; compiled ad hoc). Reproduces the two classes
 * test_oracle's first campaign surfaced:
 *   1. plan rc=-4 (A_ERR_NOTFOUND) on join/arithmetic shapes
 *   2. "SELECT k, v FROM t2 WHERE v * 61 > 2" returning t0's rows
 * Build: cc -I../../include oracle_probe.c <lib objects> -lm   */
#include "alecto.h"
#include "error.h"
#include "catalog.h"
#include "sim.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include "wal.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "explain.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static AEnv*  g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static ADb*   g_db;
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
#define MQ 8192
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static u64 g_ctnow;
extern u64 a_sql_band(u64);

static int m_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e = &g_mq[g_mqt % MQ];
    e->src = env->self_id; e->dst = dst; e->buf = cp; e->len = len;
    g_mqt++;
    return A_OK;
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
    }
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}

typedef struct Sink { u64* k; u64* v; u64 n, cap; } Sink;
static int sinkfn(void* c, const AExecOut* b){
    Sink* s = (Sink*)c;
    if (s->n + b->n > s->cap){
        u64 nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->n + b->n) nc *= 2;
        s->k = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
        s->v = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
        s->cap = nc;
    }
    for (u32 i = 0; i < b->n; i++){
        s->k[s->n] = b->rows[i].key;
        s->v[s->n] = b->rows[i].val;
        s->n++;
    }
    return 0;
}

static void probe(const char* sql){
    ASqlStmt* st = NULL; char err[128]; u32 ep = 0;
    int rc = a_sql_parse(sql, (u32)strlen(sql), &st, err, sizeof err, &ep);
    if (rc != A_OK){ printf("PARSE rc=%d %s @%u: %s\n", rc, sql, ep, err); return; }
    APlan* p = NULL;
    rc = a_plan_build(g_ccat[0], st, NULL, &p);
    if (rc != A_OK){
        AErr* e = a_err_last();
        printf("PLAN rc=%d [%s E%04u] %s\n", rc,
               e && e->err_id ? "raised" : "COLD", e ? e->err_id : 0, sql);
        a_sql_free(st);
        return;
    }
    char ex[2048];
    if (a_plan_explain(p, ex, sizeof ex) == A_OK)
        printf("PLAN OK: %s\n  explain: %s\n", sql, ex);
    else
        printf("PLAN OK: %s\n", sql);
    Sink s; memset(&s, 0, sizeof s);
    rc = a_exec_run(g_db, p, 0, sinkfn, &s);
    printf("  EXEC rc=%d rows=%llu first3:", rc, (unsigned long long)s.n);
    for (u64 i = 0; i < 3 && i < s.n; i++)
        printf(" (%llu,%llu)", (unsigned long long)s.k[i],
               (unsigned long long)s.v[i]);
    printf("\n");
    free(s.k); free(s.v);
    a_plan_free(p);
    a_sql_free(st);
}

int main(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(0x0A11EC70 + (u64)i, 400 + (u64)i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    for (int i = 0; i < 2; i++){
        AClusterCfg cc; memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i; cc.n_nodes = 2; cc.n_groups = 1;
        cc.election_us = 50000; cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256; cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32]; snprintf(dir, sizeof dir, "/prbnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
    }
    for (int i = 0; i < 1500; i++) m_step();
    int leader = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    printf("leader=%d\n", leader);

    u64 tid[3] = {0,0,0};
    const char* names[3] = { "t0", "t1", "t2" };
    for (int t = 0; t < 3; t++){
        ATableDef d; memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "%s", names[t]);
        d.ncols = 2; d.nkeycols = 1;
        snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
        snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
        int rc = a_catalog_create_table(g_ccat[leader], &d, &tid[t]);
        /* per-table visibility pump (the create race law) */
        for (int spin = 0; spin < 30; spin++){
            ATableDef got;
            if (a_catalog_get(g_ccat[leader], tid[t], &got) == A_OK &&
                strcmp(got.name, names[t]) == 0) break;
            for (int i = 0; i < 50; i++) m_step();
        }
        printf("create %s rc=%d tid=%llu band=%llx\n", names[t], rc,
               (unsigned long long)tid[t],
               (unsigned long long)a_sql_band(tid[t]));
    }
    for (int i = 0; i < 400; i++) m_step();

    AEnv* de = a_env_sim_new(0x0DB, 900);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 4096; cfg.retain_versions = 1u << 20;
    cfg.ckpt_wal_bytes = 1ull << 40;
    g_db = a_db_open(de, "/prbdb", &cfg);
    /* seed: t0 v=i%512 (so v=0 rows exist), t1 v=1000+i, t2 v=7*i */
    for (int t = 0; t < 3; t++){
        u64 band = a_sql_band(tid[t]);
        for (u64 base = 0; base < (t == 0 ? 1500 : t == 1 ? 900 : 300); base += 32){
            AWalOp ops[32]; u32 b = 0;
            u64 n = (t == 0 ? 1500 : t == 1 ? 900 : 300);
            while (b < 32 && base + b < n){
                ops[b].op = AWAL_PUT;
                ops[b].k = band | (base + b + 1);
                ops[b].v = t == 0 ? ((base + b) % 512) :
                           t == 1 ? 1000 + base + b : 7 * (base + b);
                b++;
            }
            u64 tx;
            if (a_db_commit(g_db, b, ops, &tx) != A_OK) printf("seed fail\n");
        }
    }
    printf("=== the rc=-4 class ===\n");
    probe("SELECT k, v FROM t1 JOIN t0 ON t1.k = t0.k");
    probe("SELECT k, v FROM t0 WHERE v * 27 <= 3");
    probe("SELECT * FROM t0 JOIN t1 ON t0.k = t1.k");
    probe("SELECT * FROM ta_x JOIN tb_x ON ta_x.k = tb_x.k");
    printf("=== the wrong-table class ===\n");
    probe("SELECT k, v FROM t2 WHERE v * 61 > 2");
    probe("SELECT k, v FROM t2");
    probe("SELECT k, v FROM t0");
    probe("SELECT k, v FROM t1");
    printf("=== controlled joins (alias shape) ===\n");
    probe("SELECT a.k, b.v FROM t0 a JOIN t1 b ON a.k = b.k");
    probe("SELECT k, v FROM t0 WHERE v IN (SELECT v FROM t2 WHERE k > 200)");
    probe("SELECT k, v FROM t0 WHERE k IN (SELECT k FROM t2 WHERE k > 200)");
    probe("SELECT k, v FROM t0 WHERE v IN (SELECT k FROM t2 WHERE k > 200)");
    return 0;
}
