/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* probe C: a plan carrying the parallel-hint bit on a P_JOIN_NL node with
 * a non-hashable cond — does a_exec_run answer A_ERR_CORRUPT where the
 * unhinted plan answers rows? (exec.c:1466 reads the RAW kind) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "db.h"
#include "env.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "jit.h"

static AEnv* g_env;
static ADb*  g_db;

static ASqlExpr* sx_new(void){ return (ASqlExpr*)calloc(1, sizeof(ASqlExpr)); }
static ASqlExpr* sx_num(u64 x){
    ASqlExpr* e = sx_new(); e->kind = SX_NUM; e->num = x; return e;
}
static ASqlExpr* sx_tag(const char* t){
    ASqlExpr* e = sx_new(); e->kind = SX_COL;
    e->col = strdup(t); return e;
}
static ASqlExpr* sx_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e = sx_new(); e->kind = SX_BINOP; e->op = (ASqlOp)op;
    e->l = l; e->r = r; return e;
}
static APlan* pl_new(APlanKind k){
    APlan* p = (APlan*)calloc(1, sizeof(APlan)); p->kind = k; return p;
}
extern u64 a_sql_band(u64);
static APlan* mk_scan(u64 tid){
    APlan* p = pl_new(P_SCAN_JIT);
    p->table_id = tid;
    u64 band = a_sql_band(tid);
    p->lo = band; p->hi = band | 0xFFFFFFFFFFull;
    return p;
}

typedef struct { u64 n; u64 k[64]; u64 v[64]; } TS;
static int tsink(void* ctx, const AExecOut* o){
    TS* s = (TS*)ctx;
    for (u32 i = 0; i < o->n && s->n < 64; i++){
        s->k[s->n] = o->rows[i].key; s->v[s->n] = o->rows[i].val; s->n++;
    }
    return 0;
}

static int db_put(ADb* db, u64 tid, const u64* k, const u64* v, u64 n){
    u64 band = a_sql_band(tid);
    AWalOp ops[32];
    u64 done = 0;
    while (done < n){
        u32 b = 0;
        while (b < 32 && done + b < n){
            ops[b].op = AWAL_PUT; ops[b].k = band | k[done+b]; ops[b].v = v[done+b];
            b++;
        }
        u64 tx;
        if (a_db_commit(db, b, ops, &tx) != A_OK) return -1;
        done += b;
    }
    return 0;
}

static APlan* mk_join(int hinted){
    /* non-hashable cond: (0k + 1) == 1k — an arithmetic equi-join the
     * hash path refuses (operands must be bare SX_COL) */
    ASqlExpr* c = sx_bin(SOP_EQ,
                         sx_bin(SOP_ADD, sx_tag("0k"), sx_num(1)),
                         sx_tag("1k"));
    APlan* j = pl_new((APlanKind)(P_JOIN_NL | (hinted ? 0x40 : 0)));
    j->cond = c;
    j->table_id = 0;                     /* INNER */
    j->kids[0] = mk_scan(7);
    j->kids[1] = mk_scan(8);
    return j;
}

int main(void){
    g_env = a_env_sim_new(0x0A11EC7, 77);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024; cfg.retain_versions = 64;
    g_db = a_db_open(g_env, "/tmp/alecto-qa-probes/probeCdb", &cfg);
    if (!g_db){ printf("open failed\n"); return 1; }
    u64 k1[3] = { 1, 2, 3 }, v1[3] = { 10, 20, 30 };
    u64 k2[3] = { 2, 3, 4 }, v2[3] = { 7, 7, 8 };
    if (db_put(g_db, 7, k1, v1, 3) || db_put(g_db, 8, k2, v2, 3)){
        printf("seed failed\n"); return 1;
    }

    APlan* plain = mk_join(0);
    TS a; memset(&a, 0, sizeof a);
    int rc_plain = a_exec_run(g_db, plain, 0, tsink, &a);
    printf("unhinted P_JOIN_NL: rc=%d rows=%llu\n", rc_plain, (unsigned long long)a.n);

    APlan* hinted = mk_join(1);
    TS b; memset(&b, 0, sizeof b);
    int rc_hint = a_exec_run(g_db, hinted, 0, tsink, &b);
    printf("hinted   P_JOIN_NL: rc=%d rows=%llu\n", rc_hint, (unsigned long long)b.n);
    printf("VERDICT: ");
    if (rc_plain == A_OK && rc_hint == A_ERR_CORRUPT)
        printf("BUG CONFIRMED — the hint bit flips a working plan into "
               "A_ERR_CORRUPT (raw-kind test at exec.c:1466)\n");
    else printf("no divergence (plain rc=%d hint rc=%d)\n", rc_plain, rc_hint);
    return 0;
}
