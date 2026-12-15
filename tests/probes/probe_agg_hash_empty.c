/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* probe A: P_AGG_HASH over an empty input — does the multi-key GROUP BY
 * emit a spurious (0, agg) row where single-key P_AGG and the parallel
 * executor emit zero rows? */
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
#include "parallel.h"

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
static APlan* mk_agg(APlan* kid, const char* fn, const char* arg, const char* grp){
    APlan* p = pl_new(P_AGG);
    ASqlExpr* c = sx_new(); c->kind = SX_FUNC; c->col = strdup(fn);
    c->args[0] = sx_tag(arg); c->nargs = 1;
    if (grp){ c->args[1] = sx_tag(grp); c->nargs = 2; }
    p->kids[0] = kid; p->cond = c; return p;
}
static APlan* mk_agg_hash(APlan* kid, const char* fn, const char* arg,
                          const char** gkeys, u32 ng){
    APlan* p = pl_new(P_AGG_HASH);
    ASqlExpr* c = sx_new(); c->kind = SX_FUNC; c->col = strdup(fn);
    c->args[0] = sx_tag(arg); c->nargs = 1;
    for (u32 i = 0; i < ng; i++){ c->args[1+i] = sx_tag(gkeys[i]); c->nargs++; }
    p->kids[0] = kid; p->cond = c; return p;
}

typedef struct { u64 n; u64 k[16]; u64 v[16]; } TS;
static void ts_reset(TS* s){ memset(s, 0, sizeof *s); }
static int tsink(void* ctx, const AExecOut* o){
    TS* s = (TS*)ctx;
    for (u32 i = 0; i < o->n && s->n < 16; i++){
        s->k[s->n] = o->rows[i].key; s->v[s->n] = o->rows[i].val; s->n++;
    }
    return 0;
}

int main(void){
    g_env = a_env_sim_new(0x0A11EC7, 4242);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024; cfg.retain_versions = 64;
    g_db = a_db_open(g_env, "/tmp/alecto-qa-probes/probeAdb", &cfg);
    if (!g_db){ printf("open failed\n"); return 1; }

    u64 t_empty = 5;   /* nothing seeded: empty table */

    APlan* pa = mk_agg(mk_scan(t_empty), "count", "v", "k");
    TS sa; ts_reset(&sa);
    int rc1 = a_exec_run(g_db, pa, 0, tsink, &sa);
    printf("P_AGG      (1-key GROUP BY, empty): rc=%d rows=%llu\n",
           rc1, (unsigned long long)sa.n);

    const char* gk[2] = { "k", "v" };
    APlan* ph = mk_agg_hash(mk_scan(t_empty), "count", "v", gk, 2);
    TS sh; ts_reset(&sh);
    int rc2 = a_exec_run(g_db, ph, 0, tsink, &sh);
    printf("P_AGG_HASH (2-key GROUP BY, empty): rc=%d rows=%llu", rc2,
           (unsigned long long)sh.n);
    if (sh.n) printf("  <-- SPURIOUS row (k=%llu, v=%llu)",
                     (unsigned long long)sh.k[0], (unsigned long long)sh.v[0]);
    printf("\n");

    AParallelCfg pc; memset(&pc, 0, sizeof pc);
    pc.workers = 2;
    AParallel* par = a_parallel_init(&pc);
    TS sp; ts_reset(&sp);
    int rc3 = a_parallel_exec(par, g_db, pa, 0, tsink, &sp);
    printf("parallel   (grouped P_AGG, empty):  rc=%d rows=%llu\n",
           rc3, (unsigned long long)sp.n);

    printf("VERDICT: ");
    if (sh.n != 0 && sa.n == 0 && sp.n == 0)
        printf("BUG CONFIRMED — P_AGG_HASH emits %llu row(s) for an empty "
               "grouped input where P_AGG and parallel emit 0\n",
               (unsigned long long)sh.n);
    else printf("no divergence\n");
    return 0;
}
