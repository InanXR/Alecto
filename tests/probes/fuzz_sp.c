/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* serial-vs-parallel differential over randomized plans in the shapes
 * shape_ok accepts: scan -> [filter]* -> [project]? -> [agg]? -> [having]? */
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

static AEnv* g_env; static ADb* g_db; static AParallel* g_par;

static ASqlExpr* sx_new(void){ return (ASqlExpr*)calloc(1,sizeof(ASqlExpr)); }
static ASqlExpr* sx_num(u64 x){ ASqlExpr* e=sx_new(); e->kind=SX_NUM; e->num=x; return e; }
static ASqlExpr* sx_tag(const char* t){ ASqlExpr* e=sx_new(); e->kind=SX_COL; e->col=strdup(t); return e; }
static ASqlExpr* sx_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e=sx_new(); e->kind=SX_BINOP; e->op=(ASqlOp)op; e->l=l; e->r=r; return e; }
static APlan* pl_new(APlanKind k){ APlan* p=(APlan*)calloc(1,sizeof(APlan)); p->kind=k; return p; }
extern u64 a_sql_band(u64);

static int db_put(ADb* db, u64 tid, const u64* k, const u64* v, u64 n){
    u64 band = a_sql_band(tid); AWalOp ops[32]; u64 done=0;
    while (done<n){ u32 b=0;
        while (b<32 && done+b<n){ ops[b].op=AWAL_PUT; ops[b].k=band|k[done+b]; ops[b].v=v[done+b]; b++; }
        u64 tx; if (a_db_commit(db,b,ops,&tx)!=A_OK) return -1; done+=b; }
    return 0;
}

typedef struct { u64 n; u64 k[4096]; u64 v[4096]; u32 nb; struct { u64 aval; u32 an; } b[64]; } TS;
static void ts_reset(TS* s){ memset(s,0,sizeof *s); }
static int tsink(void* ctx, const AExecOut* o){
    TS* s=(TS*)ctx;
    for (u32 i=0;i<o->n && s->n<4096;i++){ s->k[s->n]=o->rows[i].key; s->v[s->n]=o->rows[i].val; s->n++; }
    if (s->nb<64){ s->b[s->nb].aval=o->agg_val; s->b[s->nb].an=o->agg_n; s->nb++; }
    return 0;
}

static const char* aggs[] = { "sum", "count", "min", "max", "avg" };

int main(void){
    g_env = a_env_sim_new(0x0A11EC7, 555);
    ADbCfg cfg; memset(&cfg,0,sizeof cfg);
    cfg.pool_pages=2048; cfg.retain_versions=64;
    g_db = a_db_open(g_env, "/tmp/alecto-qa-probes/fspdb", &cfg);
    if (!g_db){ printf("open failed\n"); return 1; }
    AParallelCfg pc; memset(&pc,0,sizeof pc); pc.workers=4; pc.queue_depth=16;
    g_par = a_parallel_init(&pc);
    if (!g_par){ printf("par failed\n"); return 1; }

    ARng r = a_rng_seed(2026, 12);
    u64 t1 = 21;
    static u64 sk[3000], sv[3000];
    for (int i=0;i<3000;i++){ sk[i]=(u64)i; sv[i]=a_rng_next(&r)%100000; }
    if (db_put(g_db,t1,sk,sv,3000)){ printf("seed failed\n"); return 1; }
    u64 t2 = 22;
    static u64 ek[1];  ek[0]=1;
    /* an EMPTY table for empty-input shapes */
    if (db_put(g_db,t2,ek,ek,0)){ }

    int mism = 0, ran = 0;
    for (int t=0;t<400;t++){
        int use_empty = (t % 7) == 0;
        u64 tid = use_empty ? t2 : t1;
        APlan* scan = pl_new((t&1)?P_SCAN_JIT:P_SCAN_BTREE);
        scan->table_id = tid;
        u64 band=a_sql_band(tid);
        scan->lo=band; scan->hi=band|0xFFFFFFFFFFull;

        /* random cond */
        ASqlExpr* cond=NULL;
        int nconj = (int)(a_rng_next(&r)%3);
        for (int c=0;c<=nconj;c++){
            u64 n1 = a_rng_next(&r)%100000;
            ASqlExpr* e;
            int shape = (int)(a_rng_next(&r)%5);
            if (shape==0) e = sx_bin(SOP_LT, sx_tag("v"), sx_num(n1));
            else if (shape==1) e = sx_bin(SOP_GT, sx_tag("k"), sx_num(n1%3000));
            else if (shape==2) e = sx_bin(SOP_EQ, sx_bin(SOP_MOD,sx_tag("v"),sx_num(3)), sx_num(1));
            else if (shape==3) e = sx_bin(SOP_LE, sx_bin(SOP_ADD,sx_tag("k"),sx_num(n1%3000)), sx_num(100000));
            else e = sx_bin(SOP_NE, sx_bin(SOP_MUL,sx_tag("v"),sx_num(2)), sx_num(n1));
            cond = cond ? sx_bin(SOP_AND, cond, e) : e;
        }
        scan->cond = cond;

        APlan* root = scan;
        /* maybe a filter above */
        if (a_rng_next(&r)&1){
            APlan* f = pl_new(P_FILTER);
            f->cond = sx_bin(SOP_GT, sx_tag("v"), sx_num(a_rng_next(&r)%100000));
            f->kids[0] = root; root = f;
        }
        int want_agg = (int)(a_rng_next(&r)%3); /* 0 none, 1 bare, 2 grouped */
        const char* fn = aggs[a_rng_next(&r)%5];
        if (want_agg){
            APlan* ag = pl_new(want_agg==2 ? P_AGG : P_AGG);
            ASqlExpr* c = sx_new(); c->kind=SX_FUNC; c->col=strdup(fn);
            c->args[0] = sx_tag((a_rng_next(&r)&1)?"v":"k"); c->nargs=1;
            if (want_agg==2){ c->args[1]=sx_tag("k"); c->nargs=2; }
            ag->cond=c; ag->kids[0]=root; root=ag;
            if ((a_rng_next(&r)&3)==0){
                APlan* h = pl_new(P_FILTER);
                h->cond = sx_bin(SOP_GT, sx_tag("v"), sx_num(a_rng_next(&r)%100));
                h->kids[0]=root; root=h;
            }
        } else if ((a_rng_next(&r)&3)==0){
            APlan* pj = pl_new(P_PROJECT);
            ASqlExpr* c = sx_new(); c->kind=SX_FUNC; c->col=strdup("proj");
            c->args[0]=sx_tag("k"); c->args[1]=sx_bin(SOP_ADD,sx_tag("v"),sx_num(1)); c->nargs=2;
            pj->cond=c; pj->kids[0]=root; root=pj;
        }

        TS a; ts_reset(&a);
        int rc1 = a_exec_run(g_db, root, 0, tsink, &a);
        TS b; ts_reset(&b);
        int rc2 = a_parallel_exec(g_par, g_db, root, 0, tsink, &b);
        ran++;
        int bad = 0;
        if (rc1 != rc2) bad = 1;
        else if (a.n != b.n) bad = 1;
        else for (u64 i=0;i<a.n && !bad;i++)
            if (a.k[i]!=b.k[i] || a.v[i]!=b.v[i]) bad = 1;
        if (bad){
            mism++;
            printf("MISMATCH t=%d rc %d/%d rows %llu/%llu empty=%d agg=%d fn=%s\n",
                   t, rc1, rc2, (unsigned long long)a.n, (unsigned long long)b.n,
                   use_empty, want_agg, want_agg?fn:"-");
            if (mism>=6) { /* leak the plan; done */ break; }
        }
    }
    printf("serial-vs-parallel fuzz: %d runs, %d mismatches\n", ran, mism);
    return 0;
}
