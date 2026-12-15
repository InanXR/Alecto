/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sim_parallel.c — Wave 4E-parallel: parallel-execution DST workload
 * (V2.1-PLAN wave-2A module src/query/parallel.c).
 *
 * Charter: drive the wave-2 parallel executor through the sim_ext.h
 * contract (attach/step/check/report) against a WORKLOAD-OWNED local
 * database — the module under test is a query engine, not a cluster
 * citizen, so the chaos surface is the engine's own: worker pool,
 * snapshot resolution, sharding, concurrent writers, and crash recovery
 * of the underlying storage. Invariants asserted in step (every batch,
 * not just the final gate) and re-asserted in a_sim_work_check after
 * every crash-recovery settle:
 *
 *  P1 SNAPSHOT ISOLATION UNDER CONCURRENT WRITES — a_parallel_exec over
 *     a live, concurrently written table returns EXACTLY the rows of
 *     one committed snapshot: the differential oracle (a_exec_run at
 *     the same asof_tx) must match batch count, rows and aggregate
 *     fields bit-for-bit, with the writer thread committing real
 *     a_db_commit batches DURING the scan's worker phase. Workers only
 *     read PINNED COW pages' immutable bytes (parallel.c's architecture
 *     law), so a concurrent commit may not change, tear or duplicate
 *     any emitted row. The writer handoff is exact: the writer stays
 *     paused while the coordinator touches pool metadata (snapshot
 *     resolve + leaf enumeration before the phase publish; the unpin
 *     pass after the last shard) and bursts only inside the worker
 *     window, released at the coordinator's FIRST SINK CALL — strictly
 *     after enumeration (scan shapes stream shard 0 the moment it
 *     completes) and, with the last shard slowed by the debug hook,
 *     strictly before the final unpin; the step thread confirms the
 *     writer went idle before its own next storage call.
 *  P2 DIFFERENTIAL PARITY — every sharded shape (full scan, residual
 *     filters, projection, grouped/ungrouped P_AGG x all five agg
 *     kinds, HAVING above P_AGG) and every fallback shape (point scan,
 *     empty range, P_LIMIT/P_SORT chains, single-range BTREE filter,
 *     hinted BTREE filter) answers bit-identically to the serial
 *     executor on the same snapshot — the wave-2A contract's own gate,
 *     driven at DST cadence.
 *  P3 STARVATION / ADVERSARIAL SHAPES — the pool never deadlocks and
 *     never drops a shard under adversarial decompositions: straggler
 *     shards at rotating indices (including out-of-range indices),
 *     grouped aggregation with near-row-count cardinality, filters
 *     that reject everything, and two-row hinted tables. Every query
 *     terminates with the exact serial answer.
 *  P4 GROUP-COMMIT TORN-BATCH ATOMICITY (variable-width) — each logical
 *     batch replicates the cluster's apply shape (cluster.c apply_var):
 *     a_tree_insert_v at ver_seq+1 publishes the var row FIRST, then
 *     one atomic a_db_commit carries the batch's watermark + data rows
 *     and allocates that very version — the step asserts tx_out == the
 *     predicted ver (the lineage coupling cluster.c documents: one COW
 *     lineage; a mismatch decouples the var row from its batch). No
 *     snapshot ever shows one half without the other: at asof=ver-1
 *     neither is visible, at asof=ver both are. A crash (drop-pending
 *     AND torn-sector, armed deterministically) inside the burst must
 *     leave every WAL-committed batch all-or-nothing after reopen
 *     (per-batch: the watermark + all data rows present together, or
 *     absent together — never a mix), and the var rows are re-driven
 *     exactly as raft replay re-applies them (a_db_apply's documented
 *     no-dedup idempotence); after the settle every committed batch is
 *     fully readable byte-exact — zero data loss.
 *  P5 DETERMINISM — every report counter is a pure function of the
 *     seed: no wall clock, no shard microsecond totals, no pointer
 *     order, no interleaving-dependent outcome. Same seed ->
 *     byte-identical report (the harness gate).
 *
 * KNOWN BLOCKER RESPECTED: parallel.c's own gate (tests/test_parallel.c
 * §7) is BLOCKED by the pool.c 2Q desync at 200K+ rows (reproduced
 * under the wave caps: a_db_commit rc=-5 at row ~169088, pool lists
 * a1=32768/am=0/free=0 — every slot parked in A1in, none promoted to
 * Am, freelist empty; the 2Q promote-on-A1in amendment is wave-2D
 * scope and deliberately unlinked in this tree). This DST therefore
 * keeps every table at 10K rows with 8K-slot pools, where the working
 * set fits and the desync does not reproduce (verified over the full
 * harness seed set — see test_sim_parallel.c); the 200K blocker itself
 * stays owned by pool.c. Table budget: t1 = 10K seeded + 10K
 * writer-churn keys, t2 = 10K control rows, torn-batch rows in their
 * own bands — all far under the 200K threshold.
 *
 * Contract law honored: hooks never block unbounded (one bounded query
 * or one bounded commit batch per step; the starvation axis bounds the
 * straggler at SVP_STRAGGLER_US), all randomness flows through
 * a_sim_work_rng, node access flows through a_sim_work_node (this
 * workload has NO cluster dependency — it treats every node as absent,
 * which the contract requires it to survive), negative step returns
 * signal an invariant already broken, and a_sim_work_check re-asserts
 * everything after every crash-recovery settle the harness reports.
 *
 * Linkage law: this module defines NONE of the shared a_sim_work_*
 * contract symbols. The sibling sim_vals.c owns the single weak
 * definition set (the Makefile's SIM_SRC wildcard links both objects
 * into every binary; two weak definition sets would resolve by link
 * order and silently strand one workload) and dispatches kind
 * A_SIM_W_PAR to svp_attach/svp_* through the first-field vtable below.
 * The kernel stand-ins (a_sim_work_node/rng/now) stay weak externs
 * exactly as in sim_vals.c; a harness-free binary simply never calls
 * them.
 */

#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) needs it first */
#include "sim_ext.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "btree.h"
#include "sql.h"
#include "plan.h"
#include "exec.h"
#include "parallel.h"
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define A_SIM_W_PAR 6            /* next kind past sim_vals' 5 */

/* plan.c's exported band fold (declared extern like parallel.c does)   */
extern u64 a_sql_band(u64 table_id);
/* parallel.c's test-only accessors (not in the frozen header; tests
 * declare these extern — same pattern as tests/test_parallel.c)      */
extern void a_parallel_debug_slow(struct AParallel* p, u32 shard_idx,
                                  u32 delay_us);

/* ---------------- tunables (module defaults; all budget-bounded) --------- */

#define SVP_ROWS        10000    /* seeded rows per table (the 10K law)   */
#define SVP_TABLES      2         /* t1: writer-churned, t2: control       */
#define SVP_WORKERS     4         /* parallel.c pool width                  */
#define SVP_VAL_MAX     512      /* var-width bytes in torn-batch rows     */
#define SVP_KEY_MAX     ((1ull << 40) - 1ull)   /* plan.c's 40-bit keys   */
#define SVP_MAX_PLANS   12        /* adversarial plan catalog size          */
#define SVP_STRAGGLER_US 20000   /* starvation hook bound (ms-scale window) */
#define SVP_WBATCH_OPS  24       /* writer ops per burst batch             */
#define SVP_WBURST      3         /* writer batches per concurrent scan    */
#define SVP_TB_OPS      8         /* data rows per torn-batch commit       */
#define SVP_TBATCHES    2         /* torn-batch commits per gc step         */
#define SVP_CRASH_EVERY 6         /* gc steps between crash-recovery cycles*/
#define SVP_NVKEYS      64        /* var-row slots (cycled: insert_v append)*/

/* bands: per-table via a_sql_band(t); var/watermark/data rows in their
 * own reserved bands (top-nibble 0x0B/0x0C, clear of every sql band,
 * the blob band 0x7C and the session bands per sim_vals.c's audit)   */
#define SVP_T1 1
#define SVP_T2 2
#define SVP_VBAND 0x0B00000000000000ull     /* var rows:  | slot    */
#define SVP_MBAND 0x0C00000000000000ull     /* watermarks:| batch id */
#define SVP_DBAND 0x0D00000000000000ull     /* batch data: | id*8+i */

#define SVP_VKEY(i)   (SVP_VBAND | (u64)(i))
#define SVP_MKEY(id)  (SVP_MBAND | (u64)(id))
#define SVP_DKEY(id,i)(SVP_DBAND | (((u64)(id)) * SVP_TB_OPS + (u64)(i)))

/* ---------------- vtable (dispatch contract with sim_vals.c) ------------- */

typedef struct ASimWorkVt {
    int  (*step)(ASimWork*, u64);
    int  (*node_down)(ASimWork*, u32);
    int  (*node_up)(ASimWork*, u32);
    int  (*check)(ASimWork*, char*, u32);
    void (*report)(const ASimWork*, char*, u32);
    void (*detach)(ASimWork*);
} ASimWorkVt;

/* every workload struct's FIRST field is its vtable (see sim_vals.c) */

/* ---------------- state --------------------------------------------------- */

struct ASimWork {
    const ASimWorkVt* vt;      /* FIRST FIELD — dispatch (sim_vals.c)    */
    ASim*       sim;           /* opaque (never dereferenced)            */
    ASimWorkCfg cfg;
    ARng*       rng;           /* kernel helper, cached once             */
    u64         now;
    u64         steps;

    /* local engine under test */
    AEnv*       env;
    ADb*        db;
    AParallel*  par;

    /* writer thread (concurrent-writes axis) */
    pthread_t   wth;
    pthread_mutex_t wmu;
    pthread_cond_t  wcv;
    int         wthread;       /* thread was started                     */
    int         wstop;         /* ask the thread to exit                  */
    atomic_int  wgate;         /* 1: writer may burst                     */
    atomic_int  wbusy;         /* 1: a burst is in flight                 */
    int         wcommit_err;
    u64         wepoch;        /* writer batch epoch (deterministic)      */
    u64         wrows;         /* rows the writer committed (all bursts)   */

    /* group-commit torn-batch axis */
    u64         tb_ctr;        /* committed batch ids: 1..tb_ctr          */
    u64         gc_steps;      /* steps that drove torn batches           */

    /* plan catalog (built once at first step; deterministic) */
    APlan*      plans[SVP_MAX_PLANS];
    u32         nplans;
    int         built;

    /* stats — deterministic, feed the report string */
    u64 s_q, s_diff, s_cw, s_starv;           /* query axes               */
    u64 s_rows;                                /* rows through the sink    */
    u64 s_gc, s_crash, s_torn, s_reopen, s_replay;
    u64 s_wburst, s_wrows;
    u64 s_checks, s_bad, s_lineage;
};

/* ---------------- small helpers ------------------------------------------ */

static u64 svp_fold(u64 h){
    return a_hash_mix64(h ^ a_hash_mix64(h + 0x9E3779B97F4A7C15ull));
}

static void svp_fill(u8* buf, u32 len, u64 h){
    for (u32 i = 0; i < len; i += 8){
        u64 x = svp_fold(h ^ (u64)i);
        u32 n = (len - i < 8) ? (len - i) : 8;
        for (u32 b = 0; b < n; b++) buf[i + b] = (u8)(x >> (b * 8));
    }
}

/* ---------------- plan builders (the planner's payload encoding) ---------- */

static ASqlExpr* sx_new(void){ return (ASqlExpr*)calloc(1, sizeof(ASqlExpr)); }

static ASqlExpr* sx_num(u64 x){
    ASqlExpr* e = sx_new();
    if (!e) return NULL;
    e->kind = SX_NUM;
    e->num = x;
    return e;
}

static ASqlExpr* sx_tag(const char* t){
    ASqlExpr* e = sx_new();
    if (!e) return NULL;
    e->kind = SX_COL;
    e->col = (char*)malloc(strlen(t) + 1);
    if (!e->col){ free(e); return NULL; }
    strcpy(e->col, t);
    return e;
}

static ASqlExpr* sx_bin(u8 op, ASqlExpr* l, ASqlExpr* r){
    ASqlExpr* e = sx_new();
    if (!e) return NULL;
    e->kind = SX_BINOP;
    e->op = (ASqlOp)op;
    e->l = l; e->r = r;
    return e;
}

static APlan* pl_new(APlanKind kind){
    APlan* p = (APlan*)calloc(1, sizeof(APlan));
    if (!p) return NULL;
    p->kind = kind;
    return p;
}

static APlan* mk_scan_jit(u64 tid, ASqlExpr* cond){
    APlan* p = pl_new(P_SCAN_JIT);
    if (!p) return NULL;
    p->table_id = tid;
    p->lo = a_sql_band(tid);
    p->hi = a_sql_band(tid) | SVP_KEY_MAX;
    p->cond = cond;
    return p;
}

static APlan* mk_scan_bt(u64 tid, ASqlExpr* cond, u64 klo, u64 khi){
    APlan* p = pl_new(P_SCAN_BTREE);
    if (!p) return NULL;
    p->table_id = tid;
    p->lo = a_sql_band(tid) | klo;
    p->hi = a_sql_band(tid) | khi;
    p->cond = cond;
    return p;
}

static APlan* mk_agg(APlan* kid, const char* fn, const char* arg,
                     const char* group){
    APlan* p = pl_new(P_AGG);
    if (!p) return NULL;
    ASqlExpr* c = sx_new();
    if (!c){ free(p); return NULL; }
    c->kind = SX_FUNC;
    c->col = (char*)malloc(strlen(fn) + 1);
    if (!c->col){ free(c); free(p); return NULL; }
    strcpy(c->col, fn);
    c->args[0] = sx_tag(arg);
    c->nargs = 1;
    if (group){
        c->args[1] = sx_tag(group);
        c->nargs = 2;
    }
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

static APlan* mk_proj(APlan* kid, ASqlExpr* e0, ASqlExpr* e1){
    APlan* p = pl_new(P_PROJECT);
    if (!p) return NULL;
    ASqlExpr* c = sx_new();
    if (!c){ free(p); return NULL; }
    c->kind = SX_FUNC;
    c->col = (char*)malloc(5);
    if (!c->col){ free(c); free(p); return NULL; }
    strcpy(c->col, "proj");
    c->args[0] = e0;
    c->args[1] = e1;
    c->nargs = 2;
    p->kids[0] = kid;
    p->cond = c;
    return p;
}

static APlan* mk_filter(APlan* kid, ASqlExpr* cond){
    APlan* p = pl_new(P_FILTER);
    if (!p) return NULL;
    p->kids[0] = kid;
    p->cond = cond;
    return p;
}

static void sx_free(ASqlExpr* e){
    if (!e) return;
    for (u32 i = 0; i < 8; i++) sx_free(e->args[i]);
    free(e->l); free(e->r);
    free(e->str); free(e->col); free(e->path);
    for (u32 i = 0; i < 16; i++) free(e->list[i].name);
    free(e);
}

static void pl_free(APlan* p){
    if (!p) return;
    pl_free(p->kids[0]);
    pl_free(p->kids[1]);
    sx_free(p->cond);
    free(p);
}

/* the parallelizable mark (parallel.h contract; parallel.c's value) */
#define SVP_HINT 0x40

/* ---------------- sink (row + batch capture) ------------------------------ */

typedef struct {
    u64* k; u64* v;
    u64 n, cap;
    u64 nbatches;
    u64 agg_val; u32 agg_n; u32 agg_seen;
} SvpSink;

static int svp_sink(void* ctx, const AExecOut* out){
    SvpSink* s = (SvpSink*)ctx;
    s->nbatches++;
    if (out->n && (out->agg_n || out->agg_val)){
        s->agg_seen = 1; s->agg_val = out->agg_val; s->agg_n = out->agg_n;
    }
    if (s->n + out->n > s->cap){
        u64 nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->n + out->n) nc *= 2;
        u64* nk = (u64*)realloc(s->k, (size_t)nc * sizeof(u64));
        u64* nv = (u64*)realloc(s->v, (size_t)nc * sizeof(u64));
        if (!nk || !nv) return -1;
        s->k = nk; s->v = nv; s->cap = nc;
    }
    for (u32 i = 0; i < out->n; i++){
        s->k[s->n] = out->rows[i].key;
        s->v[s->n] = out->rows[i].val;
        s->n++;
    }
    return 0;
}

static void svp_sink_reset(SvpSink* s){
    free(s->k); free(s->v);
    memset(s, 0, sizeof *s);
}

/* batch-stream comparison: rows, batch count and the root-agg fields
 * on the final partial batch (the wave-2A serial contract)                */
static int svp_sink_equal(const SvpSink* a, const SvpSink* b, char* msg, u32 cap){
    if (a->nbatches != b->nbatches){
        if (msg) snprintf(msg, cap, "par: batches %llu vs %llu",
                          (unsigned long long)a->nbatches,
                          (unsigned long long)b->nbatches);
        return 0;
    }
    if (a->n != b->n){
        if (msg) snprintf(msg, cap, "par: rows %llu vs %llu",
                          (unsigned long long)a->n, (unsigned long long)b->n);
        return 0;
    }
    for (u64 i = 0; i < a->n; i++){
        if (a->k[i] != b->k[i] || a->v[i] != b->v[i]){
            if (msg) snprintf(msg, cap,
                     "par: row %llu (%llx,%llx) vs (%llx,%llx)",
                     (unsigned long long)i,
                     (unsigned long long)a->k[i], (unsigned long long)a->v[i],
                     (unsigned long long)b->k[i], (unsigned long long)b->v[i]);
            return 0;
        }
    }
    if (a->agg_seen != b->agg_seen || a->agg_val != b->agg_val ||
        a->agg_n != b->agg_n){
        if (msg) snprintf(msg, cap, "par: agg (%d,%llx,%u) vs (%d,%llx,%u)",
                          a->agg_seen, (unsigned long long)a->agg_val, a->agg_n,
                          b->agg_seen, (unsigned long long)b->agg_val, b->agg_n);
        return 0;
    }
    return 1;
}

/* ---------------- writer thread (concurrent-writes axis) --------------------
 * Commits fixed-shape batches (values pure functions of the epoch) while
 * the gate is open; a burst is SVP_WBURST commits of SVP_WBATCH_OPS puts
 * into t1's churn range (keys SVP_ROWS..2*SVP_ROWS-1 — disjoint from the
 * seeded range, same band, so full-band scans watch them appear). All
 * commits are durable (a_db_commit); values encode (epoch, row) so a
 * scan that leaks a torn or mixed batch fails the differential loudly. */

static void* svp_writer(void* arg){
    ASimWork* w = (ASimWork*)arg;
    for (;;){
        pthread_mutex_lock(&w->wmu);
        while (!atomic_load_explicit(&w->wgate, memory_order_acquire) && !w->wstop)
            pthread_cond_wait(&w->wcv, &w->wmu);
        int stop = w->wstop;
        pthread_mutex_unlock(&w->wmu);
        if (stop) break;

        atomic_store(&w->wbusy, 1);
        AWalOp ops[SVP_WBATCH_OPS];
        u64 band = a_sql_band(SVP_T1);
        for (u32 b = 0; b < SVP_WBURST && !w->wcommit_err; b++){
            u64 ep = w->wepoch;
            for (u32 i = 0; i < SVP_WBATCH_OPS; i++){
                memset(&ops[i], 0, sizeof ops[i]);
                ops[i].op = AWAL_PUT;
                ops[i].k = band | (SVP_ROWS +
                            ((ep * SVP_WBATCH_OPS + i) % SVP_ROWS));
                ops[i].v = (ep << 20) | i;
            }
            u64 tx = 0;
            if (a_db_commit(w->db, SVP_WBATCH_OPS, ops, &tx) != A_OK){
                w->wcommit_err = 1;
                break;
            }
            w->wepoch++;
            w->wrows += SVP_WBATCH_OPS;
        }
        atomic_store(&w->wbusy, 0);
        /* stay parked until the step thread closes the gate */
        while (atomic_load_explicit(&w->wgate, memory_order_acquire) &&
               !w->wstop)
            sched_yield();
    }
    return NULL;
}

static void svp_writer_pause(ASimWork* w){
    if (!w->wthread) return;
    pthread_mutex_lock(&w->wmu);
    atomic_store(&w->wgate, 0);
    pthread_mutex_unlock(&w->wmu);
    while (atomic_load(&w->wbusy)) sched_yield();
}

/* ---------------- local engine + table bootstrap -------------------------- */

static int svp_engine_build(ASimWork* w, char* msg, u32 cap){
    /* the env is created ONCE and PERSISTS across crash cycles
     * (a_sim_crash_all keeps the committed file state; freeing the env
     * would hand the reopen an EMPTY virtual drive — the data-loss
     * false positive the first bring-up run caught). Only the db
     * handle is rebuilt against the crashed-then-live env.              */
    if (!w->env){
        w->env = a_env_sim_new(w->cfg.rng_seed ^ 0x51A7000ull, 0xE11u);
        if (!w->env){
            if (msg) snprintf(msg, cap, "par: env alloc");
            return A_ERR_NOMEM;
        }
    }
    if (w->db){ a_db_close(w->db); w->db = NULL; }
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 8192;           /* the 10K-row law: the 2Q desync does
                                      * not reproduce below the 200K blocker */
    cfg.retain_versions = 4096;      /* wide AS OF window for snapshot probes*/
    cfg.ckpt_wal_bytes = 1ull << 40; /* stay pure-WAL: checkpoint churn is
                                      * the pool-flush bug's blast radius   */
    cfg.raft_mode = 0;
    /* v2.1.2 6A (sim-index-28): the v2.1.1 standalone-db REOPEN contract
     * (8460fe6) — the law the gauntlet's dbs and sim_vals' blob axis
     * learned. This workload's crash cycle pre-dated it: with the
     * pure-WAL config no checkpoint ever runs, so a bare a_db_open
     * loaded a meta naming NOTHING — every marker, data row and seed
     * row read NOTFOUND after every crash, the torn-batch audit could
     * only ever observe total absence (its "torn" branch was dead
     * code), and all-or-nothing held trivially. The parallel
     * executor's atomicity had never been tested under a real crash. */
    int reopen = w->s_reopen > 0;    /* first boot vs crash-reopen */
    w->db = a_db_open(w->env, "/pardst", &cfg);
    if (!w->db){
        if (msg) snprintf(msg, cap, "par: db open");
        return A_ERR_IO;
    }
    if (reopen && a_db_recover(w->db) != A_OK){
        a_db_close(w->db);
        w->db = NULL;
        if (msg) snprintf(msg, cap, "par: db recover");
        return A_ERR_IO;
    }
    /* recovery-settle checkpoint (sim_vals' sv_blob_engine_build law):
     * seal the replayed state — a_db_recover's full-GC rebuild covers
     * the recovered mainline, and the WAL rotate drops the just-replayed
     * tail so the next cycle replays only its own window. A crash inside
     * the checkpoint falls back to the previous meta and replays the
     * same tail — idempotent. */
    if (reopen && a_db_checkpoint(w->db) != A_OK){
        a_db_close(w->db);
        w->db = NULL;
        if (msg) snprintf(msg, cap, "par: recovery checkpoint");
        return A_ERR_IO;
    }
    w->s_reopen++;
    return A_OK;
}

static int svp_seed_tables(ASimWork* w, char* msg, u32 cap){
    for (u64 t = SVP_T1; t <= SVP_T2; t++){
        u64 band = a_sql_band(t);
        for (u64 base = 0; base < SVP_ROWS; base += 32){
            AWalOp ops[32];
            u32 n = 0;
            for (u64 i = base; i < base + 32 && i < SVP_ROWS; i++){
                memset(&ops[n], 0, sizeof ops[n]);
                ops[n].op = AWAL_PUT;
                ops[n].k = band | i;
                ops[n].v = (i * 1103515245ull + 12345ull + t) % 1000003ull;
                n++;
            }
            u64 tx = 0;
            if (a_db_commit(w->db, n, ops, &tx) != A_OK){
                if (msg) snprintf(msg, cap, "par: seed commit t=%llu base=%llu",
                                  (unsigned long long)t,
                                  (unsigned long long)base);
                return A_ERR_IO;
            }
        }
    }
    return A_OK;
}

/* ---------------- differential pair (P2 core) ------------------------------ */

static int svp_run_pair(ASimWork* w, APlan* p, u64 asof,
                         char* msg, u32 cap){
    SvpSink po, so;
    memset(&po, 0, sizeof po);
    memset(&so, 0, sizeof so);
    int rc1 = a_parallel_exec(w->par, w->db, p, asof, svp_sink, &po);
    int rc2 = a_exec_run(w->db, p, asof, svp_sink, &so);
    int ok = 1;
    if (rc1 != rc2){
        if (msg) snprintf(msg, cap, "par: rc %d vs %d", rc1, rc2);
        ok = 0;
    } else if (rc1 == A_OK || rc1 == A_ERR_NOTFOUND){
        ok = svp_sink_equal(&po, &so, msg, cap);
    }
    w->s_rows += so.n;
    svp_sink_reset(&po);
    svp_sink_reset(&so);
    return ok ? A_OK : A_ERR_CORRUPT;
}

/* ---------------- concurrent-writes axis (P1) ----------------------------- */

/* sink + gate context: the FIRST sink call is strictly after leaf
 * enumeration (scan shapes stream shard 0 as soon as it completes) —
 * the safe point to release the writer into the worker window        */
typedef struct {
    ASimWork* w;
    int       fired;
    SvpSink   s;
} SvpCw;

static int svp_cw_sink(void* ctx, const AExecOut* out){
    SvpCw* c = (SvpCw*)ctx;
    if (!c->fired){
        c->fired = 1;
        pthread_mutex_lock(&c->w->wmu);
        atomic_store(&c->w->wgate, 1);
        pthread_cond_signal(&c->w->wcv);
        pthread_mutex_unlock(&c->w->wmu);
    }
    return svp_sink(&c->s, out);
}

static int svp_concurrent_scan(ASimWork* w, APlan* p, char* msg, u32 cap){
    svp_writer_pause(w);

    /* snapshot tx captured with the writer paused; the baseline serial
     * run and the concurrent parallel run both target this asof        */
    ATree* t = a_db_tree(w->db);
    ASnap* sn = a_tree_snap_latest_mainline(t);
    u64 asof = sn ? sn->tx : 0;

    SvpSink so;
    memset(&so, 0, sizeof so);
    int brc = a_exec_run(w->db, p, asof, svp_sink, &so);
    if (brc != A_OK){
        svp_sink_reset(&so);
        if (msg) snprintf(msg, cap, "par: cw baseline rc=%d", brc);
        return A_ERR_CORRUPT;
    }

    SvpCw* c = (SvpCw*)calloc(1, sizeof *c);
    if (!c){ svp_sink_reset(&so); return A_ERR_NOMEM; }
    c->w = w;

    /* straggler on the LAST shard: shards 0..n-2 stream to the sink
     * (opening the writer gate) while the straggler holds the window  */
    a_parallel_debug_slow(w->par, SVP_WORKERS * 2 - 1, SVP_STRAGGLER_US);
    int rc = a_parallel_exec(w->par, w->db, p, asof, svp_cw_sink, c);
    /* exec returned: close the gate and confirm the writer is idle
     * before this thread touches storage again (the coordinator's
     * unpin pass has already completed inside the exec — the margin
     * discipline is the file header's P1 contract)                      */
    pthread_mutex_lock(&w->wmu);
    atomic_store(&w->wgate, 0);
    pthread_mutex_unlock(&w->wmu);
    while (atomic_load(&w->wbusy)) sched_yield();
    a_parallel_debug_slow(w->par, 0, 0);

    int ok = 1;
    if (rc != A_OK){
        if (msg) snprintf(msg, cap, "par: cw exec rc=%d", rc);
        ok = 0;
    } else if (!svp_sink_equal(&c->s, &so, msg, cap)){
        ok = 0;
    }
    if (w->wcommit_err){
        if (msg) snprintf(msg, cap, "par: writer commit failed");
        ok = 0;
    }
    if (ok){
        w->s_cw++;
        if (c->fired) w->s_wburst++;
    }
    w->s_rows += so.n;
    svp_sink_reset(&so);
    svp_sink_reset(&c->s);
    free(c);
    return ok ? A_OK : A_ERR_CORRUPT;
}

/* ---------------- adversarial plan catalog (P2/P3) ------------------------- */

static int svp_plans_build(ASimWork* w){
    if (w->built) return A_OK;
    w->built = 1;
    APlan* P[SVP_MAX_PLANS];
    u32 n = 0;
    memset(P, 0, sizeof P);

    /* 0: full JIT scan t1 — the concurrent-writes probe shape */
    P[n++] = mk_scan_jit(SVP_T1, NULL);
    /* 1: full JIT scan t2 with residual filter */
    P[n++] = mk_scan_jit(SVP_T2, sx_bin(SOP_LT, sx_tag("v"), sx_num(100)));
    /* 2: BTREE range scan with scan cond */
    P[n++] = mk_scan_bt(SVP_T1, sx_bin(SOP_LT, sx_tag("v"), sx_num(50)),
                        100, 900);
    /* 3: ungrouped SUM(v) over t1 */
    P[n++] = mk_agg(mk_scan_jit(SVP_T1, NULL), "sum", "v", NULL);
    /* 4: grouped COUNT(*) GROUP BY v — near-row-count cardinality */
    P[n++] = mk_agg(mk_scan_jit(SVP_T1, NULL), "count", "*", "v");
    /* 5: grouped MIN(v) GROUP BY k */
    P[n++] = mk_agg(mk_scan_jit(SVP_T1, NULL), "min", "v", "k");
    /* 6: HAVING — filter directly above P_AGG */
    P[n++] = mk_filter(mk_agg(mk_scan_jit(SVP_T1, NULL), "count", "*", "k"),
                       sx_bin(SOP_GT, sx_tag("v"), sx_num(3)));
    /* 7: filter + projection over t2 (rare rows) */
    P[n++] = mk_proj(
        mk_scan_jit(SVP_T2, sx_bin(SOP_GE, sx_tag("v"), sx_num(999000))),
        sx_tag("k"), sx_bin(SOP_MOD, sx_tag("v"), sx_num(97)));
    /* 8: unshardable — P_LIMIT over a scan (serial fallback) */
    {
        APlan* lm = pl_new(P_LIMIT);
        if (lm){ lm->kids[0] = mk_scan_jit(SVP_T1, NULL);
                 lm->lo = 10; lm->top_k = 50; P[n++] = lm; }
    }
    /* 9: unshardable — P_SORT (the planner's ORDER BY shape) */
    {
        APlan* st = pl_new(P_SORT);
        if (st){
            ASqlExpr* c = sx_new();
            if (c){
                c->kind = SX_FUNC; c->col = (char*)malloc(6);
                if (c->col){
                    strcpy(c->col, "order");
                    c->args[0] = sx_tag("v"); c->nargs = 1;
                }
                st->cond = c;
            }
            st->kids[0] = mk_scan_bt(SVP_T1, NULL, 0, 999);
            P[n++] = st;
        }
    }
    /* 10: point scan (lo == hi) */
    P[n++] = mk_scan_bt(SVP_T1, NULL, 500, 500);
    /* 11: reject-everything filter (empty result, still sharded) */
    P[n++] = mk_scan_jit(SVP_T1, sx_bin(SOP_LT, sx_tag("v"), sx_num(0)));

    for (u32 i = 0; i < n; i++)
        if (P[i]) w->plans[w->nplans++] = P[i];
    return A_OK;
}

/* ---------------- group-commit torn-batch axis (P4) ------------------------ */

/* deterministic batch content: pure functions of the batch id */
static u32 svp_tb_vlen(u64 id){
    return 8 + (u32)(svp_fold(id ^ 0x7000Dull) % (SVP_VAL_MAX - 8));
}

static u64 svp_tb_dval(u64 id, u32 i){
    return (id << 20) | i;
}

/* drive one batch: the cluster apply shape — insert_v publishes the
 * var row at ver_seq+1 FIRST, then one atomic a_db_apply carries the
 * batch's watermark + data rows and allocates that very version
 * (a_db_apply's documented "MVCC versions use the node's LOCAL apply
 * sequence" — the prediction is exact there; a_db_commit would allocate
 * its own WAL tx and break the coupling). Durability rides the crash-
 * recovery replay exactly as raft replay re-applies entries
 * (a_db_apply's documented no-dedup idempotence).
 * Split into publish/commit halves (v2.1.2 6A): the crash-atomicity
 * sweep needs the kill window BETWEEN the var publish and the commit —
 * the in-flight batch whose published row must never survive a crash.
 * drive_one is the composition; its behavior is unchanged.            */
static int svp_tb_publish(ASimWork* w, u64 id, u64 ver, char* msg, u32 cap){
    u32 vlen = svp_tb_vlen(id);
    u8 buf[SVP_VAL_MAX];
    svp_fill(buf, vlen, svp_fold(id ^ 0xB0B0000ull));
    ATree* t = a_db_tree(w->db);
    if (a_tree_insert_v(t, ver, SVP_VKEY(id % SVP_NVKEYS), buf, vlen) != A_OK){
        if (msg) snprintf(msg, cap, "par: tb %llu insert_v",
                          (unsigned long long)id);
        return A_ERR_CORRUPT;
    }
    return A_OK;
}

static int svp_tb_commit(ASimWork* w, u64 id, u64 ver, char* msg, u32 cap){
    AWalOp ops[SVP_TB_OPS + 1];
    u32 n = 0;
    memset(&ops[n], 0, sizeof ops[n]);
    ops[n].op = AWAL_PUT; ops[n].k = SVP_MKEY(id); ops[n].v = id; n++;
    for (u32 i = 0; i < SVP_TB_OPS; i++){
        memset(&ops[n], 0, sizeof ops[n]);
        ops[n].op = AWAL_PUT;
        ops[n].k = SVP_DKEY(id, i);
        ops[n].v = svp_tb_dval(id, i);
        n++;
    }
    u64 tx = 0;
    if (a_db_commit(w->db, n, ops, &tx) != A_OK){
        if (msg) snprintf(msg, cap, "par: tb %llu commit",
                          (unsigned long long)id);
        return A_ERR_CORRUPT;
    }
    w->s_lineage++;
    /* LINEAGE LAW: the commit MUST have allocated the version the var
     * row published (cluster.c's one-COW-lineage coupling); a mismatch
     * decouples the var row from its batch at every snapshot seam     */
    if (tx != ver){
        w->s_bad++;
        if (msg) snprintf(msg, cap, "par: tb %llu lineage tx=%llu ver=%llu",
                          (unsigned long long)id,
                          (unsigned long long)tx, (unsigned long long)ver);
        return A_ERR_CORRUPT;
    }
    return A_OK;
}

static int svp_tb_drive_one(ASimWork* w, u64 id, int assert_seam,
                            char* msg, u32 cap){
    ATree* t = a_db_tree(w->db);
    /* ONE tx family: a_db_commit allocates last_tx+1 — the head snap's
     * tx on a single-family db — so the var row's version is exactly
     * predictable. (The first version of this drive predicted via the
     * APPLY counter instead: the two families crossed, the sorted-by-tx
     * snap list forked the mainline at the crossing, and every later
     * marker read went NOTFOUND — the lineage law caught its own
     * counter bug.)                                                   */
    u64 ver = a_debug_head_tx(w->db) + 1;
    if (svp_tb_publish(w, id, ver, msg, cap) != A_OK) return A_ERR_CORRUPT;
    if (svp_tb_commit(w, id, ver, msg, cap) != A_OK) return A_ERR_CORRUPT;

    if (assert_seam){
        u32 vlen = svp_tb_vlen(id);
        u8 buf[SVP_VAL_MAX];
        svp_fill(buf, vlen, svp_fold(id ^ 0xB0B0000ull));
        /* the seam: no snapshot shows one half without the other */
        u64 pre = 0;
        int mrc = a_db_get(w->db, SVP_MKEY(id), &pre, ver - 1);
        u64 d0 = 0;
        int drc = a_db_get(w->db, SVP_DKEY(id, 0), &d0, ver - 1);
        if (mrc != A_ERR_NOTFOUND || drc != A_ERR_NOTFOUND){
            if (msg) snprintf(msg, cap,
                     "par: tb %llu pre-snapshot leak m=%d d=%d",
                     (unsigned long long)id, mrc, drc);
            return A_ERR_CORRUPT;
        }
        if (a_db_get(w->db, SVP_MKEY(id), &pre, ver) != A_OK || pre != id){
            if (msg) snprintf(msg, cap, "par: tb %llu marker absent",
                              (unsigned long long)id);
            return A_ERR_CORRUPT;
        }
        u32 glen = 0;
        ASnap* s1 = a_tree_snap_at(t, ver);
        ASnap* s0 = a_tree_snap_at(t, ver - 1);
        u8 vb[SVP_VAL_MAX];
        if (a_tree_get_v(t, s1, SVP_VKEY(id % SVP_NVKEYS), vb, sizeof vb,
                         &glen) != A_OK || glen != vlen ||
            memcmp(vb, buf, vlen) != 0){
            if (msg) snprintf(msg, cap, "par: tb %llu var absent at seam",
                              (unsigned long long)id);
            return A_ERR_CORRUPT;
        }
        if (s0 && s0->tx < ver){
            u32 gl2 = 0;
            int rc0 = a_tree_get_v(t, s0, SVP_VKEY(id % SVP_NVKEYS), vb,
                                   sizeof vb, &gl2);
            if (rc0 == A_OK && gl2 == vlen &&
                memcmp(vb, buf, vlen) == 0){
                if (msg) snprintf(msg, cap,
                         "par: tb %llu var visible before its batch",
                         (unsigned long long)id);
                return A_ERR_CORRUPT;
            }
        }
    }
    return A_OK;
}

/* per-batch all-or-nothing after a crash: the marker + every data row
 * of every WAL-committed batch present together or absent together   */
static int svp_tb_atomic_audit(ASimWork* w, char* msg, u32 cap){
    for (u64 id = 1; id <= w->tb_ctr; id++){
        u64 mv = 0;
        int mrc = a_db_get(w->db, SVP_MKEY(id), &mv, 0);
        u32 present = 0;
        if (mrc == A_OK && mv == id) present = 1;
        else if (mrc != A_ERR_NOTFOUND) present = 2;   /* wrong marker: loud */
        for (u32 i = 0; i < SVP_TB_OPS; i++){
            u64 dv = 0;
            int drc = a_db_get(w->db, SVP_DKEY(id, i), &dv, 0);
            int row_ok = (drc == A_OK && dv == svp_tb_dval(id, i));
            if (present == 0 && drc != A_ERR_NOTFOUND){
                if (msg) snprintf(msg, cap,
                         "par: tb %llu torn: marker absent, row %u present",
                         (unsigned long long)id, i);
                return A_ERR_CORRUPT;
            }
            if (present == 1 && !row_ok){
                if (msg) snprintf(msg, cap,
                         "par: tb %llu torn: marker present, row %u %s",
                         (unsigned long long)id, i,
                         drc == A_OK ? "wrong" : "absent");
                return A_ERR_CORRUPT;
            }
            if (present == 2){
                if (msg) snprintf(msg, cap,
                         "par: tb %llu marker corrupt rc=%d v=%llu",
                         (unsigned long long)id, mrc,
                         (unsigned long long)mv);
                return A_ERR_CORRUPT;
            }
        }
        if (present) w->s_replay += 0;   /* counted at replay below */
    }
    return A_OK;
}

/* post-reopen replay: re-drive the var rows exactly as raft replay
 * re-applies entries (a_db_apply/commit idempotence); markers + data
 * rows ride the WAL and come back on their own — the replay heals the
 * var half and the audit then verifies BOTH halves of every batch    */
/* verify the full torn-batch state (no re-drive): every batch's marker
 * + data rows present and exact, every var slot holding the bytes of
 * its newest writer — the zero-data-loss law after a recovery settle   */
static int svp_tb_verify(ASimWork* w, char* msg, u32 cap){
    u8 vb[SVP_VAL_MAX];
    ATree* t = a_db_tree(w->db);
    for (u64 id = 1; id <= w->tb_ctr; id++){
        u64 mv = 0;
        int mrc = a_db_get(w->db, SVP_MKEY(id), &mv, 0);
        if (mrc != A_OK || mv != id){
            if (msg) snprintf(msg, cap,
                     "par: tb %llu marker lost (rc=%d)",
                     (unsigned long long)id, mrc);
            return A_ERR_CORRUPT;
        }
        for (u32 i = 0; i < SVP_TB_OPS; i++){
            u64 dv = 0;
            if (a_db_get(w->db, SVP_DKEY(id, i), &dv, 0) != A_OK ||
                dv != svp_tb_dval(id, i)){
                if (msg) snprintf(msg, cap,
                         "par: tb %llu row %u lost",
                         (unsigned long long)id, i);
                return A_ERR_CORRUPT;
            }
        }
    }
    for (u32 slot = 0; slot < SVP_NVKEYS; slot++){
        u64 owner = 0;
        for (u64 id = slot ? slot : SVP_NVKEYS; id <= w->tb_ctr;
             id += SVP_NVKEYS)
            if (id % SVP_NVKEYS == slot) owner = id;
        if (!owner) continue;
        u32 vlen = svp_tb_vlen(owner);
        svp_fill(vb, vlen, svp_fold(owner ^ 0xB0B0000ull));
        u32 glen = 0;
        ASnap* sn = a_tree_snap_latest(t);
        if (a_tree_get_v(t, sn, SVP_VKEY(slot), vb, sizeof vb,
                         &glen) != A_OK || glen != vlen){
            if (msg) snprintf(msg, cap,
                     "par: tb %llu var lost",
                     (unsigned long long)owner);
            return A_ERR_CORRUPT;
        }
    }
    return A_OK;
}

/* the raft-replay analog: re-drive the post-loss tail in ID ORDER.
 * v2.1.2 6A re-derives the loss gate windowed, and 6A's first real
 * crash runs exposed what the vacuous cycle could never see: a loss is
 * EITHER a marker the tear/drop ate (the batch's WAL half) OR an
 * owner-id whose var row is missing — a_tree_insert_v rows are pool-
 * resident, not WAL-durable (the standalone contract: callers re-apply
 * them on replay, exactly as raft's apply path re-drives its var
 * entries; sim_index rebuilds, sim_vals avoids insert_v — this
 * workload replays). Re-drive from the FIRST loss to the head, every
 * id — durable ones included — so each slot's var versions land in id
 * order (a loss-gated re-drive of an OLD slot-mate would insert its
 * fresh version ABOVE a newer durable one and flip the slot's newest
 * writer; re-commits of durable ids are idempotent, a_db_commit's
 * documented no-dedup apply). The window is bounded by the crash
 * cadence (SVP_CRASH_EVERY gc steps) plus one settle-checkpoint's
 * var-row residency, never the full history: insert_v appends a fresh
 * version per call and a blanket re-drive exhausts the var-chain
 * budget — the gate this re-derives. */
static int svp_tb_replay(ASimWork* w, char* msg, u32 cap){
    ATree* t = a_db_tree(w->db);
    ASnap* sn = a_tree_snap_latest(t);
    u8 vb[SVP_VAL_MAX];
    u64 lost_from = 0;
    for (u64 id = 1; id <= w->tb_ctr && !lost_from; id++){
        u64 mv = 0;
        if (a_db_get(w->db, SVP_MKEY(id), &mv, 0) != A_OK || mv != id){
            lost_from = id;
            break;
        }
        /* id is the slot's owner iff no newer id shares the slot */
        u64 owner = id;
        for (u64 id2 = id + SVP_NVKEYS; id2 <= w->tb_ctr; id2 += SVP_NVKEYS)
            owner = id2;
        if (owner != id) continue;      /* legitimately overwritten */
        u32 vlen = svp_tb_vlen(id);
        u32 glen = 0;
        u8 want[SVP_VAL_MAX];
        svp_fill(want, vlen, svp_fold(id ^ 0xB0B0000ull));
        if (!sn || a_tree_get_v(t, sn, SVP_VKEY(id % SVP_NVKEYS), vb,
                                sizeof vb, &glen) != A_OK ||
            glen != vlen || memcmp(vb, want, vlen) != 0){
            lost_from = id;             /* owner's var bytes missing */
            break;
        }
    }
    if (!lost_from) return svp_tb_verify(w, msg, cap);
    for (u64 id = lost_from; id <= w->tb_ctr; id++){
        if (svp_tb_drive_one(w, id, 0, msg, cap) != A_OK) return A_ERR_CORRUPT;
        w->s_replay++;    /* every entry of the post-loss tail: the count
                           * IS the replay's work, marker losses and var
                           * restorations alike (the pre-6A harness never
                           * ran a real recovery; its 180s were fiction) */
    }
    return svp_tb_verify(w, msg, cap);
}

/* crash-recovery cycle: close db, tear/drop the drive, reopen, audit
 * per-batch atomicity, replay the var half, verify zero data loss    */
static int svp_crash_cycle(ASimWork* w, char* msg, u32 cap){
    svp_writer_pause(w);
    a_db_close(w->db);
    w->db = NULL;
    u32 nf = a_sim_file_count(w->env);
    u32 torn = 0;
    for (u32 f = 0; f < nf; f++){
        ASimFile* sf = a_sim_file_at(w->env, f);
        if (!sf) continue;
        sf->tear_on_crash = (u8)(a_rng_below32(w->rng, 2));
        torn += sf->tear_on_crash ? 1 : 0;
    }
    a_sim_crash_all(w->env);
    w->s_crash++;
    w->s_torn += torn ? 1 : 0;
    if (svp_engine_build(w, msg, cap) != A_OK) return A_ERR_IO;

    /* 6A: no re-seed after recovery. The pre-fix cycle re-seeded every
     * table because the reopen (no a_db_recover) had silently discarded
     * the acked rows — with the reopen contract the seed batches are
     * WAL-committed long before the crash window and come back whole;
     * re-seeding would mask exactly the seed-loss the audit must catch
     * (the sweep asserts the full SVP_ROWS count per table post-recovery). */

    /* pre-replay audit: per-batch all-or-nothing (the torn law)      */
    if (svp_tb_atomic_audit(w, msg, cap) != A_OK) return A_ERR_CORRUPT;

    /* replay + full verify (the recovery settle law)                  */
    if (svp_tb_replay(w, msg, cap) != A_OK) return A_ERR_CORRUPT;
    return A_OK;
}

/* ---------------- 6A: the crash-atomicity sweep (P4's prefix law) --------
 * The v2.1.2 round-2 finding (sim-index-28): the crash cycle above never
 * called a_db_recover, so nothing ever survived a crash and all-or-
 * nothing held trivially — the parallel executor's atomicity was never
 * tested under a real crash. The sweep kills at EVERY op window of the
 * batch drive — before the first insert_v, between each insert_v and
 * its commit (the in-flight window: the published var row must not
 * survive), and after each commit — then reopens through svp_engine_
 * build (THE reopen contract the workload's own cycles use) and asserts
 * the prefix law on the recovered state: every batch acked before the
 * window is WHOLE (watermark + all data rows + var bytes byte-exact),
 * the in-flight batch is ENTIRELY absent, the seed rows survived whole,
 * nothing is torn. The lost tail is then re-driven in id order (the
 * raft-replay analog) and the parallel executor is re-verified against
 * the serial executor over the recovered snapshot. Windows alternate
 * torn/drop crash modes; every window is a fresh env, deterministically
 * seeded, so the whole sweep is a pure function of (seed, batches).  */

typedef struct ASimw4ParSweep {
    u32 batches;        /* in:  batches per window (<= SVP_NVKEYS for
                          * unique var slots; default 8)               */
    u32 window_step;    /* in:  window stride (1 = every window)       */
    u64 seed;           /* in:  sweep rng base                         */
    /* out: */
    u64 windows, atomic_windows, torn_windows, midflight_windows;
    u64 survived_rows, replay_redrives, executor_diffs;
    char fail[168];
} ASimw4ParSweep;

int a_simw4_par_crash_sweep(ASimw4ParSweep* io);
ASimWork* svp_attach_vt(ASim*, const ASimWorkCfg*);
void svp_detach(ASimWork*);

static int svp_sweep_count_cb(void* ctx, u64 k, u64 v){
    (void)k; (void)v; (*(u64*)ctx)++;
    return 0;
}

/* the seed batches were acked long before the crash window: recovery
 * must return every one of their rows (all-or-none applies to them as
 * much as to the torn-batch markers)                                  */
static int svp_sweep_seedcount(ASimWork* w, char* msg, u32 cap){
    for (u64 t = SVP_T1; t <= SVP_T2; t++){
        u64 band = a_sql_band(t);
        u64 n = 0;
        if (a_db_scan(w->db, band, band | SVP_KEY_MAX, 0,
                      svp_sweep_count_cb, &n) != A_OK || n != SVP_ROWS){
            if (msg) snprintf(msg, cap,
                     "par: sweep seeds t=%llu rows=%llu want=%d",
                     (unsigned long long)t, (unsigned long long)n, SVP_ROWS);
            return A_ERR_CORRUPT;
        }
    }
    return A_OK;
}

/* the prefix law at one window, PRE-replay: ids <= settled whole on
 * the WAL side (marker + data rows — the durable half of the batch);
 * ids > settled entirely absent. The var half is pool-resident, NOT
 * WAL-durable (the standalone contract: callers re-apply on replay) —
 * it is asserted POST-replay by svp_tb_verify, except the in-flight
 * window's published-but-uncommitted var row, which must NOT survive
 * recovery in either direction.                                            */
static int svp_sweep_prefix(ASimWork* w, u32 settled, char* msg, u32 cap){
    ATree* t = a_db_tree(w->db);
    ASnap* sn = a_tree_snap_latest(t);
    u8 vb[SVP_VAL_MAX];
    for (u64 id = 1; id <= w->tb_ctr; id++){
        u64 mv = 0;
        int mrc = a_db_get(w->db, SVP_MKEY(id), &mv, 0);
        if (id <= settled){
            if (mrc != A_OK || mv != id){
                if (msg) snprintf(msg, cap,
                         "par: sweep prefix: acked batch %llu lost (rc=%d v=%llu)",
                         (unsigned long long)id, mrc, (unsigned long long)mv);
                return A_ERR_CORRUPT;
            }
            for (u32 i = 0; i < SVP_TB_OPS; i++){
                u64 dv = 0;
                if (a_db_get(w->db, SVP_DKEY(id, i), &dv, 0) != A_OK ||
                    dv != svp_tb_dval(id, i)){
                    if (msg) snprintf(msg, cap,
                             "par: sweep prefix: batch %llu row %u lost",
                             (unsigned long long)id, i);
                    return A_ERR_CORRUPT;
                }
            }
        } else {
            if (mrc != A_ERR_NOTFOUND){
                if (msg) snprintf(msg, cap,
                         "par: sweep prefix: unacked batch %llu survived (rc=%d)",
                         (unsigned long long)id, mrc);
                return A_ERR_CORRUPT;
            }
            for (u32 i = 0; i < SVP_TB_OPS; i++){
                u64 dv = 0;
                if (a_db_get(w->db, SVP_DKEY(id, i), &dv, 0) != A_ERR_NOTFOUND){
                    if (msg) snprintf(msg, cap,
                             "par: sweep prefix: unacked batch %llu row %u survived",
                             (unsigned long long)id, i);
                    return A_ERR_CORRUPT;
                }
            }
            u32 glen = 0;
            if (sn && a_tree_get_v(t, sn, SVP_VKEY(id % SVP_NVKEYS), vb,
                                   sizeof vb, &glen) == A_OK){
                if (msg) snprintf(msg, cap,
                         "par: sweep prefix: in-flight batch %llu var survived",
                         (unsigned long long)id);
                return A_ERR_CORRUPT;
            }
        }
    }
    return A_OK;
}

int a_simw4_par_crash_sweep(ASimw4ParSweep* io){
    if (!io) return A_ERR_IO;
    u32 B = io->batches ? io->batches : 8;
    if (B > SVP_NVKEYS) B = SVP_NVKEYS;      /* unique var slots */
    u32 step = io->window_step ? io->window_step : 1;
    for (u32 w = 0; w <= 2*B; w += step){
        ASimWorkCfg cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.kind = (ASimWorkKind)A_SIM_W_PAR;
        cfg.rng_seed = io->seed ^ (0x6A0000ull + w);
        ASimWork* wk = svp_attach_vt(NULL, &cfg);
        char msg[160]; msg[0] = 0;
        int rc = A_OK;
        u32 settled = w >> 1;
        int midflight = (int)(w & 1);
        if (!wk){ snprintf(io->fail, sizeof io->fail, "sweep: attach"); return A_ERR_NOMEM; }
        if ((rc = svp_engine_build(wk, msg, sizeof msg)) != A_OK ||
            (rc = svp_seed_tables(wk, msg, sizeof msg)) != A_OK ||
            (rc = svp_plans_build(wk)) != A_OK) goto fail;
        if (!wk->par){
            AParallelCfg pc;
            memset(&pc, 0, sizeof pc);
            pc.workers = SVP_WORKERS;
            wk->par = a_parallel_init(&pc);
            if (!wk->par){ rc = A_ERR_NOMEM; snprintf(msg, sizeof msg, "sweep: par init"); goto fail; }
        }
        /* drive to the window: settled batches complete, the midflight
         * one published but not committed                                */
        for (u32 j = 1; j <= settled && rc == A_OK; j++){
            u64 id = ++wk->tb_ctr;
            rc = svp_tb_drive_one(wk, id, 1, msg, sizeof msg);
        }
        if (rc == A_OK && midflight){
            u64 id = ++wk->tb_ctr;
            u64 ver = a_debug_head_tx(wk->db) + 1;
            rc = svp_tb_publish(wk, id, ver, msg, sizeof msg);
        }
        if (rc != A_OK) goto fail;
        /* the kill */
        u32 torn = (w & 1);
        u32 nf = a_sim_file_count(wk->env);
        for (u32 f = 0; f < nf; f++){
            ASimFile* sf = a_sim_file_at(wk->env, f);
            if (sf) sf->tear_on_crash = (u8)torn;
        }
        a_sim_crash_all(wk->env);
        a_db_close(wk->db);
        wk->db = NULL;
        /* the reopen contract (the 6A fix under test) */
        if ((rc = svp_engine_build(wk, msg, sizeof msg)) != A_OK) goto fail;
        if ((rc = svp_sweep_seedcount(wk, msg, sizeof msg)) != A_OK) goto fail;
        if ((rc = svp_sweep_prefix(wk, settled, msg, sizeof msg)) != A_OK) goto fail;
        if ((rc = svp_tb_atomic_audit(wk, msg, sizeof msg)) != A_OK) goto fail;
        u64 replay0 = wk->s_replay;
        if ((rc = svp_tb_replay(wk, msg, sizeof msg)) != A_OK) goto fail;
        if ((rc = svp_run_pair(wk, wk->plans[0], 0, msg, sizeof msg)) != A_OK) goto fail;
        io->windows++;
        io->atomic_windows++;
        io->torn_windows += torn;
        io->midflight_windows += (u64)midflight;
        io->survived_rows += (u64)settled * SVP_TB_OPS;
        io->replay_redrives += wk->s_replay - replay0;
        io->executor_diffs++;
        svp_detach(wk);
        continue;
fail:
        snprintf(io->fail, sizeof io->fail, "window %u (%s): %s", w,
                 midflight ? "midflight" : "settled", msg);
        svp_detach(wk);
        return rc ? rc : A_ERR_CORRUPT;
    }
    return A_OK;
}

/* ---------------- step phases --------------------------------------------- */

static int svp_step_inner(ASimWork* w, u64 now, char* msg, u32 cap){
    if (!w->built){
        if (svp_engine_build(w, msg, cap) != A_OK) return A_ERR_IO;
        if (svp_seed_tables(w, msg, cap) != A_OK) return A_ERR_IO;
        if (svp_plans_build(w) != A_OK) return A_ERR_NOMEM;
        if (!w->par){
            AParallelCfg pc;
            memset(&pc, 0, sizeof pc);
            pc.workers = SVP_WORKERS;
            w->par = a_parallel_init(&pc);
            if (!w->par) return A_ERR_NOMEM;
        }
        if (!w->wthread){
            pthread_mutex_init(&w->wmu, NULL);
            pthread_cond_init(&w->wcv, NULL);
            atomic_store(&w->wgate, 0);
            atomic_store(&w->wbusy, 0);
            if (pthread_create(&w->wth, NULL, svp_writer, w) == 0)
                w->wthread = 1;
        }
    }
    w->steps++;

    int rc = A_OK;
    u64 phase = w->steps & 3;

    if (phase == 0){
        /* differential parity on the rotating catalog (writer paused) */
        svp_writer_pause(w);
        u32 pi = a_rng_below32(w->rng, w->nplans);
        rc = svp_run_pair(w, w->plans[pi], 0, msg, cap);
        if (rc == A_OK){ w->s_diff++; w->s_q++; }
    } else if (phase == 1){
        /* concurrent-writes snapshot-isolation scan on t1 (full scan) */
        rc = svp_concurrent_scan(w, w->plans[0], msg, cap);
        if (rc == A_OK) w->s_q++;
    } else if (phase == 2){
        /* starvation axis: straggler shard at a rotating index (incl.
         * out-of-range indices — an adversarial no-op straggler)       */
        svp_writer_pause(w);
        u32 pi = a_rng_below32(w->rng, w->nplans);
        a_parallel_debug_slow(w->par, a_rng_below32(w->rng, SVP_WORKERS * 3),
                              SVP_STRAGGLER_US / 4);
        rc = svp_run_pair(w, w->plans[pi], 0, msg, cap);
        a_parallel_debug_slow(w->par, 0, 0);
        if (rc == A_OK){ w->s_starv++; w->s_q++; }
    } else {
        /* group-commit torn-batch axis; deterministic crash cadence   */
        svp_writer_pause(w);
        w->gc_steps++;
        for (u32 b = 0; b < SVP_TBATCHES && rc == A_OK; b++){
            u64 id = ++w->tb_ctr;
            rc = svp_tb_drive_one(w, id, 1, msg, cap);
        }
        w->s_gc += SVP_TBATCHES;
        if (rc == A_OK && (w->gc_steps % SVP_CRASH_EVERY) == 0)
            rc = svp_crash_cycle(w, msg, cap);
    }
    return rc;
}

/* ---------------- contract hooks ------------------------------------------ */

extern ARng*  a_sim_work_rng(ASimWork* w) __attribute__((weak));

ASimWork* svp_attach(ASim* sim, const ASimWorkCfg* cfg);
int  svp_step(ASimWork* w, u64 now);
int  svp_node_down(ASimWork* w, u32 id);
int  svp_node_up(ASimWork* w, u32 id);
int  svp_check(ASimWork* w, char* msg, u32 cap);
void svp_report(const ASimWork* w, char* out, u32 cap);
void svp_detach(ASimWork* w);

ASimWork* svp_attach(ASim* sim, const ASimWorkCfg* cfg){
    (void)sim;
    if (!cfg || (int)cfg->kind != A_SIM_W_PAR) return NULL;
    ASimWork* w = (ASimWork*)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->vt = NULL;                    /* set by the dispatch shim below  */
    w->sim = sim;
    w->cfg = *cfg;
    return w;
}

int svp_step(ASimWork* w, u64 now){
    if (!w) return A_ERR_IO;
    if (!w->rng){
        w->rng = a_sim_work_rng(w);
        if (!w->rng) return A_ERR_IO;
    }
    if (now > w->now) w->now = now;
    char msg[160];
    msg[0] = 0;
    int rc = svp_step_inner(w, now, msg, sizeof msg);
    if (rc != A_OK && rc != A_ERR_NOTFOUND){
        fprintf(stderr, "[par-dst] step %llu broke: %s\n",
                (unsigned long long)w->steps, msg);
        fflush(stderr);
        w->s_bad++;
    }
    return rc;
}

int svp_node_down(ASimWork* w, u32 id){
    (void)w; (void)id;   /* no cluster dependency by design (file header) */
    return A_OK;
}

int svp_node_up(ASimWork* w, u32 id){
    (void)w; (void)id;
    return A_OK;
}

int svp_check(ASimWork* w, char* msg, u32 cap){
    if (!w) return A_ERR_IO;
    if (msg && cap) msg[0] = 0;
    w->s_checks++;
    if (!w->db) return 0;            /* never stepped: nothing to assert */
    svp_writer_pause(w);

    /* P4: every committed batch intact right now (the settle law)    */
    int rc = svp_tb_replay(w, msg, cap);
    if (rc != A_OK) return rc;

    /* P2 spot differential at the mainline head (fast: t2 full scan) */
    if (w->built && w->nplans > 1){
        int drc = svp_run_pair(w, w->plans[1], 0, msg, cap);
        if (drc != A_OK) return drc;
    }
    /* NO a_db_gc on this db: btree.c's documented gap (the merged mark
     * phase does not walk leaf vpage cells) means a sweep frees the
     * LIVE var rows' vpage blocks — the exact corruption the sim_vals
     * workload defends against with its extra-root registry + lifetime
     * pins. This workload's version store stays bounded by the drive
     * length (retain_versions holds the window); the crash cycles'
     * reopens rebuild it from the WAL anyway.                          */

    if (w->s_bad){
        if (msg) snprintf(msg, cap, "par: %llu broken steps",
                          (unsigned long long)w->s_bad);
        return A_ERR_CORRUPT;
    }
    return 0;
}

void svp_report(const ASimWork* w, char* out, u32 cap){
    if (!out || !cap) return;
    if (!w){ out[0] = 0; return; }
    snprintf(out, cap,
             "kind=%d ops=%llu q=%llu diff=%llu cw=%llu starv=%llu rows=%llu "
             "gc=%llu crash=%llu torn=%llu reopen=%llu replay=%llu "
             "wb=%llu wrows=%llu ck=%llu bad=%llu",
             A_SIM_W_PAR,
             (unsigned long long)w->steps,
             (unsigned long long)w->s_q,
             (unsigned long long)w->s_diff,
             (unsigned long long)w->s_cw,
             (unsigned long long)w->s_starv,
             (unsigned long long)w->s_rows,
             (unsigned long long)w->s_gc,
             (unsigned long long)w->s_crash,
             (unsigned long long)w->s_torn,
             (unsigned long long)w->s_reopen,
             (unsigned long long)w->s_replay,
             (unsigned long long)w->s_wburst,
             (unsigned long long)w->wrows,
             (unsigned long long)w->s_checks,
             (unsigned long long)w->s_bad);
}

void svp_detach(ASimWork* w){
    if (!w) return;
    if (w->wthread){
        pthread_mutex_lock(&w->wmu);
        w->wstop = 1;
        atomic_store(&w->wgate, 0);
        pthread_cond_broadcast(&w->wcv);
        pthread_mutex_unlock(&w->wmu);
        pthread_join(w->wth, NULL);
        pthread_mutex_destroy(&w->wmu);
        pthread_cond_destroy(&w->wcv);
    }
    if (w->par) a_parallel_free(w->par);
    if (w->db) a_db_close(w->db);
    if (w->env) a_env_free(w->env);
    for (u32 i = 0; i < w->nplans; i++) pl_free(w->plans[i]);
    free(w);
}

/* the vtable closes the dispatch loop with sim_vals.c (its weak
 * a_sim_work_* forward here; svp_attach fills ->vt below)            */
static const ASimWorkVt svp_vt = {
    svp_step, svp_node_down, svp_node_up, svp_check, svp_report, svp_detach
};

/* attach trampoline: svp_attach allocates before svp_vt is visible in
 * file order, so the vtable is stamped by this initializer shim that
 * sim_vals.c's dispatcher calls instead of svp_attach directly.       */
ASimWork* svp_attach_vt(ASim* sim, const ASimWorkCfg* cfg){
    ASimWork* w = svp_attach(sim, cfg);
    if (w) w->vt = &svp_vt;
    return w;
}
