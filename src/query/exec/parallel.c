/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* parallel.c — v2.1 wave-2A: parallel query execution over a pthread
 * work-stealing worker pool.
 *
 * ===================== architecture (why the caller owns storage) =========
 * The frozen storage layer (pool.c / btree.c / db.c) is single-threaded:
 * the buffer pool's 2Q lists, block hash map and pin counters carry no
 * locks, and a_tree_scan pins/unpins every visited node (wave 2D's pool
 * amendment is not linked). This module therefore keeps EVERY storage
 * call on the coordinator thread — the thread that called
 * a_parallel_exec:
 *
 *   1. The COORDINATOR resolves the snapshot (exactly a_db_scan's rule:
 *      asof_tx ? a_tree_snap_at : a_tree_snap_latest_mainline) and walks
 *      the scan range once with a_tree_scan — the serial executor's own
 *      leaf machinery — re-pinning every visited leaf so each page stays
 *      resident for the whole query. Pinned pages cannot be evicted, so
 *      if the range's leaf set does not fit the pool the query says so
 *      and silently falls back to a_exec_run.
 *
 *   2. The scan range splits into n_shards contiguous LEAF-ALIGNED
 *      sub-ranges (n_shards = workers x 2 by default, row-balanced).
 *      Leaf alignment means no two shards share a page. Each shard is
 *      pushed to the owning worker's deque (round-robin); workers pop
 *      their own deque LIFO and steal from busy workers FIFO.
 *
 *   3. WORKERS never call the storage layer. They read the pinned
 *      pages' immutable bytes directly (committed COW pages never
 *      mutate) and run the plan subtree's row pipeline against their
 *      sub-range: residual filter evaluation with the serial
 *      interpreter's exact ev() semantics (cloned verbatim below —
 *      exec.c's copy is static), RLS via a_rls_eval, projection, and
 *      per-shard partial aggregation (exec.c's AggRun machinery,
 *      cloned). The only shared state a worker touches is the atomic
 *      shard state and the mutex-guarded deques, so the parallel phase
 *      is TSan-clean by construction: no worker ever writes
 *      pool.c/btree.c state.
 *
 *   4. The coordinator merges: scan rows stream to the sink in shard
 *      (== key) order — a completed shard's rows are delivered while
 *      later shards still run, so one slow shard never blocks the sink
 *      from seeing the others' rows. P_AGG partials reduce after all
 *      shards complete (sum/count/min/max/avg are order-independent;
 *      groups merge in shard order, which reproduces the serial
 *      executor's first-seen group order bit-for-bit).
 *
 * Interpretation note: the serial executor lowers lowerable filters
 * through the v1 JIT while this path always interprets; the executor's
 * documented invariant is that JIT, interpreted and reference
 * evaluation agree bit-for-bit, and the wave-2A differential gate
 * (tests/test_parallel.c) verifies exactly that on every query.
 *
 * ===================== semantics parity with a_exec_run ==================
 * Row emission replicates the serial batch contract: batches of at most
 * A_EXEC_BATCH rows, and the root-P_AGG whole-input aggregate fields
 * (agg_val/agg_n) ride the FINAL PARTIAL batch only — if the row count
 * is an exact multiple of A_EXEC_BATCH the fields are dropped, because
 * that is precisely what a_exec_run does (its x.cur flushes at 1024
 * mid-drain and the fields set afterwards are never delivered). A bare
 * (ungrouped) aggregate over an empty input still yields the single
 * (0, 0) row; a grouped aggregate over an empty input yields nothing.
 * HAVING filters the merged group rows. AVG folds additively as its
 * SUM and publishes the divided mean in pagg_result — identical to the
 * serial executor's agg_result (v2.1.2 BUG-Q1).
 *
 * ===================== serial fallback ==================================
 * A NULL pool, workers == 1, plans that are not shardable (joins,
 * P_SORT (ORDER BY needs the planner's wrapping sort), P_LIMIT,
 * vector/FTS/fusion scans, degenerate wrapper chains), point scans,
 * empty ranges, and any enumeration/initialization failure silently
 * run a_exec_run and return its result — including its error codes
 * (A_ERR_CORRUPT for malformed P_AGG/P_PROJECT payloads).
 *
 * P_PARALLEL_HINT (below) is the planner's parallelizable mark the
 * header documents; the wave-2 planner does not set it yet, so the
 * default policy is the header's own: full P_SCAN_JIT scans and every
 * P_AGG shape shard; a single-range P_SCAN_BTREE filter with no
 * aggregate runs inline on the caller unless the hint overrides.
 *
 * ===================== threading model ===================================
 * ONE process, pthreads only. Concurrent a_parallel_exec calls serialize
 * per database (pool.c is single-threaded, so cross-thread reads on one
 * ADb must not interleave with this module's pin discipline) and per
 * pool (the deques and shard table are a single-exec resource). Worker
 * threads persist between queries and sleep on a condvar.
 */

#include "parallel.h"
#include "btree.h"
#include "pool.h"
#include "sql.h"
#include "jit.h"
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

/* ---- expanded-lowering surface (defined in src/query/jit.c; the
 * same sibling-declaration discipline exec.c uses) ---- */
typedef struct AJitV { u64 p; u32 len, total, trunc; } AJitV;
typedef void (*AJitVFetchFn)(void* ctx, u64 cell, AJitV* out);
extern int a_jit_compile_sql(AJit*, const ASqlExpr*, u64, void*,
                             AJitVFetchFn, AJitMode, AJitFn*);

/* planner's "parallelizable" mark in the plan kind field (the
 * parallel.h contract); the frozen APlanKind values use bits 0..3 */
#define P_PARALLEL_HINT    0x40

/* v2.1 fix: the hint rides as a FLAG BIT in the kind field — every
 * kind comparison must mask it. The old shape_ok compared raw kinds,
 * so a hinted scan root (P_SCAN_BTREE|HINT) matched neither the chain
 * cases nor the scan check and every hinted plan silently fell back
 * to serial (the sharding audit's 'hinted btree sharded' gate). */
static inline APlanKind pkind(const APlan* p){
    return (APlanKind)((int)p->kind & ~P_PARALLEL_HINT);
}

#define A_PAR_MAX_WORKERS  64
#define A_PAR_MAX_SHARDS   (A_PAR_MAX_WORKERS * 2)
#define A_PAR_DEQ_MIN      2
#define A_PAR_PRE_MAX      8          /* scan cond + P_FILTER conds */
#define A_PAR_FLAT_MAX     64         /* flattened conjuncts of pre[] */
#define A_PAR_AGG_MAX      (1u << 20) /* mirrors exec.c A_EXEC_AGG_MAX */
#define A_PAR_CHAIN_MAX    8
#define A_PAR_QUEUE_DEF    16
#define A_PAR_STAGGER_MAX  16        /* per-worker wake fan-out cap */

#define A_PAR_PEND 0
#define A_PAR_CLAIM 1
#define A_PAR_DONE  2

extern u64 a_sql_band(u64 table_id);   /* plan.c's exported band fold */

/* ====================== serial semantics clones ==========================
 * exec.c's ev / AggRun are static and frozen; the clones below are
 * verbatim ports (pure functions, no shared state). Any edit to exec.c's
 * semantics must be mirrored here — the differential gate catches drift.
 * v2.1.2 net-query-44: the clone was missing ev's SOP_LIKE case (ported
 * below together with its like_glob helper); parallel LIKE queries
 * answered zero rows whenever the workers took the pev path.
 *
 * All arithmetic is u64 wrapping; x/0 and x%0 evaluate to 0; comparisons
 * are unsigned (exec.c's header contract). */

typedef struct PR { u64 k0, v0, k1, v1; } PR;

/* ---- like_glob: exec.c's matcher, verbatim clone (net-query-44) --------
 * exec.c's like_glob is static; pev needs it for the SOP_LIKE case the
 * clone used to omit — every row of a parallel LIKE query fell to
 * `default: return 0` and the query answered zero rows whenever the
 * workers took the pev path (expanded-JIT compile reject / no AVX2).
 * Semantics must stay bit-identical to ev()'s (the differential gate
 * compares parallel vs serial row sets). */
static int like_glob(const u8* v, u32 vlen, const char* p, u32 plen,
                     u32 pi, u32 vi, char esc){
    while (pi < plen){
        int lit = 0;
        char c = p[pi];
        if (esc && c == esc && pi + 1 < plen){
            pi++;
            c = p[pi];
            lit = 1;
        }
        if (!lit && c == '%'){
            while (pi < plen && p[pi] == '%') pi++;
            if (pi == plen) return 1;          /* trailing %: rest free */
            for (u32 t = vi; t <= vlen; t++)
                if (like_glob(v, vlen, p, plen, pi, t, esc)) return 1;
            return 0;
        }
        if (!lit && c == '_'){
            if (vi >= vlen) return 0;
            vi++; pi++;
            continue;
        }
        if (vi >= vlen || v[vi] != (u8)c) return 0;
        vi++; pi++;
    }
    return vi == vlen;
}

static u64 pev(const ASqlExpr* e, u64 k, u64 v, const PR* j){
    switch (e->kind){
        case SX_NUM: return e->num;
        case SX_COL:
            if (e->col == NULL) return 0;
            if (e->col[1] == '\0')          /* "k" / "v" */
                return e->col[0]=='k' ? k : v;
            if (e->col[0] == '0' && j)
                return e->col[1]=='k' ? j->k0 : j->v0;
            if (e->col[0] == '1' && j)
                return e->col[1]=='k' ? j->k1 : j->v1;
            return 0;   /* "*" or unknown: COUNT(*) never reads it */
        case SX_UNOP:
            switch (e->op){
                case SOP_SUB:       return (u64)0 - pev(e->l, k, v, j);
                case SOP_NOT:       return pev(e->l, k, v, j) ? 0 : 1;
                case SOP_IS_NULL:   return 0;
                case SOP_IS_NOT_NULL: return 1;
                default: return 0;
            }
        case SX_BINOP: {
            u64 a = pev(e->l, k, v, j);
            switch (e->op){
                case SOP_AND: return a ? (pev(e->r, k, v, j) ? 1 : 0) : 0;
                case SOP_OR:  return a ? 1 : (pev(e->r, k, v, j) ? 1 : 0);
                default: break;
            }
            if (e->op == SOP_IN){
                for (u32 i = 0; i < 16 && e->list[i].name; i++){
                    u64 x = strtoull(e->list[i].name, NULL, 10);
                    if (a == x) return 1;
                }
                return 0;
            }
            /* v2.1.2 net-query-44 (docs/bug-hunt/net-query-44.md): the
             * clone omitted SOP_LIKE — a LIKE conjunct fell to
             * `default: return 0` and every parallel worker filtered out
             * every row. Ported verbatim from exec.c's ev (the plan-owned
             * pattern rides SX_STR; the optional ESCAPE char rides
             * list[0]; the value is its 8 little-endian bytes). */
            if (e->op == SOP_LIKE){
                if (!e->r || e->r->kind != SX_STR || !e->r->str) return 0;
                u64 x = pev(e->l, k, v, j);
                u8 vb[8];
                for (u32 q = 0; q < 8; q++) vb[q] = (u8)(x >> (8 * q));
                char esc = (e->list[0].name && e->list[0].name[0])
                           ? e->list[0].name[0] : 0;
                return (u64)like_glob(vb, 8, e->r->str, e->r->str_len, 0u, 0u, esc);
            }
            u64 b = pev(e->r, k, v, j);
            switch (e->op){
                case SOP_EQ:  return a == b;
                case SOP_NE:  return a != b;
                case SOP_LT:  return a < b;
                case SOP_LE:  return a <= b;
                case SOP_GT:  return a > b;
                case SOP_GE:  return a >= b;
                case SOP_ADD: return a + b;
                case SOP_SUB: return a - b;
                case SOP_MUL: return a * b;
                case SOP_DIV: return b ? a / b : 0;
                case SOP_MOD: return b ? a % b : 0;
                default: return 0;
            }
        }
        case SX_CASE: {
            for (u32 i = 0; i + 1 < (u32)e->nargs; i += 2){
                if (pev(e->args[i], k, v, j))
                    return pev(e->args[i+1], k, v, j);
            }
            if (e->nargs & 1)
                return pev(e->args[e->nargs - 1], k, v, j);
            return 0;
        }
        case SX_FUNC:
            /* alpha-query-20: the COALESCE fold, mirrored from ev() so
             * the serial/parallel differential cannot drift (same test,
             * same case, as exec.c and sx_emit). */
            if (e->col && e->nargs >= 1 &&
                e->col[0]=='c' && strcmp(e->col, "coalesce") == 0)
                return pev(e->args[0], k, v, j);
            return 0;
        default:
            return 0;
    }
}

typedef struct AggSt { u64 sum, cnt, min, max; int ovr; } AggSt;

/* AGG_* indices mirror qlang.h's v1 enum (SUM=0 COUNT=1 MIN=2 MAX=3
 * AVG=4); exec.c's agg_kind_of maps names the same way. The partials
 * fold SUM; the AVG division happens in pagg_result, at publication —
 * mirroring exec.c's agg_result (v2.1.2 BUG-Q1: it used to report the
 * raw sum).
 * v2.1.2 BUG-Q2: SUM/AVG folds (and the partial merges below) are
 * CHECKED — a wrapped sum fails the query A_ERR_RANGE at publication,
 * mirroring exec.c's agg_fold/agg_overflow exactly (serial==parallel).
 * The kernel/qlang AQOut contract keeps its documented wrap. */
static void pagg_fold(AggSt* st, u8 kind, u64 x){
    st->cnt++;
    switch (kind){
        case 0:                        /* SUM */
        case 4:                        /* AVG */
            if (st->sum > A_U64_MAX - x) st->ovr = 1;
            st->sum += x;
            break;
        case 2: st->min = st->cnt == 1 ? x : (x < st->min ? x : st->min); break;
        case 3: st->max = st->cnt == 1 ? x : (x > st->max ? x : st->max); break;
        default: break;                 /* COUNT */
    }
}

static u64 pagg_result(const AggSt* st, u8 kind){
    switch (kind){
        /* v2.1.2 BUG-Q1: AVG published its SUM. The parallel partials
         * still MERGE additively (sums, below) — the division happens
         * here, at publication, mirroring exec.c's agg_result exactly.
         * Kind 4 == AGG_AVG (qlang.h's v1 enum). */
        case 0: return st->sum;
        case 4: return st->cnt ? st->sum / st->cnt : 0;
        case 1:        return st->cnt;
        case 2:        return st->cnt ? st->min : 0;
        case 3:        return st->cnt ? st->max : 0;
        default:       return 0;
    }
}

static u8 pagg_kind_of(const char* n){
    if (!n) return 1;
    if (!strcasecmp(n, "sum")) return 0;
    if (!strcasecmp(n, "min")) return 2;
    if (!strcasecmp(n, "max")) return 3;
    if (!strcasecmp(n, "avg")) return 4;
    return 1;   /* count */
}

typedef struct PAgg {
    u64* slots;              /* open addressing: group idx + 1 (0 empty) */
    u32 slot_cap, slot_mask;
    u64* gk;
    AggSt* gst;
    u64 n, cap;
    u8 agg_kind;
    int agg_on_k;
    int group_on_k;
    int grouped;
    AggSt total;
    int rc;
} PAgg;

static int pagg_rehash(PAgg* a){
    u32 nsc = a->slot_cap * 2;
    u64* ns = (u64*)calloc(nsc, sizeof(u64));
    if (!ns){ a->rc = A_ERR_NOMEM; return -1; }
    for (u64 i = 0; i < a->n; i++){
        u64 h = a_hash_mix64(a->gk[i]) & (nsc - 1);
        while (ns[h]) h = (h + 1) & (nsc - 1);
        ns[h] = i + 1;
    }
    free(a->slots);
    a->slots = ns;
    a->slot_cap = nsc;
    a->slot_mask = nsc - 1;
    return 0;
}

static int pagg_row(PAgg* a, u64 k, u64 v){
    u64 x = a->agg_on_k ? k : v;
    pagg_fold(&a->total, a->agg_kind, x);
    u64 gk = a->grouped ? (a->group_on_k ? k : v) : 0;
    if (a->n + 1 > a->slot_cap / 2 && pagg_rehash(a) != 0) return 1;
    u64 home = a_hash_mix64(gk) & a->slot_mask;
    while (a->slots[home]){
        u64 idx = a->slots[home] - 1;
        if (a->gk[idx] == gk){
            pagg_fold(&a->gst[idx], a->agg_kind, x);
            return 0;
        }
        home = (home + 1) & a->slot_mask;
    }
    if (a->n >= a->cap){
        if (a->n >= A_PAR_AGG_MAX){ a->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = a->cap ? a->cap * 2 : 1024;
        /* alpha-query-09: sequential grow (see exec.c's join_build_row)
         * — the old paired-realloc left a->gk dangling when the second
         * realloc failed, and par_free_shards' free(sh->agg.gk) then
         * double-freed the stale pointer. */
        u64* ngk = (u64*)realloc(a->gk, (size_t)nc * sizeof(u64));
        if (!ngk){ a->rc = A_ERR_NOMEM; return 1; }
        a->gk = ngk;
        AggSt* nst = (AggSt*)realloc(a->gst, (size_t)nc * sizeof(AggSt));
        if (!nst){ a->rc = A_ERR_NOMEM; return 1; }
        a->gst = nst; a->cap = nc;
    }
    a->slots[home] = a->n + 1;
    a->gk[a->n] = gk;
    memset(&a->gst[a->n], 0, sizeof(AggSt));   /* BUG-Q2: zeroes ovr too */
    pagg_fold(&a->gst[a->n], a->agg_kind, x);
    a->n++;
    return 0;
}

/* partial merge: fold a finished partial into an accumulator (all five
 * aggregate kinds are associative/commutative under these folds; a
 * partial always carries cnt >= 1 except the all-zero empty input) */
static void pagg_merge(AggSt* d, const AggSt* p){
    /* v2.1 fix: an EMPTY partial (cnt==0, min/max zeroed sentinels)
     * must contribute NOTHING. The old else-branch compared the live
     * accumulator against the empty partial's 0 sentinels and dragged
     * min to 0 / max from the wrong side — min(k) over a one-row
     * input came out 0 (shard 3 held min=1000; the empty shards
     * behind it clobbered the merge). cnt==0 short-circuits both
     * branches; the adopt branch then sees d empty exactly when it
     * should. */
    if (p->cnt == 0) return;
    d->cnt += p->cnt;
    if (d->sum > A_U64_MAX - p->sum) d->ovr = 1;   /* BUG-Q2: partial sums
                                                    * add — the merge wraps
                                                    * exactly like a fold */
    d->sum += p->sum;
    d->ovr |= p->ovr;
    if (d->cnt == p->cnt){
        d->min = p->min;
        d->max = p->max;
    } else {
        if (p->min < d->min) d->min = p->min;
        if (p->max > d->max) d->max = p->max;
    }
}

/* ====================== plan shape validation ============================ */

typedef struct PShape {
    const APlan* root;
    const APlan* scan;
    const ASqlExpr* pre[A_PAR_PRE_MAX];  /* scan cond first, then filters */
    u32 n_pre;
    /* v2.1.1 wave-5A: the pre[] AND-spines flattened into one conjunct
     * list. pev(AND(l,r)) = l ? (r?1:0) : 0 — evaluating the conjuncts
     * in order with short-circuit is the same pure u64 function, but it
     * skips the AND frames pev would recurse through per row (the 1M
     * gate chain spent ~4 of its ~9 pev frames per row just climbing
     * the spine before the first conjunct could fail the row). */
    const ASqlExpr* flat[A_PAR_FLAT_MAX];
    u32 n_flat;
    u32 pre_from;   /* first pre[] expr NOT flattened (fallback loop) */
    const APlan* proj;                   /* P_PROJECT (non-agg shapes) */
    const APlan* aggn;                   /* P_AGG */
    const ASqlExpr* having;              /* P_FILTER directly above P_AGG */
    u64 band;
} PShape;

/* conjunct count of e's AND-spine (what p_flat_and would append) */
static u32 p_and_count(const ASqlExpr* e){
    if (e && e->kind == SX_BINOP && e->op == SOP_AND && e->l && e->r)
        return p_and_count(e->l) + p_and_count(e->r);
    return 1;
}

/* flatten one pre[] expr's AND-spine into sh->flat — the caller has
 * already checked the whole spine fits, so nothing can be dropped. */
static void p_flat_and(const ASqlExpr* e, PShape* sh){
    if (e && e->kind == SX_BINOP && e->op == SOP_AND && e->l && e->r){
        p_flat_and(e->l, sh);
        p_flat_and(e->r, sh);
        return;
    }
    sh->flat[sh->n_flat++] = e;
}

/* accepted chains (planner output shapes only):
 *   scan -> [P_FILTER]* -> [P_PROJECT]? -> [P_AGG]? -> [P_FILTER]?
 * anything else (joins, P_SORT, P_LIMIT, vector/FTS scans, filters above
 * a projection, projects above an aggregate) runs serial. */
static int shape_ok(const APlan* root, PShape* sh){
    memset(sh, 0, sizeof *sh);
    if (!root) return 0;
    sh->root = root;

    const APlan* chain[A_PAR_CHAIN_MAX];
    u32 nch = 0;
    const APlan* p = root;
    while (p && (pkind(p) == P_FILTER || pkind(p) == P_PROJECT || pkind(p) == P_AGG)){
        if (nch >= A_PAR_CHAIN_MAX || p->kids[1]) return 0;
        chain[nch++] = p;
        p = p->kids[0];
    }
    if (!p) return 0;
    if (pkind(p) != P_SCAN_BTREE && pkind(p) != P_SCAN_JIT) return 0;
    if (p->kids[0] || p->kids[1]) return 0;
    sh->scan = p;
    sh->band = a_sql_band(p->table_id);

    /* the scan cond evaluates first: serial runs it inside the scan,
     * before any P_FILTER above it */
    if (sh->scan->cond) sh->pre[sh->n_pre++] = sh->scan->cond;

    int seen_agg = 0, seen_having = 0;
    for (u32 i = nch; i-- > 0;){
        const APlan* n = chain[i];
        if (pkind(n) == P_FILTER){
            if (!n->cond) continue;             /* pass-through wrapper */
            if (seen_agg){
                if (seen_having || sh->proj) return 0;
                sh->having = n->cond;
                seen_having = 1;
            } else {
                if (sh->proj || sh->n_pre >= A_PAR_PRE_MAX) return 0;
                sh->pre[sh->n_pre++] = n->cond;  /* residual below the agg */
            }
        } else if (pkind(n) == P_PROJECT){
            if (seen_agg || sh->proj) return 0;
            if (!n->cond || n->cond->kind != SX_FUNC ||
                n->cond->nargs < 2 || !n->cond->args[0] || !n->cond->args[1])
                return 0;    /* malformed: serial answers A_ERR_CORRUPT */
            sh->proj = n;
        } else {                                  /* P_AGG */
            if (seen_agg || sh->proj) return 0;
            if (!n->cond || n->cond->kind != SX_FUNC ||
                n->cond->nargs < 1 || !n->cond->args[0])
                return 0;    /* malformed: serial answers A_ERR_CORRUPT */
            sh->aggn = n;
            seen_agg = 1;
        }
    }
    /* pre[] complete: flatten the AND-spines that fit, whole-expr
     * granularity — an expr that does not fit (and every expr after
     * it) is evaluated by the worker's original pre[] loop instead */
    sh->n_flat = 0;
    sh->pre_from = sh->n_pre;
    for (u32 c = 0; c < sh->n_pre; c++){
        if (sh->n_flat + p_and_count(sh->pre[c]) < A_PAR_FLAT_MAX){
            p_flat_and(sh->pre[c], sh);
        } else {
            sh->pre_from = c;
            break;
        }
    }
    return 1;
}

/* the header's own policy lives with the pool struct (below): full scans
 * and every aggregate shape shard; a single-range filter with no
 * aggregate runs inline on the caller unless the planner set the
 * parallel hint. Point scans and empty ranges too. */

/* ====================== worker pool ===================================== */

typedef struct Shard {
    u32 first_leaf, n_leaves;
    u64 key_lo, key_hi;        /* physical key span (audit) */
    u64 n_rows;                 /* rows visited in the sub-range */
    /* non-aggregate row output buffer: interleaved (key,val) pairs in
     * AExecOut.rows layout (wave-5A), so an in-order completed shard
     * drains into the carry batch with one memcpy per batch block */
    AExecRow* rows; u64 on, ocap;
    /* aggregate partial state */
    PAgg agg;
    atomic_int state;           /* PEND / CLAIM / DONE */
    int rc;
    u64 us;
} Shard;

typedef struct Phase {
    Shard* sh; u32 n;
    const APlan* root;
    const APlan* scan;
    const APlan* proj;
    const APlan* aggn;
    const ASqlExpr* pre[A_PAR_PRE_MAX]; u32 n_pre;
    const ASqlExpr* flat[A_PAR_FLAT_MAX]; u32 n_flat;
    u32 pre_from;            /* first pre[] expr not in flat[] */
    const ASqlExpr* having;
    u64 band;
    ARlsClaims claims;          /* copy of the root's session claims */
    APage** lpg;                /* coordinator-held pins (unpin at end) */
    u32* lfrom; u32* lto;
    u32 n_leaves;
    /* v2.1 gate fix: the pre[] chain compiled into ONE expanded-JIT
     * kernel. Workers ran per-row pev while the serial side ran its
     * JIT kernel — 4 interpreters vs 1 kernel measured 2.05x, under
     * the 3.5x gate. Compile failure falls back to pev. */
    AJitFn jf;                  /* valid while have_jf */
    int have_jf;
    AJit* ej;                   /* owning instance, freed at exec end */
    atomic_uint done;           /* shards finished */
    atomic_uint exited;         /* workers back in the wait loop */
} Phase;

typedef struct PDeque {
    pthread_mutex_t mu;
    Shard** items;
    u32 cap, head, tail;
} PDeque;

typedef struct ParWArg { AParallel* p; u32 idx; } ParWArg;

struct AParallel {
    u32 n_workers, queue_depth;
    u32 n_dq, n_started;
    pthread_t th[A_PAR_MAX_WORKERS];
    ParWArg warg[A_PAR_MAX_WORKERS];
    PDeque dq[A_PAR_MAX_WORKERS];
    /* v2.1.1 wave-5A: per-worker pin plan (one physical core each).
     * sched_getaffinity + /sys SMT topology; pin_ok only when the
     * plan covers every worker. Workers apply it to THEMSELVES at
     * startup — the creator thread is untouched. */
    int pin_reps[A_PAR_MAX_WORKERS];
    u32 n_pin;
    int pin_ok;
    /* phase dispatch */
    pthread_mutex_t mu;
    pthread_cond_t cv;
    Phase phase_buf;             /* single exec at a time per pool */
    u64 phase_gen;
    int stop;
    /* exec serialization */
    pthread_mutex_t exec_mu;
    /* stats */
    u64 queries, shard_us;
    /* test hooks (not in the frozen header; tests declare them extern) */
    u32 slow_idx, slow_us;
    /* last decomposition, for the sharding audit */
    struct { u64 lo, hi, rows; } dbg[A_PAR_MAX_SHARDS];
    u32 dbg_n;
    /* v2.1 gate fix: per-worker star-capture scratch for the compiled
     * pre-filter (leaf chunks are <= 254 rows; A_EXEC_BATCH-sized
     * buffers keep headroom under the executor's batch contract) */
    u64* wsk[A_PAR_MAX_WORKERS];
    u64* wsv[A_PAR_MAX_WORKERS];
};

/* the header's own policy: full scans and every aggregate shape shard; a
 * single-range filter with no aggregate runs inline on the caller unless
 * the planner set the parallel hint. Point scans and empty ranges too. */
static int should_parallel(const AParallel* p, const PShape* sh){
    if (p->n_workers <= 1) return 0;
    if (sh->scan->lo >= sh->scan->hi) return 0;   /* point / empty range */
    if (((int)sh->root->kind & P_PARALLEL_HINT) != 0) return 1;
    if (sh->aggn) return 1;
    if (pkind(sh->scan) == P_SCAN_JIT) return 1;
    return 0;
}

/* ---- worker pinning -------------------------------------------------------
 * wave-5A measurement: pthread_create's wake placement parks the whole
 * worker pool near the creating thread, and prev_cpu stickiness keeps
 * pairs of workers on one core for the pool's life — half the 1M gate
 * runs executed 4 workers on ~2.5 cores (per-shard ~3.7ms vs ~1.9ms).
 * CFS never redistributes inside a 4-7ms phase (no sleeps mid-shard).
 * The pool therefore pins one worker per PHYSICAL core, reading the
 * kernel's own SMT topology. No /sys or an unusual core count leaves
 * the threads unpinned (today's behavior). */
static void par_plan_pins(AParallel* p){
    p->pin_ok = 0;
    p->n_pin = 0;
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof allowed, &allowed) != 0) return;

    int cpus[CPU_SETSIZE];
    u32 ncpus = 0;
    for (u32 c = 0; c < (u32)CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &allowed)) cpus[ncpus++] = (int)c;
    if (ncpus < p->n_workers) return;

    /* one representative per physical core: the lowest sibling. */
    for (u32 i = 0; i < ncpus && p->n_pin < A_PAR_MAX_WORKERS; i++){
        int c = cpus[i];
        char path[96];
        snprintf(path, sizeof path,
                 "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", c);
        FILE* f = fopen(path, "r");
        if (!f){ p->n_pin = 0; return; }   /* no topology: stay unpinned */
        char buf[256];
        int min_sib = c;
        if (fgets(buf, sizeof buf, f)){
            char* tok = buf;
            while (tok && *tok >= ' '){
                char* end = NULL;
                long a = strtol(tok, &end, 10);
                long b = a;
                if (end && *end == '-' ) b = strtol(end + 1, &end, 10);
                if (a < min_sib) min_sib = (int)a;
                if (b < min_sib) min_sib = (int)b;
                while (end && *end == ',') end++;
                tok = end;
            }
        } else { p->n_pin = 0; fclose(f); return; }
        fclose(f);
        if (min_sib == c)
            p->pin_reps[p->n_pin++] = c;   /* c is its core's first cpu */
    }
    if (p->n_pin >= p->n_workers) p->pin_ok = 1;
    else p->n_pin = 0;                     /* partial plan: do no harm */
}

/* ---- per-database lock: pool.c is single-threaded, so concurrent
 * a_parallel_exec calls on one ADb serialize (different dbs run free).
 * Process-wide registry independent of pool instances. */
typedef struct DbLock { ADb* db; pthread_mutex_t mu; struct DbLock* next; } DbLock;
static DbLock* g_dbl;
static pthread_mutex_t g_dbl_mu = PTHREAD_MUTEX_INITIALIZER;

static DbLock* dblock_get(ADb* db){
    pthread_mutex_lock(&g_dbl_mu);
    DbLock* d = g_dbl;
    while (d){
        if (d->db == db){ pthread_mutex_unlock(&g_dbl_mu); return d; }
        d = d->next;
    }
    d = (DbLock*)calloc(1, sizeof *d);
    if (d){
        d->db = db;
        pthread_mutex_init(&d->mu, NULL);
        d->next = g_dbl;
        g_dbl = d;
    }
    pthread_mutex_unlock(&g_dbl_mu);
    return d;   /* NULL on NOMEM: caller falls back to serial */
}

/* ---- deque ops: owner pops LIFO (own end), thieves steal FIFO ---- */

static int dq_push(PDeque* q, Shard* s){
    pthread_mutex_lock(&q->mu);
    if (q->tail - q->head >= q->cap){ pthread_mutex_unlock(&q->mu); return A_ERR_TOOBIG; }
    q->items[q->tail % q->cap] = s;
    q->tail++;
    pthread_mutex_unlock(&q->mu);
    return A_OK;
}

static Shard* dq_pop(PDeque* q){
    pthread_mutex_lock(&q->mu);
    Shard* s = NULL;
    if (q->tail > q->head){
        q->tail--;
        s = q->items[q->tail % q->cap];
    }
    pthread_mutex_unlock(&q->mu);
    return s;
}

static Shard* dq_steal(PDeque* q){
    pthread_mutex_lock(&q->mu);
    Shard* s = NULL;
    if (q->tail > q->head){
        s = q->items[q->head % q->cap];
        q->head++;
    }
    pthread_mutex_unlock(&q->mu);
    return s;
}

/* alpha-query-24: the deques live for the POOL's lifetime and their u32
 * head/tail counters only ever grow — after 2^32 cumulative pushes the
 * signed-style emptiness/capacity checks (`tail > head`,
 * `tail - head >= cap`) go invalid: pushes fail A_ERR_TOOBIG forever
 * (every query silently degrades to serial) or, when the wrap lands
 * mid-phase, pop/steal return NULL forever and the coordinator hangs in
 * par_wait_shard holding the pool's exec mutex. Reset both counters
 * between phases, where every deque is PROVABLY empty: the success path
 * waits for all workers to re-enter the wait loop only after done==n
 * (every pushed shard was claimed and finished), and the fallback path
 * drains every deque before returning. head==tail==0 is the empty state
 * on either side of the wrap; the modulo already isolates the index. */
static void dq_reset_all(AParallel* p){
    for (u32 i = 0; i < p->n_workers; i++){
        pthread_mutex_lock(&p->dq[i].mu);
        p->dq[i].head = 0;
        p->dq[i].tail = 0;
        pthread_mutex_unlock(&p->dq[i].mu);
    }
}

/* ---- RLS: exec.c's claims_ptr / rls_allows, verbatim semantics ---- */

static ARlsClaims* par_claims(Phase* ph){
    if (ph->claims.uid || ph->claims.tenant_id || ph->claims.role)
        return &ph->claims;
    return NULL;
}

static int par_rls_ok(Phase* ph, u64 k, u64 v){
    for (u32 i = 0; i < ph->scan->n_rls && i < 4; i++){
        int allow = 0;
        if (a_rls_eval(ph->scan->rls[i], par_claims(ph), k, v, &allow) != A_OK)
            return 0;
        if (!allow) return 0;
    }
    return 1;
}

/* ---- shard runner: the plan subtree against one leaf-aligned range ---- */

static int shard_buf_push(Shard* sh, u64 k, u64 v){
    if (sh->on >= sh->ocap){
        u64 nc = sh->ocap ? sh->ocap * 2 : 2048;
        AExecRow* nr = (AExecRow*)realloc(sh->rows,
                                          (size_t)nc * sizeof(AExecRow));
        if (!nr){ sh->rc = A_ERR_NOMEM; return 1; }
        sh->rows = nr; sh->ocap = nc;
    }
    sh->rows[sh->on].key = k;
    sh->rows[sh->on].val = v;
    sh->on++;
    return 0;
}

static u64 par_now_us(void){
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (u64)t.tv_sec * 1000000ull + (u64)t.tv_nsec / 1000ull;
}

/* ---- wait backoff -------------------------------------------------------
 * wave-5A: the coordinator and idle workers used to sched_yield() in a
 * tight loop. On the gate box (4 physical cores) that is 4 workers + a
 * spinning coordinator + N idle workers all fighting for the same
 * cores — the spinners cost the workers real wall time (the 1M gate
 * measured emit wall ~1.7ms over shard_sum/4). Pause-spin briefly (so
 * us-scale shards on small tables are still noticed immediately), then
 * sleep-poll in 20us steps: the core goes back to the workers. Poll
 * intervals are noise against the us-scale straggler delays the
 * starvation gate uses (>>= 0.5x of 250ms there). */
static void par_backoff(u32* spin){
    if (*spin){
        for (u32 i = 0; i < 64; i++){
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
        (*spin)--;
        return;
    }
    struct timespec ts = { 0, 20000 };   /* 20 us */
    nanosleep(&ts, NULL);
}

static void par_run_shard(AParallel* p, Phase* ph, Shard* sh, u32 me){
    if (p->slow_us && (u32)(sh - ph->sh) == p->slow_idx)
        usleep(p->slow_us);            /* test hook: artificial straggler */
    u64 t0 = par_now_us();
    int rc = 0;
    u32 base = sh->first_leaf;
    for (u32 li = 0; li < sh->n_leaves && !rc; li++){
        APage* pg = ph->lpg[base + li];
        u32 f = ph->lfrom[base + li];
        u32 t = ph->lto[base + li];
        u64* keys = an_keys(pg);
        u64* vals = an_vals(pg);
        sh->n_rows += t - f;
        if (ph->have_jf){
            /* v2.1 gate fix: the compiled pre-filter — expression-equal
             * to the pev chain below (the expanded JIT is gated
             * bit-equal to the interpreter by test_jit_expand's 120-
             * query + 500-fuzz differentials). Raw keys in; the star
             * carries raw keys out, so unfold like the pev path. */
            AQOut o;
            a_qout_init(&o);
            o.star_k = p->wsk[me];
            o.star_v = p->wsv[me];
            o.star_cap = A_EXEC_BATCH;
            a_jit_call(&ph->jf, keys + f, vals + f, (u64)(t - f), &o);
            for (u64 m = 0; m < o.nmatch; m++){
                u64 k = o.star_k[m] - ph->band;   /* unfold the logical key */
                u64 v = o.star_v[m];
                if (!par_rls_ok(ph, k, v)) continue;
                u64 rk = k, rv = v;
                if (ph->proj){
                    rk = pev(ph->proj->cond->args[0], k, v, NULL);
                    rv = pev(ph->proj->cond->args[1], k, v, NULL);
                }
                if (ph->aggn) rc = pagg_row(&sh->agg, rk, rv);
                else rc = shard_buf_push(sh, rk, rv);
                if (rc) break;
            }
        } else {
            for (u32 i = f; i < t; i++){
                u64 k = keys[i] - ph->band;   /* unfold the logical key */
                u64 v = vals[i];
                int pass = 1;
                /* wave-5A: the flattened AND-spine — same conjuncts,
                 * same order, same short-circuit as pev(pre[c]) */
                for (u32 c = 0; c < ph->n_flat && pass; c++)
                    pass = pev(ph->flat[c], k, v, NULL) != 0;
                for (u32 c = ph->pre_from; c < ph->n_pre && pass; c++)
                    pass = pev(ph->pre[c], k, v, NULL) != 0;
                if (!pass) continue;
                if (!par_rls_ok(ph, k, v)) continue;
                u64 rk = k, rv = v;
                if (ph->proj){
                    rk = pev(ph->proj->cond->args[0], k, v, NULL);
                    rv = pev(ph->proj->cond->args[1], k, v, NULL);
                }
                if (ph->aggn) rc = pagg_row(&sh->agg, rk, rv);
                else rc = shard_buf_push(sh, rk, rv);
            }
        }
    }
    sh->rc = rc;
    sh->us = par_now_us() - t0;
    atomic_store(&sh->state, A_PAR_DONE);
    atomic_fetch_add(&ph->done, 1u);
}

static void* par_worker(void* arg){
    ParWArg* wa = (ParWArg*)arg;
    AParallel* p = wa->p;
    u32 me = wa->idx;
    u64 my_gen = 0;

    /* wave-5A: claim my physical core before the first phase */
    if (p->pin_ok){
        cpu_set_t s;
        CPU_ZERO(&s);
        CPU_SET((size_t)p->pin_reps[me % p->n_pin], &s);
        (void)sched_setaffinity(0, sizeof s, &s);
    }

    for (;;){
        pthread_mutex_lock(&p->mu);
        while (p->phase_gen == my_gen && !p->stop)
            pthread_cond_wait(&p->cv, &p->mu);
        int stop = p->stop;
        if (!stop) my_gen = p->phase_gen;
        pthread_mutex_unlock(&p->mu);
        if (stop) break;

        Phase* ph = &p->phase_buf;   /* the single in-flight phase */
        u32 idle_spin = 128;

        while (atomic_load(&ph->done) < ph->n){
            Shard* s = dq_pop(&p->dq[me]);
            if (!s){
                /* work-stealing: oldest item from the next busy worker */
                for (u32 v = 1; v < p->n_workers && !s; v++)
                    s = dq_steal(&p->dq[(me + v) % p->n_workers]);
            }
            if (!s){ par_backoff(&idle_spin); continue; }
            int exp = A_PAR_PEND;
            if (atomic_compare_exchange_strong(&s->state, &exp, A_PAR_CLAIM))
                par_run_shard(p, ph, s, me);
        }
        atomic_fetch_add(&ph->exited, 1u);
    }
    return NULL;
}

/* ====================== coordinator emission ============================= */

typedef struct Carry {
    AExecOut cur;
    AExecRowFn sink;
    void* ctx;
    int rc;
    int root_agg;      /* deliver agg fields on the final partial batch */
    u64 aval;
    u32 an;
} Carry;

static int carry_flush(Carry* c){
    if (c->rc) return 1;
    int r = c->sink(c->ctx, &c->cur);
    c->cur.n = 0;
    if (r != 0 && !c->rc) c->rc = r;
    return r;
}

static void carry_emit(Carry* c, u64 k, u64 v){
    if (c->rc) return;
    c->cur.rows[c->cur.n].key = k;
    c->cur.rows[c->cur.n].val = v;
    c->cur.n++;
    if (c->cur.n == A_EXEC_BATCH) carry_flush(c);
}

/* wave-5A: bulk drain of one completed in-order shard. The shard buffer
 * is already AExecRow-major, so each block is a single memcpy; flush
 * boundaries (and therefore the sink's batch stream) are exactly the
 * per-row carry_emit's. */
static void carry_append(Carry* c, const Shard* sh){
    u64 r = 0;
    while (r < sh->on && !c->rc){
        u32 space = A_EXEC_BATCH - c->cur.n;
        u64 take = sh->on - r;
        if (take > space) take = space;
        memcpy(c->cur.rows + c->cur.n, sh->rows + r,
               (size_t)take * sizeof(AExecRow));
        c->cur.n += (u32)take;
        r += take;
        if (c->cur.n == A_EXEC_BATCH) carry_flush(c);
    }
}

/* replicate a_exec_run's tail: the aggregate fields ride the final
 * PARTIAL batch only (an exact multiple of the batch size drops them) */
static void carry_finish(Carry* c){
    if (c->rc) return;
    if (c->root_agg){
        c->cur.agg_val = c->aval;
        c->cur.agg_n = c->an;
    }
    if (c->cur.n > 0) carry_flush(c);
}

static void par_wait_shard(Shard* sh){
    u32 spin = 64;
    while (atomic_load(&sh->state) != A_PAR_DONE) par_backoff(&spin);
}

/* ====================== aggregate reduce ================================= */

typedef struct PMerge {
    u64* slots; u32 slot_cap, slot_mask;
    u64* gk; AggSt* gst; u64 n, cap;
    int rc;
} PMerge;

static int pmerge_init(PMerge* m){
    m->slot_cap = 1024;
    m->slots = (u64*)calloc(m->slot_cap, sizeof(u64));
    if (!m->slots){ m->rc = A_ERR_NOMEM; return -1; }
    m->slot_mask = m->slot_cap - 1;
    m->gk = NULL; m->gst = NULL;
    m->n = m->cap = 0;
    m->rc = 0;
    return 0;
}

static int pmerge_rehash(PMerge* m){
    u32 nsc = m->slot_cap * 2;
    u64* ns = (u64*)calloc(nsc, sizeof(u64));
    if (!ns){ m->rc = A_ERR_NOMEM; return -1; }
    for (u64 i = 0; i < m->n; i++){
        u64 h = a_hash_mix64(m->gk[i]) & (nsc - 1);
        while (ns[h]) h = (h + 1) & (nsc - 1);
        ns[h] = i + 1;
    }
    free(m->slots);
    m->slots = ns;
    m->slot_cap = nsc;
    m->slot_mask = nsc - 1;
    return 0;
}

/* fold one shard partial group into the merged table; insertion order
 * = shard order + shard-local first-seen order == the serial group
 * order (serial emits groups in first-seen scan order) */
static int pmerge_add(PMerge* m, u64 gk, const AggSt* part){
    if (m->n + 1 > m->slot_cap / 2 && pmerge_rehash(m) != 0) return 1;
    u64 home = a_hash_mix64(gk) & m->slot_mask;
    while (m->slots[home]){
        u64 idx = m->slots[home] - 1;
        if (m->gk[idx] == gk){
            pagg_merge(&m->gst[idx], part);
            return 0;
        }
        home = (home + 1) & m->slot_mask;
    }
    if (m->n >= m->cap){
        if (m->n >= A_PAR_AGG_MAX){ m->rc = A_ERR_TOOBIG; return 1; }
        u64 nc = m->cap ? m->cap * 2 : 1024;
        /* alpha-query-09: sequential grow — same class as pagg_row; the
         * coordinator's pmerge_free would double-free the stale gk. */
        u64* ngk = (u64*)realloc(m->gk, (size_t)nc * sizeof(u64));
        if (!ngk){ m->rc = A_ERR_NOMEM; return 1; }
        m->gk = ngk;
        AggSt* nst = (AggSt*)realloc(m->gst, (size_t)nc * sizeof(AggSt));
        if (!nst){ m->rc = A_ERR_NOMEM; return 1; }
        m->gst = nst; m->cap = nc;
    }
    m->slots[home] = m->n + 1;
    m->gk[m->n] = gk;
    memset(&m->gst[m->n], 0, sizeof(AggSt));
    pagg_merge(&m->gst[m->n], part);
    m->n++;
    return 0;
}

static void pmerge_free(PMerge* m){
    free(m->slots); free(m->gk); free(m->gst);
}

/* ====================== leaf enumeration ================================= */

typedef struct EnumCtx {
    APool* pool;
    APage** pg;
    u32* from; u32* to;
    u32 n, cap;
    int fail;
} EnumCtx;

static int par_enum_cb(void* c, APage* leaf, u32 from, u32 to){
    EnumCtx* e = (EnumCtx*)c;
    /* hold an extra pin past the walk: the page cannot be evicted while
     * workers read its immutable bytes */
    int rc = 0;
    APage* held = a_pool_pin(e->pool, a_pool_block_of(e->pool, leaf), &rc);
    if (!held){ e->fail = 1; return 1; }
    if (e->n >= e->cap){
        u32 nc = e->cap ? e->cap * 2 : 256;
        /* alpha-query-09 (the enum sibling, same class as the four
         * finding sites): grow one array at a time. The old triple-
         * realloc could free e->pg's old block while e->pg still held
         * the dangling pointer; par_release_enum's free(ec->pg) then
         * double-freed it. */
        APage** np = (APage**)realloc(e->pg, (size_t)nc * sizeof(APage*));
        if (!np){ e->fail = 1; return 1; }
        e->pg = np;
        u32* nf = (u32*)realloc(e->from, (size_t)nc * sizeof(u32));
        if (!nf){ e->fail = 1; return 1; }
        e->from = nf;
        u32* nt = (u32*)realloc(e->to, (size_t)nc * sizeof(u32));
        if (!nt){ e->fail = 1; return 1; }
        e->to = nt;
        e->cap = nc;
    }
    e->pg[e->n] = held;
    e->from[e->n] = from;
    e->to[e->n] = to;
    e->n++;
    return 0;
}

/* ====================== the parallel core ================================ */

static int pagg_init(PAgg* a, const APlan* aggn){
    memset(a, 0, sizeof *a);
    a->slot_cap = 1024;
    a->slots = (u64*)calloc(a->slot_cap, sizeof(u64));
    if (!a->slots) return A_ERR_NOMEM;
    a->slot_mask = a->slot_cap - 1;
    a->agg_kind = pagg_kind_of(aggn->cond->col);
    a->agg_on_k = aggn->cond->args[0]->col &&
                  aggn->cond->args[0]->col[0] == 'k';
    a->grouped = aggn->cond->nargs == 2 && aggn->cond->args[1];
    if (a->grouped)
        a->group_on_k = aggn->cond->args[1]->col &&
                        aggn->cond->args[1]->col[0] == 'k';
    return A_OK;
}

static void par_free_shards(Shard* sh, u32 n){
    if (!sh) return;
    for (u32 i = 0; i < n; i++){
        free(sh[i].rows);
        free(sh[i].agg.slots);
        free(sh[i].agg.gk);
        free(sh[i].agg.gst);
    }
    free(sh);
}

static void par_release_enum(EnumCtx* ec){
    for (u32 i = 0; i < ec->n; i++) a_pool_unpin(ec->pool, ec->pg[i]);
    free(ec->pg); free(ec->from); free(ec->to);
    ec->pg = NULL; ec->from = NULL; ec->to = NULL;
    ec->n = ec->cap = 0;
}

static int par_exec_locked(AParallel* p, ADb* db, const APlan* root,
                           u64 asof_tx, AExecRowFn sink, void* ctx,
                           const PShape* shape){
    ATree* tree = a_db_tree(db);
    ASnap* snap = asof_tx ? a_tree_snap_at(tree, asof_tx)
                          : a_tree_snap_latest_mainline(tree);

    EnumCtx ec;
    memset(&ec, 0, sizeof ec);
    ec.pool = tree->pool;

    Phase* ph = &p->phase_buf;
    Shard* shards = NULL;
    u32 n_shards = 0;
    int rc = A_OK;

    /* ---- enumerate the range's leaves (serial, caller thread) ---- */
    if (snap){
        int src = a_tree_scan(tree, snap, shape->scan->lo, shape->scan->hi,
                              par_enum_cb, &ec);
        if (ec.fail || src != A_OK){ rc = A_ERR_IO; goto fallback; }
    }
    /* snap == NULL: serial a_db_scan answers A_ERR_NOTFOUND and the
     * executor folds it to "no rows"; the empty decomposition below
     * reproduces the same emission. */

    /* ---- shard assembly: contiguous leaf runs, row-balanced ---- */
    {
        u32 n_leaves = ec.n;
        n_shards = p->n_workers * 2;
        if (n_shards > n_leaves) n_shards = n_leaves;   /* 0 when empty */
        if (n_shards > A_PAR_MAX_SHARDS) n_shards = A_PAR_MAX_SHARDS;

        shards = (Shard*)calloc(n_shards ? n_shards : 1, sizeof(Shard));
        if (!shards){ rc = A_ERR_NOMEM; goto fallback; }

        u64 total = 0;
        for (u32 i = 0; i < n_leaves; i++) total += ec.to[i] - ec.from[i];
        u64 target = n_shards ? (total + n_shards - 1) / n_shards : 0;

        u32 li = 0;
        for (u32 s = 0; s < n_shards; s++){
            Shard* sh = &shards[s];
            atomic_init(&sh->state, A_PAR_PEND);
            u32 remaining = n_shards - s - 1;   /* shards after this one */
            u64 acc = 0;
            sh->first_leaf = li;
            while (li < n_leaves){
                u32 left = n_leaves - li - 1;
                if (acc >= target && left >= remaining) break;
                if (left < remaining) break;      /* >= 1 leaf per shard */
                acc += ec.to[li] - ec.from[li];
                li++;
            }
            sh->n_leaves = li - sh->first_leaf;
            if (sh->n_leaves){
                u32 fl = sh->first_leaf;
                u32 ll = fl + sh->n_leaves - 1;
                sh->key_lo = an_keys(ec.pg[fl])[ec.from[fl]];
                sh->key_hi = an_keys(ec.pg[ll])[ec.to[ll] - 1];
            }
            if (shape->aggn){
                rc = pagg_init(&sh->agg, shape->aggn);
                if (rc != A_OK) goto fallback;
            }
        }
    }

    /* ---- publish the phase, wake the pool ---- */
    memset(ph, 0, sizeof *ph);
    ph->sh = shards; ph->n = n_shards;
    ph->root = root;
    ph->scan = shape->scan;
    ph->proj = shape->proj;
    ph->aggn = shape->aggn;
    ph->having = shape->having;
    ph->band = shape->band;
    ph->n_pre = shape->n_pre;
    for (u32 i = 0; i < shape->n_pre; i++) ph->pre[i] = shape->pre[i];
    ph->n_flat = shape->n_flat;
    for (u32 i = 0; i < shape->n_flat; i++) ph->flat[i] = shape->flat[i];
    ph->pre_from = shape->pre_from;

    /* v2.1 gate fix: compile the pre[] chain into ONE expanded-JIT
     * kernel on the caller thread (workers only call it — the pool/
     * db concurrency law holds). The AND-fold is expression-equal to
     * the ordered pev chain: every pre[] cond must pass, all are pure,
     * and the kernel's bit-equality with pev is what test_jit_expand's
     * 120-query + 500-fuzz differentials gate. Compile failure (or a
     * missing AVX2) silently keeps the per-row pev path. */
    ph->have_jf = 0;
    ph->ej = NULL;
    if (ph->n_pre > 0){
        ASqlExpr ands[A_PAR_PRE_MAX - 1];
        memset(ands, 0, sizeof ands);
        ASqlExpr* fold = (ASqlExpr*)ph->pre[0];
        for (u32 i = 0; i + 1 < ph->n_pre; i++){
            ands[i].kind = SX_BINOP;
            ands[i].op = SOP_AND;
            ands[i].l = fold;
            ands[i].r = (ASqlExpr*)ph->pre[i + 1];
            fold = &ands[i];
        }
        ph->ej = a_jit_new();
        if (ph->ej &&
            a_jit_compile_sql(ph->ej, fold, ph->band, NULL, NULL,
                              AJIT_AUTO, &ph->jf) == A_OK)
            ph->have_jf = 1;
    }
    ph->claims = root->claims;
    ph->lpg = ec.pg; ph->lfrom = ec.from; ph->lto = ec.to;
    ph->n_leaves = ec.n;
    atomic_init(&ph->done, 0u);
    atomic_init(&ph->exited, 0u);

    /* round-robin: worker w owns shards w, w+n_workers, ...; the owner
     * pops newest-first, so a straggler's remaining work is stolen
     * oldest-first by idle peers */
    for (u32 s = 0; s < n_shards; s++){
        if (dq_push(&p->dq[s % p->n_workers], &shards[s]) != A_OK){
            rc = A_ERR_TOOBIG;
            goto fallback;
        }
    }

    pthread_mutex_lock(&p->mu);
    p->phase_gen++;
    pthread_mutex_unlock(&p->mu);
    /* v2.1.1 wave-5A: fan the wake out one worker per signal, ~30us
     * apart, instead of one broadcast. The broadcast convoyed all
     * workers onto the phase mutex at once; each mutex handoff wakes
     * the next queued waiter ON THE PREVIOUS HOLDER'S CPU (the futex
     * wake_affine chain), and prev_cpu stickiness then parked pairs of
     * workers on one logical cpu for the pool's whole life — half the
     * 1M gate runs measured 4 workers on 2.5 cores (per-shard ~3.7ms
     * vs ~2.0ms), capping the speedup at ~3.3x. Staggered, each
     * worker takes the mutex uncontended and stays on its own cpu.
     * Lost signals are harmless: a worker that re-checks phase_gen
     * under the mutex either sees the new generation (proceeds, no
     * signal needed) or entered the wait set before the increment (so
     * it is in the set before the first signal fires). The fan-out is
     * bounded; huge pools fall back to back-to-back signals. */
    for (u32 i = 0; i < p->n_workers; i++){
        pthread_cond_signal(&p->cv);
        if (i + 1 < p->n_workers && i + 1 < A_PAR_STAGGER_MAX){
            struct timespec ts = { 0, 30000 };   /* 30 us */
            nanosleep(&ts, NULL);
        }
    }

    /* ---- ordered emission / reduce (caller thread) ---- */
    {
        Carry c;
        memset(&c, 0, sizeof c);
        c.sink = sink; c.ctx = ctx;
        c.root_agg = (pkind(root) == P_AGG);

        if (shape->aggn){
            /* every partial completes before the reduce step */
            for (u32 s = 0; s < n_shards; s++) par_wait_shard(&shards[s]);
            int first_err = 0;
            for (u32 s = 0; s < n_shards && !first_err; s++)
                if (shards[s].rc) first_err = shards[s].rc;
            if (first_err){
                rc = first_err;
            } else {
                u8 kind = pagg_kind_of(shape->aggn->cond->col);
                int grouped = shape->aggn->cond->nargs == 2 &&
                              shape->aggn->cond->args[1];
                AggSt tot;
                memset(&tot, 0, sizeof tot);
                for (u32 s = 0; s < n_shards; s++)
                    pagg_merge(&tot, &shards[s].agg.total);

                PMerge m;
                memset(&m, 0, sizeof m);
                int merr = pmerge_init(&m);
                if (merr == 0){
                    for (u32 s = 0; s < n_shards && !merr; s++)
                        for (u64 g = 0; g < shards[s].agg.n && !merr; g++)
                            merr = pmerge_add(&m, shards[s].agg.gk[g],
                                              &shards[s].agg.gst[g]);
                    if (merr) rc = m.rc;
                } else {
                    rc = m.rc;
                }
                if (!merr){
                    /* BUG-Q2: a wrapped SUM/AVG in any MERGED GROUP
                     * fails loudly before any row is published — the
                     * serial executor's A_ERR_RANGE, bit-for-bit.
                     * alpha-query-17: the whole-input TOTAL gate now
                     * applies only to the ungrouped shape — for
                     * grouped queries nobody asked for the grand total
                     * (per-group sums can all fit while the universe
                     * total wraps; serial P_AGG/P_AGG_HASH agree), and
                     * the total still feeds the root's agg fields with
                     * its documented wrap. */
                    if (!grouped && tot.ovr){
                        rc = A_ERR_RANGE;
                    } else {
                        for (u64 g = 0; g < m.n; g++){
                            if (m.gst[g].ovr){ rc = A_ERR_RANGE; break; }
                        }
                    }
                }
                if (!merr && !rc){
                    if (!grouped && m.n == 0){
                        /* bare aggregate over an empty input still
                         * yields the single (0, agg-of-nothing) row */
                        u64 val = pagg_result(&tot, kind);
                        if (!shape->having ||
                            pev(shape->having, 0, val, NULL))
                            carry_emit(&c, 0, val);
                    }
                    for (u64 g = 0; g < m.n; g++){
                        u64 val = pagg_result(&m.gst[g], kind);
                        if (shape->having &&
                            !pev(shape->having, m.gk[g], val, NULL))
                            continue;
                        carry_emit(&c, m.gk[g], val);
                    }
                    c.aval = pagg_result(&tot, kind);
                    c.an = (u32)(tot.cnt > 0xFFFFFFFFull
                                 ? 0xFFFFFFFFull : tot.cnt);
                    carry_finish(&c);
                    rc = c.rc;
                }
                pmerge_free(&m);
            }
        } else {
            /* scan / project: stream shard s as soon as it completes —
             * later shards keep working while the sink drains s */
            for (u32 s = 0; s < n_shards && !rc; s++){
                par_wait_shard(&shards[s]);
                if (shards[s].rc){ rc = shards[s].rc; break; }
                carry_append(&c, &shards[s]);
            }
            carry_finish(&c);
            if (!rc) rc = c.rc;
        }

        /* every worker is back in the wait loop before the phase buffer
         * and the shard table are reused or freed */
        {
            u32 spin = 256;
            while (atomic_load(&ph->exited) < p->n_workers) par_backoff(&spin);
        }
        /* alpha-query-24: all deques are provably empty here (done==n
         * claimed every shard; the exited-wait proves no worker touches
         * them until the next phase publishes) — normalize the counters
         * so the u32 monotonic pair can never wrap mid-lifetime. */
        dq_reset_all(p);

        if (ph->ej){ a_jit_free(ph->ej); ph->ej = NULL; ph->have_jf = 0; }

        /* record the decomposition for the sharding audit */
        p->dbg_n = n_shards;
        for (u32 s = 0; s < n_shards; s++){
            p->dbg[s].lo = shards[s].key_lo;
            p->dbg[s].hi = shards[s].key_hi;
            p->dbg[s].rows = shards[s].n_rows;
        }
        p->queries++;
        for (u32 s = 0; s < n_shards; s++) p->shard_us += shards[s].us;
    }

    par_free_shards(shards, n_shards);
    par_release_enum(&ec);
    return rc;

fallback:
    if (ph->ej){ a_jit_free(ph->ej); ph->ej = NULL; ph->have_jf = 0; }
    /* release everything and answer with the serial executor — the
     * contract's silent fallback. No sink output has happened yet and
     * no phase was published for this exec, so the workers are asleep
     * and the deques hold only what this exec pushed: drain them
     * before the shard table goes away. */
    for (u32 i = 0; i < p->n_workers; i++)
        while (dq_pop(&p->dq[i]) != NULL){}
    dq_reset_all(p);     /* alpha-query-24: empty here — normalize */
    par_free_shards(shards, n_shards);
    par_release_enum(&ec);
    p->dbg_n = 0;
    return a_exec_run(db, root, asof_tx, sink, ctx);
}

/* ====================== public API ======================================= */

AParallel* a_parallel_init(const AParallelCfg* cfg){
    AParallel* p = (AParallel*)calloc(1, sizeof *p);
    if (!p) return NULL;

    u32 workers = cfg ? cfg->workers : 0;
    u32 depth = cfg ? cfg->queue_depth : 0;
    if (workers == 0){
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        workers = cpus > 2 ? (u32)(cpus / 2) : 1;
    }
    if (workers > A_PAR_MAX_WORKERS) workers = A_PAR_MAX_WORKERS;
    if (depth == 0) depth = A_PAR_QUEUE_DEF;         /* header default 16 */
    if (depth < A_PAR_DEQ_MIN) depth = A_PAR_DEQ_MIN;
    if (depth > A_PAR_MAX_SHARDS) depth = A_PAR_MAX_SHARDS;

    p->n_workers = workers;
    p->queue_depth = depth;
    if (workers > 1)
        par_plan_pins(p);
    /* v2.1 gate fix: per-worker star-capture scratch (the compiled
     * pre-filter writes matched (raw k, v) pairs here per leaf chunk) */
    for (u32 i = 0; i < workers; i++){
        p->wsk[i] = (u64*)malloc((A_EXEC_BATCH + 4) * sizeof(u64));
        p->wsv[i] = (u64*)malloc((A_EXEC_BATCH + 4) * sizeof(u64));
        /* v2.1.2 (net-query-46): NULL buffers flowed into the JIT
         * kernel's star-capture path — the init now fails loud and
         * unwinds everything it allocated */
        if (!p->wsk[i] || !p->wsv[i]){
            for (u32 j = 0; j <= i; j++){
                free(p->wsk[j]); free(p->wsv[j]);
                p->wsk[j] = p->wsv[j] = NULL;
            }
            free(p);
            return NULL;
        }
    }
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv, NULL);
    pthread_mutex_init(&p->exec_mu, NULL);

    if (workers > 1){
        int ok = 1;
        for (u32 i = 0; i < workers && ok; i++){
            p->dq[i].cap = depth;
            p->dq[i].items = (Shard**)calloc(depth, sizeof(Shard*));
            int mi = p->dq[i].items
                     ? pthread_mutex_init(&p->dq[i].mu, NULL) : -1;
            if (!p->dq[i].items || mi != 0){
                free(p->dq[i].items);
                p->dq[i].items = NULL;
                ok = 0;
                break;
            }
            p->n_dq = i + 1;
        }
        for (u32 i = 0; i < workers && ok; i++){
            p->warg[i].p = p;
            p->warg[i].idx = i;
            if (pthread_create(&p->th[i], NULL, par_worker,
                               &p->warg[i]) != 0)
                ok = 0;
            else
                p->n_started = i + 1;
        }
        if (!ok){
            a_parallel_free(p);   /* joins what started, frees the rest */
            return NULL;
        }
    }
    return p;
}

void a_parallel_free(AParallel* p){
    if (!p) return;
    if (p->n_started > 0){
        pthread_mutex_lock(&p->mu);
        p->stop = 1;
        pthread_cond_broadcast(&p->cv);
        pthread_mutex_unlock(&p->mu);
        for (u32 i = 0; i < p->n_started; i++)
            pthread_join(p->th[i], NULL);
    }
    for (u32 i = 0; i < p->n_dq; i++){
        free(p->dq[i].items);
        pthread_mutex_destroy(&p->dq[i].mu);
    }
    for (u32 i = 0; i < p->n_workers; i++){
        free(p->wsk[i]);
        free(p->wsv[i]);
    }
    pthread_mutex_destroy(&p->mu);
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->exec_mu);
    free(p);
}

int a_parallel_exec(AParallel* p, ADb* db, const APlan* plan,
                    u64 asof_tx, AExecRowFn sink, void* ctx){
    /* NULL pool / bad args: the contract's silent serial path — a_exec_run
     * validates and answers with its own error codes. */
    if (!p) return a_exec_run(db, plan, asof_tx, sink, ctx);
    /* v2.1 fix: every fallback must clear the recorded decomposition —
     * the pre-check serial paths returned directly and left the PRE-
     * VIOUS query's shards in the audit record (the §1 counter gate
     * read stale nsh>0 for fallback queries: 78 vs 100). */
    if (!db || !plan || !sink){
        p->dbg_n = 0;
        return a_exec_run(db, plan, asof_tx, sink, ctx);
    }

    PShape shape;
    if (!shape_ok(plan, &shape) || !should_parallel(p, &shape)){
        p->dbg_n = 0;
        return a_exec_run(db, plan, asof_tx, sink, ctx);
    }

    DbLock* dl = dblock_get(db);
    if (!dl){
        p->dbg_n = 0;
        return a_exec_run(db, plan, asof_tx, sink, ctx);
    }

    pthread_mutex_lock(&dl->mu);
    pthread_mutex_lock(&p->exec_mu);
    int rc = par_exec_locked(p, db, plan, asof_tx, sink, ctx, &shape);
    pthread_mutex_unlock(&p->exec_mu);
    pthread_mutex_unlock(&dl->mu);
    return rc;
}

u32  a_parallel_workers(const AParallel* p){ return p ? p->n_workers : 0; }
u64  a_parallel_queries(const AParallel* p){ return p ? p->queries : 0; }
u64  a_parallel_shard_us(const AParallel* p){ return p ? p->shard_us : 0; }

/* ====================== test-only accessors ==============================
 * Not part of the frozen header; tests/test_parallel.c declares these
 * extern. The sharding audit needs the last decomposition and the
 * starvation gate needs a deterministic straggler. */

int a_parallel_debug_shards(const AParallel* p, u64* lo, u64* hi,
                            u64* rows, u32 cap, u32* n_out){
    if (!p || !n_out) return A_ERR_IO;
    u32 n = p->dbg_n;
    if (n > cap) n = cap;
    for (u32 i = 0; i < n; i++){
        if (lo) lo[i] = p->dbg[i].lo;
        if (hi) hi[i] = p->dbg[i].hi;
        if (rows) rows[i] = p->dbg[i].rows;
    }
    *n_out = p->dbg_n;
    return A_OK;
}

void a_parallel_debug_slow(AParallel* p, u32 shard_idx, u32 delay_us){
    if (!p) return;
    p->slow_idx = shard_idx;
    p->slow_us = delay_us;
}
