/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 — wave 4B: A_SIM_W_DBSP workload plugin.
 *
 * Protocol-aware deterministic chaos for DBSP incremental views and the
 * local-first sync layer. The workload keeps a set of live views over one
 * source table — identity PROJECT, FILTER+PROJECT+GROUP_AGG(SUM),
 * GROUP_AGG(COUNT), FILTER+DISTINCT and a two-port self-JOIN — fed
 * EXCLUSIVELY with committed client ops relayed from the raft apply
 * observer, and proves four hard invariants at every settle and at the
 * final gate:
 *
 *   (a) every live view's state == a full batch recomputation of the
 *       source table, BIT FOR BIT (keys, weights, values). Live pipelines
 *       are cross-checked per batch against in-process reference chains
 *       built with the a_dbsp_* builders (whose a_dbsp_state is directly
 *       comparable), and the emission fold — state == sum of emitted
 *       deltas, the DBSP defining property — is checked at every settle.
 *   (b) every sync subscriber's delta stream, replayed from its cursor,
 *       sums to the shadow delta EXACTLY: cursor monotonicity holds (each
 *       version delivered at most once, in order), no version is skipped
 *       (delivered set == capture-ledger set filtered by the shape), and
 *       disconnect/reconnect resumes as the exact missed suffix.
 *   (c) after kill -9 style view-host crashes (cdc destroy, optionally
 *       with the whole host node) the view state restored from the
 *       durable catalog checkpoint — then replayed forward — matches the
 *       never-restarted control BIT FOR BIT, including every re-emitted
 *       delta of the replayed suffix.
 *   (d) after a capture-log rotation (the sync host's crash/trim path)
 *       subscribers rehydrate from the database and their snapshot+delta
 *       composition still equals the shadow exactly.
 *
 * CONTRACT STATE at wave-4 spawn (reported friction, see the wave report):
 *  - src/sim/sim.c at 76ae6ca does NOT invoke any a_sim_work_* hook and
 *    does NOT implement the kernel-side helpers a_sim_work_node/rng/now.
 *    The frozen hook surface below is fully implemented; until the kernel
 *    wiring lands, tests/test_sim_dbsp.c drives the plugin through the
 *    non-frozen driver surface (the a_sync_hook_* precedent): it owns the
 *    cluster, the pump, the node lifecycle and the cluster-level chaos,
 *    relays raft apply events through a_simw4_dbsp_observe(), and steps
 *    the workload at its cadence.
 *  - cdc.h exposes no live-view state accessor, so invariant (a) is
 *    proven three ways: reference-chain a_dbsp_state, live emission
 *    folds, and the per-batch emission differential.
 *  - The CDC apply hook has no (client, req) identity, so the DRIVER
 *    guarantees a zombie-free feed: harness clients never retransmit a
 *    request after it has been proposed (redirect retries only chase
 *    synchronous NOT_LEADER rejections, which never proposed). Raft
 *    index reuse after a lie-truncated phantom commit is detected loudly
 *    and reported (the frozen cdc last_idx dedup would drop a replacement
 *    entry; the wave-4 kernel wiring must decide the zombie policy).
 *  - sync.c's hydrate emits RELATIVE keys while advance emits BANDED
 *    keys; the workload normalizes subscribers to relative-key space.
 *
 * DETERMINISM: every random draw routes through the workload's own ARng
 * (seeded from cfg->rng_seed); the workload's own chaos schedule
 * (view-host crashes, checkpoint cadence, subscriber drops/rejoins,
 * at-least-once error injection, capture-log rotations, mobile pushes)
 * is a pure function of the cadence tick count, so identical seeds
 * produce identical reports.
 */

#include "catalog.h"      /* BEFORE sim_ext.h: cdc.h names ACatalog */
#include "sim_ext.h"
#include "sync.h"
#include "rng.h"
#include "hmap.h"
#include "db.h"

/* ---- non-frozen contracts this module relies on (declared in their
 * owners' file headers; the a_sync_hook_* / wave-2-internal precedent) ---- */
extern u64  a_sql_band(u64 table_id);                       /* query/plan.c */
extern void a_dbsp_set_raw(ADbspNode*, u64 p0, u64 p1);     /* stream/dbsp.c */

typedef int (*ASimw4HookFn)(void* ctx, u64 view_id, u64 apply_index,
                            const AZSet* delta, u64 version);
extern int  a_sync_hook_hook_add(ACdc*, ASimw4HookFn, void* ctx);   /* net/sync.c */
extern int  a_sync_hook_hook_del(ASimw4HookFn fn, void* ctx);
extern void a_sync_hook_hooks_reset(void);
extern u64  a_sync_hook_log_head(ACdc*);
extern void a_sync_hook_log_free(ACdc*);

/* ============================== constants ============================== */

#define W4_KEYS        64      /* logical source keyspace; key 63 is the
                                * mobile push client's exclusive key */
#define W4_CLIENT_KEYS 63
#define W4_NVIEWS      6       /* view ids 1..6 */
#define W4_NCHAINS     5       /* reference chains: vids 1..5 (6 shares 1) */
#define W4_NSHAPES     3
#define W4_NSUBS       5
#define W4_CADENCE_US  50000ull
#define W4_LOG_CAP     60000u  /* capture-log rotation threshold (the hard
                                * cap inside sync.c is 1<<16 batches) */
#define W4_REG_CTL   0x01      /* cdc view-set selectors */
#define W4_REG_CHAOS 0x02
#define W4_REG_SYNC  0x04

static const u64 W4_VIDS[W4_NVIEWS] = { 1, 2, 3, 4, 5, 6 };
static const char* W4_VNAMES[W4_NVIEWS] = {
    "id", "fg_sum", "g_count", "f_dist", "self_join", "id_sync"
};

/* view raw args (the cdc.c AViewDef encoding; see cdc.h + dbsp.c) */
#define W4_F_MASK   0x00F0ull      /* FILTER: keep iff (val & F_MASK) == F_MATCH */
#define W4_F_MATCH  0x0030ull
#define W4_P0       0x0111ull       /* PROJECT: val' = (val + P0) ^ P1 */
#define W4_P1       0x0222ull
#define W4_G_SUM    0x0Full         /* GROUP by val & mask */
#define W4_G_CNT    0x07ull
#define W4_J_L      0x03ull          /* JOIN: left key = key&3, right = val&3 */
#define W4_MOBILE_KEY (W4_KEYS - 1)

/* ============================== structs ================================ */

typedef struct W4Op {          /* one observed raft apply (user op) */
    u64 index;
    u8  op;
    u64 k, v;
} W4Op;

typedef struct W4Grp {         /* per-group pending observations */
    W4Op* pend;
    u32  n, cap;
} W4Grp;

typedef struct W4Ent {         /* one recorded control emission */
    u32   fpos;                /* feed position (alignment key) */
    u64   idx;
    AZSet rows;
} W4Ent;

typedef struct W4ViewLog {     /* the control's per-view emission history */
    W4Ent* e;
    u32    n, cap;
    AZSet  fold;               /* fold of all emissions == view state */
} W4ViewLog;

typedef struct W4Sub {         /* workload-owned sync subscriber */
    ASyncShape  shape;
    u64         band;
    ASyncCursor cur;
    int         connected;
    u64         dropped_at;    /* cursor at drop */
    AZSet       fold;          /* relative-key space */
    u64*        vers;          /* delivered versions (current segment) */
    u32         nvers, capvers;
    u64         seg_start;     /* cursor at segment start */
    u64         inject_at;     /* 0 = off; else delivery count to fail at */
    u64         inject_fired;
    u64         rehydrates, delivered, errors;
    int         db_anchored;   /* rehydrated: the fold's baseline is a
                                * database snapshot, so a phantom-class
                                * db-vs-feed divergence persists in it —
                                * its fold check is attributed under
                                * fault windows, never silently */
    AZSet       base;           /* the rehydrate baseline (empty for a
                                 * feed-anchored subscriber): the fold
                                 * must equal base + the delivered
                                 * ledger slice, EXACTLY, whether the
                                 * subscriber is dropped, mid-drain or
                                 * fully caught up */
} W4Sub;

typedef struct W4Led {         /* capture-hook ledger entry */
    u64   version;
    AZSet rows;
} W4Led;

typedef struct W4FeedEnt {     /* the durable record of one fed batch */
    u32 g;
    u64 index;
    u8  op;
    u64 k, v;
} W4FeedEnt;

/* driver bind (non-frozen) */
typedef struct ASimw4Bind {
    ANode* (*node_of)(void* ctx, u32 id);   /* NULL if down */
    void*  node_ctx;
    u32    n_nodes;
    u32    ctl_host;           /* control + sync cdc host */
    u32    chaos_host;          /* crashable cdc host (may be node-killed) */
} ASimw4Bind;

/* non-frozen stats snapshot for the harness report */
typedef struct AW4Stats {
    u64 fed, settles, view_checks, sub_checks, sub_versions;
    u64 db_scans;                    /* db-vs-feed comparisons executed */
    u64 crashes_host, crashes_node, recovers_ckpt, recovers_fresh, recovers_rot;
    u64 ckpt_ok, ckpt_fail, rotations, reconnects, rehydrates, pushes, push_landed;
    u64 phantom, dup_apply, reuse_events, db_scan_skip, replay_cmp_skip;
} AW4Stats;

struct ASimWork {
    ASimWorkCfg cfg;
    ASim*       sim;           /* NULL in driver mode */
    /* bind */
    ANode* (*node_of)(void*, u32);
    void*  node_ctx;
    u32    n_nodes, ctl_host, chaos_host;
    u64    tid, band;
    /* rng + clock */
    ARng   rng;
    u64    now_us, next_step, ticks;
    /* source model (band-relative logical keys) */
    u8     present[W4_KEYS];
    u64    sval[W4_KEYS];
    /* observed feed */
    W4Grp  grp[A_MAX_GROUPS];
    AHMap* seen;               /* (g<<56|index) -> op fingerprint */
    W4FeedEnt* feed;
    u32    nfeed, capfeed;
    u64    fed_frontier[A_MAX_GROUPS];  /* last raft index fed per group */
    /* views + reference chains */
    AViewDef   defs[W4_NVIEWS];
    ADbspNode* chain[W4_NCHAINS][8];
    u32        chain_n[W4_NCHAINS];
    AZSet      cstage[W4_NCHAINS][8];   /* persistent stage scratch */
    AZSet      cout[W4_NCHAINS];        /* per-batch chain emission */
    AZSet      cemit[W4_NCHAINS];       /* chain emission fold (state) */
    /* cdc handles. ONE catalog handle (cat0, on the ctl host) carries ALL
     * catalog-band submits — shape registrations, every checkpoint —
     * because the catalog's session-row idempotence keys on the shared
     * A_CAT_CLIENT_ID: two handles' req spaces overlap and whichever
     * commits first zombie-locks the others' submits (dropped silently
     * at apply). One handle, one req space, submits only while the ctl
     * host leads group 0. */
    ACdc     *ctl, *chaos, *snc;
    ACatalog *cat0;
    /* per-node catalog handles for leader-routed checkpoints (opened
     * lazily on the current group-0 leader; closed when that node goes
     * down / at detach). The global g_cat_req counter keeps the shared
     * catalog client id's req space monotone across handles, so the
     * session-row idempotence holds. */
    ACatalog *cat_lead[A_MAX_NODES];
    int       ctl_alive, chaos_alive, sync_alive, hooked;
    W4ViewLog vlog[W4_NVIEWS + 1];       /* control history, index by vid */
    AZSet     chaos_fold[W4_NVIEWS + 1];
    /* sync */
    ASyncShape shapes[W4_NSHAPES];
    u64        shape_ids[W4_NSHAPES];
    W4Sub      subs[W4_NSUBS];
    W4Led*     ledger;
    u32        nledger, capledger;
    u32        ledger_gen_pos;  /* first ledger entry of the CURRENT log */
    int        subs_need_hydrate;  /* log rotated: drains stay locked until
                                   * the rehydrate at the next settled check */
    /* feed-time compare frame (single-threaded event loop: one apply at
     * a time, so a frame in the workload is safe) */
    int    cmp_target;          /* 0=ctl 1=chaos */
    int    cmp_replay;          /* 1: compare vs the control history */
    u32    cmp_pos;             /* feed position */
    u64    last_sub_idx;        /* diagnostics: last emission's index */
    u32    last_sub_vid;        /* diagnostics: last emission's view */
    char   fail_msg[160];
    /* mobile push client */
    u64 push_req, push_expect;
    /* schedule state */
    u32    ck_rr;
    /* harness fault-window protocol */
    int    faults_active;        /* set by the driver per settle */
    /* stats + latched failure */
    AW4Stats st;
    int    fail_latched;
    char   latch_msg[160];
    int    shapes_verified;
    u32    shape_reg_next;   /* the next shape awaiting a durable blob */
    u64    shape_req;        /* own-client req counter (strictly inc.) */
    u64    reg_ok, reg_busy, reg_corrupt, reg_other;
};

/* ======================= small z-set helpers =========================== */

static void zres(AZSet* z){ z->n = 0; }

static int zadd_ck(AZSet* z, u64 k, i64 w, u64 v){
    int rc = a_zset_add(z, k, w, v);
    if (rc != A_OK || z->oom) return A_ERR_NOMEM;
    return A_OK;
}

static int zeq(const AZSet* a, const AZSet* b){
    if (a->n != b->n) return 0;
    for (u32 i = 0; i < a->n; i++)
        if (a->keys[i] != b->keys[i] || a->weights[i] != b->weights[i] ||
            a->vals[i] != b->vals[i]) return 0;
    return 1;
}

static void zfold_into(AZSet* dst, const AZSet* src){
    for (u32 i = 0; i < src->n; i++)
        if (zadd_ck(dst, src->keys[i], src->weights[i], src->vals[i]) != A_OK)
            break;
}

static int zcopy_rows(AZSet* dst, const AZSet* src){
    a_zset_init(dst);
    for (u32 i = 0; i < src->n; i++)
        if (zadd_ck(dst, src->keys[i], src->weights[i], src->vals[i]) != A_OK)
            return A_ERR_NOMEM;
    return A_OK;
}

static u64 zhash(const AZSet* z){
    u64 h = 0xcbf29ce484222325ull;
    for (u32 i = 0; i < z->n; i++){
        h = a_hash_mix64(h ^ z->keys[i]);
        h = a_hash_mix64(h ^ (u64)z->weights[i]);
        h = a_hash_mix64(h ^ z->vals[i]);
    }
    return h;
}

/* ======================= view definitions ============================== */

static void raw_put(AViewDef* d, u32 slot, u8 kind, u32 n, u64 p0, u64 p1){
    u8* r = d->op_raw + slot * 24;
    memset(r, 0, 24);
    r[0] = kind;
    a_put_le32(r + 4, n);
    a_put_le64(r + 8, p0);
    a_put_le64(r + 16, p1);
}

static void build_def(AViewDef* d, u32 slot, u64 vid, u64 tid){
    memset(d, 0, sizeof *d);
    d->view_id = vid;
    d->source_table_id = tid;
    snprintf(d->name, sizeof d->name, "%s", W4_VNAMES[slot]);
    switch (vid){
        case 1: case 6:                       /* identity PROJECT */
            d->n_ops = 1;
            d->ops[0] = A_DBSP_PROJECT;
            raw_put(d, 0, (u8)A_DBSP_PROJECT, 0, 0, 0);
            break;
        case 2:                               /* FILTER -> PROJECT -> SUM */
            d->n_ops = 3;
            d->ops[0] = A_DBSP_FILTER;
            d->ops[1] = A_DBSP_PROJECT;
            d->ops[2] = A_DBSP_GROUP_AGG;
            raw_put(d, 0, (u8)A_DBSP_FILTER,   0, W4_F_MASK, W4_F_MATCH);
            raw_put(d, 1, (u8)A_DBSP_PROJECT,  0, W4_P0, W4_P1);
            raw_put(d, 2, (u8)A_DBSP_GROUP_AGG, (u32)A_AGG_SUM, W4_G_SUM, 0);
            break;
        case 3:                               /* COUNT by val & 7 */
            d->n_ops = 1;
            d->ops[0] = A_DBSP_GROUP_AGG;
            raw_put(d, 0, (u8)A_DBSP_GROUP_AGG, (u32)A_AGG_COUNT, W4_G_CNT, 0);
            break;
        case 4:                               /* FILTER -> DISTINCT */
            d->n_ops = 2;
            d->ops[0] = A_DBSP_FILTER;
            d->ops[1] = A_DBSP_DISTINCT;
            raw_put(d, 0, (u8)A_DBSP_FILTER,   0, W4_F_MASK, W4_F_MATCH);
            raw_put(d, 1, (u8)A_DBSP_DISTINCT, 0, 0, 0);
            break;
        default:                              /* 5: two-port self-JOIN */
            d->n_ops = 1;
            d->ops[0] = A_DBSP_JOIN;
            raw_put(d, 0, (u8)A_DBSP_JOIN,    0, W4_J_L, W4_J_L);
            break;
    }
}

static u32 chain_of(u64 vid){ return (vid == 6) ? 0 : (u32)(vid - 1); }

static ADbspNode* chain_node_new(u8 kind, u64 p0, u64 p1, u32 agg){
    ADbspNode* nd = NULL;
    switch (kind){
        case A_DBSP_FILTER:    nd = a_dbsp_filter(NULL, NULL); break;
        case A_DBSP_PROJECT:  nd = a_dbsp_project(NULL, NULL, NULL); break;
        case A_DBSP_DISTINCT: nd = a_dbsp_distinct(); break;
        case A_DBSP_GROUP_AGG: nd = a_dbsp_group(NULL, (ADbspAgg)agg, NULL); break;
        case A_DBSP_JOIN:     nd = a_dbsp_join(NULL, NULL, NULL); break;
        default: break;
    }
    if (nd) a_dbsp_set_raw(nd, p0, p1);
    return nd;
}

static int chains_build(ASimWork* w){
    for (u32 c = 0; c < W4_NCHAINS; c++){
        const AViewDef* d = &w->defs[c];
        w->chain_n[c] = d->n_ops;
        a_zset_init(&w->cout[c]);
        a_zset_init(&w->cemit[c]);
        for (u32 i = 0; i < d->n_ops; i++){
            const u8* r = d->op_raw + i * 24;
            ADbspNode* nd = chain_node_new((u8)d->ops[i], a_get_le64(r + 8),
                                           a_get_le64(r + 16),
                                           a_get_le32(r + 4));
            if (!nd) return A_ERR_NOMEM;
            w->chain[c][i] = nd;
            a_zset_init(&w->cstage[c][i]);
        }
    }
    return A_OK;
}

static void chains_free(ASimWork* w){
    for (u32 c = 0; c < W4_NCHAINS; c++){
        for (u32 i = 0; i < w->chain_n[c]; i++){
            a_dbsp_free(w->chain[c][i]);
            a_zset_free(&w->cstage[c][i]);
        }
        w->chain_n[c] = 0;
        a_zset_free(&w->cout[c]);
        a_zset_free(&w->cemit[c]);
    }
}

/* step every reference chain over one source delta; the final stage's
 * emission lands in cout[c] (persistent stage scratch, amortized-free) */
static int chains_step(ASimWork* w, const AZSet* delta){
    for (u32 c = 0; c < W4_NCHAINS; c++){
        u32 n = w->chain_n[c];
        const AZSet* in = delta;
        AZSet* out = &w->cout[c];
        zres(out);
        for (u32 i = 0; i < n; i++){
            if (i + 1 < n){
                AZSet* st = &w->cstage[c][i];
                zres(st);
                int rc = a_dbsp_step(w->chain[c][i], 0, in, st);
                if (rc == A_OK && w->defs[c].ops[i] == A_DBSP_JOIN)
                    rc = a_dbsp_step(w->chain[c][i], 1, in, st);
                if (rc != A_OK) return rc;
                in = st;
            } else {
                int rc = a_dbsp_step(w->chain[c][i], 0, in, out);
                if (rc == A_OK && w->defs[c].ops[i] == A_DBSP_JOIN)
                    rc = a_dbsp_step(w->chain[c][i], 1, in, out);
                if (rc != A_OK) return rc;
            }
        }
        zfold_into(&w->cemit[c], &w->cout[c]);
        if (w->cemit[c].oom) return A_ERR_NOMEM;
    }
    return A_OK;
}

/* ======================= source model (cdc mirror) ===================== */

/* EXACT mirror of cdc.c's per-view source-delta construction: the model
 * owns the (key -> present/val) source fold and expands one raft batch
 * into the Z-set delta the CDC builds internally. d must be empty on
 * entry (the caller resets it once per BATCH; multiple ops on the same
 * key accumulate, exactly like cdc.c's tmp[0]). */
static int model_expand(ASimWork* w, const W4Op* ops, u32 n_ops, AZSet* d){
    for (u32 i = 0; i < n_ops; i++){
        u64 k = ops[i].k;
        u64 rk = k - w->band;
        if (rk >= W4_KEYS) return A_ERR_CORRUPT;   /* driver discipline */
        if (ops[i].op == AWAL_PUT){
            u64 v = ops[i].v;
            int have = w->present[rk];
            u64 cur = w->sval[rk];
            if (have && cur == v) continue;         /* no-op overwrite */
            if (have && zadd_ck(d, k, -1, cur) != A_OK) return A_ERR_NOMEM;
            if (zadd_ck(d, k, +1, v) != A_OK) return A_ERR_NOMEM;
            w->present[rk] = 1;
            w->sval[rk] = v;
        } else {                                    /* AWAL_DEL */
            if (!w->present[rk]) continue;           /* delete of absent */
            if (zadd_ck(d, k, -1, w->sval[rk]) != A_OK) return A_ERR_NOMEM;
            w->present[rk] = 0;
            w->sval[rk] = 0;
        }
    }
    return A_OK;
}

/* batch shadow: full recomputation of a view from the source model */
static int build_shadow(const ASimWork* w, u64 vid, AZSet* out){
    zres(out);
    if (vid == 1 || vid == 6 || vid == 4){
        for (u32 rk = 0; rk < W4_KEYS; rk++){
            if (!w->present[rk]) continue;
            if (vid == 4 && (w->sval[rk] & W4_F_MASK) != W4_F_MATCH) continue;
            if (zadd_ck(out, w->band | rk, +1, w->sval[rk]) != A_OK)
                return A_ERR_NOMEM;
        }
        return A_OK;
    }
    if (vid == 2 || vid == 3){
        u64 n[64] = {0}, sum[64] = {0};
        for (u32 rk = 0; rk < W4_KEYS; rk++){
            if (!w->present[rk]) continue;
            u64 v = w->sval[rk];
            if (vid == 2){
                if ((v & W4_F_MASK) != W4_F_MATCH) continue;
                u64 p = (v + W4_P0) ^ W4_P1;
                u32 g = (u32)(p & W4_G_SUM);
                n[g] += 1;
                sum[g] += p;
            } else {
                u32 g = (u32)(v & W4_G_CNT);
                n[g] += 1;
            }
        }
        for (u32 g = 0; g < 64; g++){
            if (!n[g]) continue;
            if (zadd_ck(out, g, +1, vid == 2 ? sum[g] : n[g]) != A_OK)
                return A_ERR_NOMEM;
        }
        return A_OK;
    }
    /* vid 5: self-join of the source state: L = R = present rows;
     * left join key = key & W4_J_L, right join key = key & W4_J_L
     * (dbsp.c applies p0/p1 to the row KEY on both ports), matched rows
     * emit (join_rowkey(l.k, r.k), +1, l.v + r.v) — the row keys are the
     * BANDED source keys, like every other view */
    for (u32 a = 0; a < W4_KEYS; a++){
        if (!w->present[a]) continue;
        for (u32 b = 0; b < W4_KEYS; b++){
            if (!w->present[b]) continue;
            if ((a & W4_J_L) != (b & W4_J_L)) continue;
            u64 lk = w->band | a, rk = w->band | b;
            u64 jk = a_hash_mix64(a_hash_mix64(lk) ^ (rk * 0x9E3779B97F4A7C15ull));
            if (zadd_ck(out, jk, +1, w->sval[a] + w->sval[b]) != A_OK)
                return A_ERR_NOMEM;
        }
    }
    return A_OK;
}

/* shadow restricted by a shape (RELATIVE-key space, like hydrate rows) */
static int build_shadow_shape(const ASimWork* w, const ASyncShape* s,
                              AZSet* out){
    zres(out);
    for (u32 rk = 0; rk < W4_KEYS; rk++){
        if (!w->present[rk]) continue;
        if ((rk & s->key_mask) != s->key_match) continue;
        if (zadd_ck(out, rk, +1, w->sval[rk]) != A_OK) return A_ERR_NOMEM;
    }
    return A_OK;
}

/* ======================= observation ingress =========================== */

static int cmp_w4op(const void* a, const void* b){
    const W4Op* x = (const W4Op*)a;
    const W4Op* y = (const W4Op*)b;
    if (x->index != y->index) return x->index < y->index ? -1 : 1;
    return 0;
}

void a_simw4_dbsp_observe(ASimWork* w, u32 group, u64 index, u8 op,
                          u64 k, u64 v){
    if (!w || group >= A_MAX_GROUPS) return;
    if (op != AWAL_PUT && op != AWAL_DEL) return;
    /* source-band filter: only the workload's table feeds the views */
    if (k < w->band || (k - w->band) >= W4_KEYS) return;
    u64 rk = k - w->band;
    u64 key = ((u64)group << 56) | index;
    u64 fp = ((u64)op << 62) ^ k ^ (v * 0x9E3779B97F4A7C15ull >> 3);
    u64 prev = 0;
    if (a_hmap_get(w->seen, key, &prev) == A_OK){
        /* another node applied the same entry: benign replay. A DIFFERENT
         * payload at the same index means the index was re-proposed after
         * a lie-truncated phantom commit — loud, never folded. */
        if (prev != fp) w->st.reuse_events++;
        return;
    }
    if (a_hmap_put(w->seen, key, fp) != A_OK) return;
    /* v2.1.2 (sim-index-24): counted HERE, past the dedup gate — the old
     * site above incremented on every replay of the same entry, inflating
     * push_landed by the cluster fan-out. */
    if (rk == W4_MOBILE_KEY && op == AWAL_PUT && v == w->push_expect &&
        w->push_expect)
        w->st.push_landed++;
    W4Grp* g = &w->grp[group];
    if (g->n == g->cap){
        u32 nc = g->cap ? g->cap * 2 : 256;
        W4Op* np = (W4Op*)realloc(g->pend, (size_t)nc * sizeof(W4Op));
        if (!np) return;
        g->pend = np;
        g->cap = nc;
    }
    g->pend[g->n].index = index;
    g->pend[g->n].op = op;
    g->pend[g->n].k = k;
    g->pend[g->n].v = v;
    g->n++;
}

/* ======================= emission plumbing ============================= */

static int vlog_append(ASimWork* w, W4ViewLog* vl, u64 idx, const AZSet* rows){
    if (vl->n == vl->cap){
        u32 nc = vl->cap ? vl->cap * 2 : 512;
        W4Ent* ne = (W4Ent*)realloc(vl->e, (size_t)nc * sizeof(W4Ent));
        if (!ne) return A_ERR_NOMEM;
        vl->e = ne;
        vl->cap = nc;
    }
    W4Ent* ent = &vl->e[vl->n++];
    ent->fpos = w->cmp_pos;
    ent->idx = idx;
    if (zcopy_rows(&ent->rows, rows) != A_OK) return A_ERR_NOMEM;
    zfold_into(&vl->fold, rows);
    return vl->fold.oom ? A_ERR_NOMEM : A_OK;
}

/* the control/chaos subscriber: per-batch differential against the
 * reference chains (live feeds) or the control history (replays), and
 * the emission fold into the OWNING handle's view state */
static int dbsp_sub(void* ctx, u64 vid, u64 idx, const AZSet* rows){
    ASimWork* w = (ASimWork*)ctx;
    u32 c = chain_of(vid);
    w->last_sub_idx = idx;
    w->last_sub_vid = (u32)vid;
    if (w->cmp_replay){
        /* replayed suffix: must equal the control's recorded emission for
         * the same feed position, bit for bit (crash-recovery (c)) */
        const W4ViewLog* vl = &w->vlog[vid];
        if (w->cmp_pos < vl->n && vl->e[w->cmp_pos].fpos == w->cmp_pos){
            if (vl->e[w->cmp_pos].idx != idx ||
                !zeq(&vl->e[w->cmp_pos].rows, rows)){
                snprintf(w->fail_msg, sizeof w->fail_msg,
                         "replay emission != control vid=%llu idx=%llu",
                         (unsigned long long)vid, (unsigned long long)idx);
                return A_ERR_CORRUPT;
            }
        } else {
            w->st.replay_cmp_skip++;       /* control was down here once */
        }
        AZSet* dst = w->cmp_target ? &w->chaos_fold[vid]
                                   : &w->vlog[vid].fold;
        zfold_into(dst, rows);
        return dst->oom ? A_ERR_NOMEM : A_OK;
    }
    if (!zeq(&w->cout[c], rows)){
        snprintf(w->fail_msg, sizeof w->fail_msg,
                 "emission != chain vid=%llu idx=%llu",
                 (unsigned long long)vid, (unsigned long long)idx);
        return A_ERR_CORRUPT;
    }
    if (w->cmp_target == 0)
        return vlog_append(w, &w->vlog[vid], idx, rows);
    zfold_into(&w->chaos_fold[vid], rows);
    return w->chaos_fold[vid].oom ? A_ERR_NOMEM : A_OK;
}

/* the sync capture hook: ledger the batch + differential (live feeds
 * compare against the chains; replayed feeds against the control's
 * history — the id_sync view shares the identity pipeline) */
static int sync_hook(void* ctx, u64 vid, u64 idx, const AZSet* rows,
                     u64 version){
    ASimWork* w = (ASimWork*)ctx;
    (void)idx;
    if (getenv("W4TRACE"))
        fprintf(stderr, "[w4h] w=%p v=%llu idx=%llu replay=%d rows=%u "
                "cout0=%u match=%d ver=%llu\n",
                (void*)w, (unsigned long long)vid, (unsigned long long)idx,
                w->cmp_replay, (u32)rows->n, (u32)w->cout[0].n,
                (int)zeq(&w->cout[0], rows),
                (unsigned long long)version);
    if (vid != W4_VIDS[5]) return A_OK;      /* only id_sync streams */
    if (w->cmp_replay){
        const W4ViewLog* vl = &w->vlog[W4_VIDS[0]];
        if (w->cmp_pos < vl->n && vl->e[w->cmp_pos].fpos == w->cmp_pos){
            if (!zeq(&vl->e[w->cmp_pos].rows, rows)){
                snprintf(w->fail_msg, sizeof w->fail_msg,
                         "sync replay emission != control v=%llu",
                         (unsigned long long)version);
                if (getenv("W4HOOKOFF")) return A_OK;
                return A_ERR_CORRUPT;
            }
        } else {
            w->st.replay_cmp_skip++;
        }
    } else if (!zeq(&w->cout[0], rows)){
        snprintf(w->fail_msg, sizeof w->fail_msg,
                 "sync emission != chain v=%llu", (unsigned long long)version);
        if (getenv("W4HOOKOFF")) return A_OK;
        return A_ERR_CORRUPT;
    }
    if (w->nledger == w->capledger){
        u32 nc = w->capledger ? w->capledger * 2 : 1024;
        W4Led* np = (W4Led*)realloc(w->ledger, (size_t)nc * sizeof(W4Led));
        if (!np) return A_ERR_NOMEM;
        w->ledger = np;
        w->capledger = nc;
    }
    W4Led* e = &w->ledger[w->nledger++];
    e->version = version;
    if (zcopy_rows(&e->rows, rows) != A_OK) return A_ERR_NOMEM;
    return A_OK;
}

/* ======================= feeding ======================================= */

static int feed_record(ASimWork* w, u32 g, u64 idx, u8 op, u64 k, u64 v){
    if (w->nfeed == w->capfeed){
        u32 nc = w->capfeed ? w->capfeed * 2 : 4096;
        W4FeedEnt* np = (W4FeedEnt*)realloc(w->feed,
                                            (size_t)nc * sizeof(W4FeedEnt));
        if (!np) return A_ERR_NOMEM;
        w->feed = np;
        w->capfeed = nc;
    }
    w->feed[w->nfeed].g = g;
    w->feed[w->nfeed].index = idx;
    w->feed[w->nfeed].op = op;
    w->feed[w->nfeed].k = k;
    w->feed[w->nfeed].v = v;
    w->nfeed++;
    return A_OK;
}

static void sync_log_trim(ASimWork* w);
static void sync_close_rotate(ASimWork* w);

/* feed ONE committed batch through every live handle + the chains */
static int feed_batch(ASimWork* w, u32 g, u64 idx, u8 op, u64 k, u64 v){
    W4Op one;
    one.index = idx; one.op = op; one.k = k; one.v = v;
    AZSet d;
    a_zset_init(&d);
    zres(&d);
    int rc = model_expand(w, &one, 1, &d);
    if (rc == A_OK) rc = chains_step(w, &d);
    if (rc == A_OK) rc = feed_record(w, g, idx, op, k, v);
    if (rc != A_OK){
        a_zset_free(&d);
        snprintf(w->fail_msg, sizeof w->fail_msg, "feed model rc=%d", rc);
        return rc;
    }
    u32 fpos = w->nfeed - 1;

    AWalOp wop;
    memset(&wop, 0, sizeof wop);
    wop.op = op; wop.k = k; wop.v = v;
    w->fail_msg[0] = 0;

    if (w->ctl && w->ctl_alive){
        w->cmp_target = 0;
        w->cmp_replay = 0;
        w->cmp_pos = fpos;
        rc = a_cdc_apply_batch(w->ctl, g, idx, &wop, 1);
        if (rc != A_OK) goto fail;
    }
    if (w->snc && w->sync_alive &&
        (w->nledger - w->ledger_gen_pos) >= W4_LOG_CAP)
        sync_log_trim(w);
    if (w->snc && w->sync_alive){
        w->cmp_replay = 0;
        w->cmp_target = 2;                    /* diagnostics: the sync handle */
        rc = a_cdc_apply_batch(w->snc, g, idx, &wop, 1);
        if (rc != A_OK){
            if (getenv("W4DBG")){
                fprintf(stderr, "[w4] snc apply FAIL rc=%d idx=%llu g=%u "
                        "op=%u k=%#llx v=%#llx failmsg='%s'\n",
                        rc, (unsigned long long)idx, g, (unsigned)wop.op,
                        (unsigned long long)wop.k,
                        (unsigned long long)wop.v, w->fail_msg);
                if (w->cat0){
                    u8 man[128];
                    u32 mlen = 0;
                    int mrc = a_catalog_get_meta(w->cat0, 6, A_CAT_META_VIEW,
                                                 0, man, sizeof man, &mlen);
                    fprintf(stderr, "[w4] vid6 manifest rc=%d len=%u"
                            " magic=%#x view=%llu src=%llu nops=%u\n",
                            mrc, mlen,
                            mrc == A_OK ? (unsigned)a_get_le32(man) : 0u,
                            mrc == A_OK ?
                                (unsigned long long)a_get_le64(man + 8) : 0ull,
                            mrc == A_OK ?
                                (unsigned long long)a_get_le64(man + 16) : 0ull,
                            mrc == A_OK ? (unsigned)a_get_le32(man + 24) : 0u);
                }
            }
            goto fail;
        }
    }
    if (w->chaos && w->chaos_alive){
        w->cmp_target = 1;
        w->cmp_replay = 0;
        w->cmp_pos = fpos;
        rc = a_cdc_apply_batch(w->chaos, g, idx, &wop, 1);
        if (rc != A_OK) goto fail;
    }
    a_zset_free(&d);
    w->st.fed++;
    w->fed_frontier[g] = idx;
    return A_OK;
fail:
    if (!w->fail_msg[0])
        snprintf(w->fail_msg, sizeof w->fail_msg,
                 "apply rc=%d idx=%llu g=%u op=%u tgt=%d lastsub vid=%u "
                 "idx=%llu",
                 rc, (unsigned long long)idx, g, (unsigned)wop.op,
                 w->cmp_target, w->last_sub_vid,
                 (unsigned long long)w->last_sub_idx);
    a_zset_free(&d);
    return A_ERR_CORRUPT;
}

/* feed all pending observations, per group in raft-index order */
static int feed_pending(ASimWork* w){
    int rc = A_OK;
    for (u32 g = 0; g < A_MAX_GROUPS && rc == A_OK; g++){
        W4Grp* gr = &w->grp[g];
        if (!gr->n) continue;
        qsort(gr->pend, gr->n, sizeof(W4Op), cmp_w4op);
        for (u32 i = 0; i < gr->n; i++){
            if (gr->pend[i].index <= w->fed_frontier[g]) continue;  /* dup */
            rc = feed_batch(w, g, gr->pend[i].index, gr->pend[i].op,
                            gr->pend[i].k, gr->pend[i].v);
            if (rc != A_OK) break;
        }
        gr->n = 0;
    }
    return rc;
}

/* direct synthetic feed (NO_CDC mode: the pure DBSP differential) */
int a_simw4_dbsp_apply(ASimWork* w, u32 group, u64 index,
                       const AWalOp* ops, u32 n_ops){
    if (!w || !ops || !n_ops || n_ops > A_MAX_OPS) return A_ERR_IO;
    if (group >= A_MAX_GROUPS) return A_ERR_CORRUPT;
    if (w->grp[group].pend) return A_ERR_BUSY;   /* cluster mode: no synth */
    AZSet d;
    a_zset_init(&d);
    int rc = A_OK;
    for (u32 i = 0; i < n_ops && rc == A_OK; i++){
        W4Op one;
        one.index = index; one.op = ops[i].op; one.k = ops[i].k; one.v = ops[i].v;
        rc = model_expand(w, &one, 1, &d);
    }
    if (rc == A_OK) rc = chains_step(w, &d);
    a_zset_free(&d);
    if (rc != A_OK) return rc;
    /* the DBSP defining property per batch: emission fold == state */
    for (u32 c = 0; c < W4_NCHAINS; c++){
        AZSet st;
        a_zset_init(&st);
        rc = a_dbsp_state(w->chain[c][w->chain_n[c] - 1], &st);
        if (rc != A_OK){ a_zset_free(&st); return rc; }
        int ok = zeq(&st, &w->cemit[c]);
        a_zset_free(&st);
        w->st.view_checks++;                 /* per-batch delta-vs-state */
        if (!ok){
            snprintf(w->fail_msg, sizeof w->fail_msg,
                     "delta-vs-state chain=%u idx=%llu", c,
                     (unsigned long long)index);
            return A_ERR_CORRUPT;
        }
    }
    w->st.fed++;
    return A_OK;
}

/* ======================= checkpoints =================================== */

/* checkpoint through the CURRENT group-0 leader's catalog: the catalog
 * band routes to group 0, so a cdc whose catalog handle sits on a
 * follower (ctl_host after a failover) gets A_ERR_BUSY from every
 * catalog submit — the 0.0.2 A1 pre-vote stability means a restarted
 * node no longer unseats the leader, so ctl_host can stay a follower
 * indefinitely and its checkpoints would never land. Open a short-lived
 * catalog handle on the leader for the submit; the rows are replicated
 * meta like any other catalog write. */
static int w4_ckpt_leader_cat(ASimWork* w, ACatalog** out){
    *out = NULL;
    for (u32 i = 0; i < w->n_nodes; i++){
        ANode* n = w->node_of(w->node_ctx, i);
        if (n && a_node_is_leader_of(n, 0)){
            if (i >= A_MAX_NODES) return A_ERR_BUSY;
            if (!w->cat_lead[i]){
                w->cat_lead[i] = a_catalog_open(n);
                if (!w->cat_lead[i]) return A_ERR_NOMEM;
            }
            *out = w->cat_lead[i];
            return A_OK;
        }
    }
    return A_ERR_BUSY;
}

static int ckpt_one(ASimWork* w, ACdc* cdc, u64 vid){
    ACatalog* lc = NULL;
    int rc = w4_ckpt_leader_cat(w, &lc);
    if (rc == A_OK) rc = a_cdc_checkpoint_view_on(cdc, vid, lc);
    if (rc == A_OK) w->st.ckpt_ok++;
    else w->st.ckpt_fail++;
    return rc;
}

/* round-robin: chaos views 1..4, sync view 6. The ctl views and the JOIN
 * view stay always-fresh by design: their recovery path IS the full
 * replay (the join's checkpoint codec is 2D's territory). */
static void ckpt_tick(ASimWork* w){
    static const u64 rr[5] = { 1, 2, 3, 4, 6 };
    u64 vid = rr[w->ck_rr++ % 5];
    if (vid == 6){
        if (w->snc && w->sync_alive) ckpt_one(w, w->snc, vid);
    } else if (w->chaos && w->chaos_alive){
        ckpt_one(w, w->chaos, vid);
    }
}

/* ======================= crash / recovery ============================== */

static ANode* w4_best_node(ASimWork* w);

static void chaos_close(ASimWork* w, int node_died){
    if (w->chaos){ a_cdc_close(w->chaos); w->chaos = NULL; }
    if (node_died) w->st.crashes_node++;
    else w->st.crashes_host++;
    w->chaos_alive = 0;
}

/* in-place capture-log trim: free the SyncLog and reseat a fresh one on
 * the SAME cdc (the view state stays live — no close, no replay). The
 * retired ledger prefix is dead by construction (subscribers rehydrate
 * from the DB at the next settled check), exactly the trim law the
 * crash-rotation path uses. Called before a batch would cross the
 * 1<<16 capture-log cap; the old step-top backstop alone was outrun by
 * settle-check flushes (feed_pending runs between cadence steps). */
static void sync_log_trim(ASimWork* w){
    if (!w->snc) return;
    a_sync_hook_hook_del(sync_hook, w);
    a_sync_hook_log_free(w->snc);          /* reseats capture_noop + frees */
    if (a_sync_hook_hook_add(w->snc, sync_hook, w) != A_OK){
        sync_close_rotate(w);              /* no re-arm: fall back */
        return;
    }
    for (u32 i = 0; i < w->ledger_gen_pos && i < w->nledger; i++)
        a_zset_free(&w->ledger[i].rows);
    w->ledger_gen_pos = w->nledger;
    w->subs_need_hydrate = 1;
}

static void sync_close_rotate(ASimWork* w){
    if (w->snc){
        a_sync_hook_log_free(w->snc);      /* BEFORE close: the capture ctx dies */
        a_cdc_close(w->snc);
        w->snc = NULL;
    }
    w->sync_alive = 0;
    w->st.rotations++;
}

/* clear a rotten/stale checkpoint band so registration can proceed fresh */
static void del_stale_ckpt(ACatalog* cat, u64 vid){
    u8 man[512];
    u32 mlen = 0;
    u32 old_chunks = 64;                    /* assume the worst, bounded */
    if (a_catalog_get_meta(cat, vid, A_CAT_META_VIEW, 0, man, sizeof man,
                           &mlen) == A_OK && mlen >= 32){
        old_chunks = a_get_le32(man + 28);
        if (old_chunks == 0 || old_chunks > 64) old_chunks = 64;
    }
    for (u32 i = 0; i <= old_chunks; i++)
        (void)a_catalog_del_meta(cat, vid, A_CAT_META_VIEW, 64 * i);
}

/* (re)open a cdc on (node, cat): register the view set, restoring from
 * the durable checkpoint when one exists (else fresh) */
static int cdc_reopen(ASimWork* w, ACdc** out, ANode* node, ACatalog* cat,
                      u32 which){
    ACdc* cdc = a_cdc_open(node, cat);
    if (!cdc) return A_ERR_NOMEM;
    if (which != W4_REG_SYNC && a_cdc_subscribe(cdc, dbsp_sub, w) != A_OK){
        a_cdc_close(cdc);
        return A_ERR_NOMEM;
    }
    for (u32 i = 0; i < W4_NVIEWS; i++){
        u64 vid = W4_VIDS[i];
        int want =
            (which == W4_REG_SYNC && vid == W4_VIDS[5]) ||
            (which != W4_REG_SYNC && vid != W4_VIDS[5]);
        if (!want) continue;
        u64 cu = 0;
        int rc = a_cdc_register_view(cdc, &w->defs[i], &cu);
        if (rc == A_ERR_CORRUPT){
            w->st.recovers_rot++;
            del_stale_ckpt(cat, vid);
            rc = a_cdc_register_view(cdc, &w->defs[i], &cu);
        }
        if (rc != A_OK){
            a_cdc_close(cdc);
            return rc;
        }
        if (cu) w->st.recovers_ckpt++;
        else w->st.recovers_fresh++;
    }
    *out = cdc;
    return A_OK;
}

/* re-anchor a recovered handle's emission folds to the model state: the
 * checkpointed prefix's emissions died with the crash (the cdc's dedup
 * skips them on replay), so the fold is rebuilt from the state the
 * checkpoint proved identical — the per-batch emission compares and the
 * settle checks keep the forward path honest */
static void folds_reanchor(ASimWork* w, int ctl_handle){
    for (u32 vi = 0; vi < W4_NVIEWS - 1; vi++){
        u64 vid = W4_VIDS[vi];
        AZSet* f = ctl_handle ? &w->vlog[vid].fold : &w->chaos_fold[vid];
        zres(f);
        if (build_shadow(w, vid, f) != A_OK) f->oom = 1;
    }
}

/* replay the whole recorded feed through a reopened cdc: the frozen
 * per-group last_idx dedup skips everything the checkpoint covers; every
 * re-emitted delta is compared against the control history and folded
 * into the OWNING handle's state (cmp_target picks the fold) */
static int replay_feed(ASimWork* w, ACdc* cdc, int target){
    w->cmp_replay = 1;
    w->cmp_target = target;
    int rc = A_OK;
    for (u32 i = 0; i < w->nfeed; i++){
        const W4FeedEnt* f = &w->feed[i];
        AWalOp wop;
        memset(&wop, 0, sizeof wop);
        wop.op = f->op; wop.k = f->k; wop.v = f->v;
        w->cmp_pos = i;
        rc = a_cdc_apply_batch(cdc, f->g, f->index, &wop, 1);
        if (rc != A_OK){
            if (!w->fail_msg[0])
                snprintf(w->fail_msg, sizeof w->fail_msg,
                         "replay rc=%d idx=%llu", rc,
                         (unsigned long long)f->index);
            break;
        }
    }
    w->cmp_replay = 0;
    return rc;
}

static void chaos_recover(ASimWork* w){
    ANode* node = w->node_of(w->node_ctx, w->chaos_host);
    if (!node) return;                       /* still down: retry next tick */
    if (!w->cat0) return;                   /* catalog host down: the
                                              * checkpoint store is
                                              * unreachable, retry */
    if (!w->chaos){
        /* fold state resets: restore rebuilds it from checkpoint+replay */
        for (u32 i = 0; i <= W4_NVIEWS; i++) zres(&w->chaos_fold[i]);
        if (cdc_reopen(w, &w->chaos, node, w->cat0, W4_REG_CHAOS) != A_OK)
            return;                          /* retry next tick */
    }
    if (replay_feed(w, w->chaos, 1) != A_OK) return;
    folds_reanchor(w, 0);
    w->chaos_alive = 1;
}

static void ctl_recover(ASimWork* w){
    ANode* node = w->node_of(w->node_ctx, w->ctl_host);
    if (!node) return;
    if (!w->cat0){
        w->cat0 = a_catalog_open(node);
        if (!w->cat0) return;
    }
    if (w->ctl) return;                      /* the catalog handle just
                                              * re-opened; the cdc kept its
                                              * in-memory state and its
                                              * bound catalog pointer died —
                                              * only checkpoint submits used
                                              * it, and those are guarded by
                                              * node_of() liveness. If the
                                              * node was DOWN the cdc was
                                              * closed by node_down. */
    /* fold state resets: the replay rebuilds the ctl's view state from
     * the restored checkpoint; the per-batch vlog ENTRIES stay (they are
     * the chaos replay's bit-for-bit expectation) */
    for (u32 i = 0; i <= W4_NVIEWS; i++) zres(&w->vlog[i].fold);
    if (cdc_reopen(w, &w->ctl, node, w->cat0, W4_REG_CTL) != A_OK) return;
    if (replay_feed(w, w->ctl, 0) != A_OK) return;
    folds_reanchor(w, 1);
    w->ctl_alive = 1;
}

/* subscriber rehydration after a capture-log rotation */
static int sub_row_fn(void* ctx, u64 k, u64 v){
    W4Sub* s = (W4Sub*)ctx;
    return zadd_ck(&s->fold, k, +1, v);
}

static int sub_hydrate(ASimWork* w, W4Sub* s){
    ANode* node = w4_best_node(w);
    if (!node) return A_ERR_BUSY;
    ADb* db = a_node_db(node);
    if (!db) return A_ERR_IO;
    a_zset_free(&s->fold);
    a_zset_init(&s->fold);
    a_zset_free(&s->base);
    a_zset_init(&s->base);
    s->nvers = 0;
    int rc = a_sync_hydrate(db, &s->shape, &s->cur, sub_row_fn, s);
    if (rc != A_OK) return rc;
    /* the baseline for the incremental fold check: the settle verified
     * db == feed just before this, so the snapshot equals the shadow */
    if (build_shadow_shape(w, &s->shape, &s->base) != A_OK) return A_ERR_NOMEM;
    s->seg_start = s->cur.last_hlc_packed;
    s->connected = 1;                        /* rehydrate implies rejoin */
    s->db_anchored = 1;
    s->rehydrates++;
    w->st.rehydrates++;
    return A_OK;
}

static int sub_delta_fn(void* ctx, const AZSet* delta, u64 version){
    W4Sub* s = (W4Sub*)ctx;
    if (s->nvers && s->vers[s->nvers - 1] >= version)
        return A_ERR_CORRUPT;              /* monotonicity: never re-deliver */
    if (s->inject_at && s->delivered + 1 == s->inject_at){
        s->inject_at = 0;
        s->inject_fired++;
        return A_ERR_BUSY;                 /* at-least-once injection */
    }
    for (u32 i = 0; i < delta->n; i++){
        u64 rk = delta->keys[i] - s->band;
        if (zadd_ck(&s->fold, rk, delta->weights[i], delta->vals[i]) != A_OK)
            return A_ERR_NOMEM;
    }
    if (s->nvers == s->capvers){
        u32 nc = s->capvers ? s->capvers * 2 : 512;
        u64* nv = (u64*)realloc(s->vers, (size_t)nc * sizeof(u64));
        if (!nv) return A_ERR_NOMEM;
        s->vers = nv;
        s->capvers = nc;
    }
    s->vers[s->nvers++] = version;
    s->delivered++;
    return s->fold.oom ? A_ERR_NOMEM : A_OK;
}

/* ======================= subscriber checks ============================= */

static int shape_nonempty(const AZSet* rows, u64 band, u64 mask, u64 match){
    for (u32 i = 0; i < rows->n; i++){
        u64 k = rows->keys[i];
        if (k < band) continue;
        if (((k - band) & mask) == match) return 1;
    }
    return 0;
}

/* per-subscriber exactness: the fold must equal base + the DELIVERED
 * ledger slice (segment start, last delivery], bit for bit — valid
 * whether the subscriber is dropped, mid-drain or fully caught up. The
 * delivered set must equal the same slice exactly once, in version
 * order. A fully-drained subscriber on a clean window must additionally
 * equal the current shadow exactly; under a live phantom-class
 * db-vs-feed divergence that absolute check is attributed (reported
 * cost), never silently skipped. */
static int sub_check(ASimWork* w, W4Sub* s, u32 si, int db_ok, char* msg,
                     u32 cap){
    for (u32 i = 1; i < s->nvers; i++){
        if (s->vers[i] <= s->vers[i - 1]){
            snprintf(msg, cap, "sub%u version order v%llu<=v%llu", si,
                     (unsigned long long)s->vers[i],
                     (unsigned long long)s->vers[i - 1]);
            return A_ERR_CORRUPT;
        }
    }
    AZSet exp;
    a_zset_init(&exp);
    zfold_into(&exp, &s->base);
    u32 li = 0;
    int drained = 1;
    for (u32 i = w->ledger_gen_pos; i < w->nledger; i++){   /* the CURRENT
                                                 * log's segment only: an
                                                 * older log's versions are
                                                 * undeliverable by
                                                 * construction */
        const W4Led* e = &w->ledger[i];
        if (e->version <= s->seg_start) continue;
        /* upper bound: the subscriber's OWN cursor — a dropped sub owes
         * nothing past its frozen cursor; a mid-drain sub nothing past
         * the last batch advance processed (delivered or silent) */
        if (e->version > s->cur.last_hlc_packed){ drained = 0; break; }
        if (!shape_nonempty(&e->rows, w->band, s->shape.key_mask,
                            s->shape.key_match)) continue;
        if (li >= s->nvers || s->vers[li] != e->version){
            a_zset_free(&exp);
            snprintf(msg, cap, "sub%u skipped/dup version v=%llu (led %u/%u)",
                     si, (unsigned long long)e->version, li, s->nvers);
            return A_ERR_CORRUPT;
        }
        for (u32 r = 0; r < e->rows.n; r++){
            u64 k = e->rows.keys[r];
            if (k < w->band) continue;
            if (((k - w->band) & s->shape.key_mask) != s->shape.key_match)
                continue;
            if (zadd_ck(&exp, k - w->band, e->rows.weights[r],
                        e->rows.vals[r]) != A_OK) break;
        }
        li++;
    }
    if (li != s->nvers){
        a_zset_free(&exp);
        snprintf(msg, cap, "sub%u delivered %u != ledger %u", si, s->nvers, li);
        return A_ERR_CORRUPT;
    }
    int ok = zeq(&exp, &s->fold);
    a_zset_free(&exp);
    if (!ok){
        snprintf(msg, cap, "sub%u fold != base+slice (n=%u)", si,
                 (u32)s->fold.n);
        return A_ERR_CORRUPT;
    }
    /* absolute end-state: a fully-drained subscriber on a clean window
     * must equal the current shadow exactly (tautologically implied by
     * the checks above; kept as an explicit net) */
    if (drained && s->connected && s->nvers && db_ok){
        AZSet want;
        a_zset_init(&want);
        if (build_shadow_shape(w, &s->shape, &want) != A_OK){
            a_zset_free(&want);
            return A_ERR_NOMEM;
        }
        int ok2 = zeq(&want, &s->fold);
        a_zset_free(&want);
        if (!ok2){
            snprintf(msg, cap, "sub%u drained fold != shadow (n=%u)", si,
                     (u32)s->fold.n);
            return A_ERR_CORRUPT;
        }
    }
    /* reconnect discipline: while dropped, nothing was delivered past
     * the drop cursor */
    if (!s->connected){
        for (u32 i = 0; i < s->nvers; i++){
            if (s->vers[i] <= s->dropped_at) continue;
            snprintf(msg, cap, "sub%u delivered past drop v=%llu", si,
                     (unsigned long long)s->vers[i]);
            return A_ERR_CORRUPT;
        }
    }
    w->st.sub_checks++;
    w->st.sub_versions += s->nvers;
    return A_OK;
}

/* ======================= feed vs database =============================== */

static int db_row_fn(void* ctx, u64 k, u64 v){
    AZSet* z = (AZSet*)ctx;
    return zadd_ck(z, k, +1, v);
}

/* the live node with the highest applied watermark — the database the
 * feed-vs-db oracle and the subscriber rehydrates read. The xport
 * window-wedge hazard (see the file header) can leave a replica
 * permanently lagging until its next restart, so the oracle must follow
 * the frontier, not a fixed host. */
static ANode* w4_best_node(ASimWork* w){
    ANode* best = NULL;
    u64 best_applied = 0;
    for (u32 i = 0; i < w->n_nodes; i++){
        ANode* n = w->node_of(w->node_ctx, i);
        if (!n) continue;
        u64 a = 0;
        for (u32 g = 0; g < A_MAX_GROUPS; g++)
            a += a_node_group_applied(n, g);
        if (!best || a > best_applied){
            best = n;
            best_applied = a;
        }
    }
    return best;
}

/* the observed apply stream vs the applied database state.
 * Returns: 0 = match, 1 = phantom-class divergence, negative = error. */
static int db_shadow_cmp(ASimWork* w){
    ANode* node = w4_best_node(w);
    if (!node) return 0;                    /* nobody up: skip, not fail */
    ADb* db = a_node_db(node);
    if (!db) return 0;
    AZSet got;
    a_zset_init(&got);
    int rc = a_db_scan(db, w->band, w->band | 0xFFFFFFFFFFull, 0,
                       db_row_fn, &got);
    if (rc != A_OK && rc != A_ERR_NOTFOUND){
        a_zset_free(&got);
        w->st.db_scan_skip++;
        return 0;                           /* unreadable page: skip, count */
    }
    AZSet want;
    a_zset_init(&want);
    rc = build_shadow(w, W4_VIDS[0], &want);
    int out = 0;
    w->st.db_scans++;
    if (rc == A_OK && !zeq(&got, &want)){
        out = 1;
        w->st.phantom++;
    } else if (rc != A_OK){
        out = rc;
    }
    a_zset_free(&got);
    a_zset_free(&want);
    return out;
}

/* ======================= the check suite ================================ */

static int view_state_check(ASimWork* w, u64 vid, const AZSet* state,
                            char* msg, u32 cap){
    AZSet want;
    a_zset_init(&want);
    if (build_shadow(w, vid, &want) != A_OK){
        a_zset_free(&want);
        return A_ERR_NOMEM;
    }
    int ok = zeq(&want, state);
    if (!ok && getenv("W4DBG")){
        fprintf(stderr, "[w4] view %llu mismatch: want n=%u got n=%u\n",
                (unsigned long long)vid, (u32)want.n, (u32)state->n);
        if (vid == 5){
            fprintf(stderr, "  source state:");
            for (u32 rk = 0; rk < W4_KEYS; rk++)
                if (w->present[rk])
                    fprintf(stderr, " [%u]=%llu", rk,
                            (unsigned long long)w->sval[rk]);
            fprintf(stderr, "\n");
        }
        u32 shown = 0;
        for (u32 i = 0; i < want.n && shown < 6; i++){
            u64 k = want.keys[i];
            u32 j = 0;
            while (j < state->n && state->keys[j] != k) j++;
            if (j < state->n &&
                state->weights[j] == want.weights[i] &&
                state->vals[j] == want.vals[i]) continue;
            fprintf(stderr, "  want k=%#llx w=%lld v=%llu",
                    (unsigned long long)k, (long long)want.weights[i],
                    (unsigned long long)want.vals[i]);
            if (j < state->n)
                fprintf(stderr, " | got w=%lld v=%llu\n",
                        (long long)state->weights[j],
                        (unsigned long long)state->vals[j]);
            else fprintf(stderr, " | MISSING\n");
            shown++;
        }
        for (u32 i = 0; i < state->n && shown < 12; i++){
            u64 k = state->keys[i];
            u32 j = 0;
            while (j < want.n && want.keys[j] != k) j++;
            if (j < want.n) continue;
            fprintf(stderr, "  EXTRA got k=%#llx w=%lld v=%llu\n",
                    (unsigned long long)k, (long long)state->weights[i],
                    (unsigned long long)state->vals[i]);
            shown++;
        }
    }
    a_zset_free(&want);
    if (!ok){
        snprintf(msg, cap, "view %llu state != batch shadow (n=%u)",
                 (unsigned long long)vid, (u32)state->n);
        return A_ERR_CORRUPT;
    }
    w->st.view_checks++;
    return A_OK;
}

int a_sim_work_check(ASimWork* w, char* msg, u32 cap){
    if (!w || !msg || !cap) return A_ERR_IO;
    msg[0] = 0;
    w->st.settles++;
    if (getenv("W4CENSUS")){
        long rss = 0;
        FILE* f = fopen("/proc/self/statm", "r");
        if (f){ long a = 0; if (fscanf(f, "%ld %ld", &a, &rss) != 2) rss = 0;
                rss = a ? rss : rss; fclose(f); }
        u32 vers = 0;
        for (u32 si = 0; si < W4_NSUBS; si++)
            vers += w->subs[si].nvers;
        fprintf(stderr, "[w4census] rssMB=%lu led=%u/%u(gp=%u) feed=%u/%u "
                "subvers=%u\n",
                (unsigned long)(rss * 4 / 1024), w->nledger, w->capledger, w->ledger_gen_pos,
                w->nfeed, w->capfeed, vers);
    }
    if (w->cfg.flags & A_SIM_WF_NO_CDC){
        for (u32 c = 0; c < W4_NCHAINS; c++){
            AZSet st;
            a_zset_init(&st);
            int rc = a_dbsp_state(w->chain[c][w->chain_n[c] - 1], &st);
            if (rc != A_OK){
                a_zset_free(&st);
                snprintf(msg, cap, "chain state rc=%d", rc);
                return rc;
            }
            int ok = zeq(&st, &w->cemit[c]);
            u64 vid = W4_VIDS[c];
            rc = view_state_check(w, vid, &st, msg, cap);
            a_zset_free(&st);
            if (rc != A_OK) return rc;
            if (!ok){
                snprintf(msg, cap, "chain %u fold != state", c);
                return A_ERR_CORRUPT;
            }
            w->st.view_checks++;
        }
        return A_OK;
    }

    /* flush the pending observations FIRST: the harness settles between
     * workload cadence ticks, and the db-vs-feed compare is meaningless
     * while observed-but-unfed batches sit in the queue */
    {
        int rc = feed_pending(w);
        if (rc != A_OK){
            snprintf(msg, cap, "settle feed flush: %.120s",
                     w->fail_msg[0] ? w->fail_msg : "feed failed");
            return rc;
        }
    }

    /* (a)+(c): every live view fold == batch recomputation, bit for bit;
     * the chaos folds prove crash-recovery equivalence against the same
     * shadow (and transitively against the never-restarted control).
     * Views 1..5 live on the ctl and chaos handles; the sync handle's
     * id_sync view (6) is proven by the ledger + subscriber folds. */
    for (u32 vi = 0; vi < W4_NVIEWS - 1; vi++){
        u64 vid = W4_VIDS[vi];
        if (w->ctl && w->ctl_alive){
            int rc = view_state_check(w, vid, &w->vlog[vid].fold, msg, cap);
            if (rc != A_OK) return rc;
        }
        if (w->chaos && w->chaos_alive){
            int rc = view_state_check(w, vid, &w->chaos_fold[vid], msg, cap);
            if (rc != A_OK) return rc;
        }
    }
    /* reference chains: a_dbsp_state == shadow, emission fold == state */
    for (u32 c = 0; c < W4_NCHAINS; c++){
        AZSet st;
        a_zset_init(&st);
        int rc = a_dbsp_state(w->chain[c][w->chain_n[c] - 1], &st);
        if (rc != A_OK){
            a_zset_free(&st);
            snprintf(msg, cap, "chain state rc=%d", rc);
            return rc;
        }
        int ok = zeq(&st, &w->cemit[c]);
        rc = view_state_check(w, W4_VIDS[c], &st, msg, cap);
        a_zset_free(&st);
        if (rc != A_OK) return rc;
        if (!ok){
            snprintf(msg, cap, "chain %u fold != state", c);
            return A_ERR_CORRUPT;
        }
    }
    /* (b) subscribers + a fresh cursor-0 replay of the whole log */
    if (w->snc && w->sync_alive){
        /* (d) FIRST: the feed-vs-db state — it gates the rehydrate (the
         * snapshot must equal the feed for the baselines to be exact)
         * and the db-anchored absolute checks */
        int drc = db_shadow_cmp(w);
        int db_ok = (drc == 0);
        if (drc < 0) return drc;
        if (drc == 1 && !w->faults_active){
            if (getenv("W4DBG")){
                ANode* node = w4_best_node(w);
                fprintf(stderr, "[w4] clean-window divergence: phant=%llu "
                        "scanskip=%llu reuse=%llu\n",
                        (unsigned long long)w->st.phantom,
                        (unsigned long long)w->st.db_scan_skip,
                        (unsigned long long)w->st.reuse_events);
                if (node){
                    AZSet got;
                    a_zset_init(&got);
                    if (a_db_scan(a_node_db(node), w->band,
                                   w->band | 0xFFFFFFFFFFull, 0,
                                   db_row_fn, &got) == A_OK ||
                        1){
                        AZSet want;
                        a_zset_init(&want);
                        if (build_shadow(w, W4_VIDS[0], &want) == A_OK){
                            u32 shown = 0;
                            for (u32 i = 0; i < want.n && shown < 8; i++){
                                u32 j = 0;
                                while (j < got.n && got.keys[j] != want.keys[i]) j++;
                                if (j < got.n &&
                                    got.weights[j] == want.weights[i] &&
                                    got.vals[j] == want.vals[i]) continue;
                                fprintf(stderr, "  feed k=%#llx w=%lld v=%llu"
                                        " db=%s\n",
                                        (unsigned long long)want.keys[i],
                                        (long long)want.weights[i],
                                        (unsigned long long)want.vals[i],
                                        j < got.n ? "differs" : "MISSING");
                                shown++;
                            }
                            for (u32 i = 0; i < got.n && shown < 12; i++){
                                u32 j = 0;
                                while (j < want.n && want.keys[j] != got.keys[i]) j++;
                                if (j < want.n) continue;
                                fprintf(stderr, "  db-only k=%#llx w=%lld v=%llu\n",
                                        (unsigned long long)got.keys[i],
                                        (long long)got.weights[i],
                                        (unsigned long long)got.vals[i]);
                                shown++;
                            }
                        }
                        a_zset_free(&want);
                    }
                    a_zset_free(&got);
                }
            }
            snprintf(msg, cap, "db != shadow (phantom-class divergence "
                     "on a clean fault window)");
            return A_ERR_DIVERGED;
        }
        if (w->subs_need_hydrate){
            if (!db_ok){
                /* defer the rehydrate to a clean window: the baselines
                 * are snapshots, they must equal the feed */
                w->st.replay_cmp_skip++;
                return 0;
            }
            /* post-rotation rehydrate at a SETTLED, verified point */
            for (u32 si = 0; si < W4_NSUBS; si++){
                int rc = sub_hydrate(w, &w->subs[si]);
                if (rc != A_OK){
                    if (rc == A_ERR_BUSY){
                        /* ctl host down: skip this settle's sync checks */
                        w->st.db_scan_skip++;
                        return 0;
                    }
                    snprintf(msg, cap, "rehydrate rc=%d", rc);
                    return rc;
                }
            }
            w->subs_need_hydrate = 0;
        }
        for (u32 si = 0; si < W4_NSUBS; si++){
            int rc = sub_check(w, &w->subs[si], si, db_ok, msg, cap);
            if (rc != A_OK) return rc;
        }
        W4Sub fresh;
        memset(&fresh, 0, sizeof fresh);
        fresh.shape = w->shapes[0];
        fresh.band = w->band;
        a_zset_init(&fresh.fold);
        fresh.cur.last_hlc_packed = 0;
        fresh.cur.branch_id = fresh.shape.branch_id;
        fresh.seg_start = 0;
        int rc = a_sync_advance(w->snc, &fresh.shape, &fresh.cur,
                               sub_delta_fn, &fresh);
        if (rc != A_OK){
            snprintf(msg, cap, "cursor-0 replay rc=%d", rc);
            a_zset_free(&fresh.fold);
            free(fresh.vers);
            return rc;
        }
        /* expected: the fold of the CURRENT log's ledger rows (converted
         * to the subscriber's RELATIVE key space), plus the per-version
         * completeness of the same slice */
        AZSet want;
        a_zset_init(&want);
        u32 li = 0;
        for (u32 i = w->ledger_gen_pos; i < w->nledger; i++){
            const W4Led* e = &w->ledger[i];
            if (!shape_nonempty(&e->rows, w->band, 0, 0)) continue;
            for (u32 r = 0; r < e->rows.n; r++){
                if (zadd_ck(&want, e->rows.keys[r] - w->band,
                            e->rows.weights[r], e->rows.vals[r]) != A_OK)
                    break;
            }
            if (li >= fresh.nvers || fresh.vers[li] != e->version){
                a_zset_free(&want);
                a_zset_free(&fresh.fold);
                if (getenv("W4DBG")){
                    fprintf(stderr, "[w4] fresh replay gap: gen_pos=%u "
                            "nledger=%u li=%u nvers=%u\n", w->ledger_gen_pos,
                            w->nledger, li, fresh.nvers);
                    fprintf(stderr, "  ledger v:");
                    u32 shown = 0;
                    for (u32 li2 = w->ledger_gen_pos;
                         li2 < w->nledger && shown < 12; li2++){
                        if (!shape_nonempty(&w->ledger[li2].rows, w->band, 0, 0))
                            continue;
                        fprintf(stderr, " %llu",
                                (unsigned long long)w->ledger[li2].version);
                        shown++;
                    }
                    fprintf(stderr, "\n  fresh v:");
                    for (u32 fi = 0; fi < fresh.nvers && fi < 12; fi++)
                        fprintf(stderr, " %llu",
                                (unsigned long long)fresh.vers[fi]);
                    fprintf(stderr, "\n");
                }
                free(fresh.vers);
                snprintf(msg, cap, "cursor-0 replay skipped v=%llu "
                         "(li=%u nvers=%u got=%llu rows=%u)",
                         (unsigned long long)e->version, li, fresh.nvers,
                         li < fresh.nvers ?
                             (unsigned long long)fresh.vers[li] : 0ull,
                         (u32)e->rows.n);
                return A_ERR_CORRUPT;
            }
            li++;
        }
        int ok = zeq(&want, &fresh.fold) && li == fresh.nvers;
        a_zset_free(&want);
        a_zset_free(&fresh.fold);
        free(fresh.vers);
        if (!ok){
            snprintf(msg, cap, "cursor-0 replay != log fold");
            return A_ERR_CORRUPT;
        }
        w->st.sub_checks++;
        w->st.sub_versions += li;
    }
    return A_OK;
}

/* ======================= workload schedule ============================= */

static void mobile_push(ASimWork* w, u32 target){
    if (!w->n_nodes) return;
    ANode* node = w->node_of(w->node_ctx, target % w->n_nodes);
    if (!node) return;
    AZSet mut;
    a_zset_init(&mut);
    u64 v = a_rng_next(&w->rng) | 1;
    if (zadd_ck(&mut, W4_MOBILE_KEY, +1, v) != A_OK){
        a_zset_free(&mut);
        return;
    }
    int rc = a_sync_push(node, 0x4B1u, ++w->push_req, &w->shapes[0], &mut,
                         NULL, NULL);
    a_zset_free(&mut);
    if (rc == A_OK){
        w->push_expect = v;
        w->st.pushes++;
    }
}

static void chaos_tick(ASimWork* w){
    u64 r = a_rng_next(&w->rng) % 10000;
    if (r < 25){
        /* view-host power cut: the cdc dies, the node survives */
        if (w->chaos && w->chaos_alive) chaos_close(w, 0);
    } else if (r < 50){
        ckpt_tick(w);
    } else if (r < 58){
        /* capture-log rotation (the sync host's crash/trim path) */
        if (w->snc && w->sync_alive && w->nledger > w->ledger_gen_pos + 64)
            sync_close_rotate(w);
    } else if (r < 75){
        /* subscriber disconnect (sub[2] is the reconnect victim) */
        W4Sub* s = &w->subs[2];
        if (s->connected){
            s->connected = 0;
            s->dropped_at = s->cur.last_hlc_packed;
            w->st.reconnects++;
        }
    } else if (r < 100){
        /* subscriber rejoin: resume from the saved cursor */
        W4Sub* s = &w->subs[2];
        s->connected = 1;
    } else if (r < 115){
        /* arm the at-least-once error injection on sub[4] */
        W4Sub* s = &w->subs[4];
        if (!s->inject_at && s->delivered > 10) s->inject_at = s->delivered + 13;
    } else if (r < 205){
        mobile_push(w, (u32)r);
    }
}

static void sync_recover(ASimWork* w){
    ANode* n0 = w->node_of(w->node_ctx, w->ctl_host);
    if (!n0) return;
    if (!w->cat0){
        w->cat0 = a_catalog_open(n0);
        if (!w->cat0) return;
    }
    ACdc* snc = NULL;
    if (cdc_reopen(w, &snc, n0, w->cat0, W4_REG_SYNC) != A_OK) return;
    w->snc = snc;
    /* hooks are a process-global list: drop the previous registration
     * before re-adding, or every captured batch fires the ledger append
     * once per accumulated hook (the del+add also ensures capture on
     * the NEW cdc instance) */
    if (getenv("W4TRACE"))
        fprintf(stderr, "[w4hk] recover del+add w=%p (was alive=%d)\n",
                (void*)w, w->sync_alive);
    a_sync_hook_hook_del(sync_hook, w);
    if (a_sync_hook_hook_add(w->snc, sync_hook, w) != A_OK){
        a_cdc_close(w->snc);
        w->snc = NULL;
        return;
    }
    w->hooked = 1;    /* detach must reset: this registration is ours */
    /* rebuild the capture log by replaying the recorded feed (the cdc's
     * own dedup skips the checkpointed prefix), then rehydrate every
     * subscriber from the database at the new log head. A replay
     * mismatch here is a HARD invariant break: latch it loudly. */
    /* v2.1.1 wave 1: the retired ledger prefix is dead by construction —
     * every comparison (sub drain + fresh replay) iterates from
     * ledger_gen_pos, and an older log's versions are "undeliverable by
     * construction" (the comment at the drain site). Freeing it here
     * bounds the harness's memory to the current segment; without this
     * the per-version zset copies grew unboundedly and ate 2 GB (the
     * never-run-harness signature: first run at the 2 GB cap died at
     * apply 12096 with NOMEM from zcopy_rows). */
    for (u32 i = 0; i < w->ledger_gen_pos && i < w->nledger; i++)
        a_zset_free(&w->ledger[i].rows);
    w->ledger_gen_pos = w->nledger;
    if (replay_feed(w, w->snc, 0) != A_OK){
        w->fail_latched = 1;
        snprintf(w->latch_msg, sizeof w->latch_msg, "sync log rebuild: %.120s",
                 w->fail_msg[0] ? w->fail_msg : "replay failed");
        return;
    }
    /* subscribers rehydrate at the next SETTLED check (the db snapshot
     * must be converged); drains stay locked until then */
    w->subs_need_hydrate = 1;
    w->sync_alive = 1;
}

/* ======================= frozen hook surface ============================ */

static ANode* kernel_node_of(void* ctx, u32 id);
int a_simw4_dbsp_shape_verify(ASimWork* w);
static int shape_one_visible(ASimWork* w, u32 s);

static ANode* kernel_node_of(void* ctx, u32 id){
    ANode** nodes = a_sim_nodes((ASim*)ctx);
    return nodes ? nodes[id] : NULL;
}

ASimWork* a_sim_work_attach(ASim* sim, const ASimWorkCfg* cfg){
    if (!cfg || cfg->kind != A_SIM_W_DBSP) return NULL;
    ASimWork* w = (ASimWork*)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->sim = sim;
    w->cfg = *cfg;
    w->rng = a_rng_seed(cfg->rng_seed ? cfg->rng_seed : 0x4B5D11ull, 0x4B01);
    w->seen = a_hmap_new(1024);
    if (!w->seen){ free(w); return NULL; }
    if (!w->cfg.cadence_us) w->cfg.cadence_us = (u32)W4_CADENCE_US;
    for (u32 i = 0; i < W4_NVIEWS; i++)
        build_def(&w->defs[i], i, W4_VIDS[i], 1);
    if (chains_build(w) != A_OK){
        chains_free(w);
        a_hmap_free(w->seen);
        free(w);
        return NULL;
    }
    for (u32 i = 0; i <= W4_NVIEWS; i++){
        a_zset_init(&w->vlog[i].fold);
        a_zset_init(&w->chaos_fold[i]);
    }
    if (cfg->flags & A_SIM_WF_NO_CDC){
        w->band = 0;                     /* synthetic keys: plain [0,64) */
        w->tid = 1;
        return w;
    }
    if (sim){                             /* kernel mode (future wiring) */
        w->node_of = kernel_node_of;
        w->node_ctx = sim;
        w->n_nodes = A_MAX_NODES;
        w->ctl_host = 0;
        w->chaos_host = 1;
    }
    return w;
}

int a_simw4_dbsp_bind(ASimWork* w, const ASimw4Bind* b){
    if (!w || !b || !b->node_of || b->n_nodes < 2) return A_ERR_IO;
    w->node_of = b->node_of;
    w->node_ctx = b->node_ctx;
    w->n_nodes = b->n_nodes;
    w->ctl_host = b->ctl_host;
    w->chaos_host = b->chaos_host;
    /* pick the source table: a band away from every reserved band,
     * preferring the upper key half so client traffic rides group 1 */
    u64 tid = 0, band = 0, fb_tid = 0, fb_band = 0;
    for (u64 id = 1; id < 1024 && !tid; id++){
        u64 bnd = a_sql_band(id);
        u64 top = bnd >> 56;
        if (top == 0x7D || top == 0x7E || top == 0x7F) continue;
        if ((bnd >> 60) == 0xAull) continue;
        if (bnd >= (1ull << 63)){ tid = id; band = bnd; }
        else if (!fb_tid){ fb_tid = id; fb_band = bnd; }
    }
    if (!tid){ tid = fb_tid; band = fb_band; }
    if (!tid) return A_ERR_IO;
    w->tid = tid;
    w->band = band;
    for (u32 i = 0; i < W4_NVIEWS; i++)
        build_def(&w->defs[i], i, W4_VIDS[i], w->tid);
    /* sync shapes */
    static const u64 masks[W4_NSHAPES]    = { 0, 1, 3 };
    static const u64 matches[W4_NSHAPES] = { 0, 0, 2 };
    for (u32 i = 0; i < W4_NSHAPES; i++){
        memset(&w->shapes[i], 0, sizeof w->shapes[i]);
        w->shapes[i].table_id = w->tid;
        w->shapes[i].key_mask = masks[i];
        w->shapes[i].key_match = matches[i];
        snprintf(w->shapes[i].name, sizeof w->shapes[i].name,
                 i == 0 ? "all" : (i == 1 ? "even" : "q2"));
    }
    for (u32 i = 0; i < W4_NSUBS; i++){
        W4Sub* s = &w->subs[i];
        memset(s, 0, sizeof *s);
        s->shape = w->shapes[i == 4 ? 0 : i % W4_NSHAPES];
        s->band = w->band;
        a_zset_init(&s->fold);
        s->connected = 1;
    }
    return A_OK;
}

/* first-time cdc setup. Shape registration rides the replicated catalog
 * band, which submits through the raft client path — so it needs the
 * CURRENT group-0 leader, wherever it is: a temporary catalog handle on
 * the leader does the writes (rows replicate to every member; the ctl
 * host's local reads see them once applied). Checkpoint submits on the
 * fixed hosts stay best-effort (they land during the hosts' own
 * leadership windows; every miss is counted, never fatal). */
/* sync.c band constants (non-frozen, must match net/sync.c):
 * A_SYNC_META_TABLE is the shape meta's table id, A_CAT_META_SYNC_SHAPE
 * its meta kind — needed to heal a TORN shape blob (length header row
 * committed, chunk rows lost with a mid-put leader death: the register
 * slot scan then trips on the half-written shape and returns CORRUPT
 * forever — the only heal is deleting the torn slots and retrying) */
#define W4_SYNC_META_TABLE 0x51A1CEull
#define W4_SYNC_META_KIND  5u

/* delete ONLY the slots that actually read corrupt (a blanket delete
 * would race the in-flight puts of the other shapes) */
static void shape_heal(ACatalog* c){
    for (u32 s = 1; s <= W4_NSHAPES; s++){
        u8 buf[512];
        u32 len = 0;
        int rc = a_catalog_get_meta(c, W4_SYNC_META_TABLE, W4_SYNC_META_KIND,
                                   64 * s, buf, sizeof buf, &len);
        if (rc == A_ERR_CORRUPT || rc == A_ERR_TOOBIG)
            (void)a_catalog_del_meta(c, W4_SYNC_META_TABLE, W4_SYNC_META_KIND,
                                     64 * s);
    }
}

/* Direct catalog-band shape writer. The frozen catalog API binds submits
 * to ONE handle per node (the session-row idempotence keys on the
 * shared A_CAT_CLIENT_ID: a second handle's req space zombie-locks
 * against the first), so a registration that must ride the CURRENT
 * leader cannot use it — there is no way to move a handle or advance
 * its req counter. The workload therefore writes its shape rows through
 * its OWN client id via the plain raft client path (the catalog band
 * is a normal key range; the meta-grid layout is frozen in catalog.c's
 * header): own client, one strictly-increasing req counter, idempotent
 * content, chunks first and the length header LAST so a torn attempt
 * reads as absent and the next one retries cleanly. Any leader works,
 * which removes the probabilistic ctl-host-leadership deadlock. */
static void w4_noop_cb(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

#define W4_SYNC_CLIENT 0x4B6u

static int w4_shape_put(ASimWork* w, u32 si){
    /* find the current group-0 leader */
    ANode* lead = NULL;
    for (u32 i = 0; i < w->n_nodes && !lead; i++){
        ANode* n = w->node_of(w->node_ctx, i);
        if (n && a_node_is_leader_of(n, 0)) lead = n;
    }
    if (!lead) return A_ERR_BUSY;
    ADb* db = a_node_db(lead);

    /* encode the blob exactly like sync.c's shape_encode (136 B) */
    u8 blob[136];
    memset(blob, 0, sizeof blob);
    a_put_le32(blob, A_MAGIC('A','S','Y','C'));
    a_put_le32(blob + 4, 1);
    a_put_le64(blob + 8, w->shapes[si].table_id);
    a_put_le64(blob + 16, w->shapes[si].key_mask);
    a_put_le64(blob + 24, w->shapes[si].key_match);
    a_put_le64(blob + 32, w->shapes[si].branch_id);
    u32 nl = 0;
    while (nl < A_NAME_MAX - 1 && w->shapes[si].name[nl]) nl++;
    memcpy(blob + 40, w->shapes[si].name, nl);

    u64 slot_id = si + 1;                    /* shapes own slots 1..3 */
    u64 pay = ((W4_SYNC_META_TABLE & 0xFFFFFFull) << 20) |
              ((u64)W4_SYNC_META_KIND << 12) | (u64)(64 * slot_id & 0xFFF);
    u32 nchunks = (u32)((sizeof blob + 7) / 8);

    /* wipe the previous range first (mirror cat_put_blob), header row
     * included: a torn wipe leaves the header ABSENT = retryable */
    u64 oldlen = 0;
    if (a_db_get(db, A_CAT_BAND ^ pay, &oldlen, 0) == A_OK &&
        oldlen <= 32760){
        u32 oldn = (u32)((oldlen + 7) / 8);
        for (u32 k = 0; k <= oldn; k++){
            int rc = a_node_client_submit(lead, W4_SYNC_CLIENT,
                                          ++w->shape_req, CL_OP_DEL,
                                          A_CAT_BAND ^ (pay + k), 0, NULL,
                                          w4_noop_cb, NULL);
            if (rc != A_OK) return rc;
        }
    }
    /* chunks, then the length header LAST */
    for (u32 i = 0; i < nchunks; i++){
        u64 word = 0;
        for (u32 j = 0; j < 8 && i * 8 + j < sizeof blob; j++)
            word |= (u64)blob[i * 8 + j] << (8 * j);
        int rc = a_node_client_submit(lead, W4_SYNC_CLIENT, ++w->shape_req,
                                      CL_OP_PUT, A_CAT_BAND ^ (pay + 1 + i),
                                      word, NULL, w4_noop_cb, NULL);
        if (rc != A_OK) return rc;
    }
    return a_node_client_submit(lead, W4_SYNC_CLIENT, ++w->shape_req,
                                CL_OP_PUT, A_CAT_BAND ^ pay, sizeof blob,
                                NULL, w4_noop_cb, NULL);
}

/* shape registrations are async catalog submits through the CURRENT
 * group-0 leader; a leader death mid-flight loses them, so start()
 * re-registers (idempotent blob puts) until the ctl host sees the rows */
int a_simw4_dbsp_start(ASimWork* w){
    if (!w) return A_ERR_IO;
    ANode* n0 = w->node_of(w->node_ctx, w->ctl_host);
    ANode* n1 = w->node_of(w->node_ctx, w->chaos_host);
    if (!n0 || !n1) return A_ERR_BUSY;
    if (!w->cat0){
        w->cat0 = a_catalog_open(n0);
        if (!w->cat0) return A_ERR_NOMEM;
    }
    if (!w->shapes_verified){
        /* serialize per shape: a shape's put is ASYNC (the leader applies
         * it only after commit), so the next shape's slot scan cannot see
         * it yet — register shape i until it verifies visible, then
         * advance. The direct writer rides the CURRENT leader (see
         * w4_shape_put): no ctl-host leadership dependency. */
        u32 i = w->shape_reg_next;
        int done = 1;
        for (u32 s = 0; s < W4_NSHAPES; s++){
            if (s < w->shape_reg_next && w->shape_ids[s] &&
                shape_one_visible(w, s)) continue;
            done = 0;
            i = s;
            break;
        }
        if (done){
            w->shapes_verified = 1;
        } else {
            int rc = w4_shape_put(w, i);
            w->shape_ids[i] = i + 1;          /* fixed slot assignment */
            if (rc == A_ERR_CORRUPT){
                w->reg_corrupt++;
                if (w->cat0) shape_heal(w->cat0);
            }
            else if (rc == A_OK) w->reg_ok++;
            else if (rc == A_ERR_BUSY) w->reg_busy++;
            else w->reg_other++;
            if (rc == A_OK) w->shape_reg_next = i + 1;
        }
    }
    if (!w->ctl){
        if (cdc_reopen(w, &w->ctl, n0, w->cat0, W4_REG_CTL) != A_OK)
            return A_ERR_BUSY;
        w->ctl_alive = 1;
    }
    if (!w->chaos){
        /* best-effort here: a torn checkpoint or a down host must not
         * block ctl+sync bring-up; the workload's own cadence recovers
         * the chaos cdc (chaos_recover) once the hosts are healthy */
        if (w->cat0 && cdc_reopen(w, &w->chaos, n1, w->cat0,
                                  W4_REG_CHAOS) == A_OK)
            w->chaos_alive = 1;
    }
    if (!w->snc){
        if (cdc_reopen(w, &w->snc, n0, w->cat0, W4_REG_SYNC) != A_OK)
            return A_ERR_BUSY;
        if (a_sync_hook_hook_add(w->snc, sync_hook, w) != A_OK)
            return A_ERR_BUSY;
        if (getenv("W4TRACE"))
            fprintf(stderr, "[w4hk] start add w=%p\n", (void*)w);
        w->sync_alive = 1;
        w->hooked = 1;
    }
    if (a_simw4_dbsp_shape_verify(w) == A_OK) w->shapes_verified = 1;
    return (w->ctl_alive && w->sync_alive) ? A_OK : A_ERR_BUSY;
}

/* shape registrations are async catalog submits: the harness pumps until
 * the round-trip lookup matches (idempotent, returns A_ERR_BUSY while
 * the rows are still in flight) */
/* is shape s's registered blob visible and matching on any live node? */
static int shape_one_visible(ASimWork* w, u32 s){
    for (u32 ni = 0; ni < w->n_nodes; ni++){
        ANode* n = w->node_of(w->node_ctx, ni);
        if (!n) continue;
        ACatalog* c = a_catalog_open(n);   /* read-only temp handle */
        if (!c) continue;
        ASyncShape got;
        int rc = a_sync_shape_lookup(c, w->shape_ids[s], &got);
        a_catalog_close(c);
        if (rc == A_OK && got.key_mask == w->shapes[s].key_mask &&
            got.key_match == w->shapes[s].key_match &&
            got.table_id == w->shapes[s].table_id)
            return 1;
    }
    return 0;
}

int a_simw4_dbsp_shape_verify(ASimWork* w){
    if (!w) return A_ERR_IO;
    for (u32 s = 0; s < W4_NSHAPES; s++)
        if (!w->shape_ids[s] || !shape_one_visible(w, s)) return A_ERR_BUSY;
    return A_OK;
}

int a_sim_work_step(ASimWork* w, u64 now_us){
    if (!w) return A_ERR_IO;
    if (w->fail_latched) return A_ERR_CORRUPT;
    if (now_us < w->next_step) return A_OK;
    w->now_us = now_us;
    w->next_step = now_us + w->cfg.cadence_us;
    w->ticks++;
    if (w->cfg.flags & A_SIM_WF_NO_CDC) return A_OK;
    if (!w->node_of) return A_OK;            /* bound but not started */
    /* recovery first: crashed handles get restored + replayed */
    if (!w->chaos_alive && !w->chaos) chaos_recover(w);
    if (!w->ctl_alive && !w->ctl) ctl_recover(w);
    if (!w->sync_alive && !w->snc) sync_recover(w);
    /* feed committed ops */
    int rc = feed_pending(w);
    if (rc != A_OK){
        w->fail_latched = 1;
        snprintf(w->latch_msg, sizeof w->latch_msg, "%s", w->fail_msg);
        return A_ERR_CORRUPT;
    }
    /* subscriber drain at cadence (locked across a rotation until the
     * settled rehydrate) */
    if (w->snc && w->sync_alive && !w->subs_need_hydrate){
        for (u32 si = 0; si < W4_NSUBS; si++){
            W4Sub* s = &w->subs[si];
            if (!s->connected) continue;
            int r2 = a_sync_advance(w->snc, &s->shape, &s->cur,
                                    sub_delta_fn, s);
            if (r2 != A_OK && !(r2 == A_ERR_BUSY && s->inject_fired)){
                w->fail_latched = 1;
                snprintf(w->latch_msg, sizeof w->latch_msg,
                         "sub%u advance rc=%d", si, r2);
                return A_ERR_CORRUPT;
            }
        }
    }
    /* rotation backstop near the capture-log hard cap */
    if (w->snc && w->sync_alive &&
        (w->nledger - w->ledger_gen_pos) >= W4_LOG_CAP)
        sync_close_rotate(w);
    chaos_tick(w);
    return A_OK;
}

int a_sim_work_node_down(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    if (w->cfg.flags & A_SIM_WF_NO_CDC) return A_OK;
    if (!w->node_of) return A_OK;
    if (id < A_MAX_NODES && w->cat_lead[id]){
        /* the node is already closed (no pending callback can fire) */
        a_catalog_close(w->cat_lead[id]);
        w->cat_lead[id] = NULL;
    }
    if (id == w->chaos_host){
        /* full-stack crash: the view host dies with its node */
        if (w->chaos) chaos_close(w, 1);
    }
    if (id == w->ctl_host){
        /* the ctl host carries the ONE catalog handle: ctl, sync AND the
         * chaos cdc (its checkpoint catalog) all die with it and recover
         * through restore+replay once the hosts are back */
        if (w->ctl || w->snc || w->chaos || w->cat0){
            if (w->ctl){ a_cdc_close(w->ctl); w->ctl = NULL; }
            w->ctl_alive = 0;
            if (w->snc) sync_close_rotate(w);
            if (w->chaos) chaos_close(w, 1);
            if (w->cat0){ a_catalog_close(w->cat0); w->cat0 = NULL; }
        }
    }
    return A_OK;
}

int a_sim_work_node_up(ASimWork* w, u32 id){
    (void)w; (void)id;
    return A_OK;                            /* recovery is cadence-driven */
}

void a_sim_work_report(const ASimWork* w, char* out, u32 cap){
    if (!w || !out || !cap) return;
    snprintf(out, cap,
        "kind=%d fed=%llu settles=%llu views=%llu subchk=%llu subv=%llu "
        "crash=%llu/%llu recov=%llu/%llu/%llu ckpt=%llu/%llu rot=%llu "
        "reconn=%llu rehyd=%llu push=%llu/%llu phant=%llu reuse=%llu",
        (int)A_SIM_W_DBSP,
        (unsigned long long)w->st.fed,
        (unsigned long long)w->st.settles,
        (unsigned long long)w->st.view_checks,
        (unsigned long long)w->st.sub_checks,
        (unsigned long long)w->st.sub_versions,
        (unsigned long long)w->st.crashes_host,
        (unsigned long long)w->st.crashes_node,
        (unsigned long long)w->st.recovers_ckpt,
        (unsigned long long)w->st.recovers_fresh,
        (unsigned long long)w->st.recovers_rot,
        (unsigned long long)w->st.ckpt_ok,
        (unsigned long long)w->st.ckpt_fail,
        (unsigned long long)w->st.rotations,
        (unsigned long long)w->st.reconnects,
        (unsigned long long)w->st.rehydrates,
        (unsigned long long)w->st.pushes,
        (unsigned long long)w->st.push_landed,
        (unsigned long long)w->st.phantom,
        (unsigned long long)w->st.reuse_events);
}

void a_sim_work_detach(ASimWork* w){
    if (!w) return;
    if (w->snc){
        a_sync_hook_log_free(w->snc);
        a_cdc_close(w->snc);
    }
    if (w->ctl) a_cdc_close(w->ctl);
    if (w->chaos) a_cdc_close(w->chaos);
    if (w->cat0) a_catalog_close(w->cat0);
    for (u32 i = 0; i < A_MAX_NODES; i++)
        if (w->cat_lead[i]) a_catalog_close(w->cat_lead[i]);
    chains_free(w);
    for (u32 i = 0; i <= W4_NVIEWS; i++){
        if (w->vlog[i].e){
            for (u32 j = 0; j < w->vlog[i].n; j++)
                a_zset_free(&w->vlog[i].e[j].rows);
            free(w->vlog[i].e);
        }
        a_zset_free(&w->vlog[i].fold);
        a_zset_free(&w->chaos_fold[i]);
    }
    for (u32 i = 0; i < W4_NSUBS; i++){
        a_zset_free(&w->subs[i].fold);
        a_zset_free(&w->subs[i].base);
        free(w->subs[i].vers);
    }
    for (u32 i = 0; i < w->nledger; i++) a_zset_free(&w->ledger[i].rows);
    free(w->ledger);
    for (u32 g = 0; g < A_MAX_GROUPS; g++) free(w->grp[g].pend);
    free(w->feed);
    a_hmap_free(w->seen);
    if (getenv("W4TRACE"))
        fprintf(stderr, "[w4hk] detach w=%p hooked=%d -> reset\n",
                (void*)w, w->hooked);
    if (w->hooked) a_sync_hook_hooks_reset();
    free(w);
}

/* ======================= driver surface ================================= */

u64  a_simw4_dbsp_band(const ASimWork* w){ return w ? w->band : 0; }
u64  a_simw4_dbsp_tid(const ASimWork* w){ return w ? w->tid : 0; }

/* debug accessors for the harness failure dumps (non-frozen) */
u64  a_simw4_dbg_reg(const ASimWork* w, u32 which){
    if (!w) return 0;
    switch (which){
        case 0: return w->reg_ok;
        case 1: return w->reg_busy;
        case 2: return w->reg_corrupt;
        default: return w->reg_other;
    }
}
u64  a_simw4_dbg_ids(const ASimWork* w, u32 i){
    return (w && i < W4_NSHAPES) ? w->shape_ids[i] : 0;
}

int a_simw4_dbsp_failmsg(const ASimWork* w, char* out, u32 cap){
    if (!w || !out || !cap) return A_ERR_IO;
    snprintf(out, cap, "%s", w->latch_msg[0] ? w->latch_msg
            : (w->fail_msg[0] ? w->fail_msg : "no failure latched"));
    return w->fail_latched ? A_ERR_CORRUPT : A_OK;
}

int a_simw4_dbsp_stats(const ASimWork* w, AW4Stats* out){
    if (!w || !out) return A_ERR_IO;
    *out = w->st;
    return A_OK;
}

u64 a_simw4_dbsp_digest(const ASimWork* w){
    if (!w) return 0;
    u64 h = 0x4B5D11ull ^ w->st.fed;
    AZSet z;
    a_zset_init(&z);
    for (u32 i = 0; i < W4_NVIEWS; i++){
        if (build_shadow(w, W4_VIDS[i], &z) != A_OK) break;
        h = a_hash_mix64(h ^ zhash(&z));
        zres(&z);
    }
    a_zset_free(&z);
    for (u32 i = 0; i < W4_NSUBS; i++)
        h = a_hash_mix64(h ^ zhash(&w->subs[i].fold));
    return h;
}

/* the harness declares, per settle, whether cluster-level fault windows
 * (lies/tears/bitrot) have been active: phantom-class feed-vs-db
 * divergence is their designed cost, reported; on clean windows it is
 * a hard failure. */
void a_simw4_dbsp_faults_active(ASimWork* w, int active){
    if (w) w->faults_active = active;
}
