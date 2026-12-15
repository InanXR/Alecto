/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sim_index.c — Wave 4C: A_SIM_W_INDEX workload plugin.
 *
 * Protocol-aware deterministic fuzz for the four index/storage subsystems
 * the frozen contract names for this kind: binary VARIANT + adaptive
 * shredding (variant.c), the filtered vector engine (vector.c), BMW
 * full-text (fts.c) and O(1) branching (branch.c), with the storage
 * engine's mark/sweep GC (db.c) as the chaos agent.
 *
 * ============================== DESIGN ==============================
 * One db, four fuzz engines, one deterministic rng stream. Every engine
 * keeps an exact reference model of what it put into the db; the hard
 * invariants are model-vs-engine differentials asserted inline at ops,
 * after every crash/reopen cycle, and at the final gate:
 *
 *   (1) VARIANT schema evolution: random JSON documents whose fields
 *       FLIP types across ingests (int <-> float <-> string <-> nested
 *       <-> null <-> bool <-> array). Per doc: encode ->
 *       a_variant_get every field (plus nested paths) must roundtrip the
 *       generated value bit-exactly; the shredding stats
 *       (a_varstats_observe_json) must agree with a mirrored model of
 *       stat_bump/dominant-type semantics for every field; every 16th
 *       doc is shredded and the column set (eligibility, dominant
 *       types, present bits, column value bits — the exact shredding
 *       layout) is compared against the model, with the tail asserted
 *       byte-identical to a fresh full encode and navigable for both a
 *       shredded and a type-drifted field. Zero decode failures, zero
 *       shredded-column mismatches, zero stats drift.
 *
 *   (2) Vector index under GC: random put/re-put/del churn over a
 *       seeded corpus. a_db_gc is forced between bursts; the check runs
 *       a fixed query set twice around a forced GC and requires
 *       byte-identical results (page-run survival: the GC root registry
 *       must keep the whole run alive), then requires recall@10 vs an
 *       exact f32 brute force over the SURVIVING rows to stay inside
 *       the wave-2 measured band (unfiltered recall >= 0.90,
 *       tests/test_vector.c) and a_vec_count to equal the live model.
 *
 *   (3) BMW full-text under churn: a random zipf corpus with doc
 *       del/re-put churn. The differential gate from wave 2
 *       (tests/test_fts_hybrid.c) — BMW top-k must equal brute-force
 *       BM25 EXACTLY (doc ids and f32 score bits) — is re-run at every
 *       check, now under forced GC and across db reopen + crash-recover
 *       cycles, where the reloaded index must serve identical results
 *       and an identical live-doc count.
 *
 *   (4) Branch trees: a depth-8 named chain (mainline -> c1 -> ... ->
 *       c8) plus one sibling fork, with concurrent interleaved mainline
 *       writes (durable) and aggressive a_db_checkpoint GC between
 *       diffs. Asserts: every branch read equals the reference model
 *       after every aggressive GC (a_pool_alloc never handed out a
 *       block still reachable from a live branch — any such reuse
 *       corrupts a COW page and the sweep/page-walk fails loudly);
 *       a_branch_gc_roots enumerates exactly the live root set; a full
 *       recursive page walk of every live branch head pins every page
 *       with valid magic (zero dangling pages); a_branch_diff matches
 *       the model pairwise; three-way merges (into named dst, into the
 *       mainline's durable path, and one sibling pair, with and without
 *       a conflict callback) match a reference merge over the recorded
 *       fork-base models; drop-then-recreate of the deepest branch
 *       leaves a clean registry, live set and model.
 *
 * ============================== CRASH MODEL ==============================
 * Driver mode (this wave's harness): the workload owns a standalone db
 * (a_env_sim_new + a_db_open, own WAL) and schedules its own recovery
 * cycles at fixed fractions of the fts budget:
 *   - CRASH cycles: close in-memory index handles while the db is still
 *     live (a_vec_close/a_fts_close un-register GC roots), a_db_close
 *     (dirty COW pool pages die — a_pool_free never flushes), random
 *     tear_on_crash flags, a_sim_crash_all (pending drive cache drops
 *     or tears), then reopen + a_db_recover (WAL replay). Mainline
 *     writes and every fts/vector row are WAL-durable per commit, so
 *     the models survive exactly; branch band versions are process-
 *     local in Wave 1 (documented branch.c), so each cycle re-inits the
 *     branch chain fresh from the recovered mainline and the branch
 *     invariants are re-proven on the rebuilt chain. The vector page
 *     run is session-scoped (documented vector.c) so the engine is
 *     rebuilt by re-putting the surviving rows from the shadow corpus.
 *   - CLEAN reopen cycles: checkpoint + close + open + recover.
 * Kernel mode (future wiring): the same engine bodies run against
 * a_node_db of any live node reached through a_sim_work_node; node_down
 * closes the in-memory handles while storage is still alive, node_up
 * re-opens lazily at the next step; the workload's own cycle schedule
 * is suppressed (the kernel's kills provide the crashes).
 *
 * ====================== CONTRACT STATE (reported friction) ======================
 *  - src/sim/sim.c at 76ae6ca invokes no a_sim_work_* hook and defines
 *    no a_sim_work_node/rng/now; the frozen hook surface below is fully
 *    implemented and tests/test_sim_index.c drives it as the kernel
 *    stand-in (the 4A/4B harness pattern).
 *  - The frozen attach signature provides no db handle, so a non-frozen
 *    driver bind (a_simw4_index_bind, following the a_sync_hook_ and
 *    a_simw4_dbsp_ precedents) supplies the env/dir/cfg in driver mode.
 *  - No invariant here needs raft: variant is pure CPU, and vector/fts/
 *    branch exercise exactly the same storage paths standalone (their
 *    durable writes are a_db_commit; raft mode only swaps the WAL for
 *    the raft log). So the harness runs NO cluster — documented, not
 *    hidden.
 *
 * ====================== ENGINE BUGS FOUND BY THIS WORKLOAD ======================
 * (1) POOL FREELIST DUPLICATION (src/storage/db.c db_gc_internal +
 *     pool.c a_pool_block_push_free): the mid-run sweep (full=0) pushes
 *     EVERY non-live block in [ckpt_top, top) onto the freelist on
 *     EVERY call — no reset, no duplicate check — while a_db_checkpoint
 *     (full=1) resets the freelist first. Two mid-run a_db_gc() calls
 *     with unchanged ckpt_top therefore double-push the same dead
 *     blocks; a_pool_block_alloc then hands ONE block to TWO fresh COW
 *     pages, the by_block map keeps only the newest slot, and the loser
 *     page's tree position reads the winner's bytes — cross-version
 *     corruption. Minimal proof: 60x8 key rewrites, then a_db_gc() four
 *     times with no allocations — freelist 476 -> 952 -> 1428 -> 1904.
 *     This workload is the first repeated mid-run-gc caller (the vector
 *     engine forces a_db_gc between bursts). GUARD: at most ONE mid-run
 *     gc per checkpoint window (windows have disjoint sweep ranges, so
 *     pushes never overlap) — db.c/pool.c are outside this wave's file
 *     ownership; the real fix is to reset/dedup in the full=0 sweep.
 *
 * (2) VECTOR META PAGE CLOBBERS ITS OWN ANodeHdr (src/index/vector.c
 *     a_vec_open): the run's meta page writes its self-describing fields
 *     from PAGE OFFSET 0 (a_put_le32(b + M_DIM, ...) with b = (u8*)pg),
 *     overwriting the magic/crc/lsn/next header bytes the buffer pool
 *     verifies on every load and that db_gc's root-mark pins exercise.
 *     Observed: evicted meta page reloads with magic=0x40 (= dim), CRC
 *     garbage -> pool_load fails -> g_mark_failed -> every GC aborts
 *     before the sweep, silently disabling reclamation (freelist stays
 *     empty while the file grows to 65536 blocks). GUARD: the workload
 *     holds a pool pin on the meta page for the index's lifetime
 *     (pinned slots never evict; in-cache pins skip the CRC check) and
 *     re-pins after every open. Real fix belongs in vector.c: move the
 *     meta fields behind the 32-byte header (M_* >= A_VEC_HDR).
 *
 * Both are reported for the orchestrator; both guards are documented
 * and deterministic.
 *
 * DETERMINISM: every draw flows through a_sim_work_rng (seeded from
 * cfg->rng_seed by the driver); schedules are pure functions of op
 * counters; identical seeds produce identical reports.
 */

#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) names it first */
#include "sim_ext.h"
#include "rng.h"
#include "db.h"
#include "pool.h"
#include "btree.h"
#include <math.h>
#include <stdarg.h>
#include <stdio.h>

/* ============================== non-frozen driver surface ============================== */

typedef struct ASimw4IndexBind {
    AEnv*       env;      /* sim env; must outlive the workload */
    const char* dir;      /* db dir inside the env fs */
    ADbCfg      cfg;      /* pool pages, retention, wal bytes */
    u32         scale;    /* budget percent (0/100 = full; 25 = quarter) */
} ASimw4IndexBind;

typedef struct AW4IndexStats {
    u64 steps;
    u64 var_docs, var_shreds, var_fails;
    u64 vec_ops, vec_dels, vec_gcs, vec_checks, vec_rebuilds, vec_fails;
    u64 fts_ops, fts_dels, fts_queries, fts_reopens, fts_fails;
    u64 br_ops, br_diffs, br_merges, br_gcs, br_drops, br_sweeps, br_fails;
    u64 crashes, clean_reopens;
    u64 drain_flushes;          /* extra file_flush rounds for bug (3) */
    u64 ident_fails, bmw_mism, gcroot_fails, walk_fails, sweep_fails,
        diff_fails, merge_fails, recall_checks;
    f32 recall_avg, recall_min;
    u64 fails;
    char fail[168];
} AW4IndexStats;

int  a_simw4_index_bind(ASimWork* w, const ASimw4IndexBind* b);
int  a_simw4_index_stats(const ASimWork* w, AW4IndexStats* out);
int  a_simw4_index_soaked(const ASimWork* w);
void a_simw4_index_failmsg(const ASimWork* w, char* out, u32 cap);

/* ============================== tunables ============================== */

#define W_CADENCE_US  25000ull

/* full-scale budgets (scaled by bind.scale percent) */
#define WB_VAR_DOCS   5000
#define WB_VEC_OPS    1200
#define WB_FTS_OPS    2800
#define WB_BR_OPS     1600

/* variant */
#define WV_NAMES      12
#define WV_STABLE     8          /* fields 0..7: mostly-stable dominant type */
#define WV_MAXJ       1600

/* vector */
#define WV_ROWS       1024
#define WV_DIM        64
#define WV_QRY        24
#define WV_K          10

/* fts */
#define WF_DOCS       2000
#define WF_VOCAB      48
#define WF_TERMS      16
#define WF_QRY        40
#define WF_MAXK       128

/* branch */
#define WBR_DEPTH     8
#define WBR_KEYS      96
#define WBR_SLOTS     10         /* 0 mainline, 1..8 chain, 9 sibling */

#define W_TABLE_VEC   3001u
/* 0.0.2 FTS v2: table_id is 10 bits (1..1023) in every v2 sub-band
 * key — the alpha's 3002 is retired loudly at open (A_FTS_TABLE_MAX) */
#define W_TABLE_FTS   302u
#define W_VEC_SEED    0xEC5EEDull

/* BM25 constants — mirror src/index/fts.c exactly (f32-bit differential) */
#define W_K1 1.2
#define W_B  0.75

static const char* W_F64TOK[6] = { "0.5", "-1.25", "3.75", "-0.0625", "12.5", "-7.875" };
static const double W_F64VAL[6] = { 0.5, -1.25, 3.75, -0.0625, 12.5, -7.875 };

/* ============================== engine state ============================== */

typedef struct WVarFld {
    u8   present;
    u8   type;
    u64  i;
    double d;
    char s[16];
    char n2[8];           /* nested obj: "n2" (n1 kept in i) */
    u64  a0;              /* array elems: a0, d, n2 */
    u32  slen;
} WVarFld;

typedef struct WVar {
    AVarArena* ar;
    AVarStats  stats;
    u32  budget, docs, shreds;
    u32  nsight[WV_NAMES];       /* chaos-field wheel counter */
    u32  slotof[WV_NAMES];       /* first-seen order (== stats slot) */
    u32  slotctr;
    u32  count[WV_NAMES];
    u32  types[WV_NAMES][8];
    WVarFld doc[WV_NAMES];
    char json[WV_MAXJ];
    u32  jlen;
} WVar;

typedef struct WVec {
    AVecIdx* x;
    APage* meta_pin;      /* see w4_vec_pin_meta: wave-2 vector.c meta-page
                           * header bug guard (file header) */
    u32  budget, ops, dels, gcs;
    u8   live[WV_ROWS];
    f32  vec[WV_ROWS][WV_DIM];
    f32  q[WV_QRY][WV_DIM];
    u8   inited;
} WVec;

typedef struct WFts {
    AFtsIdx* ix;
    u32  budget, ops, dels;
    u8   live[WF_DOCS];
    u8   nterm[WF_DOCS];
    u8   term[WF_DOCS][WF_TERMS];   /* sorted distinct vocab ids */
    u8   tf[WF_DOCS][WF_TERMS];
    u32  len[WF_DOCS];
    u32  qn[WF_QRY];
    u8   qt[WF_QRY][4];
    u32  qk[WF_QRY];
    u8   qabs[WF_QRY];
    char vocab[WF_VOCAB][8];
    u8   inited;
} WFts;

typedef struct WBr {
    u32  budget, ops, ops_total;
    u32  nchain;                  /* 0 = dead chain; else WBR_DEPTH */
    u8   sib_live;
    u64  ids[WBR_SLOTS];
    u64  btx[WBR_SLOTS];
    u8   present[WBR_SLOTS][WBR_KEYS];
    u64  val[WBR_SLOTS][WBR_KEYS];
    u8   b_present[WBR_SLOTS][WBR_KEYS];
    u64  b_val[WBR_SLOTS][WBR_KEYS];
    u32  dropped_once;
} WBr;

struct ASimWork {
    ASim*       sim;      /* opaque; never dereferenced (driver mode) */
    ASimWorkCfg cfg;
    ARng*       rng;      /* a_sim_work_rng, cached at first step */
    u64         now;
    u64         steps;

    AEnv*        env;
    char         dir[64];
    ADbCfg       dbcfg;
    int          bound;
    ADb*         db;

    WVar var;
    WVec vec;
    WFts fts;
    WBr  br;

    /* GC discipline (see file header: FREELIST BUG): at most ONE mid-run
     * a_db_gc per checkpoint window — windows have disjoint sweep ranges
     * [ckpt_top, top), so one-per-window is provably duplicate-free.
     * Every a_db_checkpoint (full=1) resets the flag and the freelist. */
    u32  gc_win_used;

    /* recovery-cycle schedule: thresholds on fts ops consumed */
    struct { u32 at; u8 crash; } sched[8];
    u32   n_sched, sched_idx;

    AW4IndexStats st;
    u32  failed_set;
};

/* ============================== small helpers ============================== */

static void* w4_alloc(void* ctx, size_t n){ (void)ctx; return malloc(n); }

static int w4_count_cb(void* ctx, u64 k, u64 v);   /* row-count forensics */

static void w4_setfail(ASimWork* w, const char* fmt, ...){
    if (w->failed_set) return;
    w->failed_set = 1;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(w->st.fail, sizeof w->st.fail, fmt, ap);
    va_end(ap);
}

#define W4_FAIL(w, ctr, ...) do{ \
    (w)->st.ctr++; \
    (w)->st.fails++; \
    w4_setfail(w, __VA_ARGS__); \
}while(0)

/* ---- GC discipline ----
 * ENGINE BUG (v2, found by this workload — see file header): the mid-run
 * sweep (db_gc_internal full=0) re-pushes every dead block on EVERY call
 * without resetting the freelist, and a_pool_block_alloc hands the same
 * block to multiple pages -> cross-version corruption. a_db_checkpoint
 * (full=1) resets the freelist first and is always safe. This workload
 * therefore runs at most ONE mid-run gc per checkpoint window (windows
 * have disjoint sweep ranges, so pushes never overlap) and clears the
 * window flag on every checkpoint. */

/* the db data file's ASimFile (public env contract; same object the db
 * uses — found by path) */
static ASimFile* w4_dbfile(ASimWork* w){
    char path[128];
    snprintf(path, sizeof path, "%s/db.alog", w->dir);
    u32 nf = a_sim_file_count(w->env);
    for (u32 i = 0; i < nf; i++){
        ASimFile* sf = a_sim_file_at(w->env, i);
        if (sf && strcmp(sf->name, path) == 0) return sf;
    }
    return NULL;
}

/* ENGINE BUG (3) GUARD — part 1 (see file header): sim_file_flush
 * commits at most 1024 pending blocks per call (a_hmap_keys cap), so a
 * checkpoint's single flush can leave pages of the tree its meta names
 * in pending only; a crash drops them and the durable checkpoint reads
 * zeros. Guard: drain the data file's pending map with repeated
 * file_flush through the workload's own handle on the same path (same
 * ASimFile) until empty. */
static int w4_drain_dbfile(ASimWork* w, u64* flushes_out){
    *flushes_out = 0;
    char path[128];
    snprintf(path, sizeof path, "%s/db.alog", w->dir);
    AFile rf;
    if (w->env->file_open(w->env, &rf, path, 1ull << 20) != A_OK)
        return A_ERR_IO;
    ASimFile* sf = (ASimFile*)rf.impl;
    u64 fl = 0;
    for (u32 it = 0; it < 512; it++){
        size_t n = sf ? a_hmap_len(sf->pending) : 0;
        if (!n) break;
        if (w->env->file_flush(w->env, &rf) != A_OK){
            w->env->file_close(w->env, &rf);
            return A_ERR_IO;
        }
        fl++;
        if (sf && a_hmap_len(sf->pending) >= (size_t)n)
            break;   /* no progress: refuse to spin */
    }
    w->env->file_close(w->env, &rf);
    *flushes_out = fl;
    return A_OK;
}

/* ENGINE BUG (3) GUARD — part 2: after draining, every page of the tree
 * the checkpoint's meta names must be in STABLE storage; anything else
 * means the checkpoint did not make its own tree durable (loud fail,
 * never silently absorbed). */
static int w4_confirm_head_stable(ASimWork* w){
    ATree* t = a_db_tree(w->db);
    ASnap* hs = a_tree_snap_latest_mainline(t);
    if (!hs || hs->depth == 0 || hs->depth > 64) return A_OK;
    ASimFile* dbf = w4_dbfile(w);
    u64 stk[512]; u32 sd[512];
    u32 sp = 0;
    stk[0] = hs->root; sd[0] = hs->depth; sp = 1;
    u64 seen = 0, bad = 0;
    while (sp){
        u64 b = stk[--sp];
        u32 d = sd[sp];
        seen++;
        int rc;
        APage* pg = a_pool_pin(t->pool, b, &rc);
        if (!pg){
            W4_FAIL(w, br_fails,
                    "checkpoint tree (root %llu) page %llu unreadable "
                    "after flush (rc=%d)",
                    (unsigned long long)hs->root, (unsigned long long)b, rc);
            return A_ERR_CORRUPT;
        }
        if (d > 1 && sp + 1 + pg->h.n < 512){
            stk[sp] = pg->h.next; sd[sp] = d - 1; sp++;
            for (u32 i = 0; i < pg->h.n; i++){
                stk[sp] = an_vals(pg)[i]; sd[sp] = d - 1; sp++;
            }
        }
        a_pool_unpin(t->pool, pg);
        u64 v = 0;
        if (dbf && a_hmap_get(dbf->stable, b, &v) != A_OK) bad++;
    }
    if (bad){
        W4_FAIL(w, br_fails,
                "checkpoint tree (root %llu) has %llu/%llu pages NOT in "
                "stable storage after flush",
                (unsigned long long)hs->root, (unsigned long long)bad,
                (unsigned long long)seen);
        return A_ERR_CORRUPT;
    }
    return A_OK;
}

static int w4_ckpt(ASimWork* w){
    int rc = a_db_checkpoint(w->db);
    if (rc != A_OK){
        W4_FAIL(w, br_fails, "checkpoint rc=%d", rc);
        return rc;
    }
    u64 fl = 0;
    if (w4_drain_dbfile(w, &fl) != A_OK){
        W4_FAIL(w, br_fails, "pending drain failed");
        return A_ERR_IO;
    }
    w->st.drain_flushes += fl;
    rc = w4_confirm_head_stable(w);
    if (rc != A_OK) return rc;
    w->gc_win_used = 0;
    return A_OK;
}

/* mid-run gc: granted once per checkpoint window, else skipped */
static int w4_gc_mid(ASimWork* w){
    if (!w->db) return 0;
    if (w->gc_win_used) return 0;
    a_db_gc(w->db);
    w->gc_win_used = 1;
    return 1;
}

static void w4_gen_str(ASimWork* w, char* out, u32 cap){
    u32 n = 3 + a_rng_below32(w->rng, 7);
    if (n + 1 > cap) n = cap - 1;
    for (u32 i = 0; i < n; i++) out[i] = (char)('a' + a_rng_below32(w->rng, 26));
    out[n] = 0;
}

static u64 w4_gen_i64(ASimWork* w){
    u64 r = a_rng_next(w->rng);
    return (u64)((i64)(r % (1ull << 52)) - (1ll << 51));
}

/* ============================== engine: VARIANT ============================== */

static const AVarType W_WHEEL[7] = {
    AVAR_NULL, AVAR_BOOL, AVAR_I64, AVAR_F64, AVAR_STR, AVAR_OBJ, AVAR_ARR
};

static const char* W_VNAME(u32 i){
    static char n[WV_NAMES][4];
    static int init = 0;
    if (!init){
        for (u32 j = 0; j < WV_NAMES; j++) snprintf(n[j], 4, "f%u", j);
        init = 1;
    }
    return n[i];
}

static u32 w4_jput(WVar* v, u32 len, const char* s){
    u32 n = (u32)strlen(s);
    if (len + n >= WV_MAXJ - 8) return len;   /* caller re-checks jlen sanity */
    memcpy(v->json + len, s, n);
    return len + n;
}

static u32 w4_jputs(WVar* v, u32 len, const char* s){
    len = w4_jput(v, len, "\"");
    len = w4_jput(v, len, s);
    return w4_jput(v, len, "\"");
}

/* choose field i's type for this sighting */
static AVarType w4_var_type(ASimWork* w, u32 i){
    if (i < WV_STABLE){
        if (a_rng_below32(w->rng, 100) < 12){
            u32 r = a_rng_below32(w->rng, 3);
            if (i == 6) return r == 0 ? AVAR_I64 : (r == 1 ? AVAR_STR : AVAR_NULL);
            if (i == 7) return r == 0 ? AVAR_STR : AVAR_NULL;
            return r == 0 ? AVAR_F64 : (r == 1 ? AVAR_STR : AVAR_NULL);
        }
        return i == 6 ? AVAR_F64 : (i == 7 ? AVAR_BOOL : AVAR_I64);
    }
    u32 j = w->var.nsight[i]++;
    return W_WHEEL[(i + j) % 7];
}

/* emit one field value into the json; record the model expectation */
static u32 w4_var_emit(ASimWork* w, u32 len, u32 i, AVarType t){
    WVar* v = &w->var;
    WVarFld* f = &v->doc[i];
    char buf[80];
    f->type = (u8)t;
    switch (t){
        case AVAR_NULL:
            return w4_jput(v, len, "null");
        case AVAR_BOOL:
            f->i = a_rng_below32(w->rng, 2);
            return w4_jput(v, len, f->i ? "true" : "false");
        case AVAR_I64:
            f->i = w4_gen_i64(w);
            snprintf(buf, sizeof buf, "%lld", (long long)(i64)f->i);
            return w4_jput(v, len, buf);
        case AVAR_F64: {
            u32 k = a_rng_below32(w->rng, 6);
            f->d = W_F64VAL[k];
            return w4_jput(v, len, W_F64TOK[k]);
        }
        case AVAR_STR:
            w4_gen_str(w, f->s, sizeof f->s);
            f->slen = (u32)strlen(f->s);
            return w4_jputs(v, len, f->s);
        case AVAR_OBJ:
            f->i = w4_gen_i64(w);          /* n1 */
            w4_gen_str(w, f->n2, sizeof f->n2);
            snprintf(buf, sizeof buf, "{\"n1\":%lld,\"n2\":",
                     (long long)(i64)f->i);
            len = w4_jput(v, len, buf);
            len = w4_jputs(v, len, f->n2);
            return w4_jput(v, len, "}");
        case AVAR_ARR: {
            f->a0 = w4_gen_i64(w);
            u32 k = a_rng_below32(w->rng, 6);
            f->d = W_F64VAL[k];
            w4_gen_str(w, f->n2, sizeof f->n2);
            snprintf(buf, sizeof buf, "[%lld,%s,",
                     (long long)(i64)f->a0, W_F64TOK[k]);
            len = w4_jput(v, len, buf);
            len = w4_jputs(v, len, f->n2);
            return w4_jput(v, len, "]");
        }
        default:
            return len;
    }
}

/* one decoded path must equal the model expectation */
static void w4_var_verify(ASimWork* w, const u8* var, u32 vlen,
                          const char* path, u8 want_type,
                          int has_i, u64 want_i,
                          int has_d, double want_d,
                          int has_s, const char* want_s, u32 want_sl){
    AVarType t = AVAR_NULL;
    u64 iv = 0;
    double dv = 0;
    const u8* sv = NULL;
    u32 sl = 0;
    int rc = a_variant_get(var, vlen, path, &t, &iv, &dv, &sv, &sl);
    if (rc != A_OK){
        W4_FAIL(w, var_fails, "var: get %s rc=%d", path, rc);
        return;
    }
    if ((u8)t != want_type){
        W4_FAIL(w, var_fails, "var: %s type %u want %u",
                path, (u32)t, (u32)want_type);
        return;
    }
    if (has_i && iv != want_i){
        W4_FAIL(w, var_fails, "var: %s int %llu want %llu",
                path, (unsigned long long)iv, (unsigned long long)want_i);
    }
    if (has_d && memcmp(&dv, &want_d, 8) != 0)
        W4_FAIL(w, var_fails, "var: %s f64 bits", path);
    if (has_s && (sl != want_sl || (sl && memcmp(sv, want_s, sl) != 0)))
        W4_FAIL(w, var_fails, "var: %s str len %u want %u", path, sl, want_sl);
}

/* stats vs mirrored model, for every field */
static void w4_var_stats_cmp(ASimWork* w){
    WVar* v = &w->var;
    AVarStats* s = &v->stats;
    if (s->n_docs != v->docs){
        W4_FAIL(w, var_fails, "var: n_docs %u want %u", s->n_docs, v->docs);
        return;
    }
    for (u32 i = 0; i < WV_NAMES; i++){
        char key[32];
        memset(key, 0, 32);
        u32 nl = (u32)strlen(W_VNAME(i));
        memcpy(key, W_VNAME(i), nl < 31 ? nl : 31);
        int found = -1;
        for (u32 j = 0; j < s->n_fields; j++)
            if (memcmp(s->fields[j].name, key, 32) == 0){ found = (int)j; break; }
        if (v->count[i] == 0){
            if (found >= 0)
                W4_FAIL(w, var_fails, "var: unseen field %u in stats", i);
            continue;
        }
        if (found < 0){
            W4_FAIL(w, var_fails, "var: field %u missing from stats", i);
            return;
        }
        AVarFieldStat* fs = &s->fields[found];
        if (fs->count != v->count[i]){
            W4_FAIL(w, var_fails, "var: field %u count %u want %u",
                    i, fs->count, v->count[i]);
            return;
        }
        for (u32 t = 0; t < 8; t++)
            if (fs->type_counts[t] != v->types[i][t]){
                W4_FAIL(w, var_fails, "var: field %u type[%u] %u want %u",
                        i, t, fs->type_counts[t], v->types[i][t]);
                return;
            }
    }
}

/* expected shred columns from the model: mirror a_varstats_shred_field +
 * the ranking in a_variant_shred exactly. The module's tie-break is the
 * STATS SLOT (first-seen order), which the model tracks in slotof[]. */
static u32 w4_var_expected_cols(ASimWork* w, u32 idx[WV_NAMES],
                                AVarType dom[WV_NAMES]){
    WVar* v = &w->var;
    u32 n = 0;
    for (u32 i = 0; i < WV_NAMES; i++){
        if (v->count[i] == 0) continue;
        u32 best = 0;
        for (u32 t = 1; t < 8; t++)
            if (v->types[i][t] > v->types[i][best]) best = t;
        double freq = (double)v->count[i] / (double)v->docs;
        double stab = (double)v->types[i][best] / (double)v->count[i];
        if (freq < 0.5 || stab < 0.8) continue;
        if (best != AVAR_I64 && best != AVAR_F64 && best != AVAR_BOOL) continue;
        dom[i] = (AVarType)best;
        idx[n++] = i;
    }
    /* rank: observation count desc, stats-slot (first-seen) asc */
    for (u32 a = 1; a < n; a++){
        u32 ci = idx[a];
        u32 cs = v->slotof[ci];
        u32 b = a;
        while (b > 0 &&
               (v->count[idx[b-1]] < v->count[ci] ||
                (v->count[idx[b-1]] == v->count[ci] &&
                 v->slotof[idx[b-1]] > cs))){
            idx[b] = idx[b-1];
            b--;
        }
        idx[b] = ci;
    }
    if (n > 16) n = 16;
    return n;
}

static void w4_var_shred_check(ASimWork* w, const u8* var, u32 vlen){
    WVar* v = &w->var;
    u32 idx[WV_NAMES];
    AVarType dom[WV_NAMES];
    memset(dom, 0, sizeof dom);
    u32 ncols = w4_var_expected_cols(w, idx, dom);
    v->shreds++;

    AVarShredded sh;
    memset(&sh, 0, sizeof sh);
    int rc = a_variant_shred(&v->stats, v->ar, v->json, v->jlen, &sh);
    if (rc != A_OK){
        W4_FAIL(w, var_fails, "var: shred rc=%d", rc);
        return;
    }
    if (sh.n_cols != ncols){
        W4_FAIL(w, var_fails, "var: shred cols %u want %u", sh.n_cols, ncols);
        goto out;
    }
    for (u32 c = 0; c < ncols; c++)
        if (sh.col_types[c] != dom[idx[c]]){
            W4_FAIL(w, var_fails, "var: col %u type %u want %u",
                    c, (u32)sh.col_types[c], (u32)dom[idx[c]]);
            goto out;
        }
    /* present mask + value bits must mirror the model exactly */
    {
        u32 wantmask = 0;
        for (u32 i = 0; i < WV_NAMES; i++){
            WVarFld* f = &v->doc[i];
            if (!f->present) continue;
            for (u32 c = 0; c < ncols; c++)
                if (idx[c] == i && (AVarType)f->type == dom[i]){
                    wantmask |= (1u << c);
                    break;
                }
        }
        if (sh.col_present_bits != wantmask){
            W4_FAIL(w, var_fails, "var: col mask %x want %x",
                    sh.col_present_bits, wantmask);
            goto out;
        }
        for (u32 i = 0; i < WV_NAMES; i++){
            WVarFld* f = &v->doc[i];
            if (!f->present) continue;
            for (u32 c = 0; c < ncols; c++){
                if (idx[c] != i) continue;
                if ((AVarType)f->type != dom[i]) break;  /* drift: tail */
                u64 bits = 0;
                if (f->type == AVAR_I64){ u64 b2; memcpy(&b2, &f->i, 8); bits = b2; }
                else if (f->type == AVAR_BOOL) bits = f->i ? 1 : 0;
                else memcpy(&bits, &f->d, 8);
                if (sh.col_vals[c] != bits){
                    W4_FAIL(w, var_fails,
                            "var: col %u (field %u) bits %llx want %llx",
                            c, i, (unsigned long long)sh.col_vals[c],
                            (unsigned long long)bits);
                    goto out;
                }
                break;
            }
        }
    }
    /* tail: byte-identical full encode + navigable for a shredded field
     * and a type-drifted (chaos) field */
    if (sh.tail_len != vlen || memcmp(sh.tail, var, vlen) != 0){
        W4_FAIL(w, var_fails, "var: tail bytes differ from fresh encode");
        goto out;
    }
    {
        char path[8];
        u32 pick[2] = { 0, WV_NAMES - 1 };
        for (u32 p = 0; p < 2; p++){
            snprintf(path, sizeof path, "f%u", pick[p]);
            AVarType t1 = AVAR_NULL, t2 = AVAR_NULL;
            u64 i1 = 0, i2 = 0;
            double d1 = 0, d2 = 0;
            const u8 *s1 = NULL, *s2 = NULL;
            u32 l1 = 0, l2 = 0;
            int r1 = a_variant_get(var, vlen, path, &t1, &i1, &d1, &s1, &l1);
            int r2 = a_variant_get(sh.tail, sh.tail_len, path,
                                   &t2, &i2, &d2, &s2, &l2);
            if (r1 != r2 || t1 != t2 || i1 != i2 || d1 != d2 || l1 != l2 ||
                (l1 && memcmp(s1, s2, l1))){
                W4_FAIL(w, var_fails, "var: tail navigate %s rc %d/%d",
                        path, r1, r2);
                goto out;
            }
        }
    }
out:
    a_varshredded_free(&sh);
}

static int w4_var_step(ASimWork* w, u32 nops){
    WVar* v = &w->var;
    if (!v->budget) return A_OK;
    if (!v->ar){
        v->ar = a_var_arena_new(w4_alloc, NULL);
        if (!v->ar){
            W4_FAIL(w, var_fails, "var: arena oom");
            return A_ERR_NOMEM;
        }
        a_varstats_init(&v->stats);
    }
    for (u32 n = 0; n < nops && v->budget && !w->failed_set; n++){
        v->budget--;
        /* generate the doc + model */
        u32 len = 0;
        len = w4_jput(v, len, "{");
        for (u32 i = 0; i < WV_NAMES; i++){
            WVarFld* f = &v->doc[i];
            f->present = 0;
            int present = (i < 3) || (a_rng_below32(w->rng, 100) < 88);
            if (!present) continue;
            f->present = 1;
            if (len > 1) len = w4_jput(v, len, ",");
            len = w4_jputs(v, len, W_VNAME(i));
            len = w4_jput(v, len, ":");
            len = w4_var_emit(w, len, i, w4_var_type(w, i));
        }
        len = w4_jput(v, len, "}");
        if (len >= WV_MAXJ - 16){
            W4_FAIL(w, var_fails, "var: json scratch overflow");
            return A_ERR_CORRUPT;
        }
        v->jlen = len;
        v->json[len] = 0;

        /* model: stats mirror */
        v->docs++;
        w->st.var_docs = v->docs;
        for (u32 i = 0; i < WV_NAMES; i++){
            WVarFld* f = &v->doc[i];
            if (!f->present) continue;
            if (v->count[i] == 0) v->slotof[i] = v->slotctr++;
            v->count[i]++;
            v->types[i][f->type]++;
        }

        /* encode + decode roundtrip of every present field */
        u8* out = NULL;
        u32 cap = 0, olen = 0;
        int rc = a_variant_from_json(v->json, v->jlen, &out, &cap, &olen, v->ar);
        if (rc != A_OK){
            W4_FAIL(w, var_fails, "var: encode rc=%d", rc);
            return A_ERR_CORRUPT;
        }
        for (u32 i = 0; i < WV_NAMES && !w->failed_set; i++){
            WVarFld* f = &v->doc[i];
            if (!f->present) continue;
            char path[8];
            snprintf(path, sizeof path, "f%u", i);
            switch ((AVarType)f->type){
                case AVAR_NULL:
                    w4_var_verify(w, out, olen, path, AVAR_NULL, 0,0,0,0,0,NULL,0);
                    break;
                case AVAR_BOOL:
                    w4_var_verify(w, out, olen, path, AVAR_BOOL, 1, f->i, 0,0,0,NULL,0);
                    break;
                case AVAR_I64:
                    w4_var_verify(w, out, olen, path, AVAR_I64, 1, f->i, 0,0,0,NULL,0);
                    break;
                case AVAR_F64:
                    w4_var_verify(w, out, olen, path, AVAR_F64, 0,0, 1, f->d, 0,NULL,0);
                    break;
                case AVAR_STR:
                    w4_var_verify(w, out, olen, path, AVAR_STR, 0,0,0,0, 1, f->s, f->slen);
                    break;
                case AVAR_OBJ: {
                    w4_var_verify(w, out, olen, path, AVAR_OBJ, 0,0,0,0,0,NULL,0);
                    char p2[12];
                    snprintf(p2, sizeof p2, "f%u.n1", i);
                    w4_var_verify(w, out, olen, p2, AVAR_I64, 1, f->i, 0,0,0,NULL,0);
                    snprintf(p2, sizeof p2, "f%u.n2", i);
                    u32 nl = (u32)strlen(f->n2);
                    w4_var_verify(w, out, olen, p2, AVAR_STR, 0,0,0,0, 1, f->n2, nl);
                    break;
                }
                case AVAR_ARR: {
                    w4_var_verify(w, out, olen, path, AVAR_ARR, 0,0,0,0,0,NULL,0);
                    char p2[12];
                    snprintf(p2, sizeof p2, "f%u[0]", i);
                    w4_var_verify(w, out, olen, p2, AVAR_I64, 1, f->a0, 0,0,0,NULL,0);
                    snprintf(p2, sizeof p2, "f%u[1]", i);
                    w4_var_verify(w, out, olen, p2, AVAR_F64, 0,0, 1, f->d, 0,NULL,0);
                    snprintf(p2, sizeof p2, "f%u[2]", i);
                    u32 nl = (u32)strlen(f->n2);
                    w4_var_verify(w, out, olen, p2, AVAR_STR, 0,0,0,0, 1, f->n2, nl);
                    break;
                }
                default:
                    break;
            }
        }
        /* golden-byte stability: a second encode of the same doc is identical */
        if ((v->docs & 31) == 0){
            u8* out2 = NULL; u32 cap2 = 0, olen2 = 0;
            int rc2 = a_variant_from_json(v->json, v->jlen, &out2, &cap2, &olen2, v->ar);
            if (rc2 != A_OK || olen2 != olen || memcmp(out2, out, olen) != 0){
                free(out2);
                free(out);
                W4_FAIL(w, var_fails, "var: golden bytes unstable");
                return A_ERR_CORRUPT;
            }
            free(out2);
        }

        /* observe through the real shredding stats */
        if (a_varstats_observe_json(&v->stats, v->ar, v->json, v->jlen) != A_OK){
            free(out);
            W4_FAIL(w, var_fails, "var: observe rc!=OK on valid doc");
            return A_ERR_CORRUPT;
        }
        w4_var_stats_cmp(w);

        if ((v->docs & 15) == 0){
            w4_var_shred_check(w, out, olen);
            w->st.var_shreds = v->shreds;
        }
        free(out);
    }
    return w->failed_set ? A_ERR_CORRUPT : A_OK;
}

static int w4_var_check(ASimWork* w){
    if (!w->var.ar) return A_OK;
    w4_var_stats_cmp(w);
    return w->failed_set ? A_ERR_CORRUPT : A_OK;
}

/* ============================== engine: VECTOR ============================== */

static void w4_vec_init(ASimWork* w){
    WVec* v = &w->vec;
    if (v->inited) return;
    v->inited = 1;
    for (u32 r = 0; r < WV_ROWS; r++)
        for (u32 d = 0; d < WV_DIM; d++)
            v->vec[r][d] = (f32)(a_rng_unit(w->rng) * 2.0 - 1.0);
    for (u32 q = 0; q < WV_QRY; q++)
        for (u32 d = 0; d < WV_DIM; d++)
            v->q[q][d] = (f32)(a_rng_unit(w->rng) * 2.0 - 1.0);
}

/* WAVE-2 vector.c BUG GUARD (see file header): a_vec_open's meta page
 * writes its self-describing fields from page offset 0, clobbering the
 * ANodeHdr (magic/crc/lsn/next) that the pool loader and db_gc's root
 * mark verify. In-cache pins skip the check, so the page is only
 * rejected after an eviction + reload — which aborts every GC mark and
 * (freelist stays empty) silently disables the whole reclamation path.
 * vector.c is outside this wave's ownership, so the workload pins the
 * meta page in the pool: pinned slots are never evicted, and the root
 * mark's own pin hits the cached page. Re-pin after every open. */
static void w4_vec_pin_meta(ASimWork* w){
    WVec* v = &w->vec;
    v->meta_pin = NULL;
    if (!v->x || !w->db) return;
    u32 np = 0;
    u64 base = a_vec_page_run(v->x, &np);
    if (!base || !np) return;
    int rc;
    APage* pg = a_pool_pin(a_db_tree(w->db)->pool, base, &rc);
    if (pg && rc == A_OK) v->meta_pin = pg;   /* pin deliberately held */
}


static int w4_vec_reopen(ASimWork* w){
    WVec* v = &w->vec;
    if (!v->x){
        if (a_vec_open(w->db, NULL, W_TABLE_VEC, WV_DIM, 4, WV_ROWS,
                       w->cfg.rng_seed ^ W_VEC_SEED, &v->x) != A_OK){
            W4_FAIL(w, vec_fails, "vec: open failed");
            return A_ERR_IO;
        }
        w4_vec_pin_meta(w);
    }
    /* rebuild: re-put every surviving row (page runs are session-scoped) */
    w->st.vec_rebuilds++;
    u32 n = 0;
    for (u32 r = 0; r < WV_ROWS; r++){
        if (!v->live[r]) continue;
        if (a_vec_put(v->x, r, v->vec[r], 0) != A_OK){
            W4_FAIL(w, vec_fails, "vec: rebuild put row %u", r);
            return A_ERR_CORRUPT;
        }
        n++;
    }
    if (a_vec_count(v->x) != (int)n){
        W4_FAIL(w, vec_fails, "vec: rebuilt count %d want %u",
                a_vec_count(v->x), n);
        return A_ERR_CORRUPT;
    }
    return A_OK;
}

static int w4_vec_step(ASimWork* w, u32 nops){
    WVec* v = &w->vec;
    if (!v->budget) return A_OK;
    w4_vec_init(w);
    if (!v->x && w4_vec_reopen(w) != A_OK) return A_ERR_CORRUPT;
    for (u32 n = 0; n < nops && v->budget && !w->failed_set; n++){
        u32 r = a_rng_below32(w->rng, 100);
        if (r < 55){
            /* put / re-put; occasional mutation forces the unlink path */
            u32 row = a_rng_below32(w->rng, WV_ROWS);
            if (a_rng_below32(w->rng, 100) < 10){
                u32 d = a_rng_below32(w->rng, WV_DIM);
                v->vec[row][d] += (a_rng_below32(w->rng, 2)) ? 0.25f : -0.25f;
            }
            if (a_vec_put(v->x, row, v->vec[row], 0) != A_OK){
                W4_FAIL(w, vec_fails, "vec: put row %u", row);
                return A_ERR_CORRUPT;
            }
            if (!v->live[row]) v->live[row] = 1;
        } else if (r < 80){
            u32 row = a_rng_below32(w->rng, WV_ROWS);
            int rc = a_vec_del(v->x, row);
            if (v->live[row]){
                if (rc != A_OK){
                    W4_FAIL(w, vec_fails, "vec: del live row %u rc=%d", row, rc);
                    return A_ERR_CORRUPT;
                }
                v->live[row] = 0;
                v->dels++;
            } else {
                if (rc != A_ERR_NOTFOUND){
                    W4_FAIL(w, vec_fails, "vec: del absent %u rc=%d", row, rc);
                    return A_ERR_CORRUPT;
                }
            }
        } else {
            /* delete a live row (churn) or re-verify absent */
            u32 row = 0;
            int have = 0;
            for (u32 tries = 0; tries < 8; tries++){
                row = a_rng_below32(w->rng, WV_ROWS);
                if (v->live[row]){ have = 1; break; }
            }
            if (have){
                if (a_vec_del(v->x, row) != A_OK){
                    W4_FAIL(w, vec_fails, "vec: churn del %u", row);
                    return A_ERR_CORRUPT;
                }
                v->live[row] = 0;
                v->dels++;
            }
        }
        v->ops++;
        v->budget--;
        w->st.vec_ops = v->ops;
        w->st.vec_dels = v->dels;
        w->st.vec_gcs = v->gcs;
        /* forced GC between bursts (one mid-run gc per checkpoint window;
         * skips are counted, granted gcs prove page-run survival) */
        if ((v->ops & 31) == 0){
            if (w4_gc_mid(w)) v->gcs++;
        }
    }
    return w->failed_set ? A_ERR_CORRUPT : A_OK;
}

typedef struct WBFHit { u64 row; f32 dist; } WBFHit;

static int w4_bf_cmp(const void* a, const void* b){
    const WBFHit* x = (const WBFHit*)a, * y = (const WBFHit*)b;
    if (x->dist != y->dist) return x->dist < y->dist ? -1 : 1;
    return x->row < y->row ? -1 : (x->row > y->row ? 1 : 0);
}

static int w4_vec_check(ASimWork* w){
    WVec* v = &w->vec;
    if (!v->x) return A_OK;                 /* not opened yet */
    u32 nlive = 0;
    for (u32 r = 0; r < WV_ROWS; r++) nlive += v->live[r];
    if (a_vec_count(v->x) != (int)nlive){
        W4_FAIL(w, vec_fails, "vec: count %d want %u", a_vec_count(v->x), nlive);
        return A_ERR_CORRUPT;
    }
    /* identical search pre/post forced GC (page-run survival). The gc is
     * a granted mid-run gc when the window allows one, else a FULL
     * checkpoint gc (freelist-safe, strictly stronger sweep) — either
     * way the vector page run must survive it byte-for-byte. */
    static AVecHit A[WV_QRY][WV_K], B[WV_QRY][WV_K];
    u32 na[WV_QRY], nb[WV_QRY];
    for (u32 qi = 0; qi < WV_QRY; qi++){
        u32 n = 0;
        int rc = a_vec_search(v->x, v->q[qi], WV_K, NULL, A[qi], &n);
        if (rc != (int)n){
            W4_FAIL(w, vec_fails, "vec: search rc %d n=%u", rc, n);
            return A_ERR_CORRUPT;
        }
        na[qi] = n;
    }
    if (!w4_gc_mid(w)){
        int rc = w4_ckpt(w);
        if (rc != A_OK) return rc;
    }
    v->gcs++;
    for (u32 qi = 0; qi < WV_QRY; qi++){
        u32 n = 0;
        int rc = a_vec_search(v->x, v->q[qi], WV_K, NULL, B[qi], &n);
        if (rc != (int)n){
            W4_FAIL(w, vec_fails, "vec: post-gc search rc %d n=%u", rc, n);
            return A_ERR_CORRUPT;
        }
        nb[qi] = n;
    }
    for (u32 qi = 0; qi < WV_QRY; qi++){
        if (na[qi] != nb[qi]){
            w->st.ident_fails++;
            w->st.fails++;
            w4_setfail(w, "vec: query %u n %u vs %u across GC", qi, na[qi], nb[qi]);
            return A_ERR_CORRUPT;
        }
        for (u32 i = 0; i < na[qi]; i++){
            if (A[qi][i].row_id != B[qi][i].row_id ||
                memcmp(&A[qi][i].dist, &B[qi][i].dist, 4) != 0){
                w->st.ident_fails++;
                w->st.fails++;
                w4_setfail(w, "vec: query %u hit %u moved across GC", qi, i);
                return A_ERR_CORRUPT;
            }
        }
    }
    w->st.vec_checks++;

    /* recall@10 vs exact brute force over the surviving rows */
    if (nlive >= 200){
        WBFHit* all = (WBFHit*)malloc((size_t)nlive * sizeof *all);
        if (!all) return A_ERR_NOMEM;
        f32 rsum = 0.0f;
        for (u32 qi = 0; qi < WV_QRY; qi++){
            u32 m = 0;
            for (u32 r = 0; r < WV_ROWS; r++){
                if (!v->live[r]) continue;
                f32 acc = 0.0f;
                for (u32 d = 0; d < WV_DIM; d++){
                    f32 df = v->vec[r][d] - v->q[qi][d];
                    acc += df * df;
                }
                all[m].row = r;
                all[m].dist = acc;
                m++;
            }
            qsort(all, m, sizeof *all, w4_bf_cmp);
            u32 nw = m < WV_K ? m : WV_K;
            u32 hit = 0;
            for (u32 i = 0; i < na[qi]; i++)
                for (u32 j = 0; j < nw; j++)
                    if (A[qi][i].row_id == all[j].row){ hit++; break; }
            rsum += nw ? (f32)hit / (f32)nw : 1.0f;
        }
        f32 recall = rsum / (f32)WV_QRY;
        free(all);
        if (recall < 0.90f){
            W4_FAIL(w, vec_fails,
                    "vec: recall@10 %.3f below wave-2 band (live %u)",
                    (double)recall, nlive);
            return A_ERR_CORRUPT;
        }
        w->st.recall_checks++;
        w->st.recall_avg = recall;
        if (w->st.recall_min == 0.0f || recall < w->st.recall_min)
            w->st.recall_min = recall;
    }
    return A_OK;
}

/* ============================== engine: FTS ============================== */

static u32 w4_zipf(ASimWork* w){
    double u = a_rng_unit(w->rng);
    u = pow(u, 2.6);
    u32 t = (u32)(u * (double)WF_VOCAB);
    return t >= WF_VOCAB ? WF_VOCAB - 1 : t;
}

static void w4_fts_init(ASimWork* w){
    WFts* f = &w->fts;
    if (f->inited) return;
    f->inited = 1;
    for (u32 i = 0; i < WF_VOCAB; i++) snprintf(f->vocab[i], 8, "w%02u", i);
    for (u32 q = 0; q < WF_QRY; q++){
        f->qk[q] = (q % 3 == 0) ? 1 : (q % 3 == 1 ? 10 : 100);
        f->qabs[q] = (q % 17 == 5);
        if (f->qabs[q]){ f->qn[q] = 1; continue; }
        u32 want = 1 + a_rng_below32(w->rng, 4);
        f->qn[q] = 0;
        for (u32 i = 0; i < want; i++){
            u32 t = w4_zipf(w);
            int dup = 0;
            for (u32 j = 0; j < f->qn[q]; j++) if (f->qt[q][j] == t) dup = 1;
            if (!dup && f->qn[q] < 4) f->qt[q][f->qn[q]++] = (u8)t;
        }
        if (!f->qn[q]){ f->qn[q] = 1; f->qt[q][0] = 0; }
    }
}

static int w4_fts_reopen(ASimWork* w){
    WFts* f = &w->fts;
    if (!f->ix){
        int orc = a_fts_open(w->db, NULL, W_TABLE_FTS, &f->ix);
        if (orc != A_OK){
            u64 dict_rows = 0;
            (void)a_db_scan(w->db, A_CAT_BAND | 0x00F1000000000000ull,
                            A_CAT_BAND | 0x00F1FFFFFFFFFFFFull, 0,
                            w4_count_cb, &dict_rows);
            W4_FAIL(w, fts_fails,
                    "fts: reload rc=%d corrupt=%llu dict_rows=%llu "
                    "(state lost across reopen)",
                    orc, (unsigned long long)a_db_corruptions(w->db),
                    (unsigned long long)dict_rows);
            return A_ERR_IO;
        }
    }
    u32 nlive = 0;
    for (u32 d = 0; d < WF_DOCS; d++) nlive += f->live[d];
    if ((u32)a_fts_count(f->ix) != nlive){
        W4_FAIL(w, fts_fails, "fts: reopen count %d want %u (rows lost)",
                a_fts_count(f->ix), nlive);
        return A_ERR_CORRUPT;
    }
    w->st.fts_reopens++;
    return A_OK;
}

static int w4_fts_step(ASimWork* w, u32 nops){
    WFts* f = &w->fts;
    if (!f->budget) return A_OK;
    w4_fts_init(w);
    if (!f->ix && w4_fts_reopen(w) != A_OK) return A_ERR_CORRUPT;
    char text[512];
    for (u32 n = 0; n < nops && f->budget && !w->failed_set; n++){
        f->budget--;
        f->ops++;
        w->st.fts_ops = f->ops;
        u32 op = a_rng_below32(w->rng, 100);
        u32 doc = a_rng_below32(w->rng, WF_DOCS);
        if (op < 70 || !f->live[doc]){
            /* put / re-put with fresh random content (churn) */
            u8 seen[WF_TERMS];
            u8 tf[WF_TERMS];
            memset(seen, 0xFF, sizeof seen);
            memset(tf, 0, sizeof tf);
            u32 ntok = 8 + a_rng_below32(w->rng, 33);
            u32 off = 0;
            u32 distinct = 0;
            for (u32 t = 0; t < ntok; t++){
                u32 term = w4_zipf(w);
                int slot = -1;
                for (u32 s2 = 0; s2 < (u32)distinct; s2++)
                    if (seen[s2] == (u8)term){ slot = (int)s2; break; }
                if (slot < 0){
                    if (distinct >= WF_TERMS) continue;   /* model cap */
                    slot = (int)distinct++;
                    seen[slot] = (u8)term;
                }
                tf[slot]++;
                u32 tl = (u32)strlen(f->vocab[term]);
                if (off){ text[off++] = ' '; }
                memcpy(text + off, f->vocab[term], tl);
                off += tl;
                if (off > 480) break;
            }
            /* model: sort distinct terms ascending */
            for (u32 a = 1; a < distinct; a++){
                u8 tv = seen[a], tt = tf[a];
                u32 b = a;
                while (b > 0 && seen[b-1] > tv){ seen[b] = seen[b-1]; tf[b] = tf[b-1]; b--; }
                seen[b] = tv; tf[b] = tt;
            }
            if (a_fts_put(f->ix, doc, text, off) != A_OK){
                W4_FAIL(w, fts_fails, "fts: put doc %u", doc);
                return A_ERR_CORRUPT;
            }
            f->live[doc] = 1;
            f->nterm[doc] = (u8)distinct;
            {
                /* len = TOKEN count (the module's clamped doc length) */
                u32 tokens = 0;
                for (u32 s2 = 0; s2 < distinct; s2++) tokens += tf[s2];
                f->len[doc] = tokens;
            }
            memcpy(f->term[doc], seen, WF_TERMS);
            memcpy(f->tf[doc], tf, WF_TERMS);
        } else {
            int rc = a_fts_del(f->ix, doc);
            if (f->live[doc]){
                if (rc != A_OK){
                    W4_FAIL(w, fts_fails, "fts: del doc %u rc=%d", doc, rc);
                    return A_ERR_CORRUPT;
                }
                f->live[doc] = 0;
                f->dels++;
                w->st.fts_dels = f->dels;
            } else {
                if (rc != A_ERR_NOTFOUND){
                    W4_FAIL(w, fts_fails, "fts: del absent %u rc=%d", doc, rc);
                    return A_ERR_CORRUPT;
                }
            }
        }
    }
    return w->failed_set ? A_ERR_CORRUPT : A_OK;
}

static int w4_hit_cmp(const void* pa, const void* pb){
    const AFtsHit* a = (const AFtsHit*)pa, * b = (const AFtsHit*)pb;
    if (a->bm25 > b->bm25) return -1;
    if (a->bm25 < b->bm25) return 1;
    return a->doc_id < b->doc_id ? -1 : (a->doc_id > b->doc_id ? 1 : 0);
}

static double w4_idf(double n, double df){
    return log(1.0 + (n - df + 0.5) / (df + 0.5));
}

/* the wave-2 gate: BMW top-k == brute-force BM25, exactly (f32 bits) */
static int w4_fts_differential(ASimWork* w){
    WFts* f = &w->fts;
    if (!f->ix) return A_OK;
    u32 nlive = 0;
    u64 sumlen = 0;
    for (u32 d = 0; d < WF_DOCS; d++)
        if (f->live[d]){ nlive++; sumlen += f->len[d]; }
    if ((u32)a_fts_count(f->ix) != nlive){
        W4_FAIL(w, fts_fails, "fts: count %d want %u", a_fts_count(f->ix), nlive);
        return A_ERR_CORRUPT;
    }
    if (!nlive) return A_OK;
    double avgdl = (double)sumlen / (double)nlive;
    u32 df[WF_VOCAB];
    memset(df, 0, sizeof df);
    for (u32 d = 0; d < WF_DOCS; d++){
        if (!f->live[d]) continue;
        for (u32 i = 0; i < f->nterm[d]; i++) df[f->term[d][i]]++;
    }
    static AFtsHit ref[WF_DOCS];       /* ALL matches, then sort+cut: a
                                        * 128-entry cap silently dropped
                                        * high-doc-id matches (found by the
                                        * differential itself) */
    static AFtsHit eng[WF_MAXK];
    for (u32 q = 0; q < WF_QRY; q++){
        u32 k = f->qk[q];
        u32 nq = f->qabs[q] ? 1 : f->qn[q];
        const char* terms[4];
        if (f->qabs[q]) terms[0] = "wzz";
        else for (u32 i = 0; i < nq; i++) terms[i] = f->vocab[f->qt[q][i]];
        /* brute-force reference over the full live corpus */
        u32 nref = 0;
        if (!f->qabs[q]){
            double idf[4];
            for (u32 j = 0; j < nq; j++)
                idf[j] = w4_idf((double)nlive, (double)df[f->qt[q][j]]);
            for (u32 d = 0; d < WF_DOCS; d++){
                if (!f->live[d]) continue;
                double s = 0;
                int ok = 1;
                for (u32 j = 0; j < nq; j++){
                    /* binary search the doc's sorted term list */
                    u32 want = f->qt[q][j];
                    u32 lo = 0, hi = f->nterm[d];
                    while (lo < hi){
                        u32 mid = (lo + hi) / 2;
                        if (f->term[d][mid] < (u8)want) lo = mid + 1;
                        else hi = mid;
                    }
                    if (lo >= f->nterm[d] || f->term[d][lo] != (u8)want){
                        ok = 0; break;
                    }
                    double tf = (double)f->tf[d][lo];
                    s += idf[j] * (tf * (W_K1 + 1.0)) /
                         (tf + W_K1 * (1.0 - W_B +
                           W_B * ((double)f->len[d] / avgdl)));
                }
                if (!ok) continue;
                ref[nref].doc_id = d;
                ref[nref].bm25 = (f32)s;
                nref++;
            }
            qsort(ref, nref, sizeof *ref, w4_hit_cmp);
            if (nref > k) nref = k;
        }
        /* the engine */
        u32 neng = 0;
        int rc = a_fts_search(f->ix, terms, nq, k, eng, &neng);
        w->st.fts_queries++;
        if (rc != A_OK){
            W4_FAIL(w, fts_fails, "fts: search q%u rc=%d", q, rc);
            return A_ERR_CORRUPT;
        }
        if (neng != nref){
            w->st.bmw_mism++;
            w->st.fails++;
            w4_setfail(w, "fts: q%u n %u want %u (bmw vs brute force)",
                       q, neng, nref);
            return A_ERR_CORRUPT;
        }
        for (u32 i = 0; i < nref; i++){
            if (ref[i].doc_id != eng[i].doc_id ||
                memcmp(&ref[i].bm25, &eng[i].bm25, 4) != 0){
                w->st.bmw_mism++;
                w->st.fails++;
                if (getenv("W4C_FTSDBG")){
                    fprintf(stderr, "[ftsdbg] q%u hit %u: ref doc=%llu "
                            "s=%.9f | eng doc=%llu s=%.9f | k=%u nq=%u "
                            "nlive=%u avgdl=%.6f terms:",
                            q, i, (unsigned long long)ref[i].doc_id,
                            (double)ref[i].bm25,
                            (unsigned long long)eng[i].doc_id,
                            (double)eng[i].bm25, k, nq, nlive, avgdl);
                    for (u32 j = 0; j < nq; j++)
                        fprintf(stderr, " %s(df=%u)", terms[j], df[f->qt[q][j]]);
                    fprintf(stderr, "\n");
                    u64 probe[2] = { ref[i].doc_id, eng[i].doc_id };
                    for (u32 p = 0; p < 2; p++){
                        u64 d = probe[p];
                        if (d >= WF_DOCS) continue;
                        fprintf(stderr, "[ftsdbg]   doc %llu live=%u nterm=%u "
                                "len=%u terms:",
                                (unsigned long long)d, f->live[d],
                                f->nterm[d], f->len[d]);
                        for (u32 t2 = 0; t2 < f->nterm[d]; t2++)
                            fprintf(stderr, " w%02u/%u", f->term[d][t2],
                                    f->tf[d][t2]);
                        fprintf(stderr, "\n");
                    }
                }
                w4_setfail(w,
                    "fts: q%u hit %u doc %llu/%llu s=%.9f/%.9f",
                    q, i, (unsigned long long)ref[i].doc_id,
                    (unsigned long long)eng[i].doc_id,
                    (double)ref[i].bm25, (double)eng[i].bm25);
                return A_ERR_CORRUPT;
            }
        }
    }
    return A_OK;
}

/* ============================== engine: BRANCH ============================== */

typedef struct WBrDC {
    u32 n, foreign;
    u64 k[WBR_KEYS];
    u8 ia[WBR_KEYS], ib[WBR_KEYS];
    u64 va[WBR_KEYS], vb[WBR_KEYS];
} WBrDC;

/* row-count callback for band forensics */
static int w4_count_cb(void* ctx, u64 k, u64 v){
    (void)k; (void)v;
    (*(u64*)ctx)++;
    return 0;
}

static int w4_diff_cb(void* ctx, u64 k, int ia, int ib, u64 va, u64 vb){
    WBrDC* d = (WBrDC*)ctx;
    if (k >= WBR_KEYS){ d->foreign++; return 0; }
    if (d->n >= WBR_KEYS) return 1;
    d->k[d->n] = k;
    d->ia[d->n] = (u8)ia;
    d->ib[d->n] = (u8)ib;
    d->va[d->n] = va;
    d->vb[d->n] = vb;
    d->n++;
    return 0;
}

/* full recursive page walk of one root: every page must pin clean with
 * sane magic — the zero-dangling-pages assertion after aggressive GC */
static int w4_walk(ASimWork* w, u32 slot, u64* pages_out){
    u64 root = 0, tx = 0;
    u32 depth = 0;
    if (a_branch_snap(w->db, w->br.ids[slot], &root, &depth, &tx) != A_OK){
        W4_FAIL(w, walk_fails, "br: snap slot %u failed", slot);
        return A_ERR_CORRUPT;
    }
    APool* pool = a_db_tree(w->db)->pool;
    u64* stk = (u64*)malloc(4096 * sizeof(u64));
    u32* sd = (u32*)malloc(4096 * sizeof(u32));
    if (!stk || !sd){ free(stk); free(sd); return A_ERR_NOMEM; }
    u32 sp = 0;
    u64 pages = 0;
    stk[sp] = root; sd[sp] = depth; sp++;
    int bad = 0;
    while (sp){
        u64 b = stk[--sp];
        u32 d = sd[sp];
        if (b < 2 || b >= (1ull << 40)){
            w->st.walk_fails++; w->st.fails++;
            w4_setfail(w, "br: walk slot %u insane block %llu", slot,
                       (unsigned long long)b);
            bad = 1;
            break;
        }
        int rc;
        APage* pg = a_pool_pin(pool, b, &rc);
        if (!pg || rc != A_OK){
            w->st.walk_fails++; w->st.fails++;
            w4_setfail(w,
                "br: DANGLING page %llu of slot %u (pin rc=%d) after GC",
                (unsigned long long)b, slot, rc);
            bad = 1;
            break;
        }
        int leaf = pg->h.magic == A_MAGIC_LEAF;
        int inner = pg->h.magic == A_MAGIC_INNER;
        if (!leaf && !inner){
            a_pool_unpin(pool, pg);
            w->st.walk_fails++; w->st.fails++;
            w4_setfail(w, "br: page %llu magic %#x (slot %u)",
                       (unsigned long long)b, pg->h.magic, slot);
            bad = 1;
            break;
        }
        if ((d > 1) != inner || pg->h.n > A_MAX_KV){
            a_pool_unpin(pool, pg);
            w->st.walk_fails++; w->st.fails++;
            w4_setfail(w, "br: page %llu depth %u structure (slot %u)",
                       (unsigned long long)b, d, slot);
            bad = 1;
            break;
        }
        if (inner){
            if (sp + 1 + pg->h.n > 4096){
                a_pool_unpin(pool, pg);
                w->st.walk_fails++; w->st.fails++;
                w4_setfail(w, "br: walk stack overflow (slot %u)", slot);
                bad = 1;
                break;
            }
            stk[sp] = pg->h.next; sd[sp] = d - 1; sp++;
            for (u32 i = 0; i < pg->h.n; i++){
                stk[sp] = an_vals(pg)[i]; sd[sp] = d - 1; sp++;
            }
        }
        a_pool_unpin(pool, pg);
        pages++;
    }
    free(stk);
    free(sd);
    *pages_out = pages;
    return bad ? A_ERR_CORRUPT : A_OK;
}

typedef struct W4GR {
    u32 n;
    struct { u64 root; u32 depth; } e[16];
} W4GR;

static int w4_gr_cb(void* ctx, u64 root, u32 depth){
    W4GR* g = (W4GR*)ctx;
    if (g->n < 16){ g->e[g->n].root = root; g->e[g->n].depth = depth; }
    g->n++;
    return 0;
}

/* branch_gc_roots must enumerate exactly the live root set */
static int w4_gcroots_check(ASimWork* w){
    WBr* B = &w->br;
    if (!B->nchain && !B->sib_live) return A_OK;
    u32 nwant = 1 + B->nchain + (B->sib_live ? 1 : 0);
    W4GR g;
    memset(&g, 0, sizeof g);
    if (a_branch_gc_roots(w->db, w4_gr_cb, &g) != A_OK){
        W4_FAIL(w, gcroot_fails, "br: gc_roots rc");
        return A_ERR_CORRUPT;
    }
    if (g.n != nwant){
        W4_FAIL(w, gcroot_fails, "br: gc_roots %u want %u", g.n, nwant);
        return A_ERR_CORRUPT;
    }
    /* expected roots: mainline first, then live slots (id order — the
     * module enumerates mainline then ascending ids, and slots are
     * created in id order) */
    u64 eroot[16]; u32 edepth[16];
    u32 m = 0;
    for (u32 s2 = 0; s2 < WBR_SLOTS; s2++){
        if (s2 >= 1 && s2 <= WBR_DEPTH && s2 > B->nchain) continue;
        if (s2 == 9 && !B->sib_live) continue;
        u64 r = 0, t2 = 0; u32 d2 = 0;
        if (a_branch_snap(w->db, B->ids[s2], &r, &d2, &t2) != A_OK){
            W4_FAIL(w, gcroot_fails, "br: snap slot %u", s2);
            return A_ERR_CORRUPT;
        }
        eroot[m] = r; edepth[m] = d2; m++;
    }
    if (m != g.n){
        W4_FAIL(w, gcroot_fails, "br: expected set %u vs %u", m, g.n);
        return A_ERR_CORRUPT;
    }
    for (u32 i = 0; i < m; i++){
        if (g.e[i].root != eroot[i] || g.e[i].depth != edepth[i]){
            W4_FAIL(w, gcroot_fails,
                    "br: root %u: got %llu/%u want %llu/%u", i,
                    (unsigned long long)g.e[i].root, g.e[i].depth,
                    (unsigned long long)eroot[i], edepth[i]);
            return A_ERR_CORRUPT;
        }
    }
    return A_OK;
}

/* every branch read equals the reference model */
static int w4_br_sweep(ASimWork* w){
    WBr* B = &w->br;
    w->st.br_sweeps++;
    for (u32 s2 = 0; s2 < WBR_SLOTS; s2++){
        if (s2 > 0 && (s2 > B->nchain) && !(s2 == 9 && B->sib_live)) continue;
        for (u64 k = 0; k < WBR_KEYS; k++){
            u64 v = 0;
            int rc = a_branch_get(w->db, B->ids[s2], k, &v);
            if (B->present[s2][k]){
                if (rc != A_OK || v != B->val[s2][k]){
                    w->st.sweep_fails++; w->st.fails++;
                    w4_setfail(w,
                        "br: slot %u key %llu reads %d/%llu want %llu after GC",
                        s2, (unsigned long long)k, rc,
                        (unsigned long long)v,
                        (unsigned long long)B->val[s2][k]);
                    return A_ERR_CORRUPT;
                }
            } else {
                if (rc != A_ERR_NOTFOUND){
                    w->st.sweep_fails++; w->st.fails++;
                    w4_setfail(w, "br: slot %u key %llu phantom after GC",
                               s2, (unsigned long long)k);
                    return A_ERR_CORRUPT;
                }
            }
        }
    }
    return A_OK;
}

/* aggressive GC + full branch verification (the between-diffs hammer) */
static int w4_br_aggressive_gc(ASimWork* w){
    int rc = w4_ckpt(w);
    if (rc != A_OK) return rc;
    w->st.br_gcs++;
    rc = w4_gcroots_check(w);
    if (rc != A_OK) return rc;
    for (u32 s2 = 0; s2 < WBR_SLOTS; s2++){
        if (s2 > 0 && (s2 > w->br.nchain) && !(s2 == 9 && w->br.sib_live))
            continue;
        u64 pages = 0;
        rc = w4_walk(w, s2, &pages);
        if (rc != A_OK) return rc;
    }
    return w4_br_sweep(w);
}

/* diff two live slots against the model */
static int w4_br_diff_check(ASimWork* w, u32 a, u32 b){
    WBr* B = &w->br;
    static WBrDC d;
    memset(&d, 0, sizeof d);
    if (a_branch_diff(w->db, B->ids[a], B->ids[b], w4_diff_cb, &d) != A_OK){
        W4_FAIL(w, diff_fails, "br: diff %u->%u rc", a, b);
        return A_ERR_CORRUPT;
    }
    u32 expect_n = 0;
    for (u64 k = 0; k < WBR_KEYS; k++)
        if (B->present[a][k] || B->present[b][k]) expect_n++;
    if (d.n != expect_n){
        W4_FAIL(w, diff_fails, "br: diff %u->%u rows %u want %u",
                a, b, d.n, expect_n);
        return A_ERR_CORRUPT;
    }
    u32 i = 0;
    for (u64 k = 0; k < WBR_KEYS; k++){
        int ia = B->present[a][k], ib = B->present[b][k];
        if (!ia && !ib) continue;
        if (d.k[i] != k || d.ia[i] != (u8)ia || d.ib[i] != (u8)ib ||
            d.va[i] != (ia ? B->val[a][k] : 0) ||
            d.vb[i] != (ib ? B->val[b][k] : 0)){
            W4_FAIL(w, diff_fails,
                    "br: diff %u->%u row %llu model a=%d/%llu b=%d/%llu "
                    "got k=%llu a=%d/%llu b=%d/%llu",
                    a, b, (unsigned long long)k, ia,
                    (unsigned long long)B->val[a][k], ib,
                    (unsigned long long)B->val[b][k],
                    (unsigned long long)d.k[i], (int)d.ia[i],
                    (unsigned long long)d.va[i], (int)d.ib[i],
                    (unsigned long long)d.vb[i]);
            return A_ERR_CORRUPT;
        }
        i++;
    }
    w->st.br_diffs++;
    return A_OK;
}

/* mirror branch.c's three-way merge on the model */
static void w4_merge_model(WBr* B, u32 src, u32 dst, u32 base,
                           int (*conflict)(u64 k, u64 s, u64 d)){
    for (u64 k = 0; k < WBR_KEYS; k++){
        int in_s = B->present[src][k];
        int in_d = B->present[dst][k];
        int in_b = B->b_present[base][k];
        u64 vs = B->val[src][k];
        u64 vd = B->val[dst][k];
        u64 vb = B->b_val[base][k];
        int src_ch = !(in_s == in_b && (!in_b || vs == vb));
        int dst_ch = !(in_d == in_b && (!in_b || vd == vb));
        if (!src_ch) continue;
        if (dst_ch){
            if (in_s == in_d && (!in_s || vs == vd)) continue;
            if (conflict && conflict(k, vs, vd)) continue;
        }
        if (in_s){ B->present[dst][k] = 1; B->val[dst][k] = vs; }
        else B->present[dst][k] = 0;
    }
}

static int w4_conflict_odd(void* ctx, u64 k, u64 s, u64 d){
    (void)ctx; (void)s; (void)d;
    return (int)(k & 1);       /* dst keeps odd keys */
}

static int w4_conflict_odd_model(u64 k, u64 s, u64 d){
    (void)s; (void)d;
    return (int)(k & 1);
}

/* (re)build the depth-8 chain + sibling from the recovered mainline */
static int w4_br_reinit(ASimWork* w){
    WBr* B = &w->br;
    if (a_branch_init_mainline(w->db) != A_OK){
        W4_FAIL(w, br_fails, "br: init_mainline failed");
        return A_ERR_CORRUPT;
    }
    B->nchain = 0;
    B->sib_live = 0;
    B->ids[0] = A_BRANCH_MAINLINE;
    for (u32 i = 1; i <= WBR_DEPTH; i++){
        char name[8];
        snprintf(name, sizeof name, "c%u", i);
        ABranchInfo bi;
        memset(&bi, 0, sizeof bi);
        if (a_branch_create(w->db, name, B->ids[i-1], 0, &bi) != A_OK){
            W4_FAIL(w, br_fails, "br: create %s failed", name);
            return A_ERR_CORRUPT;
        }
        B->ids[i] = bi.id;
        B->btx[i] = bi.base_tx;
        B->nchain = i;
        /* fork base + fresh head model = parent's current content */
        memcpy(B->b_present[i], B->present[i-1], WBR_KEYS);
        memcpy(B->b_val[i], B->val[i-1], WBR_KEYS * 8);
        memcpy(B->present[i], B->present[i-1], WBR_KEYS);
        memcpy(B->val[i], B->val[i-1], WBR_KEYS * 8);
    }
    {
        ABranchInfo bi;
        memset(&bi, 0, sizeof bi);
        if (a_branch_create(w->db, "sib", B->ids[2], 0, &bi) != A_OK){
            W4_FAIL(w, br_fails, "br: create sib failed");
            return A_ERR_CORRUPT;
        }
        B->ids[9] = bi.id;
        B->btx[9] = bi.base_tx;
        B->sib_live = 1;
        memcpy(B->b_present[9], B->present[2], WBR_KEYS);
        memcpy(B->b_val[9], B->val[2], WBR_KEYS * 8);
        memcpy(B->present[9], B->present[2], WBR_KEYS);
        memcpy(B->val[9], B->val[2], WBR_KEYS * 8);
    }
    /* crash invariant: durable mainline content == model */
    for (u64 k = 0; k < WBR_KEYS; k++){
        u64 v = 0;
        int rc = a_db_get(w->db, k, &v, 0);
        if (B->present[0][k]){
            if (rc != A_OK || v != B->val[0][k]){
                W4_FAIL(w, br_fails,
                        "br: mainline key %llu lost across crash (%d)",
                        (unsigned long long)k, rc);
                return A_ERR_CORRUPT;
            }
        }
        (void)rc;
    }
    return w4_gcroots_check(w);
}

static int w4_br_step(ASimWork* w, u32 nops){
    WBr* B = &w->br;
    if (!B->budget) return A_OK;
    if (!B->nchain && w4_br_reinit(w) != A_OK) return A_ERR_CORRUPT;
    for (u32 n = 0; n < nops && B->budget && !w->failed_set; n++){
        B->budget--;
        B->ops++;
        w->st.br_ops++;
        u32 r = a_rng_below32(w->rng, 100);
        if (r < 30){
            /* concurrent durable mainline write */
            u64 k = a_rng_below32(w->rng, WBR_KEYS);
            u64 v = a_rng_next(w->rng) | 1;
            if (a_branch_put(w->db, A_BRANCH_MAINLINE, k, v) != A_OK){
                W4_FAIL(w, br_fails, "br: mainline put %llu",
                        (unsigned long long)k);
                return A_ERR_CORRUPT;
            }
            B->present[0][k] = 1;
            B->val[0][k] = v;
        } else if (r < 85){
            /* named-branch write */
            u32 s2 = 1 + a_rng_below32(w->rng, B->nchain + (B->sib_live ? 1 : 0));
            u64 k = a_rng_below32(w->rng, WBR_KEYS);
            u32 what = a_rng_below32(w->rng, 4);
            if (what < 3){
                u64 v = a_rng_next(w->rng) | 1;
                if (a_branch_put(w->db, B->ids[s2], k, v) != A_OK){
                    W4_FAIL(w, br_fails, "br: put slot %u key %llu",
                            s2, (unsigned long long)k);
                    return A_ERR_CORRUPT;
                }
                B->present[s2][k] = 1;
                B->val[s2][k] = v;
            } else {
                int rc = a_branch_del(w->db, B->ids[s2], k);
                if (B->present[s2][k]){
                    if (rc != A_OK){
                        W4_FAIL(w, br_fails, "br: del slot %u key %llu rc=%d",
                                s2, (unsigned long long)k, rc);
                        return A_ERR_CORRUPT;
                    }
                    B->present[s2][k] = 0;
                } else {
                    if (rc != A_ERR_NOTFOUND){
                        W4_FAIL(w, br_fails,
                                "br: del absent slot %u key %llu rc=%d",
                                s2, (unsigned long long)k, rc);
                        return A_ERR_CORRUPT;
                    }
                }
            }
        } else {
            /* read verify */
            u32 s2 = a_rng_below32(w->rng, B->nchain + 1 + (B->sib_live ? 1 : 0));
            u64 k = a_rng_below32(w->rng, WBR_KEYS);
            u64 v = 0;
            int rc = a_branch_get(w->db, B->ids[s2], k, &v);
            if (B->present[s2][k] && (rc != A_OK || v != B->val[s2][k])){
                W4_FAIL(w, br_fails, "br: get slot %u key %llu",
                        s2, (unsigned long long)k);
                return A_ERR_CORRUPT;
            }
            if (!B->present[s2][k] && rc != A_ERR_NOTFOUND){
                W4_FAIL(w, br_fails, "br: get phantom slot %u key %llu",
                        s2, (unsigned long long)k);
                return A_ERR_CORRUPT;
            }
        }
        /* aggressive GC between diffs + full verification */
        if ((B->ops & 95) == 0){
            int rc = w4_br_aggressive_gc(w);
            if (rc != A_OK) return rc;
        }
        if ((B->ops & 23) == 0){
            u32 a = 1 + a_rng_below32(w->rng, B->nchain ? B->nchain : 1);
            u32 b = a > 1 ? a - 1 : (a < (u32)B->nchain ? a + 1 : a);
            if (a != b){
                int rc = w4_br_diff_check(w, a, b);
                if (rc != A_OK) return rc;
            }
        }
        if ((B->ops & 159) == 0 && B->nchain >= 4){
            /* merge child -> parent (named dst), alternating conflict fn */
            u32 i = 2 + a_rng_below32(w->rng, B->nchain - 1);
            int use_conflict = (w->st.br_merges & 1);
            int rc = a_branch_merge(w->db, B->ids[i], B->ids[i-1],
                                    use_conflict ? w4_conflict_odd : NULL, NULL);
            if (rc != A_OK){
                W4_FAIL(w, merge_fails, "br: merge c%u->c%u rc=%d",
                        i, i - 1, rc);
                return A_ERR_CORRUPT;
            }
            w4_merge_model(B, i, i - 1, i,
                           use_conflict ? w4_conflict_odd_model : NULL);
            w->st.br_merges++;
        }
        if ((B->ops & 319) == 0 && B->nchain >= 2 && B->sib_live){
            /* one mainline-landing merge: c1 -> mainline (durable path) */
            int rc = a_branch_merge(w->db, B->ids[1], A_BRANCH_MAINLINE,
                                    NULL, NULL);
            if (rc != A_OK){
                W4_FAIL(w, merge_fails, "br: merge c1->mainline rc=%d", rc);
                return A_ERR_CORRUPT;
            }
            w4_merge_model(B, 1, 0, 1, NULL);
            w->st.br_merges++;
        }
        if ((B->ops & 639) == 0 && B->sib_live && B->nchain >= 3){
            /* sibling merge: sib -> c3; referee = earlier fork content */
            u32 base = (B->btx[9] <= B->btx[3]) ? 9 : 3;
            int rc = a_branch_merge(w->db, B->ids[9], B->ids[3], NULL, NULL);
            if (rc != A_OK){
                W4_FAIL(w, merge_fails, "br: sibling merge rc=%d", rc);
                return A_ERR_CORRUPT;
            }
            w4_merge_model(B, 9, 3, base, NULL);
            w->st.br_merges++;
        }
        /* drop-then-recreate of the deepest branch, once mid-soak */
        if (!B->dropped_once && B->ops > B->ops_total / 2){
            B->dropped_once = 1;
            if (a_branch_drop(w->db, B->ids[8]) != A_OK){
                W4_FAIL(w, br_fails, "br: drop c8 failed");
                return A_ERR_CORRUPT;
            }
            B->nchain = 7;
            w->st.br_drops++;
            int rc = w4_br_aggressive_gc(w);
            if (rc != A_OK) return rc;
            ABranchInfo bi;
            memset(&bi, 0, sizeof bi);
            if (a_branch_create(w->db, "c8", B->ids[7], 0, &bi) != A_OK){
                W4_FAIL(w, br_fails, "br: recreate c8 failed");
                return A_ERR_CORRUPT;
            }
            B->ids[8] = bi.id;
            B->btx[8] = bi.base_tx;
            B->nchain = 8;
            memcpy(B->b_present[8], B->present[7], WBR_KEYS);
            memcpy(B->b_val[8], B->val[7], WBR_KEYS * 8);
            memcpy(B->present[8], B->present[7], WBR_KEYS);
            memcpy(B->val[8], B->val[7], WBR_KEYS * 8);
            rc = w4_br_aggressive_gc(w);
            if (rc != A_OK) return rc;
        }
    }
    return w->failed_set ? A_ERR_CORRUPT : A_OK;
}

static int w4_br_check(ASimWork* w){
    if (!w->br.nchain) return A_OK;
    int rc = w4_gcroots_check(w);
    if (rc != A_OK) return rc;
    rc = w4_br_sweep(w);
    if (rc != A_OK) return rc;
    /* one model-verified diff, rotating the pair */
    static u32 rot;
    u32 a = 1 + (rot % w->br.nchain);
    u32 b = (a == 1) ? (u32)w->br.nchain : a - 1;
    rot++;
    if (a != b){
        rc = w4_br_diff_check(w, a, b);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}

/* ============================== cycles + step ============================== */

static int w4_teardown(ASimWork* w, int crash){
    /* in-memory index handles close while the db is STILL LIVE so their
     * GC-root unregistrations touch a valid db (contract hook ordering) */
    if (w->vec.x){
        if (w->vec.meta_pin && w->db){
            a_pool_unpin(a_db_tree(w->db)->pool, w->vec.meta_pin);
            w->vec.meta_pin = NULL;
        }
        a_vec_close(w->vec.x);
        w->vec.x = NULL;
    }
    if (w->fts.ix){ a_fts_close(w->fts.ix); w->fts.ix = NULL; }
    if (!w->db) return A_OK;
    if (crash){
        u32 nf = a_sim_file_count(w->env);
        int tear = getenv("W4C_NOTEAR") ? 0 : 1;
        for (u32 i = 0; i < nf; i++){
            ASimFile* sf = a_sim_file_at(w->env, i);
            if (sf) sf->tear_on_crash = (u8)(tear &&
                                         (a_rng_below32(w->rng, 100) < 50));
        }
        a_db_close(w->db);
        w->db = NULL;
        a_sim_crash_all(w->env);       /* drop/tear the drive cache */
        w->st.crashes++;
    } else {
        /* clean reopen: checkpoint through the guarded path (drain +
         * confirm — engine bug (3) guard applies to every checkpoint) */
        int rc = w4_ckpt(w);
        if (rc != A_OK) return rc;
        a_db_close(w->db);
        w->db = NULL;
        w->st.clean_reopens++;
    }
    return A_OK;
}

static int w4_reopen_all(ASimWork* w){
    w->db = a_db_open(w->env, w->dir, &w->dbcfg);
    if (!w->db){
        w->st.fails++;
        w4_setfail(w, "reopen: a_db_open failed");
        return A_ERR_IO;
    }
    if (a_db_recover(w->db) != A_OK){
        w->st.fails++;
        w4_setfail(w, "reopen: a_db_recover failed");
        return A_ERR_IO;
    }
    /* land the recovered state as the new checkpoint base: flushes the
     * replayed pages, rotates the WAL empty, and resets the GC window
     * (the freelist bug guard — see file header) */
    int rc = w4_ckpt(w);
    if (rc != A_OK) return rc;
    rc = w4_vec_reopen(w);
    if (rc != A_OK) return rc;
    rc = w4_fts_reopen(w);
    if (rc != A_OK) return rc;
    /* the wave-2 differential gate immediately after reload */
    rc = w4_fts_differential(w);
    if (rc != A_OK) return rc;
    return w4_br_reinit(w);
}

static int w4_step_inner(ASimWork* w, u64 now_us){
    if (now_us > w->now) w->now = now_us;
    w->steps++;
    w->st.steps = w->steps;

    if (!w->db){
        int rc = w4_reopen_all(w);
        if (rc != A_OK) return rc;
    }

    u32 ops = w->cfg.ix_ops ? (u32)w->cfg.ix_ops : 8;
    u32 svar = ops / 2 ? ops / 2 : 1;
    u32 srest = ops / 4 ? ops / 4 : 1;

    int rc = w4_var_step(w, svar);
    if (rc != A_OK) return rc;
    rc = w4_vec_step(w, srest);
    if (rc != A_OK) return rc;
    rc = w4_fts_step(w, srest);
    if (rc != A_OK) return rc;
    rc = w4_br_step(w, srest);
    if (rc != A_OK) return rc;

    /* scheduled recovery cycles (driver mode) */
    while (w->sched_idx < w->n_sched &&
           w->fts.ops >= w->sched[w->sched_idx].at){
        u8 crash = w->sched[w->sched_idx].crash;
        w->sched_idx++;
        rc = w4_teardown(w, crash);
        if (rc != A_OK) return rc;
        rc = w4_reopen_all(w);
        if (rc != A_OK) return rc;
    }
    return w->failed_set ? A_ERR_CORRUPT : A_OK;
}

/* ============================== contract hooks ============================== */

ASimWork* a_sim_work_attach(ASim* sim, const ASimWorkCfg* cfg){
    if (!sim || !cfg || cfg->kind != A_SIM_W_INDEX) return NULL;
    ASimWork* w = (ASimWork*)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->sim = sim;
    w->cfg = *cfg;
    if (!w->cfg.cadence_us) w->cfg.cadence_us = (u32)W_CADENCE_US;
    return w;
}

int a_simw4_index_bind(ASimWork* w, const ASimw4IndexBind* b){
    if (!w || !b || !b->env || !b->dir || w->bound) return A_ERR_CORRUPT;
    w->env = b->env;
    snprintf(w->dir, sizeof w->dir, "%s", b->dir);
    w->dbcfg = b->cfg;
    w->bound = 1;
    u32 scale = b->scale ? b->scale : 100;
    if (scale > 100) scale = 100;
    w->var.budget  = (u32)((u64)WB_VAR_DOCS * scale / 100);
    w->vec.budget  = (u32)((u64)WB_VEC_OPS  * scale / 100);
    w->fts.budget  = (u32)((u64)WB_FTS_OPS  * scale / 100);
    w->br.budget   = (u32)((u64)WB_BR_OPS   * scale / 100);
    w->br.ops_total = w->br.budget;
    if (w->var.budget < 16) w->var.budget = 16;
    if (w->vec.budget < 16) w->vec.budget = 16;
    if (w->fts.budget < 16) w->fts.budget = 16;
    if (w->br.budget  < 16) w->br.budget = 16;
    /* recovery-cycle schedule at fixed fractions of the fts budget */
    u32 B = w->fts.budget;
    u32 i = 0;
    struct { u32 at; u8 crash; } s[8] = {
        { B / 4,        1 }, { B * 3 / 8, 0 },
        { B / 2,        1 }, { B * 5 / 8, 0 },
        { B * 3 / 4,    1 }, { B * 7 / 8, 0 },
    };
    w->n_sched = 0;
    for (u32 j = 0; j < 6; j++){
        if (!s[j].at) continue;
        w->sched[i].at = s[j].at;
        w->sched[i].crash = s[j].crash;
        i++;
    }
    w->n_sched = i;
    w->sched_idx = 0;
    return A_OK;
}

int a_sim_work_step(ASimWork* w, u64 now_us){
    if (!w) return A_ERR_IO;
    if (!w->rng){
        w->rng = a_sim_work_rng(w);
        if (!w->rng) return A_ERR_IO;
    }
    if (!w->bound){
        /* Kernel mode needs the sim.c wiring (a_sim_work_node -> live
         * node -> a_node_db); it does not exist at 76ae6ca. The hook
         * surface is complete and driver mode exercises the identical
         * engine bodies, so kernel mode idles until integration. */
        ANode* n = a_sim_work_node(w, 0);
        (void)n;
        return A_OK;
    }
    return w4_step_inner(w, now_us);
}

int a_sim_work_node_down(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    (void)id;
    /* the hook fires BEFORE the node's storage is torn down: close the
     * in-memory index handles and the db while they are still valid */
    if (w->db && w4_teardown(w, 1) != A_OK) return A_ERR_CORRUPT;
    return A_OK;
}

int a_sim_work_node_up(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    (void)id;      /* reopen is lazy at the next step */
    return A_OK;
}

int a_sim_work_check(ASimWork* w, char* msg, u32 cap){
    if (!w) return A_ERR_IO;
    if (msg && cap) msg[0] = 0;
    if (w->st.fails){
        if (msg) snprintf(msg, cap, "sim_index: %s", w->st.fail);
        return A_ERR_CORRUPT;
    }
    if (!w->db) return 0;
    int rc = w4_var_check(w);
    if (rc != A_OK){
        if (msg) snprintf(msg, cap, "sim_index: %s", w->st.fail);
        return rc;
    }
    rc = w4_vec_check(w);
    if (rc != A_OK){
        if (msg) snprintf(msg, cap, "sim_index: %s", w->st.fail);
        return rc;
    }
    rc = w4_fts_differential(w);
    if (rc != A_OK){
        if (msg) snprintf(msg, cap, "sim_index: %s", w->st.fail);
        return rc;
    }
    rc = w4_br_check(w);
    if (rc != A_OK){
        if (msg) snprintf(msg, cap, "sim_index: %s", w->st.fail);
        return rc;
    }
    return 0;
}

void a_sim_work_report(const ASimWork* w, char* out, u32 cap){
    if (!out || !cap) return;
    if (!w){ out[0] = 0; return; }
    const AW4IndexStats* s = &w->st;
    snprintf(out, cap,
             "kind=3 st=%llu doc=%llu/%llu vec=%llu/%llu fts=%llu/%llu "
             "br=%llu/%llu df=%llu mg=%llu gc=%llu cr=%llu ro=%llu "
             "rec=%.3f/%.3f fl=%llu",
             (unsigned long long)s->steps,
             (unsigned long long)s->var_docs, (unsigned long long)s->var_fails,
             (unsigned long long)s->vec_ops, (unsigned long long)s->vec_fails,
             (unsigned long long)s->fts_ops, (unsigned long long)s->fts_fails,
             (unsigned long long)s->br_ops, (unsigned long long)s->br_fails,
             (unsigned long long)s->br_diffs, (unsigned long long)s->br_merges,
             (unsigned long long)s->br_gcs,
             (unsigned long long)s->crashes, (unsigned long long)s->clean_reopens,
             (double)s->recall_avg, (double)s->recall_min,
             (unsigned long long)s->fails);
}

void a_sim_work_detach(ASimWork* w){
    if (!w) return;
    (void)w4_teardown(w, 0);
    if (w->var.ar) a_var_arena_free(w->var.ar);
    free(w);
}

/* ============================== driver surface ============================== */

int a_simw4_index_stats(const ASimWork* w, AW4IndexStats* out){
    if (!w || !out) return A_ERR_CORRUPT;
    *out = w->st;
    return A_OK;
}

int a_simw4_index_soaked(const ASimWork* w){
    if (!w) return 0;
    return !w->var.budget && !w->vec.budget && !w->fts.budget && !w->br.budget &&
           w->sched_idx >= w->n_sched;
}

void a_simw4_index_failmsg(const ASimWork* w, char* out, u32 cap){
    if (!out || !cap) return;
    if (!w){ out[0] = 0; return; }
    snprintf(out, cap, "%s", w->st.fail);
}
