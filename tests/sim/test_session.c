/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* tests/test_session.c — Alecto v2.1.1 wave-3B session DST harness.
 *
 * Standalone main; deterministic: every stream derives from argv[1]
 * (default 42) through a_rng_seed / a_env_sim_new — no time(), no
 * rand(), no addresses, no timings in the output (the rerun must be
 * byte-identical). Exit 0 on pass; last line
 * "test_session: N/N passed".
 *
 * Harness codes to the FROZEN CONTRACT include/session.h only; the
 * implementation (src/query/session.c) is a parallel agent's.
 *
 * THE TWO LAWS (the harness IS the differential):
 *
 * 1. THE ISOLATION LAW (REPEATABLE READ): a session's reads inside a
 *    tx == a serial execution's reads at the pinned tx, while a
 *    writer pounds the same keys. Single-threaded engine: "concurrent"
 *    is INTERLEAVED — the harness drives 2000 writer commits BETWEEN
 *    the session's reads, exactly like sim_parallel drives concurrent
 *    writers between scan windows. 10 BEGIN points x 3 seeds; every
 *    probe is triple-checked: sess_get == first read == a_db_get at
 *    the pinned asof (the oracle), plus full-scan and sub-range scan
 *    windows mid-pounding.
 *
 * 2. THE BUFFER LAW (savepoints are a session write buffer):
 *    (a) buffered COMMIT == the same ops committed one at a time.
 *        Two dbs, same seed. db1: session tx with 500 buffered ops
 *        across nested savepoints under RELEASE + ROLLBACK-TO
 *        permutations (exhaustive: every action assignment x order
 *        over 2 and 3 brackets — 13 + 79 = 92 distinct plans; storm:
 *        seeded interleavings). db2: the SURVIVING op sequence applied
 *        directly, one op per a_db_commit. Post-state of every probe
 *        key byte-identical, both also equal to the harness's shadow
 *        model of the buffer algebra.
 *    (b) crash-mid-buffer: buffered ops, NO commit, db closed ->
 *        reopen -> durable state is exactly pre-BEGIN (full-scan
 *        equal, head tx equal); a committed control fixture proves
 *        the reopen path is hot (not vacuously equal).
 *    (c) read-your-writes inside the tx: sess_put visible to
 *        sess_get, sess_del -> NOTFOUND, while the LIVE db at head
 *        still sees the old value (the overlay is private).
 *    (d) the overlay-aware scan: merged key-ascending stream ==
 *        the harness reference merge (pinned AS OF reads + the
 *        buffer), inclusive [lo,hi] like a_db_scan.
 *
 * DOCUMENTED READINGS of the contract (pinned loudly by micro-tests
 * before the storms generalize them — a divergence here is a
 * one-line diagnostic, not a 500-op mystery):
 *
 * ROLLBACK-TO: a_sess_rollback_to(n) reverts the buffer to savepoint
 *   n's ESTABLISHMENT point: ops buffered in n's own bracket AND in
 *   every later bracket vanish; the named savepoint itself survives
 *   (now empty) and stays usable. Derivation: the contract says it
 *   "drops the brackets after the named savepoint"; the plan doc
 *   says "truncates buffer"; the 3A brief calls the buffer "an op
 *   ARRAY with bracket index marks" — a truncation at the mark. This
 *   is also SQL/PostgreSQL savepoint semantics. t_rbto_semantics.
 *
 * RELEASE: collapses ONLY the named bracket (its ops splice into the
 *   parent, chronological order preserved); brackets above it are
 *   untouched. Literal contract text + 3A brief ("splice the
 *   bracket's ops into the parent"). t_bound_rbto_released.
 *
 * BEGIN inside a tx: the harness law is A_ERR_BUSY (-5) — the
 *   engine's wrong-state-now code (contract is silent; pick loud).
 *   Other state-machine violations (COMMIT/ROLLBACK/savepoints
 *   outside a tx) are gated as loud negative A_ERR_* codes with
 *   state and durable data preserved. t_bound_begin_in_tx,
 *   t_bound_no_begin.
 *
 * Savepoint names: A_SESS_MAX_SAVEPOINTS slots, pgwire
 *   statement-cache rule per the 3A brief — same-key REPLACE, and
 *   when full the OLDEST live name's slot is clobbered. The harness
 *   never touches a name between creation and eviction, so LRU and
 *   FIFO agree on the victim. A clobbered name is dead (errors
 *   loudly). Op survival under name clobber is NOT gated (contract
 *   silent — victim brackets in the LRU section are kept empty).
 *
 * COMMIT == "ONE a_db_commit" is observable only inside the WAL's
 *   A_MAX_OPS=32 record cap (wal.c WAL_MAX_OPS_REC): buffers <= 32
 *   ops must advance the durable tx by EXACTLY one. Bigger buffers
 *   are gated at the state level (rc + byte-exact post-state vs
 *   one-op-per-commit); the flush chunking beyond 32 ops is
 *   implementation freedom under the frozen WAL record format.
 *
 * BOUNDARY sections (each its own): TOOBIG at the exact buffer
 * ceiling (A_SESS_MAX_OPS ops OK, +1 -> A_ERR_TOOBIG, rejected op
 * not in the overlay, full-ceiling commit, clean rollback); the
 * savepoint-name LRU clobber; BEGIN inside a tx; COMMIT/ROLLBACK
 * without BEGIN; get/scan on a NULL session; ROLLBACK-TO a released
 * savepoint; ROLLBACK-TO an unknown name (errors never corrupt the
 * buffer — commit equality holds right after spurious errors).
 *
 * PIN-WINDOW section (v2.1.2 B7): a session BEGINs on a
 * retain_versions=8 db, a foreign writer commits 40 txs (5x the
 * window), the pinned reads must still see BEGIN-time values (the
 * session takes ASnap.pins; the retention drop checks pins==0);
 * after resolution the window must reclaim the old snap (nsnaps
 * returns to the window bound — a leaked pin never does). All three
 * TX exits walk it: commit, rollback, close-while-in-tx.
 *
 * Mini profile: A_SESSION_MINI=1 in the env or a nonzero argv[2]
 * (ASan pass): shrinks the isolation pounding, the storm and the
 * determinism pair; the exhaustive enumeration and the ceiling stay.
 *
 * Machine law: nice -n 19, ulimit -v 2000000, timeout 120, one
 * process at a time (the runner enforces; the harness never exceeds
 * them by construction — sim-env block stores are bounded by the
 * 4096-version retention window).
 */

#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 42;
static int g_mini = 0;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* =================== key universe, fixtures, collectors =================== */

#define SK_N 257u                 /* populated probe keys                     */
#define XN   64u                   /* never-populated overlay-insert keys      */
#define SH_N (SK_N + XN)          /* whole op-key universe (321 > A_MAX_OPS)  */
#define KBASE 0x5E5500000000ull

static u64 sh_key(u32 i){
    return KBASE + (i < SK_N ? (u64)i : 10000ull + (u64)(i - SK_N));
}
static u32 idx_of(u64 k){
    u64 d = k - KBASE;
    if (d < SK_N) return (u32)d;
    return SK_N + (u32)(d - 10000ull);
}
static u64 pop_v(u32 i){ return a_hash_mix64(sh_key(i) ^ 0xC0FFEEull) | 1ull; }

typedef struct SFx { AEnv* env; ADb* db; } SFx;

static ADbCfg mk_cfg(void){
    ADbCfg c;
    memset(&c, 0, sizeof c);
    c.pool_pages = 4096;
    c.retain_versions = 4096;     /* the 2000-commit pounding stays well
                                   * inside the retention window, so the
                                   * pinned snapshot is never GC'd */
    c.ckpt_wal_bytes = 1ull << 18;
    c.raft_mode = 0;
    c.gc_manual = 0;              /* production auto-GC path */
    return c;
}
static int fx_new(SFx* f, u64 seed, u64 stream){
    memset(f, 0, sizeof *f);
    f->env = a_env_sim_new(seed, stream);
    if (!f->env) return -1;
    ADbCfg cfg = mk_cfg();
    f->db = a_db_open(f->env, "/sdb", &cfg);
    if (!f->db){ a_env_free(f->env); f->env = NULL; return -1; }
    return 0;
}
static void fx_free(SFx* f){
    if (f->db){ a_db_close(f->db); f->db = NULL; }
    if (f->env){ a_env_free(f->env); f->env = NULL; }
}

/* B7: the pin-window fixture — same shape as fx_new but a caller-chosen
 * retention window (the v2.1.1 gauntlet had to widen its sess db to
 * 1024 to survive; the law under test is the SMALL window). */
static int fx_new_ret(SFx* f, u64 seed, u64 stream, u32 retain){
    memset(f, 0, sizeof *f);
    f->env = a_env_sim_new(seed, stream);
    if (!f->env) return -1;
    ADbCfg cfg = mk_cfg();
    cfg.retain_versions = retain;
    f->db = a_db_open(f->env, "/sdb", &cfg);
    if (!f->db){ a_env_free(f->env); f->env = NULL; return -1; }
    return 0;
}

static int populate(ADb* db){
    AWalOp ops[A_MAX_OPS];
    u64 tx = 0;
    for (u32 base = 0; base < SK_N; base += A_MAX_OPS){
        u32 n = 0;
        while (n < A_MAX_OPS && base + n < SK_N){
            memset(&ops[n], 0, sizeof ops[n]);
            ops[n].op = AWAL_PUT;
            ops[n].k = sh_key(base + n);
            ops[n].v = pop_v(base + n);
            n++;
        }
        if (a_db_commit(db, n, ops, &tx) != A_OK) return -1;
    }
    return 0;
}
static int db_one(ADb* db, u8 op, u64 k, u64 v){
    AWalOp o; u64 tx;
    memset(&o, 0, sizeof o);
    o.op = op; o.k = k; o.v = v;
    return a_db_commit(db, 1, &o, &tx);
}

typedef struct { u64 k[SH_N + 2]; u64 v[SH_N + 2]; u32 n; int ovf; } Rows;
static void rows_reset(Rows* r){ r->n = 0; r->ovf = 0; }
static int rows_cb(void* ctx, u64 k, u64 v){
    Rows* r = ctx;
    if (r->n < SH_N + 1){ r->k[r->n] = k; r->v[r->n] = v; }
    else r->ovf = 1;
    r->n++;
    return 0;
}
static int db_scan_rows(ADb* db, u64 lo, u64 hi, u64 asof, Rows* r){
    rows_reset(r);
    return a_db_scan(db, lo, hi, asof, rows_cb, r);
}
static int sess_scan_rows(ASession* s, u64 lo, u64 hi, Rows* r){
    rows_reset(r);
    return a_sess_scan(s, lo, hi, rows_cb, r);
}
static int rows_eq(const Rows* a, const Rows* b){
    if (a->n != b->n || a->ovf || b->ovf){
        printf("  mismatch: %u rows (ovf=%d) vs %u rows (ovf=%d)\n",
               a->n, a->ovf, b->n, b->ovf);
        return 0;
    }
    for (u32 i = 0; i < a->n; i++)
        if (a->k[i] != b->k[i] || a->v[i] != b->v[i]){
            printf("  mismatch at %u: (%llx,%llx) vs (%llx,%llx)\n", i,
                   (unsigned long long)a->k[i], (unsigned long long)a->v[i],
                   (unsigned long long)b->k[i], (unsigned long long)b->v[i]);
            return 0;
        }
    return 1;
}
static u64 rows_fold(const Rows* r){
    u64 h = 0x5EEDull;
    for (u32 i = 0; i < r->n; i++)
        h = a_hash_mix64(h ^ r->k[i] ^ a_hash_mix64(r->v[i] + i));
    return h;
}
static Rows RA, RB, FS;            /* probe collectors (static: no big stacks) */

/* shadow post-state (what the surviving op sequence must produce) */
static u8  g_shp[SH_N];
static u64 g_shv[SH_N];
static void post_reset_from_pop(void){
    for (u32 i = 0; i < SH_N; i++){
        g_shp[i] = (u8)(i < SK_N);
        g_shv[i] = pop_v(i);
    }
}
static void post_apply(u8 op, u64 k, u64 v){
    u32 i = idx_of(k);
    if (op == AWAL_PUT){ g_shp[i] = 1; g_shv[i] = v; }
    else g_shp[i] = 0;
}

/* overlay view for tx scan references (0 none, 1 put, 2 del) */
static u8  g_ov[SH_N];
static u64 g_ovv[SH_N];
static void ov_reset(void){ memset(g_ov, 0, sizeof g_ov); }
static void ov_put(u32 i, u64 v){ g_ov[i] = 1; g_ovv[i] = v; }
static void ov_del(u32 i){ g_ov[i] = 2; }

/* expected ascending stream (built from shadow or pinned-oracle+overlay) */
static u64 EXK[SH_N + 2], EXV[SH_N + 2];
static u32 g_en;
static void post_expect_rows(void){
    g_en = 0;
    for (u32 i = 0; i < SH_N; i++)
        if (g_shp[i]){ EXK[g_en] = sh_key(i); EXV[g_en] = g_shv[i]; g_en++; }
}
static void tx_expect_rows(ADb* db, u64 pinned, u64 lo, u64 hi){
    g_en = 0;
    for (u32 i = 0; i < SH_N; i++){
        u64 k = sh_key(i);
        if (k < lo || k > hi) continue;
        if (g_ov[i] == 2) continue;
        if (g_ov[i] == 1){ EXK[g_en] = k; EXV[g_en] = g_ovv[i]; g_en++; continue; }
        u64 v;
        if (a_db_get(db, k, &v, pinned) == A_OK){ EXK[g_en] = k; EXV[g_en] = v; g_en++; }
    }
}
static int rows_vs_expected(const Rows* r){
    if (r->n != g_en || r->ovf){
        printf("  mismatch: got %u rows (ovf=%d), expected %u\n",
               r->n, r->ovf, g_en);
        return 0;
    }
    for (u32 i = 0; i < g_en; i++)
        if (r->k[i] != EXK[i] || r->v[i] != EXV[i]){
            printf("  mismatch at %u: got (%llx,%llx) want (%llx,%llx)\n",
                   i, (unsigned long long)r->k[i],
                   (unsigned long long)r->v[i],
                   (unsigned long long)EXK[i], (unsigned long long)EXV[i]);
            if (i > 4){
                for (u32 q = i - 4; q < i + 4 && q < r->n; q++)
                    printf("   got[%u]=(%llx,%llx) want=(%llx,%llx)\n", q,
                           (unsigned long long)r->k[q],
                           (unsigned long long)r->v[q],
                           (unsigned long long)EXK[q],
                           (unsigned long long)EXV[q]);
            }
            return 0;
        }
    return 1;
}

/* =================== reference model of the write buffer ===================
 * The bracket algebra the harness differentials against:
 *   - ops:      chronological array (SOp) — brackets never reorder ops
 *   - marks:    creation-ordered stack of {pos, name} into that array
 *   - savepoint:  push a mark; same-key replace unnames the old mark;
 *                 table full -> FIFO-clobber the oldest live name
 *   - release:   remove the named mark, ops stay (splice into parent)
 *   - rollback_to: truncate the op array AT the named mark's position
 *                 (the mark's own ops vanish), drop every later mark,
 *                 the named mark survives empty
 */
typedef struct { u8 op; u64 k, v; } RO;
typedef struct { u32 pos; char name[64]; } RM;   /* BUG-S5: mirrors the
                                                  * session's name[64] */
typedef struct {
    RO ops[A_SESS_MAX_OPS];
    u32 n_ops;
    RM marks[A_SESS_MAX_SAVEPOINTS];
    u32 n_marks;
} RBuf;
static RBuf MB;                    /* static: 32768 ops x 24B in bss */

static void rb_init(RBuf* b){ b->n_ops = 0; b->n_marks = 0; }
static int rb_mark(RBuf* b, const char* name){
    for (u32 i = b->n_marks; i-- > 0;)
        if (b->marks[i].name[0] && !strcmp(b->marks[i].name, name))
            return (int)i;                       /* topmost (newest) wins */
    return -1;
}
static int rb_savepoint(RBuf* b, const char* name){
    if (strlen(name) >= sizeof b->marks[0].name) return -1; /* BUG-S5 mirror */
    int old = rb_mark(b, name);
    if (old >= 0) b->marks[old].name[0] = 0;    /* same-key replace */
    if (b->n_marks >= A_SESS_MAX_SAVEPOINTS){
        u32 v = 0;                                /* oldest live name loses
                                                    * its SLOT: the (empty)
                                                    * bracket splices away */
        while (v < b->n_marks && !b->marks[v].name[0]) v++;
        if (v == b->n_marks) return -1;
        memmove(&b->marks[v], &b->marks[v + 1],
                (b->n_marks - v - 1) * sizeof(RM));
        b->n_marks--;
    }
    b->marks[b->n_marks].pos = b->n_ops;
    snprintf(b->marks[b->n_marks].name, sizeof b->marks[0].name, "%s", name);
    return (int)b->n_marks++;
}
static int rb_release(RBuf* b, const char* name){
    int i = rb_mark(b, name);
    if (i < 0) return -1;
    memmove(&b->marks[i], &b->marks[i + 1],
            (b->n_marks - (u32)i - 1) * sizeof(RM));
    b->n_marks--;
    return 0;
}
static int rb_rollback_to(RBuf* b, const char* name){
    int i = rb_mark(b, name);
    if (i < 0) return -1;
    b->n_ops = b->marks[i].pos;                  /* truncate AT the mark   */
    b->n_marks = (u32)i + 1;                     /* later brackets dropped */
    return 0;                                    /* named mark survives    */
}
static void rb_op(RBuf* b, u8 op, u64 k, u64 v){
    b->ops[b->n_ops].op = op;
    b->ops[b->n_ops].k = k;
    b->ops[b->n_ops].v = v;
    b->n_ops++;
}
/* derived overlay read (newest buffered op per key wins) */
static int model_ov_get(u64 k, u64* v){
    for (u32 i = MB.n_ops; i-- > 0;){
        if (MB.ops[i].k == k){
            if (MB.ops[i].op == AWAL_DEL) return 0;
            if (v) *v = MB.ops[i].v;
            return 1;
        }
    }
    return -1;
}

/* mirror one op into model + session; 0 ok */
static int mirror_op(ASession* s, u8 op, u64 k, u64 v){
    int rc = (op == AWAL_PUT) ? a_sess_put(s, k, v) : a_sess_del(s, k);
    CK(rc == A_OK, "mirror op op=%u k=%llx rc=%d", op,
       (unsigned long long)k, rc);
    rb_op(&MB, op, k, v);
    return 0;
}
static void post_from_model(void){
    for (u32 i = 0; i < MB.n_ops; i++)
        post_apply(MB.ops[i].op, MB.ops[i].k, MB.ops[i].v);
}

/* =================== 1. lifecycle: autocommit ========================== */

static int t_lifecycle(void){
    SFx f;
    CK(fx_new(&f, g_seed, 100) == 0, "fixture");
    CK(populate(f.db) == 0, "lifecycle populate");
    ASession* s = a_sess_open(f.db);
    CK(s != NULL, "open over populated db");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "fresh session autocommit");
    CK(a_sess_asof(s) == 0, "autocommit asof is head (0)");

    /* empty-db corner on a second fixture */
    {
        SFx e;
        CK(fx_new(&e, g_seed, 101) == 0, "empty fixture");
        ASession* se = a_sess_open(e.db);
        CK(se != NULL, "open over empty db");
        u64 v = 7;
        CK(a_sess_get(se, sh_key(0), &v) == A_ERR_NOTFOUND,
           "empty db get NOTFOUND");
        CK(a_sess_begin(se) == A_OK, "begin on empty db");
        CK(a_sess_state(se) == A_SESS_TX, "empty db tx state");
        CK(a_sess_asof(se) == 0, "empty db pin is head");
        CK(a_sess_get(se, sh_key(0), &v) == A_ERR_NOTFOUND, "empty tx get");
        CK(a_sess_rollback(se) == A_OK, "rollback empty tx");
        CK(a_sess_state(se) == A_SESS_AUTOCOMMIT, "back to autocommit");
        a_sess_close(se);
        fx_free(&e);
    }

    /* autocommit reads run at head exactly like a_db_get */
    u64 v = 0;
    CK(a_sess_get(s, sh_key(17), &v) == A_OK && v == pop_v(17),
       "autocommit get == head");
    CK(a_sess_get(s, sh_key(SK_N + 5), &v) == A_ERR_NOTFOUND,
       "autocommit absent NOTFOUND");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(17), &hv, 0) == A_OK && hv == v,
       "head cross-check");

    /* autocommit writes are immediate-durable */
    CK(a_sess_put(s, sh_key(SK_N), 0xAAull) == A_OK, "autocommit put");
    CK(a_db_get(f.db, sh_key(SK_N), &hv, 0) == A_OK && hv == 0xAAull,
       "autocommit put durable at head");
    CK(a_sess_get(s, sh_key(SK_N), &v) == A_OK && v == 0xAAull,
       "autocommit put readback");
    CK(a_sess_put(s, sh_key(SK_N), 0xBBull) == A_OK, "overwrite");
    CK(a_db_get(f.db, sh_key(SK_N), &hv, 0) == A_OK && hv == 0xBBull,
       "overwrite wins");
    CK(a_sess_del(s, sh_key(SK_N)) == A_OK, "autocommit del");
    CK(a_db_get(f.db, sh_key(SK_N), &hv, 0) == A_ERR_NOTFOUND,
       "autocommit del durable");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "still autocommit");

    /* autocommit scan == a_db_scan at head (two paths, one stream) */
    CK(sess_scan_rows(s, KBASE, KBASE + 100000ull, &RA) == A_OK, "ac scan");
    CK(db_scan_rows(f.db, KBASE, KBASE + 100000ull, 0, &RB) == A_OK,
       "head scan");
    CK(rows_eq(&RA, &RB), "autocommit scan == head scan");
    CK(RA.n == SK_N, "scan row count %u", RA.n);
    for (u32 i = 0; i + 1 < RA.n; i++)
        if (RA.k[i] >= RA.k[i + 1]){
            CK(0, "scan not ascending at %u", i);
        }
    g_pass++;
    /* inverted range: zero rows, loud success */
    CK(sess_scan_rows(s, sh_key(200), sh_key(5), &RA) == A_OK && RA.n == 0,
       "inverted range empty");

    a_sess_close(s);
    fx_free(&f);
    SEC("lifecycle_autocommit");
}

/* =================== 2. BEGIN pins the head tx ========================== */

static int t_begin_pin(void){
    SFx f;
    CK(fx_new(&f, g_seed, 102) == 0, "fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    u64 pre = a_db_latest_tx(f.db);
    CK(pre > 0, "populated head tx");

    /* a writer commit moves head; BEGIN pins the NEW head */
    CK(db_one(f.db, AWAL_PUT, sh_key(SK_N), 0xE0ull) == A_OK, "writer bump");
    CK(a_db_latest_tx(f.db) == pre + 1, "head advanced");
    CK(a_sess_begin(s) == A_OK, "begin");
    CK(a_sess_state(s) == A_SESS_TX, "tx state");
    u64 pinned = a_sess_asof(s);
    CK(pinned == pre + 1, "pin == head at BEGIN (%llu)", (unsigned long long)pinned);

    /* pin frozen across later writer commits */
    CK(db_one(f.db, AWAL_PUT, sh_key(0), 0xE1ull) == A_OK, "pound 1");
    CK(db_one(f.db, AWAL_PUT, sh_key(0), 0xE2ull) == A_OK, "pound 2");
    CK(a_sess_asof(s) == pinned, "pin frozen");
    u64 v = 0;
    CK(a_sess_get(s, sh_key(0), &v) == A_OK && v == pop_v(0),
       "pinned read sees pre-pounding value");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(0), &hv, 0) == A_OK && hv == 0xE2ull,
       "live head sees the pounding (pin held)");
    CK(a_sess_get(s, sh_key(17), &v) == A_OK && v == pop_v(17),
       "untouched key reads pop");

    /* rollback releases the pin */
    CK(a_sess_rollback(s) == A_OK, "rollback");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "back to autocommit");
    CK(a_sess_asof(s) == 0, "pin released (asof 0)");

    /* re-BEGIN pins the moved head */
    CK(a_sess_begin(s) == A_OK, "re-begin");
    CK(a_sess_asof(s) == pre + 3, "re-pin at new head");
    CK(a_sess_rollback(s) == A_OK, "re-rollback");
    a_sess_close(s);
    fx_free(&f);
    SEC("begin_pin");
}

/* =================== 3. read-your-writes overlay (law 2c) =============== */

static int t_ryw(void){
    SFx f;
    CK(fx_new(&f, g_seed, 103) == 0, "fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    ov_reset();
    CK(a_sess_begin(s) == A_OK, "begin");
    u64 pinned = a_sess_asof(s);

    u64 k1 = sh_key(10), k2 = sh_key(20), kx = sh_key(SK_N), kd = sh_key(30);
    u64 v = 0, hv = 0;

    /* put on a pinned-existing key */
    CK(a_sess_put(s, k1, 0x1110ull) == A_OK, "ryw put k1");
    ov_put(10, 0x1110ull);
    CK(a_sess_get(s, k1, &v) == A_OK && v == 0x1110ull, "ryw sees k1");
    CK(a_db_get(f.db, k1, &hv, 0) == A_OK && hv == pop_v(10),
       "live head still sees old k1 (overlay private)");
    CK(a_db_get(f.db, k1, &hv, pinned) == A_OK && hv == pop_v(10),
       "pinned oracle unchanged");

    /* put on a never-existing key */
    CK(a_sess_put(s, kx, 0x2220ull) == A_OK, "ryw put kx");
    ov_put(SK_N, 0x2220ull);
    CK(a_sess_get(s, kx, &v) == A_OK && v == 0x2220ull, "ryw sees insert");
    CK(a_db_get(f.db, kx, &hv, 0) == A_ERR_NOTFOUND,
       "live head does not see the insert");

    /* delete a pinned-existing key */
    CK(a_sess_del(s, kd) == A_OK, "ryw del kd");
    ov_del(30);
    CK(a_sess_get(s, kd, &v) == A_ERR_NOTFOUND, "ryw del NOTFOUND");
    CK(a_db_get(f.db, kd, &hv, 0) == A_OK && hv == pop_v(30),
       "live head still sees kd");

    /* delete the session's own insert */
    CK(a_sess_del(s, kx) == A_OK, "ryw del own insert");
    ov_del(SK_N);
    CK(a_sess_get(s, kx, &v) == A_ERR_NOTFOUND, "own insert deleted");
    CK(a_db_get(f.db, kx, &hv, 0) == A_ERR_NOTFOUND, "head absent");

    /* resurrect: del then put again */
    CK(a_sess_put(s, k2, 0x3330ull) == A_OK, "put k2");
    ov_put(20, 0x3330ull);
    CK(a_sess_del(s, k2) == A_OK, "del k2");
    ov_del(20);
    CK(a_sess_put(s, k2, 0x4440ull) == A_OK, "re-put k2");
    ov_put(20, 0x4440ull);
    CK(a_sess_get(s, k2, &v) == A_OK && v == 0x4440ull,
       "newest write wins in overlay");

    /* mid-tx overlay scan (one range; the full treatment is 2d) */
    tx_expect_rows(f.db, pinned, sh_key(15), sh_key(35));
    CK(sess_scan_rows(s, sh_key(15), sh_key(35), &RA) == A_OK, "ryw scan");
    CK(rows_vs_expected(&RA), "ryw scan == overlay merge");

    /* commit publishes exactly the overlay */
    u64 before = a_db_latest_tx(f.db);
    CK(a_sess_commit(s) == A_OK, "commit");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "autocommit after commit");
    CK(a_db_get(f.db, k1, &hv, 0) == A_OK && hv == 0x1110ull, "k1 durable");
    CK(a_db_get(f.db, k2, &hv, 0) == A_OK && hv == 0x4440ull, "k2 durable");
    CK(a_db_get(f.db, kd, &hv, 0) == A_ERR_NOTFOUND, "kd deleted");
    CK(a_db_get(f.db, kx, &hv, 0) == A_ERR_NOTFOUND, "kx net deleted");
    CK(a_db_latest_tx(f.db) > before, "commit advanced durable tx");
    CK(a_sess_get(s, k1, &v) == A_OK && v == 0x1110ull,
       "post-commit autocommit read at head");

    /* rollback variant: the buffer never touches disk */
    CK(a_sess_begin(s) == A_OK, "begin 2");
    CK(a_sess_put(s, k1, 0xDEAD0ull) == A_OK, "buffer a put");
    CK(a_sess_get(s, k1, &v) == A_OK && v == 0xDEAD0ull, "ryw before abort");
    CK(a_sess_rollback(s) == A_OK, "rollback 2");
    CK(a_db_get(f.db, k1, &hv, 0) == A_OK && hv == 0x1110ull,
       "rollback left durable state alone");

    a_sess_close(s);
    fx_free(&f);
    SEC("read_your_writes");
}

/* =================== 4. overlay-aware scan (law 2d) ===================== */

static int t_overlay_scan(void){
    SFx f;
    CK(fx_new(&f, g_seed, 104) == 0, "fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    ov_reset();
    CK(a_sess_begin(s) == A_OK, "begin");
    u64 pinned = a_sess_asof(s);

    /* clean tx: scan == pinned scan before anything is buffered */
    CK(sess_scan_rows(s, KBASE, KBASE + 20000ull, &RA) == A_OK, "clean scan");
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, pinned, &RB) == A_OK,
       "pinned scan");
    CK(rows_eq(&RA, &RB), "clean tx scan == pinned scan");

    /* craft the overlay: 10 dels, 10 overwrites, 10 inserts, double put,
     * del-then-put resurrection */
    for (u32 i = 10; i < 20; i++){
        CK(a_sess_del(s, sh_key(i)) == A_OK, "ov del %u", i);
        ov_del(i);
    }
    for (u32 i = 100; i < 110; i++){
        u64 val = 0x70000ull + (u64)i * 2ull;
        CK(a_sess_put(s, sh_key(i), val) == A_OK, "ov put %u", i);
        ov_put(i, val);
    }
    for (u32 i = 0; i < 10; i++){
        u64 val = 0x80000ull + (u64)i * 2ull;
        CK(a_sess_put(s, sh_key(SK_N + i), val) == A_OK, "ov insert %u", i);
        ov_put(SK_N + i, val);
    }
    CK(a_sess_put(s, sh_key(200), 0x90001ull) == A_OK, "double put 1");
    CK(a_sess_put(s, sh_key(200), 0x90002ull) == A_OK, "double put 2");
    ov_put(200, 0x90002ull);
    CK(a_sess_del(s, sh_key(250)) == A_OK, "res del");
    ov_del(250);
    CK(a_sess_put(s, sh_key(250), 0xA0000ull) == A_OK, "res put");
    ov_put(250, 0xA0000ull);

    /* full range */
    tx_expect_rows(f.db, pinned, KBASE, KBASE + 20000ull);
    CK(sess_scan_rows(s, KBASE, KBASE + 20000ull, &RA) == A_OK, "full scan");
    CK(rows_vs_expected(&RA), "full overlay scan == reference merge");
    CK(RA.n == g_en, "full overlay count %u", RA.n);

    /* del block straddling the edges */
    tx_expect_rows(f.db, pinned, sh_key(9), sh_key(21));
    CK(sess_scan_rows(s, sh_key(9), sh_key(21), &RA) == A_OK, "del block");
    CK(rows_vs_expected(&RA), "del block merge");

    /* pure overwrite block */
    tx_expect_rows(f.db, pinned, sh_key(99), sh_key(111));
    CK(sess_scan_rows(s, sh_key(99), sh_key(111), &RA) == A_OK, "ovl block");
    CK(rows_vs_expected(&RA), "overwrite block merge");

    /* pure insert range (pinned snapshot is empty there) */
    tx_expect_rows(f.db, pinned, sh_key(SK_N), sh_key(SK_N + 9));
    CK(sess_scan_rows(s, sh_key(SK_N), sh_key(SK_N + 9), &RA) == A_OK,
       "insert range");
    CK(rows_vs_expected(&RA), "insert range merge");
    CK(RA.n == 10, "insert range rows %u", RA.n);

    /* inclusive single-key ranges */
    struct { u32 i; const char* what; } singles[] = {
        { 15,   "deleted key" },
        { 105,  "overwritten key" },
        { SK_N, "inserted key" },
        { 250,  "resurrected key" },
        { 0,    "untouched key" },
    };
    for (u32 c = 0; c < 5; c++){
        u64 k = sh_key(singles[c].i);
        tx_expect_rows(f.db, pinned, k, k);
        CK(sess_scan_rows(s, k, k, &RA) == A_OK, "single %s",
           singles[c].what);
        CK(rows_vs_expected(&RA), "single %s merge", singles[c].what);
        if (g_en)
            CK(RA.n == 1 && RA.k[0] == k, "single %s row", singles[c].what);
        else
            CK(RA.n == 0, "single %s empty", singles[c].what);
        g_pass++;
    }

    /* a key in neither the snapshot nor the overlay */
    {
        u64 absent = KBASE + 50000ull;
        tx_expect_rows(f.db, pinned, absent, absent);
        CK(sess_scan_rows(s, absent, absent, &RA) == A_OK && RA.n == 0,
           "absent single empty");
    }
    /* inverted range with a live overlay */
    CK(sess_scan_rows(s, sh_key(300), sh_key(5), &RA) == A_OK && RA.n == 0,
       "inverted overlay range empty");

    /* commit: post-state == shadow */
    post_reset_from_pop();
    for (u32 i = 10; i < 20; i++) post_apply(AWAL_DEL, sh_key(i), 0);
    for (u32 i = 100; i < 110; i++)
        post_apply(AWAL_PUT, sh_key(i), 0x70000ull + (u64)i * 2ull);
    for (u32 i = 0; i < 10; i++)
        post_apply(AWAL_PUT, sh_key(SK_N + i), 0x80000ull + (u64)i * 2ull);
    post_apply(AWAL_PUT, sh_key(200), 0x90002ull);
    post_apply(AWAL_DEL, sh_key(250), 0);
    post_apply(AWAL_PUT, sh_key(250), 0xA0000ull);
    CK(a_sess_commit(s) == A_OK, "commit overlay scan");
    post_expect_rows();
    CK(sess_scan_rows(s, KBASE, KBASE + 20000ull, &RA) == A_OK, "post scan");
    CK(rows_vs_expected(&RA), "post-commit scan == shadow");

    a_sess_close(s);
    fx_free(&f);
    SEC("overlay_scan");
}

/* =================== 5. ROLLBACK-TO semantics pin ======================= */

static int t_rbto_semantics(void){
    SFx f;
    CK(fx_new(&f, g_seed, 105) == 0, "fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "begin");

    /* pre-savepoint op survives every rollback-to */
    CK(a_sess_put(s, sh_key(0), 0x1000ull) == A_OK, "base op");

    /* the pin: ops buffered in the savepoint's own bracket vanish —
     * the read falls back to the PINNED value (pop), not NOTFOUND */
    CK(a_sess_savepoint(s, "a") == A_OK, "sp a");
    CK(a_sess_put(s, sh_key(1), 0x1001ull) == A_OK, "op in a");
    CK(a_sess_rollback_to(s, "a") == A_OK, "rbto a");
    u64 v = 0;
    CK(a_sess_get(s, sh_key(1), &v) == A_OK && v == pop_v(1),
       "op in a's own bracket vanished (pinned value visible again)");
    CK(a_sess_get(s, sh_key(0), &v) == A_OK && v == 0x1000ull,
       "pre-savepoint op survives");

    /* the named savepoint survives its own rollback and stays usable */
    CK(a_sess_put(s, sh_key(1), 0x1002ull) == A_OK, "re-op in a");
    CK(a_sess_rollback_to(s, "a") == A_OK, "rbto a again");
    CK(a_sess_get(s, sh_key(1), &v) == A_OK && v == pop_v(1),
       "second revert");
    CK(a_sess_put(s, sh_key(1), 0x1003ull) == A_OK, "third op in a");
    CK(a_sess_get(s, sh_key(1), &v) == A_OK && v == 0x1003ull,
       "overlay live after reverts");

    /* nested: rollback to the OUTER savepoint kills inner brackets' ops */
    CK(a_sess_savepoint(s, "x") == A_OK, "sp x");
    CK(a_sess_put(s, sh_key(2), 0x2000ull) == A_OK, "op in x");
    CK(a_sess_savepoint(s, "y") == A_OK, "sp y");
    CK(a_sess_put(s, sh_key(3), 0x3000ull) == A_OK, "op in y");
    CK(a_sess_rollback_to(s, "x") == A_OK, "rbto x kills y's ops");
    CK(a_sess_get(s, sh_key(2), &v) == A_OK && v == pop_v(2),
       "x's own op gone");
    CK(a_sess_get(s, sh_key(3), &v) == A_OK && v == pop_v(3),
       "y's op gone");
    CK(a_sess_rollback_to(s, "y") < 0, "y was dropped by rbto x");
    CK(a_sess_put(s, sh_key(4), 0x4000ull) == A_OK, "post-nested op");

    /* contrast: RELEASE keeps the bracket's ops */
    CK(a_sess_savepoint(s, "p") == A_OK, "sp p");
    CK(a_sess_put(s, sh_key(5), 0x5000ull) == A_OK, "op in p");
    CK(a_sess_release(s, "p") == A_OK, "release p");
    CK(a_sess_get(s, sh_key(5), &v) == A_OK && v == 0x5000ull,
       "released ops spliced, not dropped");

    /* overlay-scan reacts to truncation (the overlay is derived) */
    CK(a_sess_savepoint(s, "q") == A_OK, "sp q");
    CK(a_sess_put(s, sh_key(6), 0x6000ull) == A_OK, "op in q");
    CK(sess_scan_rows(s, sh_key(6), sh_key(6), &RA) == A_OK
       && RA.n == 1 && RA.v[0] == 0x6000ull, "overlay row live");
    CK(a_sess_rollback_to(s, "q") == A_OK, "rbto q");
    CK(sess_scan_rows(s, sh_key(6), sh_key(6), &RA) == A_OK
       && RA.n == 1 && RA.v[0] == pop_v(6),
       "overlay row reverted to the pinned row");

    /* commit lands exactly the survivors */
    CK(a_sess_commit(s) == A_OK, "commit");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(0), &hv, 0) == A_OK && hv == 0x1000ull, "k0");
    CK(a_db_get(f.db, sh_key(1), &hv, 0) == A_OK && hv == 0x1003ull, "k1");
    CK(a_db_get(f.db, sh_key(4), &hv, 0) == A_OK && hv == 0x4000ull, "k4");
    CK(a_db_get(f.db, sh_key(5), &hv, 0) == A_OK && hv == 0x5000ull, "k5");
    CK(a_db_get(f.db, sh_key(2), &hv, 0) == A_OK && hv == pop_v(2),
       "k2 untouched");
    CK(a_db_get(f.db, sh_key(6), &hv, 0) == A_OK && hv == pop_v(6),
       "k6 untouched");

    a_sess_close(s);
    fx_free(&f);
    SEC("rbto_semantics");
}

/* =================== 6. commit flush laws ================================ */

static int t_commit_flush(void){
    SFx f;
    CK(fx_new(&f, g_seed, 106) == 0, "fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);

    /* <= A_MAX_OPS buffer: exactly ONE durable group */
    CK(a_sess_begin(s) == A_OK, "begin small");
    for (u32 i = 0; i < 5; i++)
        CK(a_sess_put(s, sh_key(60 + i), 0x1000ull + i) == A_OK, "put %u", i);
    u64 before = a_db_latest_tx(f.db);
    CK(a_sess_commit(s) == A_OK, "small commit");
    CK(a_db_latest_tx(f.db) == before + 1,
       "small buffer commits as ONE group (%llu -> %llu)",
       (unsigned long long)before, (unsigned long long)a_db_latest_tx(f.db));
    for (u32 i = 0; i < 5; i++){
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(60 + i), &hv, 0) == A_OK
           && hv == 0x1000ull + i, "small durable %u", i);
    }

    /* empty buffer: a no-op commit */
    CK(a_sess_begin(s) == A_OK, "begin empty");
    before = a_db_latest_tx(f.db);
    CK(a_sess_commit(s) == A_OK, "empty commit");
    CK(a_db_latest_tx(f.db) == before, "empty commit is a no-op");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "state after empty commit");
    CK(a_sess_begin(s) == A_OK && a_sess_rollback(s) == A_OK,
       "begin+rollback empty");

    /* 500-op buffer: beyond the 32-op WAL record cap — state-level law */
    CK(a_sess_begin(s) == A_OK, "begin big");
    for (u32 t = 0; t < 500; t++){
        u32 idx = t % SH_N;
        CK(a_sess_put(s, sh_key(idx), 0x2000ull + t) == A_OK, "big put %u", t);
    }
    before = a_db_latest_tx(f.db);
    CK(a_sess_commit(s) == A_OK, "big commit (chunked flush ok)");
    CK(a_db_latest_tx(f.db) > before, "big commit advanced durable tx");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "state after big commit");
    for (u32 idx = 0; idx < SH_N; idx++){
        u32 t = idx;
        while (t + SH_N < 500) t += SH_N;
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(idx), &hv, 0) == A_OK
           && hv == 0x2000ull + t, "big last-wins %u", idx);
    }

    a_sess_close(s);
    fx_free(&f);
    SEC("commit_flush");
}

/* =================== 7. THE ISOLATION LAW ================================ */

static u64 churn_v(u64 seed, u32 r, u32 j, u32 ki){
    u64 v = a_hash_mix64(seed ^ ((u64)r << 48) ^ ((u64)j << 24) ^ sh_key(ki));
    return v & ~1ull;               /* even: never equal to any odd pop value */
}

static u64 first_v[SK_N];

static int isolation_seed(u64 seed, u64 iseed, u32 rounds, u32 per_round){
    SFx f;
    CK(fx_new(&f, iseed, 200) == 0, "iso fixture");
    CK(populate(f.db) == 0, "iso populate");
    ASession* s = a_sess_open(f.db);
    u64 spots = 0, diffs = 0;

    for (u32 r = 0; r < rounds; r++){
        ARng rr = a_rng_seed(iseed, 0x9000ull + r);
        ASession* sw = (r == rounds / 2) ? a_sess_open(f.db) : NULL;

        CK(a_sess_begin(s) == A_OK, "iso begin r%u", r);
        CK(a_sess_state(s) == A_SESS_TX, "iso tx r%u", r);
        u64 pinned = a_sess_asof(s);
        CK(pinned == a_db_latest_tx(f.db),
           "iso pin == head r%u (%llu)", r, (unsigned long long)pinned);
        CK(pinned > 0, "pin nonzero");

        /* first reads: session + oracle at the pin agree */
        for (u32 i = 0; i < SK_N; i++){
            u64 v = 0;
            CK(a_sess_get(s, sh_key(i), &v) == A_OK, "first get %u", i);
            first_v[i] = v;
            u64 o = 0;
            CK(a_db_get(f.db, sh_key(i), &o, pinned) == A_OK && o == v,
               "first oracle %u", i);
        }
        CK(sess_scan_rows(s, KBASE, KBASE + 20000ull, &FS) == A_OK,
           "first scan r%u", r);
        CK(FS.n == SK_N, "first scan rows r%u", r);
        CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, pinned, &RB) == A_OK,
           "oracle scan r%u", r);
        CK(rows_eq(&FS, &RB), "first scan == pinned scan r%u", r);

        /* the pounding: writer commits interleaved BETWEEN session reads */
        static u64 last_v[SK_N];
        static u8  churned[SK_N];
        memset(churned, 0, sizeof churned);
        u32 k0 = 0;
        u32 sweep1 = per_round / 4, sweep2 = per_round / 2;
        for (u32 j = 0; j < per_round; j++){
            u32 ki = a_rng_below32(&rr, SK_N);
            u64 cv = churn_v(seed, r, j, ki);
            int wrc;
            if (sw && j >= 10 && j < 20){
                /* a stretch of the pounding driven through a SECOND
                 * session in autocommit — its puts are immediately
                 * durable and still invisible to the pinned reader */
                wrc = a_sess_put(sw, sh_key(ki), cv);
                CK(wrc == A_OK, "writer-session put r%u j%u", r, j);
                CK(a_sess_state(sw) == A_SESS_AUTOCOMMIT,
                   "writer session stays autocommit");
                u64 wv = 0;
                CK(a_sess_get(sw, sh_key(ki), &wv) == A_OK && wv == cv,
                   "writer session sees its own write");
            } else {
                wrc = db_one(f.db, AWAL_PUT, sh_key(ki), cv);
                CK(wrc == A_OK, "writer commit r%u j%u rc=%d", r, j, wrc);
            }
            if (j == 0) k0 = ki;
            last_v[ki] = cv;
            churned[ki] = 1;

            /* the session read squeezed between writer commits */
            u32 si = a_rng_below32(&rr, SK_N);
            u64 sv = 0, ov = 0;
            int grc = a_sess_get(s, sh_key(si), &sv);
            spots++;
            if (grc != A_OK || sv != first_v[si]) diffs++;
            CK(grc == A_OK && sv == first_v[si],
               "iso spot r%u j%u key %u moved", r, j, si);
            CK(a_db_get(f.db, sh_key(si), &ov, pinned) == A_OK
               && ov == first_v[si], "iso oracle spot r%u j%u", r, j);

            /* periodic mini-sweeps and sub-range scan windows */
            if ((j + 1) % (sweep1 / 8 + 1) == 0){
                for (u32 m = 0; m < 8; m++){
                    u32 bi = a_rng_below32(&rr, SK_N);
                    u64 bv = 0;
                    CK(a_sess_get(s, sh_key(bi), &bv) == A_OK
                       && bv == first_v[bi], "iso sweep r%u j%u", r, j);
                }
            }
            if ((j + 1) == sweep1 || (j + 1) == sweep2){
                u64 lo = sh_key(a_rng_below32(&rr, SK_N));
                u64 hi = sh_key(a_rng_below32(&rr, SK_N));
                if (lo > hi){ u64 t = lo; lo = hi; hi = t; }
                CK(sess_scan_rows(s, lo, hi, &RA) == A_OK, "iso wscan r%u", r);
                CK(db_scan_rows(f.db, lo, hi, pinned, &RB) == A_OK,
                   "iso wscan oracle r%u", r);
                CK(rows_eq(&RA, &RB), "iso window scan r%u j%u", r, j);
            }
            if ((j & 1023) == 0){
                CK(a_sess_asof(s) == pinned, "pin frozen mid-pounding r%u", r);
                CK(a_sess_state(s) == A_SESS_TX, "tx mid-pounding r%u", r);
            }
        }

        /* non-vacuity: the pounding really moved the live head — the
         * head holds each key's LAST churn (keys re-churn ~8x per
         * round), and at least one churned key moved off its pin */
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(k0), &hv, 0) == A_OK && hv == last_v[k0],
           "head holds the last churn r%u", r);
        u32 moved = 0;
        for (u32 i = 0; i < SK_N && !moved; i++)
            if (churned[i] && last_v[i] != first_v[i]) moved = 1;
        CK(moved == 1, "pounding moved at least one key off its pin r%u", r);

        /* final full re-read: every probe frozen */
        for (u32 i = 0; i < SK_N; i++){
            u64 v = 0;
            CK(a_sess_get(s, sh_key(i), &v) == A_OK && v == first_v[i],
               "iso final %u r%u", i, r);
            u64 o = 0;
            CK(a_db_get(f.db, sh_key(i), &o, pinned) == A_OK
               && o == first_v[i], "iso final oracle %u r%u", i, r);
        }
        CK(sess_scan_rows(s, KBASE, KBASE + 20000ull, &RA) == A_OK,
           "final scan r%u", r);
        CK(rows_eq(&RA, &FS), "final scan == first scan r%u", r);

        CK(a_sess_rollback(s) == A_OK, "iso rollback r%u", r);
        CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "iso post r%u", r);
        CK(a_sess_asof(s) == 0, "pin released r%u", r);
        if (sw) a_sess_close(sw);
    }
    a_sess_close(s);
    fx_free(&f);
    printf("isolation seed %llu: %llu spots, %llu diffs, %u x %u pounding\n",
           (unsigned long long)iseed, (unsigned long long)spots,
           (unsigned long long)diffs, rounds, per_round);
    return 0;
}

static int t_isolation(void){
    u32 rounds = g_mini ? 3u : 10u;
    u32 per_round = g_mini ? 100u : 2000u;
    u32 nseeds = g_mini ? 1u : 3u;
    for (u32 i = 0; i < nseeds; i++){
        u64 iseed = a_hash_mix64(g_seed ^ (0x5EED1ull + (u64)i));
        if (isolation_seed(g_seed + i, iseed | 1, rounds, per_round))
            return 1;
    }
    SEC("isolation_law");
}

/* =================== 8. exhaustive bracket permutations (law 2a) ======== */

static u64 g_dead_skips;

/* one plan: nb savepoints b0..b{nb-1}; act[i] in {0 keep,1 rel,2 rbto};
 * order = the non-keep action sequence. Skeleton: op before every
 * savepoint, op after each savepoint, op after each action. */
static int run_plan(u32 pid, u32 nb, const u8* act, const u8* order,
                   u32 n_act){
    SFx A, B;
    CK(fx_new(&A, g_seed, 0x7000ull + pid) == 0, "plan %u fixture A", pid);
    CK(fx_new(&B, g_seed, 0x7400ull + pid) == 0, "plan %u fixture B", pid);
    CK(populate(A.db) == 0 && populate(B.db) == 0, "plan %u populate", pid);
    ASession* s = a_sess_open(A.db);
    CK(s != NULL, "plan %u open", pid);
    rb_init(&MB);
    post_reset_from_pop();
    CK(a_sess_begin(s) == A_OK, "plan %u begin", pid);

    char nm[3][8];
    for (u32 i = 0; i < nb; i++) snprintf(nm[i], sizeof nm[i], "b%u", i);

    /* op station 0 (before the first savepoint) */
    u64 st_k = sh_key((0u * 37u) % SH_N);
    if (mirror_op(s, AWAL_PUT, st_k, 0x9000ull)) return 1;

    for (u32 i = 0; i < nb; i++){
        CK(rb_savepoint(&MB, nm[i]) >= 0, "plan %u model sp %s", pid, nm[i]);
        CK(a_sess_savepoint(s, nm[i]) == A_OK, "plan %u sp %s", pid, nm[i]);
        u32 t = i + 1;
        u64 k = sh_key((t * 37u) % SH_N);
        u8 op = (t & 1) ? (u8)AWAL_DEL : (u8)AWAL_PUT;
        if (mirror_op(s, op, k, 0x9000ull + t * 2ull)) return 1;
    }
    for (u32 a = 0; a < n_act; a++){
        u32 idx = order[a];
        const char* n = nm[idx];
        int mrc = (act[idx] == 1) ? rb_release(&MB, n)
                                  : rb_rollback_to(&MB, n);
        int src = (act[idx] == 1) ? a_sess_release(s, n)
                                  : a_sess_rollback_to(s, n);
        if (mrc == 0)
            CK(src == A_OK, "plan %u action %s rc=%d", pid, n, src);
        else {
            g_dead_skips++;
            CK(src < 0, "plan %u dead name %s must error (rc=%d)",
               pid, n, src);
        }
        u32 t = nb + 1 + a;
        u64 k = sh_key((t * 37u) % SH_N);
        u8 op = (t & 1) ? (u8)AWAL_DEL : (u8)AWAL_PUT;
        if (mirror_op(s, op, k, 0x9000ull + t * 2ull)) return 1;
    }
    CK(a_sess_commit(s) == A_OK, "plan %u commit", pid);
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "plan %u post-state", pid);

    /* db2: the surviving sequence, one op per a_db_commit */
    for (u32 i = 0; i < MB.n_ops; i++)
        CK(db_one(B.db, MB.ops[i].op, MB.ops[i].k, MB.ops[i].v) == A_OK,
           "plan %u db2 op %u", pid, i);
    post_from_model();
    post_expect_rows();

    CK(db_scan_rows(A.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "plan %u scan A", pid);
    CK(db_scan_rows(B.db, KBASE, KBASE + 20000ull, 0, &RB) == A_OK,
       "plan %u scan B", pid);
    CK(rows_eq(&RA, &RB), "plan %u: session commit != op-by-op commit", pid);
    CK(rows_vs_expected(&RA), "plan %u: session commit != shadow", pid);
    for (u32 i = 0; i < SH_N; i += 7){
        u64 a1 = 0, b1 = 0;
        int ra = a_db_get(A.db, sh_key(i), &a1, 0);
        int rb2 = a_db_get(B.db, sh_key(i), &b1, 0);
        CK(ra == rb2, "plan %u probe %u presence", pid, i);
        if (ra == A_OK) CK(a1 == b1 && a1 == g_shv[i] && g_shp[i],
                           "plan %u probe %u value", pid, i);
        else CK(!g_shp[i], "plan %u probe %u absent", pid, i);
        g_pass++;
    }

    a_sess_close(s);
    fx_free(&A);
    fx_free(&B);
    return 0;
}

static int next_perm(u8* a, u32 n){
    if (n < 2) return 0;
    u32 i = n - 1;
    while (i > 0 && a[i - 1] >= a[i]) i--;
    if (i == 0) return 0;
    u32 j = n - 1;
    while (a[j] <= a[i - 1]) j--;
    u8 t = a[i - 1]; a[i - 1] = a[j]; a[j] = t;
    for (u32 l = i, r = n - 1; l < r; l++, r--){
        t = a[l]; a[l] = a[r]; a[r] = t;
    }
    return 1;
}

static int t_bracket_exhaustive(void){
    u64 plans = 0;
    for (u32 nb = 2; nb <= 3; nb++){
        u32 nsub = 1u << nb;
        for (u32 m = 0; m < nsub; m++){
            u32 k = (u32)__builtin_popcount(m);
            u32 nasg = k ? (1u << k) : 1u;
            for (u32 asg = 0; asg < nasg; asg++){
                u8 act[3] = { 0, 0, 0 };
                u8 list[3];
                u32 nl = 0;
                for (u32 i = 0; i < nb; i++)
                    if (m & (1u << i)){
                        act[i] = 1 + (u8)((asg >> nl) & 1);
                        list[nl++] = (u8)i;
                    }
                u8 ord[3];
                for (u32 j = 0; j < k; j++) ord[j] = list[j];
                do {
                    if (run_plan((u32)plans, nb, act, ord, k)) return 1;
                    plans++;
                } while (next_perm(ord, k));
            }
        }
    }
    printf("exhaustive: %llu bracket-action permutations "
           "(79 three-bracket + 13 two-bracket), %llu dead-name skips\n",
           (unsigned long long)plans, (unsigned long long)g_dead_skips);
    CK(plans == 92, "plan census %llu", (unsigned long long)plans);
    SEC("bracket_exhaustive");
}

/* =================== 9. the 500-op storm (law 2a) ======================= */

static int storm_round(u32 round, u32 target_ops, u32 max_live,
                       u64* surv_out, u64* folda_out, u64* foldb_out){
    SFx A, B;
    CK(fx_new(&A, g_seed, 0x8100ull + round) == 0, "storm %u fixture A", round);
    CK(fx_new(&B, g_seed, 0x8500ull + round) == 0, "storm %u fixture B", round);
    CK(populate(A.db) == 0 && populate(B.db) == 0, "storm %u populate", round);
    ASession* s = a_sess_open(A.db);
    CK(s != NULL, "storm %u open", round);
    rb_init(&MB);
    post_reset_from_pop();
    ARng rng = a_rng_seed(g_seed, 0x8E00ull + round);
    CK(a_sess_begin(s) == A_OK, "storm %u begin", round);
    u64 pinned = a_sess_asof(s);

    u32 ops_done = 0, sp_ct = 0, ryw = 0;
    while (ops_done < target_ops){
        u64 d = a_rng_range(&rng, 100);
        if (d < 70){
            u32 idx = a_rng_below32(&rng, SH_N);
            if (mirror_op(s, AWAL_PUT, sh_key(idx),
                          0x300000ull + (u64)ops_done * 2ull)) return 1;
            ops_done++;
        } else if (d < 82){
            u32 idx = a_rng_below32(&rng, SH_N);
            if (mirror_op(s, AWAL_DEL, sh_key(idx), 0)) return 1;
            ops_done++;
        } else if (d < 88){
            if (MB.n_marks < max_live){
                char nm[12];
                snprintf(nm, sizeof nm, "s%05u", sp_ct++);
                CK(rb_savepoint(&MB, nm) >= 0, "storm sp model %s", nm);
                CK(a_sess_savepoint(s, nm) == A_OK, "storm sp %s", nm);
            } else {
                u32 idx = a_rng_below32(&rng, SH_N);
                if (mirror_op(s, AWAL_PUT, sh_key(idx),
                              0x300000ull + (u64)ops_done * 2ull)) return 1;
                ops_done++;
            }
        } else if (d < 94){
            if (MB.n_marks){
                u32 j = a_rng_below32(&rng, MB.n_marks);
                char nm[12];                       /* copy BEFORE the model
                                                     * mutates its array */
                snprintf(nm, sizeof nm, "%s", MB.marks[j].name);
                CK(rb_release(&MB, nm) == 0, "storm model release");
                CK(a_sess_release(s, nm) == A_OK, "storm release %s", nm);
            } else {
                u32 idx = a_rng_below32(&rng, SH_N);
                if (mirror_op(s, AWAL_PUT, sh_key(idx),
                              0x300000ull + (u64)ops_done * 2ull)) return 1;
                ops_done++;
            }
        } else {
            if (MB.n_marks){
                u32 j = a_rng_below32(&rng, MB.n_marks);
                char nm[12];
                snprintf(nm, sizeof nm, "%s", MB.marks[j].name);
                CK(rb_rollback_to(&MB, nm) == 0, "storm model rbto");
                CK(a_sess_rollback_to(s, nm) == A_OK, "storm rbto %s", nm);
            } else {
                u32 idx = a_rng_below32(&rng, SH_N);
                if (mirror_op(s, AWAL_PUT, sh_key(idx),
                              0x300000ull + (u64)ops_done * 2ull)) return 1;
                ops_done++;
            }
        }
        /* mid-storm read-your-writes against the derived overlay */
        if ((ops_done & 127) == 0 && ops_done){
            for (u32 q = 0; q < 3; q++){
                u32 idx = a_rng_below32(&rng, SH_N);
                u64 mv = 0;
                int st = model_ov_get(sh_key(idx), &mv);
                u64 sv = 0;
                if (st == 1){
                    CK(a_sess_get(s, sh_key(idx), &sv) == A_OK && sv == mv,
                       "storm ryw put %u", idx);
                } else if (st == 0){
                    CK(a_sess_get(s, sh_key(idx), &sv) == A_ERR_NOTFOUND,
                       "storm ryw del %u", idx);
                } else {
                    /* unbuffered: reads fall through to the pinned snapshot */
                    int grc = a_sess_get(s, sh_key(idx), &sv);
                    u64 pv = 0;
                    int orc = a_db_get(A.db, sh_key(idx), &pv, pinned);
                    CK(grc == orc, "storm ryw unbuffered %u presence", idx);
                    if (grc == A_OK)
                        CK(sv == pv, "storm ryw unbuffered %u value", idx);
                    else
                        CK(grc == A_ERR_NOTFOUND,
                           "storm ryw unbuffered %u rc=%d", idx, grc);
                }
                ryw++;
            }
        }
    }

    CK(a_sess_commit(s) == A_OK, "storm %u commit", round);
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "storm %u post-state", round);

    for (u32 i = 0; i < MB.n_ops; i++)
        CK(db_one(B.db, MB.ops[i].op, MB.ops[i].k, MB.ops[i].v) == A_OK,
           "storm %u db2 op %u", round, i);
    post_from_model();
    post_expect_rows();

    CK(db_scan_rows(A.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "storm %u scan A", round);
    CK(db_scan_rows(B.db, KBASE, KBASE + 20000ull, 0, &RB) == A_OK,
       "storm %u scan B", round);
    CK(rows_eq(&RA, &RB), "storm %u: session != op-by-op", round);
    CK(rows_vs_expected(&RA), "storm %u: session != shadow", round);

    *surv_out = MB.n_ops;
    *folda_out = rows_fold(&RA);
    *foldb_out = rows_fold(&RB);
    printf("storm round %u: %u ops buffered, %llu survive, "
           "%llu sp, fold %llx\n", round, target_ops,
           (unsigned long long)MB.n_ops, (unsigned long long)ryw,
           (unsigned long long)*folda_out);
    a_sess_close(s);
    fx_free(&A);
    fx_free(&B);
    return 0;
}

static int t_bracket_storm(void){
    u64 surv, fa, fb;
    if (g_mini){
        if (storm_round(0, 120, 16, &surv, &fa, &fb)) return 1;
    } else {
        if (storm_round(0, 500, 16, &surv, &fa, &fb)) return 1;
        if (storm_round(1, 500, 30, &surv, &fa, &fb)) return 1;
        if (storm_round(2, 500, 60, &surv, &fa, &fb)) return 1;
    }
    SEC("bracket_storm");
}

/* ============ 10. crash mid-buffer (law 2b) ============================== */

static int t_crash_mid_buffer(void){
    SFx f;
    CK(fx_new(&f, g_seed, 107) == 0, "crash fixture");
    CK(populate(f.db) == 0, "crash populate");

    /* pre-BEGIN durable state, captured */
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, &FS) == A_OK,
       "pre scan");
    u64 pre_tx = a_db_latest_tx(f.db);

    /* dirty buffer mid-bracket: puts, savepoints, a rollback-to, puts */
    ASession* s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "crash begin");
    for (u32 i = 0; i < 20; i++)
        CK(a_sess_put(s, sh_key(50 + i), 0x6000ull + i) == A_OK,
           "crash put %u", i);
    CK(a_sess_savepoint(s, "sp1") == A_OK, "crash sp1");
    for (u32 i = 0; i < 10; i++)
        CK(a_sess_put(s, sh_key(70 + i), 0x7000ull + i) == A_OK,
           "crash put2 %u", i);
    CK(a_sess_savepoint(s, "sp2") == A_OK, "crash sp2");
    CK(a_sess_put(s, sh_key(90), 0x8000ull) == A_OK, "crash put3");
    CK(a_sess_rollback_to(s, "sp1") == A_OK, "crash rbto mid-buffer");
    for (u32 i = 0; i < 8; i++)
        CK(a_sess_put(s, sh_key(100 + i), 0x9000ull + i) == A_OK,
           "crash put4 %u", i);
    u64 sv = 0;
    CK(a_sess_get(s, sh_key(100), &sv) == A_OK && sv == 0x9000ull,
       "buffer live before the crash");
    /* NO commit. close everything — the buffer never touched disk */
    a_sess_close(s);
    a_db_close(f.db);

    /* reopen: durable state is EXACTLY pre-BEGIN */
    ADbCfg cfg = mk_cfg();
    f.db = a_db_open(f.env, "/sdb", &cfg);
    CK(f.db != NULL, "reopen after crash");
    (void)a_db_recover(f.db);      /* idempotent if open already replayed */
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "post-crash scan");
    CK(rows_eq(&RA, &FS), "post-crash state == pre-BEGIN");
    CK(a_db_latest_tx(f.db) == pre_tx, "head tx unchanged");
    /* no a_db_corruptions gate: the counter is "CRC failures seen",
     * and a never-checkpointed db legitimately reports 2 absent-meta
     * slot reads at reopen (db.c counts them) — not a session concern */
    for (u32 i = 50; i < 108; i += 7){
        u64 hv = 0;
        int rc = a_db_get(f.db, sh_key(i), &hv, 0);
        if (i < SK_N)
            CK(rc == A_OK && hv == pop_v(i), "post-crash probe %u", i);
        else
            CK(rc == A_ERR_NOTFOUND, "post-crash probe %u", i);
        g_pass++;
    }

    /* control: the same shape WITH commit survives the reopen */
    s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "control begin");
    for (u32 i = 0; i < 5; i++)
        CK(a_sess_put(s, sh_key(120 + i), 0xA000ull + i) == A_OK,
           "control put %u", i);
    CK(a_sess_commit(s) == A_OK, "control commit");
    a_sess_close(s);
    a_db_close(f.db);
    f.db = a_db_open(f.env, "/sdb", &cfg);
    CK(f.db != NULL, "control reopen");
    (void)a_db_recover(f.db);
    for (u32 i = 0; i < 5; i++){
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(120 + i), &hv, 0) == A_OK
           && hv == 0xA000ull + i, "control durable %u", i);
    }

    /* explicit rollback is crash-equivalent for durability */
    s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "rb begin");
    CK(a_sess_put(s, sh_key(140), 0xB000ull) == A_OK, "rb put");
    CK(a_sess_rollback(s) == A_OK, "rb rollback");
    a_sess_close(s);
    a_db_close(f.db);
    f.db = a_db_open(f.env, "/sdb", &cfg);
    CK(f.db != NULL, "rb reopen");
    (void)a_db_recover(f.db);
    {
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(140), &hv, 0) == A_OK && hv == pop_v(140),
           "rollback left no trace");
    }
    fx_free(&f);
    SEC("crash_mid_buffer");
}

/* ============ 11. in-process determinism ================================ */

static int t_determinism(void){
    u64 s1, fa1, fb1, s2, fa2, fb2;
    u32 ops = g_mini ? 60u : 200u;
    if (storm_round(100, ops, 16, &s1, &fa1, &fb1)) return 1;
    if (storm_round(100, ops, 16, &s2, &fa2, &fb2)) return 1;
    CK(s1 == s2, "surviving count deterministic (%llu vs %llu)",
       (unsigned long long)s1, (unsigned long long)s2);
    CK(fa1 == fa2 && fb1 == fb2, "db folds deterministic");
    printf("determinism: storm replay folds equal "
           "(surv %llu, fold %llx)\n", (unsigned long long)s1,
           (unsigned long long)fa1);
    SEC("determinism");
}

/* ============ 12. boundary: TOOBIG at the buffer ceiling ================= */

static int t_bound_toobig(void){
    SFx f;
    CK(fx_new(&f, g_seed, 108) == 0, "ceiling fixture");
    CK(populate(f.db) == 0, "ceiling populate");
    ASession* s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "ceiling begin");

    /* fill exactly to A_SESS_MAX_OPS */
    for (u32 i = 0; i < A_SESS_MAX_OPS; i++){
        int rc = a_sess_put(s, sh_key(i % SH_N), 0x700000ull + (u64)i * 2ull);
        CK(rc == A_OK, "ceiling put %u rc=%d", i, rc);
    }
    /* one op beyond: A_ERR_TOOBIG, loudly, and not buffered (probe on a
     * key the fill cycle never touches — i % 321 covers all of sh_key) */
    u64 rej_k = KBASE + 50000ull;
    CK(a_sess_put(s, rej_k, 0x1ull) == A_ERR_TOOBIG,
       "op %u must be TOOBIG", A_SESS_MAX_OPS + 1);
    u64 v = 0;
    CK(a_sess_get(s, rej_k, &v) == A_ERR_NOTFOUND,
       "rejected op not in the overlay");
    /* reads still work at a full buffer */
    CK(a_sess_get(s, sh_key(0), &v) == A_OK, "read at full buffer");

    /* full-ceiling commit lands (chunking is implementation freedom) */
    CK(a_sess_commit(s) == A_OK, "ceiling commit");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "post-ceiling state");
    Rows* r = &RA;
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, r) == A_OK,
       "post-ceiling scan");
    CK(r->n == SH_N, "post-ceiling rows %u", r->n);
    for (u32 idx = 0; idx < SH_N; idx++){
        u32 i = idx;
        while (i + SH_N < A_SESS_MAX_OPS) i += SH_N;
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(idx), &hv, 0) == A_OK
           && hv == 0x700000ull + (u64)i * 2ull, "ceiling last-wins %u", idx);
    }

    /* rollback variant: nothing durable, session reusable */
    CK(a_sess_begin(s) == A_OK, "ceiling begin 2");
    u64 pre = a_db_latest_tx(f.db);
    for (u32 i = 0; i < A_SESS_MAX_OPS; i++)
        CK(a_sess_put(s, sh_key(i % SH_N), 0x900000ull + i) == A_OK,
           "ceiling put2 %u", i);
    CK(a_sess_put(s, sh_key(SK_N + 63), 1) == A_ERR_TOOBIG, "TOOBIG again");
    CK(a_sess_rollback(s) == A_OK, "ceiling rollback");
    CK(a_db_latest_tx(f.db) == pre, "rollback durable no-op");
    CK(a_sess_begin(s) == A_OK, "re-begin after full buffer");
    CK(a_sess_put(s, sh_key(200), 0xC0000ull) == A_OK, "reusable put");
    CK(a_sess_commit(s) == A_OK, "reusable commit");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(200), &hv, 0) == A_OK && hv == 0xC0000ull,
       "reusable durable");

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_toobig_ceiling");
}

/* ============ 13. boundary: savepoint-name LRU clobber ================== */

static int t_bound_lru(void){
    SFx f;
    CK(fx_new(&f, g_seed, 109) == 0, "lru fixture");
    CK(populate(f.db) == 0, "lru populate");
    ASession* s = a_sess_open(f.db);
    rb_init(&MB);
    post_reset_from_pop();
    CK(a_sess_begin(s) == A_OK, "lru begin");

    /* 64 live names, ops only in never-evicted brackets (>= sp32) */
    for (u32 i = 0; i < A_SESS_MAX_SAVEPOINTS; i++){
        char nm[12];
        snprintf(nm, sizeof nm, "sp%02u", i);
        CK(rb_savepoint(&MB, nm) >= 0, "lru model sp %s", nm);
        CK(a_sess_savepoint(s, nm) == A_OK, "lru sp %s", nm);
        if (i >= 32){
            u64 val = 0x50000ull + (u64)i * 2ull;
            if (mirror_op(s, AWAL_PUT, sh_key(100 + i - 32), val)) return 1;
        }
    }
    CK(MB.n_marks == A_SESS_MAX_SAVEPOINTS, "64 live marks");

    /* the 65th distinct name clobbers the oldest slot (sp00) */
    CK(rb_savepoint(&MB, "sp64") >= 0, "model clobber 1");
    CK(a_sess_savepoint(s, "sp64") == A_OK,
       "65th savepoint clobbers, not errors");
    CK(a_sess_rollback_to(s, "sp00") < 0, "clobbered name is dead (rbto)");
    CK(a_sess_release(s, "sp00") < 0, "clobbered name is dead (release)");

    /* a second clobber takes the next-oldest (sp01) */
    CK(rb_savepoint(&MB, "sp65") >= 0, "model clobber 2");
    CK(a_sess_savepoint(s, "sp65") == A_OK, "66th savepoint clobbers");
    CK(a_sess_rollback_to(s, "sp01") < 0, "second victim dead");

    /* later brackets still resolve and function */
    u64 v = 0;
    CK(a_sess_get(s, sh_key(100), &v) == A_OK && v == 0x50000ull + 64ull,
       "overlay live across clobbers");
    CK(rb_rollback_to(&MB, "sp63") == 0, "model rbto sp63");
    CK(a_sess_rollback_to(s, "sp63") == A_OK, "rbto sp63 post-clobber");
    if (mirror_op(s, AWAL_PUT, sh_key(140), 0x6110ull)) return 1;
    if (mirror_op(s, AWAL_PUT, sh_key(141), 0x6112ull)) return 1;
    CK(rb_rollback_to(&MB, "sp63") == 0, "model rbto sp63 again");
    CK(a_sess_rollback_to(s, "sp63") == A_OK, "rbto sp63 again");
    if (mirror_op(s, AWAL_PUT, sh_key(142), 0x6114ull)) return 1;
    CK(rb_release(&MB, "sp32") == 0, "model release sp32");
    CK(a_sess_release(s, "sp32") == A_OK, "release sp32 (splice)");
    if (mirror_op(s, AWAL_PUT, sh_key(143), 0x6116ull)) return 1;

    /* commit equality with the model (all puts in surviving brackets) */
    CK(a_sess_commit(s) == A_OK, "lru commit");
    post_from_model();
    post_expect_rows();
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "lru scan");
    CK(rows_vs_expected(&RA), "lru commit == model");
    CK(RA.n == g_en, "lru row count %u", RA.n);

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_savepoint_lru");
}

/* ============ 14. boundary: BEGIN inside a tx ============================ */

static int t_bound_begin_in_tx(void){
    SFx f;
    CK(fx_new(&f, g_seed, 110) == 0, "begin-in-tx fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "begin");
    u64 pinned = a_sess_asof(s);
    CK(a_sess_put(s, sh_key(10), 0x1000ull) == A_OK, "buffer a put");

    /* the documented harness law: A_ERR_BUSY */
    int rc = a_sess_begin(s);
    CK(rc == A_ERR_BUSY, "BEGIN inside a tx must be A_ERR_BUSY (got %d)", rc);
    CK(a_sess_state(s) == A_SESS_TX, "state preserved");
    CK(a_sess_asof(s) == pinned, "pin preserved");
    u64 v = 0;
    CK(a_sess_get(s, sh_key(10), &v) == A_OK && v == 0x1000ull,
       "buffer preserved");
    CK(a_sess_begin(s) == A_ERR_BUSY, "still busy");

    /* the tx completes normally after the rejected BEGINs */
    CK(a_sess_commit(s) == A_OK, "commit after rejected BEGINs");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(10), &hv, 0) == A_OK && hv == 0x1000ull,
       "committed fine");

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_begin_in_tx");
}

/* ============ 15. boundary: COMMIT/ROLLBACK without BEGIN ================ */

static int t_bound_no_begin(void){
    SFx f;
    CK(fx_new(&f, g_seed, 111) == 0, "no-begin fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    u64 pre = a_db_latest_tx(f.db);

    CK(a_sess_commit(s) < 0, "commit without BEGIN errors");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "state intact");
    CK(a_db_latest_tx(f.db) == pre, "no durable effect");
    CK(a_sess_rollback(s) < 0, "rollback without BEGIN errors");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "state intact 2");
    CK(a_sess_savepoint(s, "x") < 0, "savepoint outside tx errors");
    CK(a_sess_rollback_to(s, "x") < 0, "rbto outside tx errors");
    CK(a_sess_release(s, "x") < 0, "release outside tx errors");
    u64 v = 0;
    CK(a_sess_get(s, sh_key(5), &v) == A_OK && v == pop_v(5),
       "reads fine after errors");

    /* after a real tx, the second terminator errors */
    CK(a_sess_begin(s) == A_OK, "begin");
    CK(a_sess_commit(s) == A_OK, "real commit");
    CK(a_sess_commit(s) < 0, "double commit errors");
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "autocommit after double");
    CK(a_sess_begin(s) == A_OK && a_sess_rollback(s) == A_OK, "begin+rb");
    CK(a_sess_rollback(s) < 0, "double rollback errors");
    CK(a_db_latest_tx(f.db) == pre,
       "the error ladder moved nothing durable");

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_no_begin");
}

/* ============ 16. boundary: ROLLBACK-TO a released savepoint ============= */

static int t_bound_rbto_released(void){
    SFx f;
    CK(fx_new(&f, g_seed, 112) == 0, "released fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    rb_init(&MB);
    post_reset_from_pop();
    CK(a_sess_begin(s) == A_OK, "begin");

    /* release kills the name; rollback_to on it must error loudly */
    CK(rb_savepoint(&MB, "x") >= 0, "model sp x");
    CK(a_sess_savepoint(s, "x") == A_OK, "sp x");
    if (mirror_op(s, AWAL_PUT, sh_key(10), 0xA000ull)) return 1;
    CK(rb_release(&MB, "x") == 0, "model release x");
    CK(a_sess_release(s, "x") == A_OK, "release x");
    if (mirror_op(s, AWAL_PUT, sh_key(11), 0xA001ull)) return 1;
    CK(a_sess_rollback_to(s, "x") < 0, "rbto a released name errors");
    CK(a_sess_release(s, "x") < 0, "double release errors");

    /* mid-stack release: brackets ABOVE the released one stay live */
    CK(rb_savepoint(&MB, "y") >= 0, "model sp y");
    CK(a_sess_savepoint(s, "y") == A_OK, "sp y");
    if (mirror_op(s, AWAL_PUT, sh_key(12), 0xA002ull)) return 1;
    CK(rb_savepoint(&MB, "z") >= 0, "model sp z");
    CK(a_sess_savepoint(s, "z") == A_OK, "sp z");
    if (mirror_op(s, AWAL_PUT, sh_key(13), 0xA003ull)) return 1;
    /* release y (below z): z survives — the literal-contract reading */
    CK(rb_release(&MB, "y") == 0, "model release y");
    CK(a_sess_release(s, "y") == A_OK, "release y (mid-stack)");
    u64 v = 0;
    CK(a_sess_get(s, sh_key(12), &v) == A_OK && v == 0xA002ull,
       "y's ops spliced");
    CK(rb_rollback_to(&MB, "z") == 0, "model rbto z (alive above released y)");
    CK(a_sess_rollback_to(s, "z") == A_OK, "rbto z after releasing y");
    CK(a_sess_get(s, sh_key(13), &v) == A_OK && v == pop_v(13),
       "z's own op gone (pinned value back)");
    CK(a_sess_get(s, sh_key(12), &v) == A_OK && v == 0xA002ull,
       "y's spliced op predates z and survives");
    if (mirror_op(s, AWAL_PUT, sh_key(14), 0xA004ull)) return 1;

    /* the failed rollback_to above left the buffer intact: commit == model */
    CK(a_sess_commit(s) == A_OK, "commit");
    post_from_model();
    post_expect_rows();
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "released scan");
    CK(rows_vs_expected(&RA), "commit == model after released-name errors");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(10), &hv, 0) == A_OK && hv == 0xA000ull,
       "k10 spliced through");
    CK(a_db_get(f.db, sh_key(13), &hv, 0) == A_OK && hv == pop_v(13),
       "k13 reverted");
    CK(a_db_get(f.db, sh_key(14), &hv, 0) == A_OK && hv == 0xA004ull,
       "k14 landed");

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_rbto_released");
}

/* ============ 17. boundary: ROLLBACK-TO an unknown name ================= */

static int t_bound_rbto_unknown(void){
    SFx f;
    CK(fx_new(&f, g_seed, 113) == 0, "unknown fixture");
    CK(populate(f.db) == 0, "populate");
    ASession* s = a_sess_open(f.db);
    rb_init(&MB);
    post_reset_from_pop();
    CK(a_sess_begin(s) == A_OK, "begin");

    if (mirror_op(s, AWAL_PUT, sh_key(20), 0xB000ull)) return 1;
    CK(a_sess_rollback_to(s, "nope") < 0, "unknown rbto errors");
    CK(a_sess_release(s, "nope") < 0, "unknown release errors");
    CK(a_sess_rollback_to(s, "") < 0, "empty name errors");
    if (mirror_op(s, AWAL_PUT, sh_key(21), 0xB001ull)) return 1;
    CK(rb_savepoint(&MB, "real") >= 0, "model sp real");
    CK(a_sess_savepoint(s, "real") == A_OK, "sp real");
    CK(a_sess_rollback_to(s, "REAL") < 0, "names are exact bytes");
    if (mirror_op(s, AWAL_PUT, sh_key(22), 0xB002ull)) return 1;
    CK(a_sess_rollback_to(s, "nope") < 0, "still unknown mid-bracket");
    if (mirror_op(s, AWAL_PUT, sh_key(23), 0xB003ull)) return 1;

    /* spurious errors never corrupted the buffer */
    CK(a_sess_commit(s) == A_OK, "commit");
    post_from_model();
    post_expect_rows();
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "unknown scan");
    CK(rows_vs_expected(&RA), "commit == model after unknown-name errors");
    for (u32 i = 20; i <= 23; i++){
        u64 hv = 0;
        CK(a_db_get(f.db, sh_key(i), &hv, 0) == A_OK
           && hv == 0xB000ull + (u64)(i - 20), "probe %u landed", i);
    }

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_rbto_unknown");
}

/* ============ 18. boundary: NULL session ================================ */

static int t_bound_null_session(void){
    CK(a_sess_open(NULL) == NULL, "open over NULL db yields NULL");
    Rows r;
    u64 v = 0;
    CK(a_sess_get(NULL, sh_key(0), &v) < 0, "get on NULL errors");
    CK(a_sess_scan(NULL, 0, ~(u64)0, rows_cb, &r) < 0, "scan on NULL errors");
    CK(a_sess_begin(NULL) < 0, "begin on NULL errors");
    CK(a_sess_commit(NULL) < 0, "commit on NULL errors");
    CK(a_sess_rollback(NULL) < 0, "rollback on NULL errors");
    CK(a_sess_put(NULL, sh_key(0), 1) < 0, "put on NULL errors");
    CK(a_sess_del(NULL, sh_key(0)) < 0, "del on NULL errors");
    CK(a_sess_savepoint(NULL, "x") < 0, "savepoint on NULL errors");
    CK(a_sess_rollback_to(NULL, "x") < 0, "rbto on NULL errors");
    CK(a_sess_release(NULL, "x") < 0, "release on NULL errors");
    a_sess_close(NULL);            /* must not crash */
    g_pass++;
    SEC("bound_null_session");
}

/* ============ 19. B7: a held tx holds its snap across the window ========== */
/* The v2.1.1 3A deferral, as a law: the session's BEGIN-time snapshot
 * must stay readable across MORE than cfg.retain_versions foreign
 * commits — the session takes ASnap.pins (the branch.c reader-pin
 * idiom; db.c's retention drop checks pins==0), so the window law
 * holds for every other asof reader while a HELD tx keeps its snap.
 * Pre-fix this read A_ERR_NOTFOUND at its own pinned asof (snap_at ->
 * NULL, loudly) once the window crossed — the v2.1.1 gauntlet had to
 * widen its sess db to retain 1024 instead.
 *
 * The round walks one full TX exit each (commit / rollback /
 * close-while-in-tx): the pin must drop EXACTLY once per BEGIN. The
 * balance observables, via a_debug_nsnaps after every foreign commit:
 *   during the hold: min == retain+1  (the pin is ACTIVE: exactly one
 *                                     snap survives beyond the window)
 *   after resolution: min == retain    (the pin DROPPED: the window
 *                                     reclaims the old snap — a leaked
 *                                     or double-decremented pin pins
 *                                     shows as retain+1 here forever)
 * Deterministic: nsnaps is pure commit-pattern arithmetic (one snap
 * per op; the auto-GC fires at nsnaps >= 2*retain on the commit path
 * and keeps the newest retain unpinned snaps + every pinned one). */

static int pin_hold_round(u32 round, u64 stream, int exit_mode){
    const char* ex = exit_mode == 0 ? "commit" :
                    exit_mode == 1 ? "rollback" : "close";
    SFx f;
    CK(fx_new_ret(&f, g_seed, stream, 8) == 0, "pin fixture %s", ex);
    CK(populate(f.db) == 0, "pin populate %s", ex);
    /* post-populate window state: the 8-snap retention floor plus the
     * final 1-op commit group's tail snap (257 = 8x32 + 1) */
    CK(a_debug_nsnaps(f.db) == 9, "pin window armed %s (nsnaps=%u)",
       ex, a_debug_nsnaps(f.db));
    ASession* s = a_sess_open(f.db);
    CK(s != NULL, "pin open %s", ex);
    u64 pinned_head = a_db_latest_tx(f.db);
    CK(a_sess_begin(s) == A_OK, "pin begin %s", ex);
    u64 pin = a_sess_asof(s);
    CK(pin == pinned_head, "pin == head at BEGIN %s", ex);
    CK(a_sess_state(s) == A_SESS_TX, "pin tx state %s", ex);

    /* THE HOLD: 40 foreign commits (5x the window), pounding ONE key so
     * the live head visibly moves while the pinned read must not */
    u32 hold_min = 0xffffffffu, hold_fail = 0;
    for (u32 i = 0; i < 40; i++){
        u64 fv = 0xD0000ull + (u64)i;    /* even-ish; pop_v values are odd */
        CK(db_one(f.db, AWAL_PUT, sh_key(0), fv) == A_OK,
           "pin foreign %s %u", ex, i);
        u32 ns = a_debug_nsnaps(f.db);
        if (i >= 8 && ns < hold_min) hold_min = ns;  /* from the first
                                                      * fire the pinned
                                                      * snap is outside
                                                      * the window */
        u64 v = 0;
        if (a_sess_get(s, sh_key(0), &v) != A_OK || v != pop_v(0))
            hold_fail++;
    }
    CK(hold_fail == 0,
       "pinned read survived the crossed window %s (%u fails)", ex, hold_fail);
    CK(hold_min == 9,
       "the pin holds exactly one snap beyond the window %s (min=%u)",
       ex, hold_min);
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(0), &hv, 0) == A_OK && hv == 0xD0000ull + 39ull,
       "head holds the last foreign put %s", ex);

    /* full pinned probe: every populated key reads its BEGIN-time value */
    u32 full_fail = 0;
    for (u32 i = 0; i < SK_N; i++){
        u64 v = 0;
        if (a_sess_get(s, sh_key(i), &v) != A_OK || v != pop_v(i))
            full_fail++;
    }
    CK(full_fail == 0, "all pinned keys readable across the window %s (%u)",
       ex, full_fail);

    /* the oracle: the engine's own as-of read at the pinned tx agrees */
    for (u32 i = 0; i < 3; i++){
        u32 ki = (i == 0) ? 0u : (i == 1 ? 128u : 256u);
        u64 o = 0;
        CK(a_db_get(f.db, sh_key(ki), &o, pin) == A_OK && o == pop_v(ki),
           "pin oracle %u %s", ki, ex);
    }
    /* the merged scan at the pin == the engine's pinned scan */
    CK(sess_scan_rows(s, KBASE, KBASE + 20000ull, &RA) == A_OK,
       "pin tx scan %s", ex);
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, pin, &RB) == A_OK,
       "pin oracle scan %s", ex);
    CK(rows_eq(&RA, &RB), "pin scan == pinned scan %s", ex);

    /* the overlay still rides the pinned snap across the window */
    CK(a_sess_put(s, sh_key(200), 0x5150ull) == A_OK, "pin ov put %s", ex);
    CK(a_sess_put(s, sh_key(SK_N), 0x5151ull) == A_OK, "pin ov insert %s", ex);
    CK(a_sess_del(s, sh_key(201)) == A_OK, "pin ov del %s", ex);
    u64 v = 0;
    CK(a_sess_get(s, sh_key(200), &v) == A_OK && v == 0x5150ull,
       "pin overlay put %s", ex);
    CK(a_sess_get(s, sh_key(SK_N), &v) == A_OK && v == 0x5151ull,
       "pin overlay insert %s", ex);
    CK(a_sess_get(s, sh_key(201), &v) == A_ERR_NOTFOUND,
       "pin overlay tombstone %s", ex);
    CK(a_db_get(f.db, sh_key(200), &hv, 0) == A_OK && hv == pop_v(200),
       "pin overlay private %s", ex);

    /* resolution: one TX exit per round; the pin drops exactly here */
    if (exit_mode == 0){
        CK(a_sess_commit(s) == A_OK, "pin commit %s", ex);
        CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "pin post-commit %s", ex);
        CK(a_sess_asof(s) == 0, "pin released by commit %s", ex);
        CK(a_db_get(f.db, sh_key(200), &hv, 0) == A_OK && hv == 0x5150ull,
           "pin commit durable put %s", ex);
        CK(a_db_get(f.db, sh_key(SK_N), &hv, 0) == A_OK && hv == 0x5151ull,
           "pin commit durable insert %s", ex);
        CK(a_db_get(f.db, sh_key(201), &hv, 0) == A_ERR_NOTFOUND,
           "pin commit durable del %s", ex);
    } else if (exit_mode == 1){
        CK(a_sess_rollback(s) == A_OK, "pin rollback %s", ex);
        CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "pin post-rollback %s", ex);
        CK(a_sess_asof(s) == 0, "pin released by rollback %s", ex);
        CK(a_db_get(f.db, sh_key(200), &hv, 0) == A_OK && hv == pop_v(200),
           "pin rollback left state alone %s", ex);
        CK(a_db_get(f.db, sh_key(SK_N), &hv, 0) == A_ERR_NOTFOUND,
           "pin rollback insert gone %s", ex);
        CK(a_db_get(f.db, sh_key(201), &hv, 0) == A_OK && hv == pop_v(201),
           "pin rollback tombstone gone %s", ex);
    } else {
        /* close-while-in-tx: crash-equivalent rollback, and the LAST
         * RESORT of the pin walk — close must drop the pin */
        a_sess_close(s);
        CK(a_db_get(f.db, sh_key(200), &hv, 0) == A_OK && hv == pop_v(200),
           "pin close left state alone %s", ex);
        CK(a_db_get(f.db, sh_key(SK_N), &hv, 0) == A_ERR_NOTFOUND,
           "pin close insert gone %s", ex);
        CK(a_db_get(f.db, sh_key(201), &hv, 0) == A_OK && hv == pop_v(201),
           "pin close tombstone gone %s", ex);
    }

    /* THE NO-LEAK GATE: 40 more foreign commits; the window must
     * reclaim the old pinned snap (min nsnaps == retain, not retain+1) */
    u32 post_min = 0xffffffffu;
    for (u32 i = 0; i < 40; i++){
        u64 fv = 0xE0000ull + (u64)i;
        CK(db_one(f.db, AWAL_PUT, sh_key(1), fv) == A_OK,
           "pin foreign2 %s %u", ex, i);
        u32 ns = a_debug_nsnaps(f.db);
        if (i >= 8 && ns < post_min) post_min = ns;
    }
    CK(post_min == 8,
       "the window reclaimed the pin after resolution %s (min=%u)",
       ex, post_min);
    CK(a_debug_nsnaps(f.db) <= 16, "window bounded %s (nsnaps=%u)",
       ex, a_debug_nsnaps(f.db));

    /* the session is back to normal autocommit reads at head */
    if (exit_mode == 2){
        s = a_sess_open(f.db);        /* fresh session over the same db */
        CK(s != NULL, "pin reopen session %s", ex);
    }
    CK(a_sess_state(s) == A_SESS_AUTOCOMMIT, "pin autocommit %s", ex);
    v = 0;
    CK(a_sess_get(s, sh_key(1), &v) == A_OK && v == 0xE0000ull + 39ull,
       "pin head read after resolution %s", ex);
    a_sess_close(s);
    fx_free(&f);
    printf("pin_window round %u (%s): hold_min=%u post_min=%u window=8\n",
           round, ex, hold_min, post_min);
    SEC("pin_window_round");
}

static int t_pin_window(void){
    if (pin_hold_round(0, 114, 0)) return 1;   /* commit    */
    if (pin_hold_round(1, 115, 1)) return 1;   /* rollback  */
    if (pin_hold_round(2, 116, 2)) return 1;   /* close-in-tx */
    SEC("pin_window");
}

/* ============ 20. BUG-S5: long savepoint names (sql-pgwire-05) ========== */

static int t_bound_long_names(void){
    SFx f;
    CK(fx_new(&f, g_seed, 117) == 0, "S5 fixture");
    CK(populate(f.db) == 0, "S5 populate");
    ASession* s = a_sess_open(f.db);
    rb_init(&MB);
    post_reset_from_pop();
    CK(a_sess_begin(s) == A_OK, "S5 begin");

    /* the catalog's exact collision pair: 17-byte names sharing their
     * first 11 bytes — silently the SAME savepoint before BUG-S5 */
    if (mirror_op(s, AWAL_PUT, sh_key(30), 0xC000ull)) return 1;
    CK(rb_savepoint(&MB, "very_long_name_a") >= 0, "S5 model sp a");
    CK(a_sess_savepoint(s, "very_long_name_a") == A_OK, "S5 sp a");
    if (mirror_op(s, AWAL_PUT, sh_key(31), 0xC001ull)) return 1;
    CK(rb_savepoint(&MB, "very_long_name_b") >= 0, "S5 model sp b");
    CK(a_sess_savepoint(s, "very_long_name_b") == A_OK, "S5 sp b");
    if (mirror_op(s, AWAL_PUT, sh_key(32), 0xC002ull)) return 1;

    /* a is NOT b: rollback to a kills only b's bracket */
    CK(a_sess_rollback_to(s, "very_long_name_a") == A_OK, "S5 rbto a");
    CK(rb_rollback_to(&MB, "very_long_name_a") == 0, "S5 model rbto a");
    u64 v = 0;
    CK(a_sess_get(s, sh_key(31), &v) == A_OK && v == pop_v(31),
       "S5 a's own op vanished");
    CK(a_sess_get(s, sh_key(32), &v) == A_OK && v == pop_v(32),
       "S5 b's op vanished with b");
    CK(a_sess_get(s, sh_key(30), &v) == A_OK && v == 0xC000ull,
       "S5 pre-savepoint op survives");
    CK(a_sess_rollback_to(s, "very_long_name_b") < 0,
       "S5 b died with the rollback to a");

    /* the 63-byte limit: whole names fit, 64+ is refused loudly and
     * leaves the mark table untouched (no clobber, no replace) */
    char n63[64]; memset(n63, 'n', 63); n63[63] = '\0';
    char n64[65]; memset(n64, 'n', 64); n64[64] = '\0';
    CK(rb_savepoint(&MB, n63) >= 0, "S5 model 63 fits");
    CK(a_sess_savepoint(s, n63) == A_OK, "S5 63-byte name fits whole");
    if (mirror_op(s, AWAL_PUT, sh_key(33), 0xC003ull)) return 1;
    CK(rb_savepoint(&MB, n64) == -1, "S5 model mirrors the refusal");
    CK(a_sess_savepoint(s, n64) == A_ERR_TOOBIG, "S5 64-byte name refused");
    CK(a_sess_rollback_to(s, n64) < 0, "S5 refused name never landed");
    CK(a_sess_rollback_to(s, n63) == A_OK, "S5 63-byte name resolves");
    CK(rb_rollback_to(&MB, n63) == 0, "S5 model rbto n63");
    CK(a_sess_get(s, sh_key(33), &v) == A_OK && v == pop_v(33),
       "S5 n63's own op vanished");

    /* the exact-bytes law survives the longer keyspace */
    char upper[64]; memset(upper, 'N', 63); upper[63] = '\0';
    CK(a_sess_rollback_to(s, upper) < 0, "S5 names stay exact bytes");
    CK(a_sess_rollback_to(s, "very_long_name_a") == A_OK, "S5 a still live");
    CK(a_sess_get(s, sh_key(30), &v) == A_OK && v == 0xC000ull,
       "S5 empty-bracket rollback is a no-op");

    /* commit lands exactly the survivors, model-equal */
    if (mirror_op(s, AWAL_PUT, sh_key(34), 0xC004ull)) return 1;
    CK(a_sess_commit(s) == A_OK, "S5 commit");
    post_from_model();
    post_expect_rows();
    CK(db_scan_rows(f.db, KBASE, KBASE + 20000ull, 0, &RA) == A_OK,
       "S5 scan");
    CK(rows_vs_expected(&RA), "S5 commit == model");
    u64 hv = 0;
    CK(a_db_get(f.db, sh_key(30), &hv, 0) == A_OK && hv == 0xC000ull,
       "S5 k30 durable");
    CK(a_db_get(f.db, sh_key(34), &hv, 0) == A_OK && hv == 0xC004ull,
       "S5 k34 durable");
    for (u32 i = 31; i <= 33; i++)
        CK(a_db_get(f.db, sh_key(i), &hv, 0) == A_OK && hv == pop_v(i),
           "S5 k%u untouched", i);

    a_sess_close(s);
    fx_free(&f);
    SEC("bound_long_names");
}



int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    if (argc > 2 && strtoul(argv[2], NULL, 10) != 0) g_mini = 1;
    if (getenv("A_SESSION_MINI")) g_mini = 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_session: seed %llu%s\n", (unsigned long long)g_seed,
           g_mini ? " (mini)" : "");

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "lifecycle_autocommit",  t_lifecycle },
        { "begin_pin",             t_begin_pin },
        { "read_your_writes",      t_ryw },
        { "overlay_scan",          t_overlay_scan },
        { "rbto_semantics",        t_rbto_semantics },
        { "commit_flush",          t_commit_flush },
        { "isolation_law",         t_isolation },
        { "bracket_exhaustive",    t_bracket_exhaustive },
        { "bracket_storm",        t_bracket_storm },
        { "crash_mid_buffer",     t_crash_mid_buffer },
        { "determinism",          t_determinism },
        { "bound_toobig_ceiling",  t_bound_toobig },
        { "bound_savepoint_lru",   t_bound_lru },
        { "bound_begin_in_tx",     t_bound_begin_in_tx },
        { "bound_no_begin",        t_bound_no_begin },
        { "bound_rbto_released",   t_bound_rbto_released },
        { "bound_rbto_unknown",    t_bound_rbto_unknown },
        { "bound_null_session",    t_bound_null_session },
        { "bound_long_names",      t_bound_long_names },
        { "pin_window",            t_pin_window },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()){ failed++; break; }   /* stop at the first broken law */
        printf("-- %s passed\n", T[i].name);
    }
    printf("test_session: %u/%u passed\n", g_pass, g_pass + g_fail);
    return failed ? 1 : 0;
}
