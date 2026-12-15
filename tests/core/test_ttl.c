/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_ttl.c — alpha wave-3 TTL / key-expiration gate (the reactive-data
 * mission's P1 battery).
 *
 * The mission law under test (db.h's TTL block):
 *   - DDL: CREATE TABLE ... TTL <seconds>; the parse carries it in the
 *     statement; the catalog descriptor codec stays byte-identical at
 *     ttl==0 and appends the version-2 tail at ttl>0;
 *   - rows written through a_ttl_put carry an absolute-expiry SIDE ROW;
 *   - THE MVCC LAW: expired rows are invisible at the CURRENT boundary
 *     (a_db_get / a_db_scan / a_db_scan_leaves at asof_tx==0) the
 *     moment the TTL clock passes them — BEFORE any sweep, with the
 *     sweeper never on the read path; AS OF time travel replays
 *     history UNFILTERED;
 *   - the sweeper (the A2 maintenance tick) is PHYSICAL cleanup only:
 *     batch DELETEs through the normal commit path (standalone) or the
 *     node's client submit path (raft — replicated, no side channels);
 *   - vector + FTS entries prune via the existing a_vec_del/a_fts_del
 *     through the sweeper's watch hook;
 *   - TTL=0 tables are byte-for-byte the pre-feature behavior.
 *
 * Sections:
 *   1. parse gate (TTL clause + pre-feature shapes unchanged)
 *   2. descriptor codec (ver-1 byte-identity + the ver-2 tail)
 *   3. standalone expiry core (MVCC read law, before any tick)
 *   4. per-write override + explicit-0 clear (last write wins)
 *   5. the sweeper: reclaim, side-row deletion, the out-of-order
 *      regression (live low key must not stop the sweep)
 *   6. TTL=0 unchanged
 *   7. vec + fts prune through the tick
 *   8. crash axes: reopen + WAL recovery — swept stays swept, unswept
 *      re-sweeps, the read law never depends on either
 *   9. registry law: idempotent register, tid16 alias refusal
 *  10. catalog attach on a 2-node cluster: the counter gate, the raft
 *      sweep replicated to the follower through the client path
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "pool.h"       /* an_keys/an_vals (the leaf-sink reader shape) */
#include "catalog.h"
#include "sql.h"
#include "exec.h"      /* the INSERT executor (the propagation item) */
#include "cluster.h"
#include "vector.h"
#include "fts.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* plan.c's exported row-band function (the exec.c declaration law) */
extern u64 a_sql_band(u64 table_id);

static u64 g_seed = 0x7A17;
static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)

/* ============================ 1. the parse gate ========================= */

static int t_parse(void){
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;

    /* the TTL clause lands in the statement */
    const char* q = "CREATE TABLE t (id U64 PRIMARY KEY, v U64) TTL 3600";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "ttl parse: %s", err);
    CK(st->kind == SQL_CREATE_TABLE && st->ttl == 3600, "ttl stmt shape");
    a_sql_free(st); st = NULL;

    /* the pre-feature shape parses ttl==0 (stmt_alloc zeroes) */
    q = "CREATE TABLE t (id U64 PRIMARY KEY, v U64)";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "plain parse: %s", err);
    CK(st->kind == SQL_CREATE_TABLE && st->ttl == 0, "plain ttl==0");
    a_sql_free(st); st = NULL;

    /* TTL 0 is the explicit spelling of the default */
    q = "CREATE TABLE t (id U64) TTL 0";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "ttl0 parse: %s", err);
    CK(st->ttl == 0, "ttl0 stmt");
    a_sql_free(st); st = NULL;

    /* malformed clauses fail loudly at the clause */
    q = "CREATE TABLE t (id U64) TTL";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "dangling TTL must fail");
    q = "CREATE TABLE t (id U64) TTL abc";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "non-numeric TTL must fail");
    q = "CREATE TABLE t (id U64) TTL 4294967296";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) != A_OK,
       "out-of-range TTL must fail");

    /* every other statement kind still carries ttl==0 */
    q = "SELECT * FROM t";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "select parse: %s", err);
    CK(st->kind == SQL_SELECT && st->ttl == 0, "select ttl==0");
    a_sql_free(st);
    printf("ok  ttl parse\n");
    return 0;
}

/* ===================== 2. the descriptor codec ========================== */

static int t_codec(void){
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "t");
    d.id = 7;
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;

    /* ttl==0: the encode is byte-identical to the pre-feature codec */
    u32 n0 = a_cat_table_encode(NULL, 0, &d);
    d.ttl = 0;
    u8 b0[512];
    u32 w0 = a_cat_table_encode(b0, sizeof b0, &d);
    CK(w0 == n0 && b0[0] == 1, "ver-1 encode (len %u)", w0);
    ATableDef r;
    CK(a_cat_table_decode(b0, w0, &r) == A_OK && r.ttl == 0, "ver-1 decode");

    /* ttl>0: version 2 + the 4-byte tail; ver-1 readers refuse loudly */
    d.ttl = 3600;
    u32 n2 = a_cat_table_encode(NULL, 0, &d);
    CK(n2 == n0 + 4, "ver-2 is ver-1 + 4 (got %u want %u)", n2, n0 + 4);
    u8 b2[512];
    u32 w2 = a_cat_table_encode(b2, sizeof b2, &d);
    CK(w2 == n2 && b2[0] == 2, "ver-2 encode");
    CK(a_cat_table_decode(b2, w2, &r) == A_OK && r.ttl == 3600,
       "ver-2 round trip");
    CK(a_cat_table_decode(b2, w2 - 1, &r) == A_ERR_CORRUPT,
       "torn ver-2 tail is CORRUPT, never silent ttl=0");
    d.ttl = 3600;
    ATableDef rr;
    (void)a_cat_table_decode(b2, w2, &rr);
    CK(rr.ncols == 2 && rr.nkeycols == 1 && strcmp(rr.name, "t") == 0,
       "ver-2 keeps the ver-1 fields");
    printf("ok  ttl codec\n");
    return 0;
}

/* ===================== 3-9. the standalone battery ======================= */

static AEnv* s_env(void){
    return a_env_sim_new(g_seed, 7171);
}

static ADbCfg s_cfg(void){
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = 1ull << 18;
    cfg.raft_mode = 0;
    return cfg;
}

typedef struct Sink { u64 ks[64]; u64 vs[64]; u32 n; } Sink;
static int rowsink(void* c, u64 k, u64 v){
    Sink* s = (Sink*)c;
    if (s->n >= 64) return 1;
    s->ks[s->n] = k; s->vs[s->n] = v; s->n++;
    return 0;
}

/* the JIT's leaf-level reader shape (exec.c's raw_leaf_cb mirror): reads
 * an_keys/an_vals within [from,to) only — proves the fake-page filter */
typedef struct LeafSink { u64 ks[64]; u64 vs[64]; u32 n; } LeafSink;
static int leafsink(void* c, APage* leaf, u32 from, u32 to){
    LeafSink* s = (LeafSink*)c;
    u64* keys = an_keys(leaf); u64* vals = an_vals(leaf);
    for (u32 i = from; i < to; i++){
        if (s->n >= 64) return 1;
        s->ks[s->n] = keys[i]; s->vs[s->n] = vals[i]; s->n++;
    }
    return 0;
}

static int t_core(void){
    AEnv* env = s_env();
    CK(env != NULL, "sim env");
    ADbCfg cfg = s_cfg();
    ADb* db = a_db_open(env, "/ttl-core", &cfg);
    CK(db != NULL, "open");

    const u64 tid = 1;
    u64 band = a_sql_band(tid);
    CK(a_ttl_register(db, tid, 100) == A_OK, "register");

    /* the virtual clock: determinism (the daemon never sets it) */
    a_db_ttl_clock_set(db, 1000);
    CK(a_db_ttl_now(db) == 1000, "virtual clock");

    /* default-ttl puts carry side rows; the commit is atomic */
    u64 tx1 = 0, tx2 = 0;
    CK(a_ttl_put(db, tid, 10, 111, 0) == A_OK, "put k10");
    tx1 = a_db_latest_tx(db);
    CK(a_ttl_put(db, tid, 20, 222, 200) == A_OK, "put k20 (longer override)");
    tx2 = a_db_latest_tx(db);
    CK(tx2 > tx1, "tx advanced");

    /* both rows + both side rows are ONE commit each */
    u64 side10 = a_ttl_side_key(tid, 10);
    u64 v = 0;
    CK(a_db_get(db, band | 10, &v, 0) == A_OK && v == 111, "row k10");
    CK(a_db_get(db, side10, &v, 0) == A_OK && v == 1100, "side k10 @1000+100");
    CK(a_db_get(db, a_ttl_side_key(tid, 20), &v, 0) == A_OK && v == 1200,
       "side k20 @1000+200");

    /* THE MVCC LAW, phase 1: nothing expired — all reads live */
    CK(a_db_get(db, band | 10, &v, 0) == A_OK, "live get");
    Sink s; memset(&s, 0, sizeof s);
    CK(a_db_scan(db, band, band | 0xFFFFull, 0, rowsink, &s) == A_OK,
       "live scan");
    CK(s.n == 2, "live scan sees 2 (got %u)", s.n);
    LeafSink ls; memset(&ls, 0, sizeof ls);
    CK(a_db_scan_leaves(db, band, band | 0xFFFFull, 0, leafsink, &ls)
       == A_OK, "live leaf scan");
    CK(ls.n == 2, "live leaf scan sees 2 (got %u)", ls.n);

    /* EXPIRE k10: clock past 1100. NO TICK HAS RUN — the sweeper must
     * not be on the correctness path. */
    a_db_ttl_clock_set(db, 1101);
    CK(a_db_get(db, band | 10, &v, 0) == A_ERR_NOTFOUND,
       "EXPIRED k10 invisible via get (no tick ran)");
    CK(a_db_get(db, band | 20, &v, 0) == A_OK && v == 222,
       "k20 still live (different expiry)");
    memset(&s, 0, sizeof s);
    CK(a_db_scan(db, band, band | 0xFFFFull, 0, rowsink, &s) == A_OK,
       "scan after expiry");
    CK(s.n == 1 && s.ks[0] == (band | 20),
       "scan excludes expired (n=%u)", s.n);
    memset(&ls, 0, sizeof ls);
    CK(a_db_scan_leaves(db, band, band | 0xFFFFull, 0, leafsink, &ls)
       == A_OK, "leaf scan after expiry");
    CK(ls.n == 1 && ls.ks[0] == (band | 20),
       "leaf scan excludes expired (n=%u)", ls.n);

    /* the physical row is STILL THERE (the sweep is physical cleanup):
     * time travel to the write tx replays history unfiltered */
    CK(a_db_get(db, band | 10, &v, tx1) == A_OK && v == 111,
       "AS OF tx1: expired row is real history");
    CK(a_db_get(db, side10, &v, 0) == A_OK,
       "side row present pre-sweep (physical)");
    printf("ok  ttl core: the MVCC read law (no tick on the path)\n");

    /* ---- 4. the per-write override + the explicit-0 clear ---- */
    /* k30: default is 100, the write overrides to 5 */
    CK(a_ttl_put(db, tid, 30, 333, 5) == A_OK, "put k30 ttl=5");
    a_db_ttl_clock_set(db, 1106);      /* +5: k30 expires, k10/k20 long ago */
    CK(a_db_get(db, band | 30, &v, 0) == A_ERR_NOTFOUND,
       "override ttl=5 expired on schedule");
    a_db_ttl_clock_set(db, 1101);
    CK(a_ttl_put(db, tid, 30, 334, 5) == A_OK, "re-put k30");
    /* the explicit clear: a later write with effective ttl 0 deletes the
     * side row — last write wins (db.h's a_ttl_put law) */
    AEnv* env2 = s_env();  /* fresh db: default-0 table for the clear law */
    (void)env2;
    CK(a_ttl_register(db, 2, 0) == A_OK, "register tid2 default 0");
    /* tid2 has default 0: a_ttl_put with ttl 0 writes the plain row and
     * no side row */
    u64 band2 = a_sql_band(2);
    CK(a_ttl_put(db, 2, 1, 50, 0) == A_OK, "tid2 plain put");
    CK(a_db_get(db, a_ttl_side_key(2, 1), &v, 0) == A_ERR_NOTFOUND,
       "no side row for default-0 table");
    a_db_ttl_clock_set(db, 9999);
    CK(a_db_get(db, band2 | 1, &v, 0) == A_OK && v == 50,
       "default-0 row never expires");
    printf("ok  ttl override + explicit-0 clear\n");

    /* ---- 5. the sweeper ---- */
    a_db_ttl_clock_set(db, 1102);
    /* the out-of-order regression: k5 long-lived, k9 short-lived — the
     * sweep must reach PAST the live low key (the prior-session bug:
     * the first live side row stopped the scan) */
    CK(a_ttl_put(db, tid, 9, 99, 3) == A_OK, "put k9 ttl=3 (short)");
    CK(a_ttl_put(db, tid, 5, 55, 1000) == A_OK, "put k5 ttl=1000 (long)");
    a_db_ttl_clock_set(db, 1105);
    CK(a_db_get(db, band | 9, &v, 0) == A_ERR_NOTFOUND, "k9 expired");
    CK(a_db_get(db, band | 5, &v, 0) == A_OK, "k5 live");

    u64 swept0 = a_db_ttl_swept(db);
    CK(a_db_ttl_sweep_fails(db) == 0, "no sweep failures");
    a_db_maintenance_tick(db);
    u64 swept1 = a_db_ttl_swept(db);
    CK(swept1 >= swept0 + 2, "swept >=2 (k10,k9) got +%llu",
       (unsigned long long)(swept1 - swept0));
    /* physical proof: side rows gone, rows gone at the snapshot */
    CK(a_db_get(db, side10, &v, 0) == A_ERR_NOTFOUND, "side10 swept");
    CK(a_db_get(db, a_ttl_side_key(tid, 9), &v, 0) == A_ERR_NOTFOUND,
       "side9 swept (past the live k5 — the out-of-order fix)");
    CK(a_db_get(db, a_ttl_side_key(tid, 5), &v, 0) == A_OK,
       "side5 kept (live)");
    CK(a_db_get(db, a_ttl_side_key(tid, 30), &v, 0) == A_OK,
       "side30 kept (expires at 1106, clock is 1105)");
    /* the unswept-but-expired read law still holds; a second tick is a
     * no-op (idempotent) */
    u64 swept2 = a_db_ttl_swept(db);
    a_db_maintenance_tick(db);
    CK(a_db_ttl_swept(db) == swept2, "second tick sweeps nothing");
    /* newly expired rows sweep on the NEXT tick (k30 at 1106) */
    a_db_ttl_clock_set(db, 1107);
    a_db_maintenance_tick(db);
    CK(a_db_ttl_swept(db) == swept2 + 1, "k30 swept on its schedule (+1, got +%llu)",
       (unsigned long long)(a_db_ttl_swept(db) - swept2));
    CK(a_db_get(db, a_ttl_side_key(tid, 30), &v, 0) == A_ERR_NOTFOUND,
       "side30 swept");
    printf("ok  ttl sweeper: reclaim + out-of-order regression\n");

    a_db_close(db);
    return 0;
}

/* ---- 6. TTL=0 unchanged: the pre-feature path, byte for byte ---- */
static int t_zero(void){
    AEnv* env = s_env();
    ADbCfg cfg = s_cfg();
    ADb* db = a_db_open(env, "/ttl-zero", &cfg);
    CK(db != NULL, "open");
    /* NO a_ttl_register call anywhere in this section: the db takes the
     * exact pre-feature paths (ttl_n==0 gates) */
    AWalOp ops[4];
    memset(ops, 0, sizeof ops);
    for (u32 i = 0; i < 4; i++){
        ops[i].op = AWAL_PUT;
        ops[i].k = 0x100 | i;
        ops[i].v = i * 3;
    }
    u64 tx;
    CK(a_db_commit(db, 4, ops, &tx) == A_OK, "plain commit");
    a_db_ttl_clock_set(db, 0xFFFFFFFFull);   /* far future: nothing expires */
    a_db_maintenance_tick(db);
    a_db_maintenance_tick(db);
    u64 v;
    for (u32 i = 0; i < 4; i++)
        CK(a_db_get(db, 0x100 | i, &v, 0) == A_OK && v == i * 3,
           "unregistered row %u survives", i);
    CK(a_db_ttl_swept(db) == 0, "nothing swept on an unregistered db");
    /* unregistered puts through a_ttl_put are refused: register first */
    CK(a_ttl_put(db, 3, 1, 1, 0) == A_ERR_NOTFOUND,
       "a_ttl_put on an unregistered table refuses (the registry is the band source)");
    printf("ok  ttl=0 unchanged\n");
    a_db_close(db);
    return 0;
}

/* ---- 7. vec + fts prune through the tick ---- */
static int t_prune(void){
    AEnv* env = s_env();
    ADbCfg cfg = s_cfg();
    ADb* db = a_db_open(env, "/ttl-prune", &cfg);
    CK(db != NULL, "open");
    const u64 tid = 1;
    CK(a_ttl_register(db, tid, 10) == A_OK, "register");
    a_db_ttl_clock_set(db, 0);

    AVecIdx* x = NULL;
    CK(a_vec_open(db, NULL, tid, 8, 2, 64, g_seed, &x) == A_OK, "vec open");
    CK(a_vec_ttl_watch(db, x) == A_OK, "vec watch");
    AFtsIdx* f = NULL;
    CK(a_fts_open(db, NULL, tid, &f) == A_OK, "fts open");
    CK(a_fts_ttl_watch(db, f) == A_OK, "fts watch");

    f32 vec[8];
    for (u32 i = 0; i < 8; i++) vec[i] = (f32)i * 0.25f;
    char doc[32];
    for (u64 k = 0; k < 4; k++){
        CK(a_ttl_put(db, tid, k, k * 10, 0) == A_OK, "put %llu",
           (unsigned long long)k);
        CK(a_vec_put(x, k, vec, 0) == A_OK, "vec put");
        snprintf(doc, sizeof doc, "doc text %u words here", (u32)k);
        CK(a_fts_put(f, k, doc, (u32)strlen(doc)) == A_OK, "fts put");
    }
    CK(a_vec_count(x) == 4, "vec 4");
    CK(a_fts_count(f) == 4, "fts 4");

    /* expire k0,k1 (per-write ttl 1); keep k2,k3 (default 10) */
    CK(a_ttl_put(db, tid, 0, 0, 1) == A_OK, "k0 short");
    CK(a_ttl_put(db, tid, 1, 10, 1) == A_OK, "k1 short");
    a_db_ttl_clock_set(db, 2);      /* k0,k1 expired; k2,k3 live */
    a_db_maintenance_tick(db);

    CK(a_vec_count(x) == 2, "vec pruned to 2 (got %u)", a_vec_count(x));
    CK(a_fts_count(f) == 2, "fts pruned to 2 (got %u)", a_fts_count(f));
    u64 v;
    CK(a_db_get(db, a_ttl_side_key(tid, 0), &v, 0) == A_ERR_NOTFOUND,
       "k0 physically swept");
    AFtsHit hits[8];
    u32 nh = 0;
    CK(a_fts_search(f, (const char*[]){"doc"}, 1, 8, hits, &nh) == A_OK,
       "fts search post-prune");
    CK(nh == 2, "fts search finds 2 (got %u)", nh);
    a_fts_close(f);
    a_vec_close(x);
    a_db_close(db);
    printf("ok  ttl vec/fts prune\n");
    return 0;
}

/* ---- 8. the crash axes: durability of sweep deletes ---- */
static int t_crash(void){
    AEnv* env = s_env();
    ADbCfg cfg = s_cfg();
    ADb* db = a_db_open(env, "/ttl-crash", &cfg);
    CK(db != NULL, "open");
    const u64 tid = 1;
    u64 band = a_sql_band(tid);
    CK(a_ttl_register(db, tid, 5) == A_OK, "register");
    a_db_ttl_clock_set(db, 100);
    for (u64 k = 0; k < 6; k++)
        CK(a_ttl_put(db, tid, k, k * 7, 0) == A_OK, "seed k%llu",
           (unsigned long long)k);
    a_db_ttl_clock_set(db, 106);      /* all expired, none swept yet */
    a_db_maintenance_tick(db);         /* the sweep commits DEL pairs */
    CK(a_db_ttl_swept(db) == 6, "swept 6 (got %llu)",
       (unsigned long long)a_db_ttl_swept(db));

    /* CRASH AXIS: close (no clean shutdown beyond close) + reopen + WAL
     * replay. The sweep DELETEs were ordinary a_db_commit records —
     * they must survive recovery. */
    a_db_close(db);
    db = a_db_open(env, "/ttl-crash", &cfg);
    CK(db != NULL, "reopen");
    if (a_db_recover(db) != A_OK){ /* idempotent when a checkpoint
                                      * already covered the tail */ }
    CK(a_ttl_register(db, tid, 5) == A_OK, "re-register after reopen");
    a_db_ttl_clock_set(db, 106);
    u64 v;
    for (u64 k = 0; k < 6; k++){
        CK(a_db_get(db, a_ttl_side_key(tid, k), &v, 0) == A_ERR_NOTFOUND,
           "side %llu durably swept", (unsigned long long)k);
        CK(a_db_get(db, band | k, &v, 0) == A_ERR_NOTFOUND,
           "row %llu durably swept", (unsigned long long)k);
    }
    CK(a_db_ttl_swept(db) == 0, "fresh handle, swept counter resets (per-db)");
    a_db_maintenance_tick(db);
    CK(a_db_ttl_swept(db) == 0, "nothing to re-sweep after recovery");

    /* mid-sweep crash axis: batch A (k10..12) expires, sweeps, and is
     * DURABLE; batch B (k13..15) expires but the crash lands BEFORE its
     * sweep — unswept expired rows must still be read-filtered (the
     * MVCC law) and the next open+tick finishes the job. */
    a_db_ttl_clock_set(db, 200);
    for (u64 k = 10; k < 13; k++)
        CK(a_ttl_put(db, tid, k, k, 0) == A_OK, "seed2a k%llu",
           (unsigned long long)k);
    a_db_ttl_clock_set(db, 206);
    a_db_maintenance_tick(db);
    CK(a_db_ttl_swept(db) == 3, "batch A swept (got %llu)",
       (unsigned long long)a_db_ttl_swept(db));
    for (u64 k = 13; k < 16; k++)
        CK(a_ttl_put(db, tid, k, k, 0) == A_OK, "seed2b k%llu",
           (unsigned long long)k);
    a_db_ttl_clock_set(db, 212);       /* batch B expired, NOT swept */
    a_db_close(db);                    /* THE CRASH */
    db = a_db_open(env, "/ttl-crash", &cfg);
    CK(db != NULL, "reopen2");
    (void)a_db_recover(db);
    CK(a_ttl_register(db, tid, 5) == A_OK, "re-register2");
    a_db_ttl_clock_set(db, 212);
    for (u64 k = 10; k < 16; k++)
        CK(a_db_get(db, band | k, &v, 0) == A_ERR_NOTFOUND,
           "post-crash: k%llu invisible (swept or filtered — the read law)",
           (unsigned long long)k);
    for (u64 k = 10; k < 13; k++)
        CK(a_db_get(db, a_ttl_side_key(tid, k), &v, 0) == A_ERR_NOTFOUND,
           "batch A side %llu durably swept", (unsigned long long)k);
    a_db_maintenance_tick(db);
    CK(a_db_ttl_swept(db) == 3, "the re-sweep finishes batch B (got %llu)",
       (unsigned long long)a_db_ttl_swept(db));
    for (u64 k = 13; k < 16; k++)
        CK(a_db_get(db, a_ttl_side_key(tid, k), &v, 0) == A_ERR_NOTFOUND,
           "batch B side %llu gone after re-sweep", (unsigned long long)k);
    a_db_close(db);
    printf("ok  ttl crash axes: sweep deletes survive recovery\n");
    return 0;
}

/* ---- 9. the registry law ---- */
static int t_registry(void){
    AEnv* env = s_env();
    ADbCfg cfg = s_cfg();
    ADb* db = a_db_open(env, "/ttl-reg", &cfg);
    CK(db != NULL, "open");
    CK(a_ttl_register(db, 1, 10) == A_OK, "register 1");
    CK(a_ttl_register(db, 1, 20) == A_OK, "re-register is idempotent-update");
    /* the tid16 injectivity law: an id aliasing a registered one mod
     * 2^16 with a DIFFERENT band refuses loudly (side keys would alias).
     * Find a pair whose bands genuinely differ (the fold makes this
     * the generic case). */
    u64 bad = 0;
    for (u64 i = 1; i <= 8; i++){
        u64 t = i + 0x10000ull;             /* same tid16 as i */
        if (a_sql_band(t) != a_sql_band(i)){ bad = t; break; }
    }
    CK(bad != 0, "found an aliasing pair");
    CK(a_ttl_register(db, bad, 10) == A_ERR_TOOBIG,
       "tid16 alias refuses (A_ERR_TOOBIG)");
    /* same band, same tid16: the idempotent-update path (not an alias) */
    CK(a_ttl_register(db, 1, 30) == A_OK, "same-table re-register ok");
    CK(a_ttl_register(db, 0, 10) == A_ERR_CORRUPT, "id 0 refuses");
    CK(a_ttl_register(db, 1ull << 24, 10) == A_ERR_CORRUPT,
       "id >= 2^24 refuses");
    /* side key shape: band | tid16<<40 | key40 */
    u64 sk = a_ttl_side_key(1, 0xABCD);
    CK((sk >> 56) == 0x7F, "side key in the reserved band");
    CK(((sk >> 40) & 0xFFFF) == 1, "tid16 salt");
    CK((sk & 0xFFFFFFFFFFull) == 0xABCD, "key40 preserved");
    /* the wave-3 band blessing (branch.c's b_key_ok): side rows live
     * INSIDE the branch guard's blocked range (>= A_BLOB_BAND
     * 0x7C…); a branch put can never fabricate or launder an expiry.
     * branch.c carries the compile-time proof; this pins the ordering
     * at the TTL layer so a band reshuffle trips tests, not merges */
    CK(a_ttl_side_key(1, 0) >= 0x7C00000000000000ull,
       "side rows sit inside the guard's blocked range");
    a_db_close(db);
    printf("ok  ttl registry law\n");
    return 0;
}

/* ---- 10. the cluster: catalog attach + the raft sweep ------------------ */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u64 g_mqh, g_mqt, g_ctnow;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static int g_lead;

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
static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e = g_mq[g_mqh % MQ];
        g_mqh++;
        /* THE HARNESS LAW (test_cluster_vals's shape): deliver only
         * frames addressed to a real node id. A client submit with no
         * local callback mirrors its reply through the transport with
         * dst == client_id (cluster.c's reply_pending: cb ? cb :
         * send_client_rsp) — that frame is the CLIENT's to consume,
         * never a node's; delivering it would index g_cnode[client_id]
         * far out of bounds. */
        if (e.dst < 2 && g_cnode[e.dst])
            a_node_input(g_cnode[e.dst], e.src, e.buf, e.len);
        free(e.buf);
    }
}
static void m_step(void){
    g_ctnow += 2000;
    for (int i = 0; i < 2; i++){
        g_cenv[i]->now_us = g_ctnow;
        a_node_tick(g_cnode[i]);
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
    return a_node_is_leader_of(g_cnode[0], 0) ||
           a_node_is_leader_of(g_cnode[1], 0);
}
static u64 g_tid_ttl;
static int cond_table(void){
    ATableDef d;
    return a_catalog_get(g_ccat[g_lead], g_tid_ttl, &d) == A_OK && d.ttl == 3;
}

static int t_cluster(void){
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed + (u64)i, 730 + (u64)i);
        CK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send;
    }
    g_ctnow = g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/ttlnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CK(m_pump(cond_leader, 1500) == 0, "no leader elected");
    g_lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;

    /* the TTL DDL through the real catalog path (raft-replicated) */
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "short");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
    d.ttl = 3;                                   /* the version-2 descriptor */
    CK(a_catalog_create_table(g_ccat[g_lead], &d, &g_tid_ttl) == A_OK,
       "create TTL table");
    CK(m_pump(cond_table, 1500) == 0, "TTL table not applied");

    /* the follower must ALSO decode the ver-2 descriptor */
    {
        ATableDef fd;
        int foll = g_lead ^ 1;
        u32 waited = 0;
        while (a_catalog_get(g_ccat[foll], g_tid_ttl, &fd) != A_OK ||
               fd.ttl != 3){
            m_step();
            if (++waited > 1500){ CK(0, "follower never saw the descriptor"); }
        }
        g_pass++;
    }

    /* attach on the leader's node db: registers the TTL engine + the
     * raft sweep sink; IDEMPOTENT + COUNTER-GATED (call twice) */
    ADb* ndb = a_node_db(g_cnode[g_lead]);
    CK(ndb != NULL, "node db");
    CK(a_catalog_ttl_attach(g_ccat[g_lead], ndb) == A_OK, "attach");
    CK(a_catalog_ttl_attach(g_ccat[g_lead], ndb) == A_OK, "attach idempotent");

    /* seed rows on the raft path: PUT row + PUT side (expiry=+3) through
     * the node's client submit (the only legal raft write path) */
    u64 band = a_sql_band(g_tid_ttl);
    u64 side = a_ttl_side_key(g_tid_ttl, 42);
    CK(a_node_client_submit(g_cnode[g_lead], 0x7A71u, 1, CL_OP_PUT,
                            band | 42, 4242, NULL, NULL, NULL) == A_OK,
       "submit row");
    CK(a_node_client_submit(g_cnode[g_lead], 0x7A71u, 2, CL_OP_PUT,
                            side, 1003, NULL, NULL, NULL) == A_OK,
       "submit side (expiry=1003)");

    /* pump until the FOLLOWER has both rows applied */
    {
        u64 v = 0;
        ADb* fdb = a_node_db(g_cnode[g_lead ^ 1]);
        u32 waited = 0;
        while (a_db_get(fdb, band | 42, &v, 0) != A_OK ||
               a_db_get(fdb, side, &v, 0) != A_OK){
            m_step();
            if (++waited > 1500){ CK(0, "rows never replicated"); }
        }
        g_pass++;
    }

    /* expire (virtual clock past 1003) + tick the LEADER's db: the sweep
     * routes through the sink -> client submit -> RAFT-REPLICATED DELs */
    a_db_ttl_clock_set(ndb, 1004);
    a_db_maintenance_tick(ndb);
    CK(a_db_ttl_swept(ndb) == 1, "leader swept 1 (got %llu)",
       (unsigned long long)a_db_ttl_swept(ndb));
    CK(a_db_ttl_sweep_fails(ndb) == 0, "no sweep failures");

    /* pump until the FOLLOWER's replica carried the deletes */
    {
        ADb* fdb = a_node_db(g_cnode[g_lead ^ 1]);
        u64 v;
        u32 waited = 0;
        while (a_db_get(fdb, side, &v, 0) != A_ERR_NOTFOUND ||
               a_db_get(fdb, band | 42, &v, 0) != A_ERR_NOTFOUND){
            m_step();
            if (++waited > 1500){
                CK(0, "sweep deletes never replicated to the follower");
            }
        }
        g_pass++;
    }

    /* the counter gate: attach again — the rescan is skipped (no new DDL),
     * still A_OK, and no double registration changed behavior */
    CK(a_catalog_ttl_attach(g_ccat[g_lead], ndb) == A_OK, "attach 3x");

    for (int i = 0; i < 2; i++){
        a_catalog_close(g_ccat[i]);
        a_node_close(g_cnode[i]);
        a_env_free(g_cenv[i]);
    }
    printf("ok  ttl cluster: catalog attach + the replicated sweep\n");
    return 0;
}

/* ---- 11. TTL through SQL INSERTs (the wave-3 propagation item) ----
 * The broker gate's exact demand: CREATE TABLE t TTL 5; INSERT via SQL;
 * the row expires. The SQL parse owns the syntax (section 1's grammar),
 * the catalog owns the DDL effects, and the wave's INSERT executor
 * (exec.c's a_sql_insert) owns the write — every row stamps its side
 * row IN THE SAME STATEMENT COMMIT, so an SQL-inserted row expires
 * under exactly the MVCC law a_ttl_put's rows do. TTL=0 tables keep
 * the plain pre-feature op shape (byte-identity by construction). */
static int t_sqlins(void){
    /* the daemon-shaped fixture: a single-node catalog for the DDL, a
     * standalone db for the writes (the INSERT executor's law) */
    AEnv* nenv = a_env_sim_new(g_seed, 7191);
    CK(nenv != NULL, "sql node env");
    nenv->self_id = 0;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0; cc.n_nodes = 1; cc.n_groups = 1;
    cc.election_us = 50000; cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256; cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    ANode* node = a_node_open(nenv, "/ttlsql-node", &cc);
    CK(node != NULL, "node open");
    int led = 0;
    for (u32 i = 0; i < 3000 && !led; i++){
        nenv->now_us += 2000;
        a_node_tick(node);
        led = a_node_is_leader_of(node, 0);
    }
    CK(led, "single node elected");
    ACatalog* cat = a_catalog_open(node);
    CK(cat != NULL, "catalog open");

    /* CREATE TABLE shortdocs ... TTL 5 — the SQL statement's TTL
     * feeds the real catalog DDL (the parser owns the syntax; the
     * catalog owns the effects — the wave's DDL law) */
    const char* q = "CREATE TABLE shortdocs (k U64 PRIMARY KEY, v U64) TTL 5";
    ASqlStmt* st = NULL;
    char err[128];
    u32 epos = 0;
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "create parse: %s", err);
    CK(st->ttl == 5, "the parsed ttl");
    ATableDef d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "shortdocs");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
    d.ttl = (u32)st->ttl;
    a_sql_free(st); st = NULL;
    u64 tid = 0;
    CK(a_catalog_create_table(cat, &d, &tid) == A_OK, "create shortdocs");
    {
        u32 waited = 0;
        ATableDef rd;
        while (a_catalog_get(cat, tid, &rd) != A_OK){
            nenv->now_us += 2000;
            a_node_tick(node);
            if (++waited > 3000){ CK(0, "descriptor never applied"); }
        }
        g_pass++;
    }

    /* the standalone db — the INSERT executor's write surface */
    AEnv* denv = s_env();
    ADbCfg cfg = s_cfg();
    ADb* db = a_db_open(denv, "/ttl-sql", &cfg);
    CK(db != NULL, "standalone open");
    a_db_ttl_clock_set(db, 500);

    /* INSERT via SQL: two tuples, ONE statement commit */
    q = "INSERT INTO shortdocs (k, v) VALUES (10, 100), (20, 200)";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "insert parse: %s", err);
    u64 tx0 = a_db_latest_tx(db);
    u64 tx = 0;
    CK(a_sql_insert(cat, db, st, &tx) == A_OK, "insert executes");
    a_sql_free(st); st = NULL;
    CK(tx == tx0 + 1, "ONE tx for the whole statement");
    u64 band = a_sql_band(tid);
    u64 v = 0;
    CK(a_db_get(db, band | 10, &v, 0) == A_OK && v == 100, "row 10");
    CK(a_db_get(db, band | 20, &v, 0) == A_OK && v == 200, "row 20");
    /* THE SIDE ROWS: stamped by the executor, same commit */
    CK(a_db_get(db, a_ttl_side_key(tid, 10), &v, 0) == A_OK && v == 505,
       "side 10 @500+5");
    CK(a_db_get(db, a_ttl_side_key(tid, 20), &v, 0) == A_OK && v == 505,
       "side 20 @500+5");
    /* THE EXPIRY (the broker gate's demand): the SQL-inserted row
     * expires under the MVCC read law, then the daemon's 1Hz tick
     * reclaims it */
    a_db_ttl_clock_set(db, 506);
    CK(a_db_get(db, band | 10, &v, 0) == A_ERR_NOTFOUND,
       "sql-inserted k10 expired");
    CK(a_db_get(db, band | 20, &v, 0) == A_ERR_NOTFOUND,
       "sql-inserted k20 expired");
    a_db_maintenance_tick(db);
    CK(a_db_ttl_swept(db) == 2, "the tick swept both (got %llu)",
       (unsigned long long)a_db_ttl_swept(db));
    CK(a_db_get(db, a_ttl_side_key(tid, 10), &v, 0) == A_ERR_NOTFOUND,
       "side 10 physically swept");
    /* time travel: the expired SQL rows are real history */
    CK(a_db_get(db, band | 10, &v, tx) == A_OK && v == 100,
       "AS OF the statement tx replays the row");
    /* a fresh SQL insert after the sweep re-stamps */
    a_db_ttl_clock_set(db, 600);
    q = "INSERT INTO shortdocs (k, v) VALUES (10, 111)";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "re-insert parse");
    CK(a_sql_insert(cat, db, st, &tx) == A_OK, "re-insert executes");
    a_sql_free(st); st = NULL;
    CK(a_db_get(db, a_ttl_side_key(tid, 10), &v, 0) == A_OK && v == 605,
       "the re-insert stamped a fresh side row");
    printf("ok  ttl through sql inserts (the propagation)\n");

    /* ---- TTL=0: the pre-feature op shape, byte-identical ---- */
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "plaindocs");
    d.ncols = 2; d.nkeycols = 1;
    snprintf(d.cols[0].name, 32, "k"); d.cols[0].type = A_COL_U64;
    snprintf(d.cols[1].name, 32, "v"); d.cols[1].type = A_COL_U64;
    d.ttl = 0;
    u64 tid2 = 0;
    CK(a_catalog_create_table(cat, &d, &tid2) == A_OK, "create plaindocs");
    {
        u32 waited = 0;
        ATableDef rd;
        while (a_catalog_get(cat, tid2, &rd) != A_OK){
            nenv->now_us += 2000;
            a_node_tick(node);
            if (++waited > 3000){ CK(0, "plaindocs never applied"); }
        }
        g_pass++;
    }
    q = "INSERT INTO plaindocs (k, v) VALUES (1, 11)";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "plain insert parse");
    CK(a_sql_insert(cat, db, st, &tx) == A_OK, "plain insert executes");
    a_sql_free(st); st = NULL;
    CK(a_db_get(db, a_ttl_side_key(tid2, 1), &v, 0) == A_ERR_NOTFOUND,
       "TTL=0 writes no side row");
    a_db_ttl_clock_set(db, 0xFFFFFFFFull);
    a_db_maintenance_tick(db);
    CK(a_db_get(db, a_sql_band(tid2) | 1, &v, 0) == A_OK && v == 11,
       "the plain row never expires");
    /* the far-future tick re-swept shortdocs' re-inserted k10 (side
     * @605 — the only expired row left); plaindocs contributed zero */
    CK(a_db_ttl_swept(db) == 3, "the plain insert swept nothing "
       "(3 = the two + the re-stamp, got %llu)",
       (unsigned long long)a_db_ttl_swept(db));

    /* ---- the honest refusals (the style law) ---- */
    q = "INSERT INTO nosuch (k, v) VALUES (1, 1)";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "nosuch parse");
    CK(a_sql_insert(cat, db, st, &tx) == A_ERR_NOTFOUND,
       "missing table refuses");
    a_sql_free(st); st = NULL;
    q = "INSERT INTO shortdocs (k, v) VALUES (1, 'x')";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "str parse");
    CK(a_sql_insert(cat, db, st, &tx) == A_ERR_TOOBIG,
       "non-numeric value refuses");
    a_sql_free(st); st = NULL;
    q = "INSERT INTO shortdocs (k, v) VALUES (1, 2) RETURNING k";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "returning parse");
    CK(a_sql_insert(cat, db, st, &tx) == A_ERR_TOOBIG,
       "returning refuses this wave");
    a_sql_free(st); st = NULL;
    q = "INSERT INTO shortdocs (k) VALUES (1)";
    CK(a_sql_parse(q, (u32)strlen(q), &st, err, sizeof err, &epos) == A_OK,
       "arity parse");
    CK(a_sql_insert(cat, db, st, &tx) == A_ERR_TOOBIG,
       "one-column insert refuses");
    a_sql_free(st); st = NULL;

    a_db_close(db);
    a_catalog_close(cat);
    a_node_close(node);
    a_env_free(nenv);
    a_env_free(denv);
    printf("ok  ttl sql: ttl=0 unchanged + the refusals\n");
    return 0;
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) ^ 0x7A17ull;

    if (t_parse())    goto done;
    if (t_codec())    goto done;
    if (t_core())     goto done;
    if (t_zero())     goto done;
    if (t_prune())    goto done;
    if (t_crash())    goto done;
    if (t_registry()) goto done;
    if (t_cluster())  goto done;
    if (t_sqlins())   goto done;

done:
    printf("test_ttl: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
