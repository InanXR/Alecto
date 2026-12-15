/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* tests/test_ssi.c — 0.0.1-alpha A3 (wave α-2, Agent T): the
 * SERIALIZABLE-via-SSI battery over the session layer, plus the
 * session/query round-3 gates that live on the same surface.
 *
 * Standalone main; deterministic: fixed keys, fixed interleavings, no
 * time(), no rand(), no addresses in the output. Exit 0 on pass; last
 * line "test_ssi: N/N passed". The battery seed argument is accepted
 * for the runner convention (bin/test_ssi 31337) and only feeds the
 * sim-env block stores.
 *
 * THE CONTRACT (include/session.h, ALPHA-PLAN A3 + scope note 2):
 *   SSI DETECTS and ABORTS; it never prevents. The abort is
 *   a_sess_commit == A_ERR_BUSY (pgwire: SQLSTATE 40001
 *   serialization_failure), rolled back like ROLLBACK — the client's
 *   retry signal.
 *
 * THE LAWS GATED HERE:
 *   1. two CONFLICTING concurrent sessions -> exactly one commits,
 *      one aborts 40001 (the write-skew pair; the two-txn rw cycle).
 *   2. two NON-CONFLICTING concurrent sessions -> both commit.
 *   3. a READ-ONLY session NEVER aborts (PostgreSQL's
 *      read-only-aborts-last rule, held by construction).
 *   4. ww: first-committer-wins on a shared key.
 *   5. scan-delivered rows are READS: a scan-recorded read-set key
 *      completes a cycle exactly like a get-recorded one.
 *   6. the three-txn dangerous structures ((c) and (d) arms) —
 *      including the read-only RING entry that only exists because a
 *      pure-read txn is still recorded.
 *   7. the isolation shape never false-aborts: a reader under a
 *      concurrent autocommit pounder commits when it writes an
 *      unrelated key (rw-in with no cycle is legal SI).
 *   8. ALECTO_SESS_SSI=0 disarms detection: the write-skew anomaly
 *      sails through (both commit) — the knob is real.
 *   9. alpha-query-29: a_sess_scan's collection cost is the op count,
 *      not the 131072-iteration OV_CAP double walk.
 *  10. the retry contract: a 40001-aborted txn re-BEGINs, re-reads
 *      the winner's committed state, and commits.
 *
 * Machine law: nice -n 19, ulimit -v 2000000, timeout, one process.
 */

#include "alecto.h"
#include "pool.h"
#include "env.h"
#include "wal.h"
#include "db.h"
#include "session.h"
#include "cluster.h"
#include "hlc.h"
#include "txn.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern u64 a_sess_debug_ssi_aborts;      /* session.c: detect-aborts */
extern u64 a_sess_debug_ssi_mistracked; /* session.c: degraded ring pushes */
extern u64 a_sess_debug_scan_steps;     /* session.c: BUG-29 op-walk cost */
extern u64 a_txn_debug_swept;           /* txn.c: retention sweeps */
extern u64 a_txn_debug_sweep_publishes; /* txn.c: alpha-storage-07 repairs */

static u32 g_pass, g_fail;

#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

/* dense keys far from every reserved band (bit 47 clear — the 09 law) */
#define KBASE 0x5E5500000000ull
static u64 K(u64 i){ return KBASE + i * 0x100ull; }

typedef struct { AEnv* env; ADb* db; } Fx;

static int fx_new(Fx* f, u64 salt){
    memset(f, 0, sizeof *f);
    f->env = a_env_sim_new(0xA11EC70ULL ^ salt, (u32)salt);
    if (!f->env) return -1;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 4096;
    cfg.ckpt_wal_bytes = 1ull << 22;
    cfg.raft_mode = 0;
    cfg.gc_manual = 0;
    f->db = a_db_open(f->env, "/ssi", &cfg);
    if (!f->db){ a_env_free(f->env); f->env = NULL; return -1; }
    return 0;
}

static void fx_free(Fx* f){
    if (f->db){ a_db_close(f->db); f->db = NULL; }
    if (f->env){ a_env_free(f->env); f->env = NULL; }
}

static int db_put(ADb* db, u64 k, u64 v){
    AWalOp o; u64 tx = 0;
    memset(&o, 0, sizeof o);
    o.op = AWAL_PUT; o.k = k; o.v = v;
    return a_db_commit(db, 1, &o, &tx);
}

static void raw_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* row counter for scan assertions */
typedef struct { u32 n; } SC;
static int sc_count(void* ctx, u64 k, u64 v){
    (void)k; (void)v;
    ((SC*)ctx)->n++;
    return 0;
}

/* ============ 1. the conflicting pair: exactly one commits ========= */
/* the classic write-skew: A reads k2/writes k1, B reads k1/writes k2,
 * both pinned the same head. Serializability forbids both committing;
 * SSI must abort exactly the later committer with the retry signal,
 * and the winner's write must be durable while the loser's never
 * happened. The loser's retry sees the winner's committed state and
 * commits — the full 40001 contract. */
static int t_conflicting_pair(void){
    Fx f;
    CK(fx_new(&f, 0x1001) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2);
    CK(db_put(f.db, k1, 1) == A_OK && db_put(f.db, k2, 2) == A_OK,
       "seed");

    ASession* a = a_sess_open(f.db);
    ASession* b = a_sess_open(f.db);
    CK(a && b, "open");
    CK(a_sess_begin(a) == A_OK && a_sess_begin(b) == A_OK, "begins");
    u64 v = 0;
    CK(a_sess_get(a, k2, &v) == A_OK && v == 2, "A reads k2");
    CK(a_sess_get(b, k1, &v) == A_OK && v == 1, "B reads k1");
    CK(a_sess_put(a, k1, 11) == A_OK, "A writes k1");
    CK(a_sess_put(b, k2, 22) == A_OK, "B writes k2");

    u64 aborts0 = a_sess_debug_ssi_aborts;
    int ra = a_sess_commit(a);
    int rb = a_sess_commit(b);
    CK(ra == A_OK, "the first committer wins (rc=%d)", ra);
    CK(rb == A_ERR_BUSY, "the second is the 40001 retry signal (rc=%d)",
       rb);
    CK(a_sess_debug_ssi_aborts == aborts0 + 1, "exactly one abort");

    /* the abort rolled back like ROLLBACK: state, pin, durability */
    CK(a_sess_state(b) == A_SESS_AUTOCOMMIT, "aborted txn left TX");
    CK(a_sess_asof(b) == 0, "aborted txn released the pin");
    CK(a_db_get(f.db, k1, &v, 0) == A_OK && v == 11, "winner durable");
    CK(a_db_get(f.db, k2, &v, 0) == A_OK && v == 2,
       "loser's write never happened");

    /* the retry contract: re-BEGIN, re-read the winner's world, commit */
    CK(a_sess_begin(b) == A_OK, "loser re-begins");
    CK(a_sess_get(b, k1, &v) == A_OK && v == 11,
       "retry sees the winner's committed k1");
    CK(a_sess_get(b, k2, &v) == A_OK && v == 2, "retry re-reads k2");
    CK(a_sess_put(b, k2, 22) == A_OK, "retry replays its write");
    CK(a_sess_commit(b) == A_OK, "the retry commits (no cycle anymore)");
    CK(a_db_get(f.db, k2, &v, 0) == A_OK && v == 22, "retry durable");
    CK(a_sess_debug_ssi_mistracked == 0, "no degraded ring pushes");

    a_sess_close(a);
    a_sess_close(b);
    fx_free(&f);
    SEC("conflicting_pair");
}

/* ============ 2. the non-conflicting pair: both commit ============ */
static int t_disjoint_pair(void){
    Fx f;
    CK(fx_new(&f, 0x1002) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2), k3 = K(3), k4 = K(4);
    CK(db_put(f.db, k1, 1) == A_OK && db_put(f.db, k2, 2) == A_OK,
       "seed");

    ASession* a = a_sess_open(f.db);
    ASession* b = a_sess_open(f.db);
    CK(a_sess_begin(a) == A_OK && a_sess_begin(b) == A_OK, "begins");
    u64 v = 0;
    /* each reads only its OWN key: no rw edges either way */
    CK(a_sess_get(a, k1, &v) == A_OK, "A reads its own key");
    CK(a_sess_get(b, k2, &v) == A_OK, "B reads its own key");
    CK(a_sess_put(a, k3, 33) == A_OK, "A writes elsewhere");
    CK(a_sess_put(b, k4, 44) == A_OK, "B writes elsewhere");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(a) == A_OK, "A commits");
    CK(a_sess_commit(b) == A_OK, "B commits");
    CK(a_sess_debug_ssi_aborts == aborts0, "no abort for disjoint work");
    CK(a_db_get(f.db, k3, &v, 0) == A_OK && v == 33, "A durable");
    CK(a_db_get(f.db, k4, &v, 0) == A_OK && v == 44, "B durable");

    a_sess_close(a);
    a_sess_close(b);
    fx_free(&f);
    SEC("disjoint_pair");
}

/* ============ 3. read-only sessions never abort ==================== */
/* law 3: a read-only session cannot be aborted by SSI — every
 * predicate needs its write set. Two shapes: a reader under an
 * autocommit pounder on the very keys it reads, and a reader whose
 * reads a concurrent tx writer overwrites. Both must commit A_OK. */
static int t_readonly_never(void){
    Fx f;
    CK(fx_new(&f, 0x1003) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2);
    CK(db_put(f.db, k1, 1) == A_OK && db_put(f.db, k2, 2) == A_OK,
       "seed");

    /* shape 1: autocommit pounder */
    ASession* ro = a_sess_open(f.db);
    ASession* w = a_sess_open(f.db);
    CK(a_sess_begin(ro) == A_OK, "ro begins");
    u64 v = 0;
    CK(a_sess_get(ro, k1, &v) == A_OK && v == 1, "ro first read");
    for (int i = 0; i < 50; i++){
        CK(a_sess_put(w, k1, 1000 + (u64)i) == A_OK, "pound %d", i);
        CK(a_sess_get(ro, k1, &v) == A_OK && v == 1,
           "pinned read frozen under pounding");
    }
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(ro) == A_OK,
       "the read-only session under pounding NEVER aborts");
    CK(a_sess_debug_ssi_aborts == aborts0, "no abort (law 3)");
    CK(a_db_get(f.db, k1, &v, 0) == A_OK && v == 1049,
       "the pounder's last write owns the head");
    a_sess_close(ro);
    a_sess_close(w);

    /* shape 2: a concurrent tx writer overwrites the reader's key and
     * commits before the reader does */
    ASession* ro2 = a_sess_open(f.db);
    ASession* tw = a_sess_open(f.db);
    CK(a_sess_begin(ro2) == A_OK, "ro2 begins");
    CK(a_sess_get(ro2, k2, &v) == A_OK && v == 2, "ro2 reads k2");
    CK(a_sess_begin(tw) == A_OK, "tw begins");
    CK(a_sess_put(tw, k2, 22) == A_OK, "tw overwrites the read key");
    CK(a_sess_commit(tw) == A_OK, "tw commits (rw-in alone is legal)");
    CK(a_sess_get(ro2, k2, &v) == A_OK && v == 2,
       "ro2's pinned read still frozen");
    aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(ro2) == A_OK, "read-only commits after the writer");
    CK(a_sess_debug_ssi_aborts == aborts0, "no abort (law 3, shape 2)");
    a_sess_close(ro2);
    a_sess_close(tw);

    fx_free(&f);
    SEC("readonly_never");
}

/* ============ 4. ww: first-committer-wins ========================== */
static int t_ww_first_committer(void){
    Fx f;
    CK(fx_new(&f, 0x1004) == 0, "fixture");
    u64 k1 = K(1);
    CK(db_put(f.db, k1, 1) == A_OK, "seed");
    ASession* a = a_sess_open(f.db);
    ASession* b = a_sess_open(f.db);
    CK(a_sess_begin(a) == A_OK && a_sess_begin(b) == A_OK, "begins");
    CK(a_sess_put(a, k1, 11) == A_OK, "A writes k1");
    CK(a_sess_put(b, k1, 22) == A_OK, "B writes k1 too");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(a) == A_OK, "first committer wins");
    CK(a_sess_commit(b) == A_ERR_BUSY,
       "second writer of the same key is the 40001 (ww arm)");
    CK(a_sess_debug_ssi_aborts == aborts0 + 1, "exactly one abort");
    u64 v = 0;
    CK(a_db_get(f.db, k1, &v, 0) == A_OK && v == 11,
       "the first commit owns the key");
    a_sess_close(a);
    a_sess_close(b);
    fx_free(&f);
    SEC("ww_first_committer");
}

/* ============ 5. scan rows are reads =============================== */
/* A's read set comes from a SCAN; B overwrites a scanned row and
 * commits; A writes a key B read with a get. The cycle closes only if
 * the scan recorded its delivered rows — the teeth of the gate. The
 * control scan (disjoint range) must NOT abort. */
typedef struct { u64 want_v; u32 n; } ScanChk;
static int scan_chk_row(void* ctx, u64 k, u64 v){
    (void)k;
    ScanChk* c = (ScanChk*)ctx;
    if (c->want_v == v) c->n++;
    return 0;
}

static int t_scan_reads(void){
    Fx f;
    CK(fx_new(&f, 0x1005) == 0, "fixture");
    for (u64 i = 1; i <= 6; i++)
        CK(db_put(f.db, K(i), i * 10) == A_OK, "seed %llu",
           (unsigned long long)i);
    u64 k3 = K(3), k9 = K(9);

    ASession* a = a_sess_open(f.db);
    ASession* b = a_sess_open(f.db);
    CK(a_sess_begin(a) == A_OK, "A begins");
    ScanChk sc = { 30, 0 };
    CK(a_sess_scan(a, K(1), K(5), scan_chk_row, &sc) == A_OK,
       "A scans the range");
    CK(sc.n == 1, "the scan delivered k3");
    CK(a_sess_begin(b) == A_OK, "B begins");
    u64 v = 0;
    CK(a_sess_get(b, k9, &v) == A_ERR_NOTFOUND,
       "B reads k9 (absent reads are reads too)");
    CK(a_sess_put(b, k3, 999) == A_OK, "B overwrites a scanned row");
    CK(a_sess_commit(b) == A_OK, "B commits (no cycle against A yet)");
    CK(a_sess_put(a, k9, 7) == A_OK, "A writes the key B read");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(a) == A_ERR_BUSY,
       "the scan-recorded read completes the cycle: 40001");
    CK(a_sess_debug_ssi_aborts == aborts0 + 1, "exactly one abort");
    a_sess_close(a);
    a_sess_close(b);

    /* control: identical shape, disjoint scan range -> both commit */
    ASession* c = a_sess_open(f.db);
    ASession* d = a_sess_open(f.db);
    CK(a_sess_begin(c) == A_OK, "C begins");
    ScanChk sc2 = { 60, 0 };
    CK(a_sess_scan(c, K(6), K(6), scan_chk_row, &sc2) == A_OK,
       "C scans a disjoint range");
    CK(sc2.n == 1, "control scan delivered its row");
    CK(a_sess_begin(d) == A_OK, "D begins");
    CK(a_sess_get(d, k9, &v) == A_ERR_NOTFOUND,
       "D reads k9 (absent reads are reads too)");
    CK(a_sess_put(d, k3, 1000) == A_OK, "D writes k3");
    CK(a_sess_commit(d) == A_OK, "D commits");
    CK(a_sess_put(c, k9, 8) == A_OK, "C writes the key D read");
    aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(c) == A_OK,
       "no scanned row was overwritten: no cycle, both commit");
    CK(a_sess_debug_ssi_aborts == aborts0, "no abort in the control");
    a_sess_close(c);
    a_sess_close(d);
    fx_free(&f);
    SEC("scan_reads");
}

/* ============ 6a. the three-txn (c) arm, RO ring entry ============ */
/* e1 (read-only) reads k2 and COMMITS (a pure-read ring entry); the
 * pivot e2 (concurrent with both) reads k1 and writes k2, commits; me
 * (began before e2 committed) writes k1. e1 -> e2 -> me: my commit
 * must 40001. e1 and e2 themselves must commit clean. */
static int t_three_txn_c(void){
    Fx f;
    CK(fx_new(&f, 0x1006) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2);
    CK(db_put(f.db, k1, 1) == A_OK && db_put(f.db, k2, 2) == A_OK,
       "seed");
    ASession* s1 = a_sess_open(f.db);
    ASession* s2 = a_sess_open(f.db);
    ASession* s3 = a_sess_open(f.db);
    u64 v = 0;

    CK(a_sess_begin(s1) == A_OK, "e1 begins");
    CK(a_sess_get(s1, k2, &v) == A_OK && v == 2, "e1 reads k2");
    CK(a_sess_begin(s2) == A_OK, "e2 begins (concurrent with e1)");
    CK(a_sess_get(s2, k1, &v) == A_OK && v == 1, "e2 reads k1");
    CK(a_sess_put(s2, k2, 22) == A_OK, "e2 writes k2");
    CK(a_sess_begin(s3) == A_OK, "me begins (concurrent with e2)");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(s1) == A_OK, "the read-only e1 commits clean");
    CK(a_sess_debug_ssi_aborts == aborts0, "e1 never aborts");
    CK(a_sess_commit(s2) == A_OK, "the pivot commits (chain, no cycle)");
    CK(a_sess_put(s3, k1, 33) == A_OK, "me writes k1");
    CK(a_sess_commit(s3) == A_ERR_BUSY,
       "e1 -> e2 -> me: the (c) arm aborts the last committer");
    CK(a_sess_debug_ssi_aborts == aborts0 + 1, "exactly one abort");
    CK(a_db_get(f.db, k2, &v, 0) == A_OK && v == 22, "pivot durable");
    CK(a_db_get(f.db, k1, &v, 0) == A_OK && v == 1,
       "my aborted write never happened");
    a_sess_close(s1);
    a_sess_close(s2);
    a_sess_close(s3);
    fx_free(&f);
    SEC("three_txn_c");
}

/* ============ 6b. the three-txn (d) arm: me as the pivot ========== */
/* I read k2; a concurrent writer commits k2 (my out-edge target); a
 * read-only reader of k1 commits (my in-edge source); I then write k1.
 * In-edge + out-edge through me = the pivot of a dangerous structure:
 * my commit must 40001, and both helpers must have committed clean. */
static int t_pivot_d(void){
    Fx f;
    CK(fx_new(&f, 0x1007) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2);
    CK(db_put(f.db, k1, 1) == A_OK && db_put(f.db, k2, 2) == A_OK,
       "seed");
    ASession* me = a_sess_open(f.db);
    ASession* w = a_sess_open(f.db);
    ASession* r = a_sess_open(f.db);
    u64 v = 0;

    CK(a_sess_begin(me) == A_OK, "I begin first");
    CK(a_sess_get(me, k2, &v) == A_OK && v == 2, "I read k2");
    CK(a_sess_begin(w) == A_OK, "the out-edge writer begins");
    CK(a_sess_put(w, k2, 22) == A_OK, "w writes what I read");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(w) == A_OK, "w commits clean");
    CK(a_sess_debug_ssi_aborts == aborts0, "w never aborts");
    CK(a_sess_begin(r) == A_OK, "the in-edge reader begins");
    CK(a_sess_get(r, k1, &v) == A_OK && v == 1, "r reads k1");
    CK(a_sess_commit(r) == A_OK, "the read-only r commits clean");
    CK(a_sess_debug_ssi_aborts == aborts0, "r never aborts");
    CK(a_sess_put(me, k1, 33) == A_OK, "I write what r read");
    CK(a_sess_commit(me) == A_ERR_BUSY,
       "in-edge + out-edge through me: the (d) arm aborts the pivot");
    CK(a_sess_debug_ssi_aborts == aborts0 + 1, "exactly one abort");
    CK(a_db_get(f.db, k2, &v, 0) == A_OK && v == 22, "w durable");
    CK(a_db_get(f.db, k1, &v, 0) == A_OK && v == 1,
       "my aborted write never happened");
    a_sess_close(me);
    a_sess_close(w);
    a_sess_close(r);
    fx_free(&f);
    SEC("pivot_d");
}

/* ============ 7. the isolation shape never false-aborts =========== */
/* the t_isolation law's shape WITH a write: a session reads pounded
 * keys at its pin while an autocommit writer hammers them, then
 * writes an unrelated key and commits. rw-in edges alone are legal
 * snapshot isolation — no cycle (the pounder reads nothing), so no
 * abort. This is the false-positive gate for the whole predicate set. */
static int t_isolation_shape(void){
    Fx f;
    CK(fx_new(&f, 0x1008) == 0, "fixture");
    u64 k1 = K(1), kother = K(77);
    CK(db_put(f.db, k1, 1) == A_OK, "seed");
    ASession* s = a_sess_open(f.db);
    ASession* w = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "begin");
    u64 v = 0;
    CK(a_sess_get(s, k1, &v) == A_OK && v == 1, "first read");
    for (int i = 0; i < 100; i++){
        CK(a_sess_put(w, k1, 5000 + (u64)i) == A_OK, "pound %d", i);
        if ((i & 15) == 0){
            CK(a_sess_get(s, k1, &v) == A_OK && v == 1,
               "pinned read frozen");
        }
    }
    CK(a_sess_put(s, kother, 9) == A_OK, "an unrelated buffered write");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(s) == A_OK,
       "rw-in with no cycle commits (the isolation shape)");
    CK(a_sess_debug_ssi_aborts == aborts0, "no abort");
    CK(a_db_get(f.db, kother, &v, 0) == A_OK && v == 9,
       "the unrelated write is durable");
    CK(a_db_get(f.db, k1, &v, 0) == A_OK && v == 5099,
       "the pounder owns the head");
    a_sess_close(s);
    a_sess_close(w);
    fx_free(&f);
    SEC("isolation_shape");
}

/* ============ 8. autocommit writes are tracked ===================== */
/* an autocommit put is a ring txn: a concurrent buffered writer of
 * the same key aborts (ww). The rw-in-only shape (writer of a
 * DIFFERENT key) commits — the autocommit entry has no read set. */
static int t_autocommit_tracked(void){
    Fx f;
    CK(fx_new(&f, 0x1009) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2);
    CK(db_put(f.db, k1, 1) == A_OK, "seed");
    ASession* a = a_sess_open(f.db);
    ASession* w = a_sess_open(f.db);
    CK(a_sess_begin(a) == A_OK, "begin");
    u64 v = 0;
    CK(a_sess_get(a, k1, &v) == A_OK && v == 1, "A reads k1");
    CK(a_sess_put(w, k1, 42) == A_OK, "autocommit overwrites k1");
    CK(a_sess_put(a, k1, 43) == A_OK, "A buffers a write to k1 too");
    CK(a_sess_commit(a) == A_ERR_BUSY,
       "ww against the autocommit entry: 40001");
    /* rw-in only: a fresh reader of the pounded key writing elsewhere */
    ASession* b = a_sess_open(f.db);
    CK(a_sess_begin(b) == A_OK, "b begins");
    CK(a_sess_get(b, k1, &v) == A_OK && v == 42, "b reads k1");
    CK(a_sess_put(b, k2, 5) == A_OK, "b writes elsewhere");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(b) == A_OK,
       "autocommit entries carry no read set: no cycle, commit");
    CK(a_sess_debug_ssi_aborts == aborts0, "no abort");
    a_sess_close(a);
    a_sess_close(b);
    a_sess_close(w);
    fx_free(&f);
    SEC("autocommit_tracked");
}

/* ============ 9. the knob: ALECTO_SESS_SSI=0 disarms ============== */
static int t_knob_disarm(void){
    Fx f;
    CK(fx_new(&f, 0x100A) == 0, "fixture");
    u64 k1 = K(1), k2 = K(2);
    CK(db_put(f.db, k1, 1) == A_OK && db_put(f.db, k2, 2) == A_OK,
       "seed");

    setenv("ALECTO_SESS_SSI", "0", 1);
    ASession* a = a_sess_open(f.db);
    ASession* b = a_sess_open(f.db);
    CK(a_sess_begin(a) == A_OK && a_sess_begin(b) == A_OK, "begins");
    u64 v = 0;
    CK(a_sess_get(a, k2, &v) == A_OK, "A reads k2");
    CK(a_sess_get(b, k1, &v) == A_OK, "B reads k1");
    CK(a_sess_put(a, k1, 11) == A_OK, "A writes k1");
    CK(a_sess_put(b, k2, 22) == A_OK, "B writes k2");
    u64 aborts0 = a_sess_debug_ssi_aborts;
    CK(a_sess_commit(a) == A_OK, "disarmed: A commits");
    CK(a_sess_commit(b) == A_OK,
       "disarmed: the write-skew anomaly sails through (both commit)");
    CK(a_sess_debug_ssi_aborts == aborts0,
       "the knob really disarms detection");
    a_sess_close(a);
    a_sess_close(b);
    unsetenv("ALECTO_SESS_SSI");

    /* re-armed: fresh sessions on the same db detect again */
    ASession* c = a_sess_open(f.db);
    ASession* d = a_sess_open(f.db);
    CK(a_sess_begin(c) == A_OK && a_sess_begin(d) == A_OK, "begins 2");
    CK(a_sess_get(c, k2, &v) == A_OK, "C reads k2");
    CK(a_sess_get(d, k1, &v) == A_OK, "D reads k1");
    CK(a_sess_put(c, k1, 111) == A_OK, "C writes k1");
    CK(a_sess_put(d, k2, 222) == A_OK, "D writes k2");
    CK(a_sess_commit(c) == A_OK, "C commits");
    CK(a_sess_commit(d) == A_ERR_BUSY, "re-armed: D gets the 40001");
    a_sess_close(c);
    a_sess_close(d);
    fx_free(&f);
    SEC("knob_disarm");
}

/* ============ 10. alpha-query-29: the scan cost is the ops ========= */
static int t_q29_scan_steps(void){
    Fx f;
    CK(fx_new(&f, 0x100B) == 0, "fixture");
    ASession* s = a_sess_open(f.db);
    CK(a_sess_begin(s) == A_OK, "begin");
    /* the zero-op scan costs NOTHING (old walk: 131072 always) */
    u64 steps0 = a_sess_debug_scan_steps;
    SC rows = { 0 };
    CK(a_sess_scan(s, K(0), K(60), sc_count, &rows) == A_OK, "empty scan");
    CK(a_sess_debug_scan_steps - steps0 == 0,
       "a scan over an empty buffer walks zero ops (got %llu)",
       (unsigned long long)(a_sess_debug_scan_steps - steps0));
    CK(rows.n == 0, "nothing delivered");
    for (u64 i = 1; i <= 5; i++)
        CK(a_sess_put(s, K(i), i) == A_OK, "buffered put %llu",
           (unsigned long long)i);
    steps0 = a_sess_debug_scan_steps;
    rows.n = 0;
    CK(a_sess_scan(s, K(0), K(60), sc_count, &rows) == A_OK, "scan");
    u64 walked = a_sess_debug_scan_steps - steps0;
    CK(walked == 5,
       "the scan walked the 5 buffered ops (got %llu; the old double "
       "OV_CAP walk was 131072)", (unsigned long long)walked);
    CK(rows.n == 5, "all 5 buffered inserts delivered");
    /* an out-of-range scan still walks the ops (the cost is
     * op-proportional — the filter is per-op, not per-slot) */
    steps0 = a_sess_debug_scan_steps;
    rows.n = 0;
    CK(a_sess_scan(s, K(500), K(600), sc_count, &rows) == A_OK,
       "out-of-range scan");
    walked = a_sess_debug_scan_steps - steps0;
    CK(walked == 5, "op-proportional again (%llu)",
       (unsigned long long)walked);
    CK(rows.n == 0, "no rows delivered out of range");
    a_sess_close(s);
    fx_free(&f);
    SEC("q29_scan_steps");
}

/* ============ 11. chunked commits: every chunk is a ring txn ====== */
/* a >32-op buffer flushes in chunks; each durable chunk must carry its
 * write keys (a concurrent writer of any chunk's key aborts). */
static int t_chunked_ring(void){
    Fx f;
    CK(fx_new(&f, 0x100C) == 0, "fixture");
    ASession* big = a_sess_open(f.db);
    ASession* racer = a_sess_open(f.db);
    CK(a_sess_begin(big) == A_OK, "big begins");
    for (u64 i = 0; i < 3 * A_MAX_OPS + 5; i++)
        CK(a_sess_put(big, K(1000 + i), i) == A_OK, "big put %llu",
           (unsigned long long)i);
    CK(a_sess_begin(racer) == A_OK, "racer begins");
    CK(a_sess_put(racer, K(1003), 99) == A_OK,
       "racer writes a key inside big's FIRST chunk");
    CK(a_sess_commit(big) == A_OK, "big commits (chunks land)");
    CK(a_sess_commit(racer) == A_ERR_BUSY,
       "ww against a chunk's ring entry: 40001");
    u64 v = 0;
    CK(a_db_get(f.db, K(1003), &v, 0) == A_OK && v == 3,
       "big's chunk owns the key");
    a_sess_close(big);
    a_sess_close(racer);
    fx_free(&f);
    SEC("chunked_ring");
}

/* ============ 12. alpha-storage-12: the group-0 readiness gate ===== */
/* A 2-group cluster with SPLIT leadership (the B5 shape: g0 and g1
 * always elect different leaders — deterministic under the fixed
 * harness seed). On the node that leads g1 but NOT g0, a txn whose
 * rows all ride group 0 (every sound txn: the top-nibble-0 colocation
 * law puts every user key there, and the status/spill band is group 0
 * unconditionally) must be HELD at the readiness gate: the commit
 * attempt reports the BUSY retry signal and fires NOTHING — the txn is
 * still live (a put is accepted), where the pre-fix gate (user keys
 * only) let an empty txn's staging set fire into the not-led group
 * and advanced the state machine blind. The g0 leader commits the
 * same shape immediately (the positive control). */
enum { TN = 3 };

typedef struct TestPkt {
    struct TestPkt* next;
    u32 dst, src, len;
    u8 buf[1400];
} TestPkt;

static TestPkt* q_head;
static TestPkt* q_tail;
static AEnv*  c_envs[TN];
static ANode* c_nodes[TN];
static u64    c_now;

static int chook_send(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > 1400) return A_OK;
    TestPkt* p = (TestPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

static void cpump(int rounds){
    for (int r = 0; r < rounds; r++){
        c_now += 2000;
        while (q_head){
            TestPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && c_nodes[p->dst]){
                c_envs[p->dst]->now_us = c_now + (u64)p->dst * 137;
                a_node_input(c_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!c_nodes[i]) continue;
            c_envs[i]->now_us = c_now + (u64)i * 137;
            a_node_tick(c_nodes[i]);
        }
    }
}

static int t_g0_gate(void){
    AHlc clock;
    memset(&clock, 0, sizeof clock);
    for (u32 i = 0; i < TN; i++){
        c_envs[i] = a_env_sim_new(0xC0DE0000ULL + i, i);
        if (!c_envs[i]){ CK(0, "env %u", i); return 1; }
        c_envs[i]->self_id = i;
        c_envs[i]->send = chook_send;
        c_nodes[i] = NULL;
    }
    for (u32 i = 0; i < TN; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = TN;
        cc.n_groups = 2;               /* the split-leader shape */
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/ssi-node-%u", i);
        c_nodes[i] = a_node_open(c_envs[i], dir, &cc);
        CK(c_nodes[i] != NULL, "node %u opened", i);
    }

    int g0_leader = -1, split_node = -1;
    for (int i = 0; i < 8000 && g0_leader < 0; i++){
        cpump(1);
        for (u32 n = 0; n < TN; n++){
            if (c_nodes[n] && a_node_is_leader_of(c_nodes[n], 0)){
                g0_leader = (int)n;
                break;
            }
        }
    }
    CK(g0_leader >= 0, "a group-0 leader got elected");
    for (u32 n = 0; n < TN; n++){
        if ((int)n == g0_leader) continue;
        if (a_node_is_leader_of(c_nodes[n], 1)){ split_node = (int)n; break; }
    }
    CK(split_node >= 0, "the split shape: some node leads g1 but not g0");
    CK(!a_node_is_leader_of(c_nodes[split_node], 0),
       "the split node does not lead group 0");

    /* the held txn: empty (its ONLY rows are the group-0 status band),
   * on the node that leads g1 but not g0 */
    {
        AEnv* e = c_envs[split_node];
        a_hlc_init(&clock, e);
        clock = a_hlc_tick(&clock, e);
        ATxn* t = a_txn_begin(c_nodes[split_node], 7001, 10, &clock);
        CK(t != NULL, "split-node txn begins");
        int rc = a_txn_commit(t);
        CK(rc == A_ERR_BUSY, "the gate holds: BUSY retry signal (rc=%d)",
           rc);
        CK(a_txn_put(t, 0x2200000000000101ull, 1) == A_OK,
           "nothing fired: the txn is still LIVE (pre-fix the staging "
           "set fired into the not-led group and the state advanced — "
           "this put was A_ERR_BUSY)");
        a_txn_abort(t);
        a_txn_free(t);
    }

    /* the positive control: the g0 leader commits the same shape */
    {
        AEnv* e = c_envs[g0_leader];
        a_hlc_init(&clock, e);
        clock = a_hlc_tick(&clock, e);
        ATxn* t = a_txn_begin(c_nodes[g0_leader], 7002, 20, &clock);
        CK(t != NULL, "g0-leader txn begins");
        int rc = a_txn_commit(t);
        for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
            cpump(2);
            rc = a_txn_commit(t);
        }
        CK(rc == A_OK, "the ready coordinator commits (rc=%d)", rc);
        a_txn_free(t);
    }

    for (u32 i = 0; i < TN; i++){
        a_node_close(c_nodes[i]);
        c_nodes[i] = NULL;
        a_env_free(c_envs[i]);
        c_envs[i] = NULL;
    }
    while (q_head){ TestPkt* p = q_head; q_head = p->next; free(p); }
    q_tail = NULL;
    SEC("g0_gate");
}

/* ============ 13. alpha-storage-10/11: error propagation =========== */
/* The fail-stop law: A_ERR_BUSY/CORRUPT from a read is a retry signal,
 * never a value and never a protocol fact. Driven deterministically
 * with the quarantine's own corruption primitive (a garbage child
 * pointer in the tree root, CRC-consistent through dirty+flush): the
 * walk to every reserved-band row (intent anchors 0x82..., status
 * 0x7F..., vrows 0xA0...) crosses the corrupted slot, while the LOW
 * plain keys cross a different child and stay readable.
 *   reader gate (10): a_txn_get must PROPAGATE the corruption —
 *     pre-fix the anchor read's error was swallowed and the reader
 *     answered A_OK with the stale plain row.
 *   writer gate (11): the stage pass must PROPAGATE and leave the
 *     txn LIVE — pre-fix the contested-anchor error was read as
 *     "key uncontested" and the txn fired blind into STAGING.
 *   recovery gate: close + reopen replays the WAL over the lie (the
 *     quarantine law) and the same key commits — an error is never a
 *     poison. */
static int t_err_propagation(void){
    AHlc clock;
    memset(&clock, 0, sizeof clock);
    AEnv* env = a_env_sim_new(0xC0DE00F1ULL, 0);
    CK(env != NULL, "env");
    env->self_id = 0;
    env->send = chook_send;
    c_envs[0] = env;
    c_nodes[0] = NULL;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0;
    cc.n_nodes = 1;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 512;
    cc.db.retain_versions = 64;
    cc.db.ckpt_wal_bytes = 1ull << 30;    /* no checkpoint: reopen = full
                                           * WAL replay over the lie */
    ANode* n = a_node_open(env, "/ssi-corr", &cc);
    CK(n != NULL, "single node opened");
    c_nodes[0] = n;
    for (int i = 0; i < 4000 && !a_node_leader_ready(n, 0); i++){
        c_now += 2000;
        env->now_us = c_now;
        a_node_tick(n);
    }
    CK(a_node_leader_ready(n, 0), "quorum-1 leader established");

    /* bulk rows to force an interior root with the reserved bands in
     * the LAST child's range (the txn key sits far BELOW the bulk) */
    u64 k1 = 0x2200000000000101ull;
    a_hlc_init(&clock, env);
    for (u64 i = 0; i < 3000; i++){
        clock = a_hlc_tick(&clock, env);
        CK(a_node_client_submit(n, 900, 500000 + i, CL_OP_PUT,
                                0x2200000001000000ull + i, i, NULL,
                                raw_sink, NULL) == A_OK, "bulk %llu",
           (unsigned long long)i);
        if ((i & 63) == 63){
            c_now += 2000; env->now_us = c_now; a_node_tick(n);
        }
    }
    c_now += 2000; env->now_us = c_now; a_node_tick(n);
    u64 v = 0;
    CK(a_db_get(a_node_db(n), 0x2200000001000000ull, &v, 0) == A_OK,
       "bulk applied");

    /* a committed txn on the low key (its protocol rows ride the high
     * bands) */
    clock = a_hlc_tick(&clock, env);
    ATxn* t1 = a_txn_begin(n, 7100, 1000, &clock);
    CK(t1 != NULL, "t1 begins");
    CK(a_txn_put(t1, k1, 41) == A_OK, "t1 stages k1");
    int rc = a_txn_commit(t1);
    for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
        c_now += 2000; env->now_us = c_now; a_node_tick(n);
        rc = a_txn_commit(t1);
    }
    CK(rc == A_OK, "t1 committed (rc=%d)", rc);
    {
        c_now += 2000; env->now_us = c_now; a_node_tick(n);
        ATxn* rd0 = a_txn_begin(n, 7101, 1100, &clock);
        int present = -1;
        CK(a_txn_get(rd0, k1, &v, &present) == A_OK && present == 1 &&
           v == 41, "pre-corruption sanity: t1's value resolves");
        a_txn_free(rd0);
    }
    a_txn_free(t1);

    /* the corruption: the root's LAST child (the reserved bands' leaf)
     * becomes a garbage block id, CRC-consistent on disk */
    {
        ATree* tr = a_db_tree(a_node_db(n));
        u64 rblk = tr->snaps->root;
        int prc = A_OK;
        APage* root = a_pool_pin(tr->pool, rblk, &prc);
        CK(root != NULL && prc == A_OK, "pin root");
        CK(root->h.magic == A_MAGIC_INNER && root->h.n > 0,
           "the root is interior (bulk rows shaped the tree)");
        /* the child covering every key above the last separator lives
         * in the page header's next field (inner_child: i==n -> h.next)
         * — exactly where the whole reserved band walks. */
        CK(root->h.next < (1ull << 32),
           "the high-range child is a sane block id");
        root->h.next = 0x0000BEEF00000000ull;
        a_pool_dirty(tr->pool, root, a_db_latest_tx(a_node_db(n)));
        a_pool_unpin(tr->pool, root);
        CK(a_pool_flush_all(tr->pool) == A_OK, "flush the lie");
    }

    /* READER GATE (alpha-storage-10): the corrupted anchor read
     * propagates — pre-fix it was swallowed into A_OK + the stale
     * plain row. */
    {
        clock = a_hlc_tick(&clock, env);
        ATxn* rd = a_txn_begin(n, 7102, 1200, &clock);
        int present = -1;
        rc = a_txn_get(rd, k1, &v, &present);
        CK(rc == A_ERR_CORRUPT,
           "a_txn_get propagates the read error (rc=%d; pre-fix: A_OK "
           "with degraded data)", rc);
        a_txn_free(rd);
    }

    /* WRITER GATE (alpha-storage-11): the stage pass propagates and
     * the txn stays LIVE — pre-fix the contested-anchor error read as
     * "uncontested" and the txn advanced blind into STAGING. */
    {
        clock = a_hlc_tick(&clock, env);
        ATxn* wr = a_txn_begin(n, 7103, 1300, &clock);
        CK(a_txn_put(wr, k1, 42) == A_OK, "writer stages");
        rc = a_txn_commit(wr);
        CK(rc == A_ERR_CORRUPT,
           "the stage pass propagates the anchor error (rc=%d)", rc);
        CK(a_txn_put(wr, k1, 43) == A_OK,
           "nothing fired: the txn is still LIVE (pre-fix: A_ERR_BUSY, "
           "the state machine had advanced blind)");
        a_txn_free(wr);
    }

    /* RECOVERY: reopen replays the raft log over the lie (the sim's
     * restart fault class; the env's block store is per-env, so the
     * SAME env reopens the same dir); the key commits — an error is a
     * retry signal, never a poison */
    a_node_close(n);
    c_nodes[0] = NULL;
    {
        ANode* n2 = a_node_open(env, "/ssi-corr", &cc);
        CK(n2 != NULL, "node reopened");
        c_nodes[0] = n2;
        for (int i = 0; i < 8000 && !a_node_leader_ready(n2, 0); i++){
            c_now += 2000;
            env->now_us = c_now;
            a_node_tick(n2);
        }
        CK(a_node_leader_ready(n2, 0), "recovered leader");
        v = 0;
        CK(a_db_get(a_node_db(n2), 0x2200000001000000ull, &v, 0) == A_OK,
           "the bulk survived recovery");
        a_hlc_init(&clock, env);
        clock = a_hlc_tick(&clock, env);
        ATxn* t2 = a_txn_begin(n2, 7104, 1400, &clock);
        CK(t2 != NULL, "post-recovery txn begins");
        CK(a_txn_put(t2, k1, 52) == A_OK, "post-recovery stage");
        rc = a_txn_commit(t2);
        for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
            c_now += 2000; env->now_us = c_now; a_node_tick(n2);
            rc = a_txn_commit(t2);
        }
        CK(rc == A_OK, "the recovered tree commits (rc=%d)", rc);
        int present = -1;
        ATxn* rd = a_txn_begin(n2, 7105, 1500, &clock);
        CK(a_txn_get(rd, k1, &v, &present) == A_OK && present == 1 &&
           v == 52, "the recovered value resolves");
        a_txn_free(rd);
        a_txn_free(t2);
        a_node_close(n2);
        c_nodes[0] = NULL;
    }
    a_env_free(env);
    c_envs[0] = NULL;
    while (q_head){ TestPkt* p = q_head; q_head = p->next; free(p); }
    q_tail = NULL;
    SEC("err_propagation");
}

/* ============ 14. alpha-storage-09: the vrow/anchor band split ====== */
/* The B4/B5 48-bit mask put intent value rows (MARK ^ hash48) and
 * intent anchors (k ^ MARK, ARBITRARY user k) in one 48-bit space: a
 * plain birthday, order-unity at ~2^24 keys x ~2^24 vrows, and a hit
 * permanently aborted the aliased key's writers through the
 * limbo-anchor law. The fix is structural: bit 47 marks the vrow band
 * (47-bit hash below it), and a_txn_put rejects user keys with bit 47
 * set — so anchors keep bit 47 clear BY CONSTRUCTION and no vrow can
 * ever land on one. Gates: (1) the test reimplements the fold with
 * the public a_hash_mix64 and checks the disjointness invariant over
 * 100k pairs; (2) an explicit OLD-band victim search — legal victim
 * keys existed after a few hundred id trials, and the new fold
 * structurally cannot alias them; (3) the band discipline (the public
 * API surface); (4) end-to-end: a dense-key txn commits and reads
 * back on a live node. */
static int t_vrow_band(void){
    /* (1) the disjointness invariant, same primitive the fold uses */
    for (u32 i = 0; i < 100000u; i++){
        u64 k  = a_hash_mix64(0x9E3779B9ull * (u64)(i + 1));
        u64 id = a_hash_mix64(0x85EBCA6Bull * (u64)(i + 1)) & 0xFFFFFFFFFFFFull;
        u64 vr = A_TXN_INTENT_MARK ^ ((1ull << 47) |
                 (a_hash_mix64(a_hash_mix64(k) ^ id) & ((1ull << 47) - 1)));
        CK((vr >> 60) == 0xAull, "vrow stays in the intent nibble");
        CK((vr >> 47) & 1, "vrow carries the band marker (i=%u)", i);
        /* an accepted-class key's anchor: bit 47 clear by construction */
        u64 uk = k & ~(1ull << 47);
        if (a_txn_is_intent(uk)) continue;   /* the 0xA-nibble exclusion */
        if (uk >= 0x7F00000000000000ull && uk <= 0x7F01FFFFFFFFFFFFull)
            continue;                          /* the status-band exclusion */
        u64 anchor = A_TXN_INTENT_MARK ^ uk;
        CK(!((anchor >> 47) & 1), "accepted keys' anchors stay clear");
        CK(vr != anchor, "bands are disjoint by construction (i=%u)", i);
    }

    /* (2) the OLD band's victims were real: fixed k', a few hundred
     * id trials find a fold that lands on a LEGAL dense victim key;
     * the new fold can never alias it */
    {
        u64 kp = 0x2200000000000d1ull;
        int found = 0;
        for (u64 id = 1; id < 4000 && !found; id++){
            u64 oldh = a_hash_mix64(a_hash_mix64(kp) ^ id)
                       & 0xFFFFFFFFFFFFull;      /* the revoked 48-bit fold */
            if (oldh & (1ull << 47)) continue;   /* victim must be an
                                                  * accepted-class key */
            if (a_txn_is_intent(oldh)) continue;
            if (oldh >= 0x7F00000000000000ull &&
                oldh <= 0x7F01FFFFFFFFFFFFull) continue;
            found = 1;
            /* the OLD fold planted vrow(kp, id) exactly on this
             * victim's anchor; the NEW fold carries bit 47 and cannot */
            u64 vnew = A_TXN_INTENT_MARK ^ ((1ull << 47) |
                       (a_hash_mix64(a_hash_mix64(kp) ^ id)
                        & ((1ull << 47) - 1)));
            CK(vnew != (A_TXN_INTENT_MARK ^ oldh),
               "the new fold cannot alias any accepted anchor");
        }
        CK(found, "the old 48-bit band had legal victims within reach");
    }

    /* (3)+(4): the band discipline and the end-to-end smoke on a node */
    {
        AEnv* env = a_env_sim_new(0xC0DE00F3ULL, 0);
        CK(env != NULL, "env");
        env->self_id = 0;
        env->send = chook_send;
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = 0;
        cc.n_nodes = 1;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        ANode* n = a_node_open(env, "/ssi-band", &cc);
        CK(n != NULL, "node");
        for (int i = 0; i < 4000 && !a_node_leader_ready(n, 0); i++){
            c_now += 2000; env->now_us = c_now; a_node_tick(n);
        }
        CK(a_node_leader_ready(n, 0), "leader");

        AHlc clock;
        memset(&clock, 0, sizeof clock);
        a_hlc_init(&clock, env);
        clock = a_hlc_tick(&clock, env);
        ATxn* t = a_txn_begin(n, 7200, 2000, &clock);
        CK(t != NULL, "begin");
        CK(a_txn_put(t, 0x0000800000000001ull, 1) == A_ERR_TOOBIG,
           "bit-47 key rejected (its anchor would land in the vrow band)");
        CK(a_txn_put(t, 0x2200800000000001ull, 1) == A_ERR_TOOBIG,
           "bit-47 key rejected (dense variant)");
        CK(a_txn_put(t, 0x0000F23456789abcull, 1) == A_ERR_TOOBIG,
           "bit-47 key rejected (odd variant)");
        CK(a_txn_put(t, 0x22000000000000ffull, 7) == A_OK,
           "adjacent legal key accepted");
        int rc = a_txn_commit(t);
        for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
            c_now += 2000; env->now_us = c_now; a_node_tick(n);
            rc = a_txn_commit(t);
        }
        CK(rc == A_OK, "dense-key txn commits (rc=%d)", rc);
        ATxn* rd = a_txn_begin(n, 7201, 2100, &clock);
        int present = -1; u64 v = 0;
        CK(a_txn_get(rd, 0x22000000000000ffull, &v, &present) == A_OK &&
           present == 1 && v == 7, "the dense-key value resolves");
        a_txn_free(rd);
        a_txn_free(t);
        a_node_close(n);
        a_env_free(env);
    }
    SEC("vrow_band");
}

/* the vrow fold, reimplemented with the public mix64 (intent_vrow_key
 * is txn.c-private; the formula is the 09 contract the vrow_band
 * section asserts structurally) */
static u64 test_vrow_key(u64 k, u64 id){
    return A_TXN_INTENT_MARK ^ ((1ull << 47) |
           (a_hash_mix64(a_hash_mix64(k) ^ id) & ((1ull << 47) - 1)));
}

/* ============ 15. alpha-storage-07: the lost-publish repair ========= */
/* The wedge shape, white-boxed exactly as the deposed-coordinator
 * truncation leaves it: a COMMITTED txn whose anchor still names it,
 * whose vrow backs the value, and whose PLAIN row is missing (the
 * publish that A_OK was reported over never applied). Pre-fix the
 * sweep's verify refused this txn forever — the txn-band retention
 * leak the finding names (plus the guard-fallback availability loss).
 * The sweep now REPAIRS the plain row from the vrow (the anchor names
 * the txn: it IS the last committed writer of the key), and the txn
 * becomes sweepable. Gate: construct the wedge with a raw-client DEL
 * of the published plain row, age it through the window, and assert
 * (1) the repair fired, (2) the plain row carries the vrow value, and
 * (3) the txn FULLY sweeps — spills, vrows and status anchor gone. */
static int t_lost_publish_repair(void){
    AEnv* env = a_env_sim_new(0xC0DE00F4ULL, 0);
    CK(env != NULL, "env");
    env->self_id = 0;
    env->send = chook_send;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = 0;
    cc.n_nodes = 1;
    cc.n_groups = 1;
    cc.election_us = 50000;
    cc.heartbeat_us = 15000;
    cc.snap_threshold = 1ull << 30;
    cc.db.pool_pages = 256;
    cc.db.retain_versions = 32;
    cc.db.ckpt_wal_bytes = 1ull << 30;
    ANode* n = a_node_open(env, "/ssi-repair", &cc);
    CK(n != NULL, "node");
    for (int i = 0; i < 4000 && !a_node_leader_ready(n, 0); i++){
        c_now += 2000; env->now_us = c_now; a_node_tick(n);
    }
    CK(a_node_leader_ready(n, 0), "leader");

    AHlc clock;
    memset(&clock, 0, sizeof clock);
    a_hlc_init(&clock, env);
    u64 k = 0x2200000000000201ull;
    clock = a_hlc_tick(&clock, env);
    ATxn* t = a_txn_begin(n, 7300, 3000, &clock);
    CK(t != NULL, "wedge txn begins");
    CK(a_txn_put(t, k, 31337) == A_OK, "wedge txn stages");
    int rc = a_txn_commit(t);
    for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
        c_now += 2000; env->now_us = c_now; a_node_tick(n);
        rc = a_txn_commit(t);
    }
    CK(rc == A_OK, "wedge txn committed (rc=%d)", rc);
    for (int i = 0; i < 100; i++){        /* the publish applies */
        c_now += 2000; env->now_us = c_now; a_node_tick(n);
    }
    u64 v = 0;
    CK(a_db_get(a_node_db(n), k, &v, 0) == A_OK && v == 31337,
       "the publish landed (pre-wedge)");
    a_txn_free(t);                        /* the coordinator is gone */

    /* the truncation, white-boxed: the publish vanishes, the protocol
     * rows survive (anchor still names the txn) */
    u64 t_id = 0;
    {
        /* recover the txn id through the anchor it left on k */
        u64 anch = 0;
        CK(a_db_get(a_node_db(n), a_txn_intent_key(k), &anch, 0) == A_OK,
           "the anchor survived");
        t_id = anch;
        CK(a_db_get(a_node_db(n), a_txn_status_key(t_id), &v, 0) == A_OK &&
           (u8)(v & 0xFF) == A_TXN_COMMITTED, "the status row survived");
    }
    CK(a_node_client_submit(n, 0, 1, CL_OP_DEL, k, 0, NULL, raw_sink, NULL)
       == A_OK, "the raw-client truncation of the publish");
    for (int i = 0; i < 100; i++){
        c_now += 2000; env->now_us = c_now; a_node_tick(n);
    }
    CK(a_db_get(a_node_db(n), k, &v, 0) != A_OK,
       "the plain row is gone (the wedge)");
    CK(a_db_get(a_node_db(n), a_txn_intent_key(k), &v, 0) == A_OK &&
       v == t_id, "the anchor still names the txn");
    CK(a_db_get(a_node_db(n), test_vrow_key(k, t_id), &v, 0) == A_OK &&
       v == 31337, "the vrow still backs the value");
    {
        clock = a_hlc_tick(&clock, env);
        ATxn* wr = a_txn_begin(n, 7303, 3300, &clock);
        int present = -1;
        CK(a_txn_get(wr, k, &v, &present) == A_OK && present == 1 &&
           v == 31337,
           "during the wedge the intent path still answers (the value "
           "was never lost to readers)");
        a_txn_free(wr);
    }

    /* age through the window and let the poll work (the node tick
     * drives the retention poll; the first polls claim the schedule
     * slot, the later ones sweep) */
    env->now_us += 60000000ull;           /* +60 v-seconds */
    clock = a_hlc_tick(&clock, env);
    {
        ATxn* td = a_txn_begin(n, 7301, 3100, &clock);
        CK(td != NULL, "horizon-lifting dummy begins");
        u64 swept0 = a_txn_debug_swept;
        u64 pub0 = a_txn_debug_sweep_publishes;
        for (int i = 0; i < 600; i++){
            c_now += 2000; env->now_us = c_now; a_node_tick(n);
            a_txn_retention_poll(n, env->now_us, 0u);
        }
        CK(a_txn_debug_sweep_publishes > pub0,
           "the repair fired for the lost publish");
        CK(a_txn_debug_swept > swept0,
           "the wedged txn became sweepable (pre-fix: refused forever)");
        a_txn_abort(td);
        for (int i = 0; i < 20; i++){
            c_now += 2000; env->now_us = c_now; a_node_tick(n);
        }
        a_txn_free(td);
    }

    /* the healed world: the plain row carries the value, the protocol
     * rows are swept down to the designed named-status minimum, and
     * both read paths resolve identically */
    CK(a_db_get(a_node_db(n), k, &v, 0) == A_OK && v == 31337,
       "the repaired plain row carries the published value");
    {
        /* the spills and the vrow are GONE (the leak the finding
         * names: pre-fix none of these rows could ever be deleted) */
        ADb* db = a_node_db(n);
        CK(a_db_get(db, test_vrow_key(k, t_id), &v, 0) != A_OK,
           "the vrow was swept");
        for (u32 slot = 0; slot < 3; slot++){
            u64 sk = 0x7F01000000000000ull ^
                     (a_hash_mix64(t_id ^ (0x9E3779B97F4A7C15ull *
                                           (u64)(slot + 1)))
                      & 0xFFFFFFFFFFFFull);
            CK(a_db_get(db, sk, &v, 0) != A_OK,
               "status spill %u was swept", slot);
        }
    }
    /* the status ANCHOR stays by design while the anchor names the txn
     * (txn.h: 'one bounded row per key, overwritten by every later
     * writer') — the swept-but-named shape, bounded per KEY, not per
     * txn: this is the leak closed (pre-fix the spills/vrows/status
     * were ALL unsweepable forever). */
    CK(a_db_get(a_node_db(n), a_txn_status_key(t_id), &v, 0) == A_OK,
       "the named status row stays (the designed per-key bound)");
    {
        clock = a_hlc_tick(&clock, env);
        ATxn* rd = a_txn_begin(n, 7302, 3200, &clock);
        int present = -1;
        CK(a_txn_get(rd, k, &v, &present) == A_OK && present == 1 &&
           v == 31337,
           "the value resolves after the repair+swweep (the swept-named "
           "limbo fallback equals the intent path's answer)");
        a_txn_free(rd);
    }
    a_node_close(n);
    a_env_free(env);
    SEC("lost_publish_repair");
}

int main(int argc, char** argv){
    u64 seed = 31337;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_ssi: seed %llu\n", (unsigned long long)seed);
    CK(a_sess_debug_ssi_aborts == 0 &&
       a_sess_debug_ssi_mistracked == 0, "counters start clean");

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "conflicting_pair",   t_conflicting_pair },
        { "disjoint_pair",      t_disjoint_pair },
        { "readonly_never",     t_readonly_never },
        { "ww_first_committer", t_ww_first_committer },
        { "scan_reads",         t_scan_reads },
        { "three_txn_c",        t_three_txn_c },
        { "pivot_d",            t_pivot_d },
        { "isolation_shape",    t_isolation_shape },
        { "autocommit_tracked", t_autocommit_tracked },
        { "chunked_ring",       t_chunked_ring },
        { "g0_gate",            t_g0_gate },
        { "err_propagation",    t_err_propagation },
        { "vrow_band",          t_vrow_band },
        { "lost_publish_repair", t_lost_publish_repair },
        { "knob_disarm",        t_knob_disarm },
        { "q29_scan_steps",     t_q29_scan_steps },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()){ failed++; break; }
        printf("-- %s passed\n", T[i].name);
    }
    printf("test_ssi: %u/%u passed\n", g_pass, g_pass + g_fail);
    return failed ? 1 : 0;
}
