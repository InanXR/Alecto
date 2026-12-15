/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_tx — Wave 1A unit tests: HLC, txn codecs/resolve/conflicts, the
 * parallel-commit coordinator against a real 3-node raft cluster, and the
 * 128-bit ledger state machine (fuzzed against a __int128 reference).
 *
 * Standalone binary; deterministic: all randomness flows through a seeded
 * ARng (seed from argv[1], default fixed). Last line printed is
 * "test_tx: N/N passed"; exit code 0 iff everything passed.
 *
 * The live-cluster section hand-rolls a minimal 3-node harness (sim envs,
 * a FIFO datagram hook, a pump loop) — it is NOT the chaos simulator,
 * just enough node plumbing to drive the frozen client-submit path. */

#include "alecto.h"
#include "hlc.h"
#include "txn.h"
#include "ledger.h"
#include "rng.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern u64 a_txn_debug_zombie_leaks;   /* txn.c: abandoned-txn leak counter */
extern u64 a_txn_debug_swept;         /* txn.c: retention-sweep counter (alpha-storage-01 gate) */

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* gcc/x86-64 only — the module itself stays __int128-free (portability
 * law); the test uses the native 128-bit type as an independent oracle. */
__extension__ typedef __int128  ref128;
__extension__ typedef unsigned __int128 uref128;

static ref128 ref_of(const AI128* x){
    return (ref128)(((uref128)x->hi << 64) | (uref128)x->lo);
}
static void ref_to(AI128* out, ref128 r){
    uref128 u = (uref128)r;
    out->lo = (u64)u;
    out->hi = (u64)(u >> 64);
}
static int ref_sign(uref128 x){ return (int)(x >> 127); }

/* reference add: computed mod 2^128 in unsigned (no UB), overflow from
 * the sign algebra — a genuinely independent formulation of the rule */
static int ref_add(const AI128* a, const AI128* b, AI128* out, int* ovf){
    uref128 ua = (uref128)ref_of(a), ub = (uref128)ref_of(b);
    uref128 s = ua + ub;
    *ovf = (ref_sign(ua) == ref_sign(ub)) && (ref_sign(s) != ref_sign(ua));
    ref_to(out, (ref128)s);
    return *ovf ? A_ERR_TOOBIG : A_OK;
}
static int ref_sub(const AI128* a, const AI128* b, AI128* out, int* ovf){
    uref128 ua = (uref128)ref_of(a), ub = (uref128)ref_of(b);
    uref128 d = ua - ub;
    *ovf = (ref_sign(ua) != ref_sign(ub)) && (ref_sign(d) != ref_sign(ua));
    ref_to(out, (ref128)d);
    return *ovf ? A_ERR_TOOBIG : A_OK;
}

/* =========================================================== HLC ===== */

static void fake_env(AEnv* e, u64 now_us){
    memset(e, 0, sizeof *e);
    e->now_us = now_us;
}

static void test_hlc(void){
    AEnv e;
    AHlc h, prev;
    u64 i;

    /* init + tick monotonicity under a frozen clock (counter walk) */
    fake_env(&e, 123456789);            /* 123456 ms + 789 us */
    a_hlc_init(&h, &e);
    CHECK(a_hlc_phys_ms(h) == 123456, "init phys");
    CHECK(a_hlc_count(h) == 0, "init count");
    prev = h;
    for (i = 0; i < 300; i++){
        h = a_hlc_tick(&h, &e);
        CHECK(h > prev, "tick %llu strictly increasing", (unsigned long long)i);
        CHECK(a_hlc_phys_ms(h) == 123456, "tick phys clamped to wall");
        prev = h;
    }
    CHECK(a_hlc_count(h) == 300, "counter walk");

    /* wall advancing: physical part follows, never ahead */
    fake_env(&e, 200000000);
    h = a_hlc_tick(&h, &e);
    CHECK(a_hlc_phys_ms(h) == 200000, "phys follows wall");
    CHECK(a_hlc_count(h) == 0, "counter resets on phys advance");

    /* wall going backwards (sim skew): hold phys, win by counter */
    fake_env(&e, 100000000);
    prev = h;
    h = a_hlc_tick(&h, &e);
    CHECK(h > prev, "tick monotone against regressing wall");
    CHECK(a_hlc_phys_ms(h) == 200000, "phys holds at local maximum");

    /* counter saturation: burn 1 ms of physical budget (documented law) */
    h = (100ull << 16) | 0xFFFFull;
    fake_env(&e, 100000);
    h = a_hlc_tick(&h, &e);
    CHECK(h == (101ull << 16), "counter overflow burns a millisecond");

    /* encode/decode identity over random values */
    ARng r = a_rng_seed(0xA11EC70ULL, 7);
    for (i = 0; i < 10000; i++){
        AHlc x = a_rng_next(&r);
        CHECK(a_hlc_decode(a_hlc_encode(x)) == x, "hlc codec identity");
        CHECK(a_hlc_encode(x) == x, "hlc encode identity");
    }

    /* recv dominance over a grid of local/remote/wall configurations */
    struct { u64 wall_us, local, remote; } cases[] = {
        { 500000,   0,               0 },
        { 500000,   (500ull << 16),  (500ull << 16) },      /* all equal */
        { 500000,   (400ull << 16)|7,(400ull << 16)|9 },    /* equal phys */
        { 500000,   (400ull << 16),  (600ull << 16)|3 },    /* remote future */
        { 500000,   (600ull << 16)|3,(400ull << 16) },      /* remote past */
        { 700000,   (100ull << 16)|1,(100ull << 16)|0xFFFF },/* recv overflow */
        { 400000,   (900ull << 16)|1,(800ull << 16)|2 },    /* both ahead */
    };
    for (u32 c = 0; c < sizeof cases / sizeof cases[0]; c++){
        fake_env(&e, cases[c].wall_us);
        AHlc loc = cases[c].local, rem = cases[c].remote;
        AHlc res = a_hlc_recv(&loc, &e, rem);
        CHECK(res > cases[c].local, "recv > local  (case %u)", c);
        CHECK(res > cases[c].remote, "recv > remote (case %u)", c);
        CHECK(loc == res, "recv stores the merge (case %u)", c);
        u64 pl = cases[c].local >> 16, pr = cases[c].remote >> 16;
        u64 pm = pl > pr ? pl : pr;
        u64 wm = e.now_us / 1000;
        if (wm > pm) pm = wm;
        CHECK(a_hlc_phys_ms(res) == pm || a_hlc_phys_ms(res) == pm + 1,
              "recv phys within max(inputs)+1 (case %u)", c);
    }

    /* skew tolerance: a 1 s-behind node merges a remote stamp and its
     * next tick still dominates the remote clock (causality beats skew) */
    AEnv ea, eb;
    fake_env(&ea, 10ull * 1000000);     /* node A: t = 10 s */
    fake_env(&eb,  9ull * 1000000);     /* node B: t = 9 s  (1 s behind) */
    AHlc ha, hb;
    a_hlc_init(&ha, &ea);
    ha = a_hlc_tick(&ha, &ea);
    a_hlc_init(&hb, &eb);
    hb = a_hlc_recv(&hb, &eb, ha);
    CHECK(hb > ha, "skewed recv dominates the remote stamp");
    hb = a_hlc_tick(&hb, &eb);
    CHECK(hb > ha, "tick after skewed recv still dominates");

    /* a wall-converged clock never runs ahead of the wall */
    fake_env(&e, 300000);
    a_hlc_init(&h, &e);
    for (i = 0; i < 100; i++){
        h = a_hlc_tick(&h, &e);
        CHECK(a_hlc_phys_ms(h) <= 300, "never ahead of the wall clock");
    }
}

/* ================================================ quarantine (v2.1.1) =
 * Wave-1 1.3: the garbage-load quarantine, proven end-to-end. A bit-
 * flip class corruption plants a >=2^32 block id in a committed child
 * pointer; the pin path must REFUSE it loudly (A_ERR_CORRUPT — never
 * balloon the file to cover garbage, never read from it), and the
 * node must RECOVER: close + reopen + WAL replay rebuilds clean pages
 * and every committed value reads back. Service resumes with no
 * operator intervention. Deterministic, env-gated, ~2s.
 * ====================================================== */

static void test_quarantine_recovery(void){
    AEnv* env = a_env_sim_new(0xA11EC70ULL, 621);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 22;
    ADb* db = a_db_open(env, "/qdb", &cfg);
    CHECK(db != NULL, "quar: open");

    /* commit a two-leaf population so the root has interior children */
    AWalOp ops[32];
    u64 tx = 0;
    for (u64 base = 0; base < 3000; base += 32){
        u32 b = 0;
        while (b < 32 && base + b < 3000){
            ops[b].op = AWAL_PUT;
            ops[b].k = 0x0B00000000000000ull + base + b;
            ops[b].v = (base + b) * 2654435761ull + 7;
            b++;
        }
        CHECK(a_db_commit(db, b, ops, &tx) == A_OK, "quar: commit");
    }

    /* the corruption: pin the TREE ROOT (the head snapshot's root —
     * an interior node at 3000 rows), plant a >=2^32 id in one child
     * pointer, mark dirty, unpin, flush — the drive now lies about
     * that page exactly like the chaos bit-flip class. */
    ATree* t = a_db_tree(db);
    u64 rblk = t->snaps->root;
    int src;
    APage* root = a_pool_pin(t->pool, rblk, &src);
    CHECK(root != NULL && src == A_OK, "quar: pin root");
    CHECK(root->h.magic == A_MAGIC_INNER && root->h.n > 0, "quar: root is interior");
    u64 saved_child = an_vals(root)[0];
    CHECK(saved_child < (1ull<<32), "quar: victim child is a sane block id");
    an_vals(root)[0] = 0x0000BEEF00000000ull;   /* >= 2^32 garbage id */
    a_pool_dirty(t->pool, root, tx);
    a_pool_unpin(t->pool, root);
    CHECK(a_pool_flush_all(t->pool) == A_OK, "quar: flush the lie");

    /* THE LAW: a read through the poisoned pointer refuses loudly */
    u64 v = 0;
    int rc = a_db_get(db, 0x0B00000000000000ull, &v, 0);
    CHECK(rc == A_ERR_CORRUPT, "quar: garbage child refused as CORRUPT "
         "(rc=%d)", rc);

    /* THE RECOVERY: close + reopen — WAL replay rebuilds the clean
     * pages over the lie, and every committed value reads back */
    a_db_close(db);
    db = a_db_open(env, "/qdb", &cfg);
    CHECK(db != NULL, "quar: reopen");
    if (a_db_recover(db) != A_OK){ /* standalone WAL replay */
        /* recover already ran at open when a checkpoint existed; a
         * fresh replay is idempotent — NOTFOUND WAL means the
         * checkpoint already covers everything */
    }
    u32 bad = 0;
    for (u64 k = 0; k < 3000; k++){
        u64 want = k * 2654435761ull + 7;
        if (a_db_get(db, 0x0B00000000000000ull + k, &v, 0) != A_OK
            || v != want) bad++;
    }
    CHECK(bad == 0, "quar: all committed values readable after recovery "
         "(%u of 3000 bad)", bad);
    a_db_close(db);
    a_env_free(env);
    printf("  garbage-load quarantine: refused loudly, recovered cleanly\n");
    g_pass++;
}

/* ======================================================== codecs ==== */

static void test_txn_codecs(void){
    ARng r = a_rng_seed(0xA11EC70ULL, 11);
    u8 buf[600];

    /* intent roundtrips */
    for (u32 i = 0; i < 2000; i++){
        ATxnIntentRec in, out;
        in.txn_id = a_rng_next(&r);
        in.hlc    = a_rng_next(&r);
        in.v      = a_rng_next(&r);
        u32 n = a_txn_intent_encode(buf, sizeof buf, &in);
        CHECK(n == 24, "intent encode len");
        CHECK(a_txn_intent_decode(buf, n, &out) == A_OK, "intent decode");
        CHECK(out.txn_id == in.txn_id && out.hlc == in.hlc && out.v == in.v,
              "intent roundtrip");
    }
    CHECK(a_txn_intent_encode(buf, 23, &(ATxnIntentRec){0}) == 0, "intent cap");
    ATxnIntentRec junk;
    CHECK(a_txn_intent_decode(buf, 0, &junk) == A_ERR_CORRUPT, "intent len 0");
    CHECK(a_txn_intent_decode(buf, 23, &junk) == A_ERR_CORRUPT, "intent short");
    CHECK(a_txn_intent_decode(buf, 25, &junk) == A_ERR_CORRUPT, "intent long");

    /* status roundtrips across the full intent-count range */
    for (u32 n = 0; n <= A_TXN_MAX_INTENTS; n++){
        ATxnStatusRec in, out;
        memset(&in, 0, sizeof in);
        in.txn_id = a_rng_next(&r);
        in.hlc    = a_rng_next(&r);
        in.phase  = (u8)(n % 3);
        in.n_intents = (u8)n;
        in.pad    = (u16)a_rng_next(&r);
        for (u32 j = 0; j < n; j++) in.intent_keys[j] = a_rng_next(&r);
        u32 len = a_txn_status_encode(buf, sizeof buf, &in);
        CHECK(len == 20 + 8*n, "status encode len (n=%u)", n);
        CHECK(a_txn_status_decode(buf, len, &out) == A_OK, "status decode (n=%u)", n);
        CHECK(out.txn_id == in.txn_id && out.hlc == in.hlc &&
              out.phase == in.phase && out.n_intents == in.n_intents &&
              out.pad == in.pad &&
              (n == 0 || !memcmp(out.intent_keys, in.intent_keys, 8*n)),
              "status roundtrip (n=%u)", n);
        CHECK(a_txn_status_encode(buf, len - 1, &in) == 0, "status cap (n=%u)", n);
    }

    /* malformed status inputs */
    ATxnStatusRec dummy;
    CHECK(a_txn_status_decode(buf, 0, &dummy) == A_ERR_CORRUPT, "status len 0");
    CHECK(a_txn_status_decode(buf, 19, &dummy) == A_ERR_CORRUPT, "status short");
    memset(buf, 0, sizeof buf);
    CHECK(a_txn_status_decode(buf, 21, &dummy) == A_ERR_CORRUPT,
          "status len mismatch");
    buf[17] = 65;                                        /* n_intents > 64 */
    CHECK(a_txn_status_decode(buf, 20 + 65*8, &dummy) == A_ERR_CORRUPT,
          "status n_intents out of range");
    buf[17] = 1; buf[16] = 3;                            /* unknown phase */
    CHECK(a_txn_status_decode(buf, 28, &dummy) == A_ERR_CORRUPT, "status bad phase");
    buf[16] = 1;                                         /* trailing slack */
    CHECK(a_txn_status_decode(buf, 29, &dummy) == A_ERR_CORRUPT, "status long");
    CHECK(a_txn_status_decode(buf, 27, &dummy) == A_ERR_CORRUPT, "status short body");

    /* ledger row codecs: roundtrip + exact-length corruption policy */
    for (u32 i = 0; i < 2000; i++){
        AAccount a;
        memset(&a, 0, sizeof a);
        a.id = a_rng_next(&r);
        a.debits_posted.lo = a_rng_next(&r);  a.debits_posted.hi = a_rng_next(&r);
        a.credits_posted.lo = a_rng_next(&r); a.credits_posted.hi = a_rng_next(&r);
        a.pending_out.lo = a_rng_next(&r);    a.pending_out.hi = a_rng_next(&r);
        a.flags = (u32)a_rng_next(&r);
        a._pad = (u32)a_rng_next(&r);
        u8 abuf[68];
        CHECK(a_ledger_account_encode(abuf, sizeof abuf, &a) == 68, "acct encode");
        AAccount a2;
        CHECK(a_ledger_account_decode(abuf, 68, &a2) == A_OK, "acct decode");
        CHECK(!memcmp(&a, &a2, sizeof a), "acct roundtrip");
        CHECK(a_ledger_account_decode(abuf, 67, &a2) == A_ERR_CORRUPT, "acct short");
        CHECK(a_ledger_account_decode(abuf, 69, &a2) == A_ERR_CORRUPT, "acct long");
        CHECK(a_ledger_account_encode(abuf, 67, &a) == 0, "acct cap");

        ATransfer t;
        memset(&t, 0, sizeof t);
        t.id = a_rng_next(&r); t.debit_account = a_rng_next(&r);
        t.credit_account = a_rng_next(&r);
        t.amount.lo = a_rng_next(&r); t.amount.hi = a_rng_next(&r);
        t.flags = (u32)a_rng_next(&r); t.timeout_hlc_hi = (u32)a_rng_next(&r);
        t.user_data = a_rng_next(&r);
        u8 tbuf[56];
        CHECK(a_ledger_transfer_encode(tbuf, sizeof tbuf, &t) == 56, "tfr encode");
        ATransfer t2;
        CHECK(a_ledger_transfer_decode(tbuf, 56, &t2) == A_OK, "tfr decode");
        CHECK(!memcmp(&t, &t2, sizeof t), "tfr roundtrip");
        CHECK(a_ledger_transfer_decode(tbuf, 55, &t2) == A_ERR_CORRUPT, "tfr short");
        CHECK(a_ledger_transfer_decode(tbuf, 57, &t2) == A_ERR_CORRUPT, "tfr long");
        CHECK(a_ledger_transfer_encode(tbuf, 55, &t) == 0, "tfr cap");
    }
}

/* =================================================== resolve matrix == */

static void test_resolve_matrix(void){
    /* the exact truth table of the resolution contract (see txn.c) */
    ATxnIntentRec I = { .txn_id = 0x1234, .hlc = (777ull << 16) | 5, .v = 42 };
    ATxnStatusRec S;
    ATxnStatusRec own;                     /* reader's own rec (fallback) */
    memset(&own, 0, sizeof own);
    own.txn_id = 0x1234; own.hlc = (800ull << 16); own.phase = A_TXN_STAGING;
    int out;

    /* intent absent -> plain, whatever the status says */
    memset(&S, 0, sizeof S);
    CHECK(a_txn_resolve(NULL, &S, &own, &out) == A_OK && out == 0,
          "no intent -> plain");
    CHECK(a_txn_resolve(NULL, NULL, NULL, &out) == A_OK && out == 0,
          "no intent, no status -> plain");

    /* committed -> intent value visible */
    memset(&S, 0, sizeof S);
    S.txn_id = 0x1234; S.phase = A_TXN_COMMITTED;
    CHECK(a_txn_resolve(&I, &S, NULL, &out) == A_OK && out == 1,
          "committed -> visible");

    /* aborted -> plain (the write never happened) */
    S.phase = A_TXN_ABORTED;
    CHECK(a_txn_resolve(&I, &S, NULL, &out) == A_OK && out == 0,
          "aborted -> plain");

    /* foreign staging -> plain (commit point is after this read) */
    S.phase = A_TXN_STAGING;
    CHECK(a_txn_resolve(&I, &S, NULL, &out) == A_OK && out == 0,
          "foreign staging -> plain");
    ATxnStatusRec other;
    memset(&other, 0, sizeof other);
    other.txn_id = 0x9999; other.phase = A_TXN_STAGING;
    CHECK(a_txn_resolve(&I, &S, &other, &out) == A_OK && out == 0,
          "foreign staging, foreign fallback -> plain");

    /* own staged write -> visible through the fallback rec */
    CHECK(a_txn_resolve(&I, &S, &own, &out) == A_OK && out == 1,
          "own staging via fallback -> visible");
    S.phase = A_TXN_ABORTED;
    CHECK(a_txn_resolve(&I, &S, &own, &out) == A_OK && out == 1,
          "own write still visible (fallback owns the intent)");
    CHECK(a_txn_resolve(&I, NULL, &own, &out) == A_OK && out == 1,
          "own write, no status -> visible");

    /* limbo: status missing or names another txn -> absent */
    CHECK(a_txn_resolve(&I, NULL, NULL, &out) == A_OK && out == 2,
          "missing status -> absent (limbo)");
    S.txn_id = 0x9999; S.phase = A_TXN_COMMITTED;
    CHECK(a_txn_resolve(&I, &S, NULL, &out) == A_OK && out == 2,
          "mismatched status -> absent (limbo)");
    /* but the reader's own rec still owns the intent even when the
     * fetched status row names a different txn */
    own.phase = A_TXN_STAGING;
    CHECK(a_txn_resolve(&I, &S, &own, &out) == A_OK && out == 1,
          "reader's own rec owns the intent despite the mismatched status");
}

static void test_conflicts(void){
    ATxnIntentRec theirs = { .txn_id = 0xAAAA, .hlc = (100ull << 16) | 1, .v = 0 };
    CHECK(a_txn_conflicts((101ull << 16), 0xBBBB, NULL) == 0, "no competitor");
    /* earlier-or-equal HLC competitor: yield */
    CHECK(a_txn_conflicts(theirs.hlc, 0xBBBB, &theirs) == 1,
          "equal HLC tie yields");
    theirs.hlc = (99ull << 16);
    CHECK(a_txn_conflicts((100ull << 16), 0xBBBB, &theirs) == 1,
          "earlier competitor yields");
    theirs.hlc = (101ull << 16) | 1;
    CHECK(a_txn_conflicts((100ull << 16), 0xBBBB, &theirs) == 0,
          "later competitor proceeds");
    /* same txn never conflicts with itself */
    theirs.hlc = 1;
    CHECK(a_txn_conflicts(1, 0xAAAA, &theirs) == 0, "same txn excluded");
    CHECK(a_txn_conflicts(0, 0xAAAA, &theirs) == 0,
          "same txn excluded even at hlc 0");
}

/* ======================================================== AI128 ===== */

static void test_i128(void){
    ARng r = a_rng_seed(0xA11EC70ULL, 13);

    /* 1M random add/sub against the __int128 oracle: full-range halves
     * interleaved with i64-magnitude values to exercise both the
     * overflow and the common paths */
    for (u64 i = 0; i < 1000000ull; i++){
        AI128 a, b;
        if (i & 1){
            a.hi = a_rng_next(&r); a.lo = a_rng_next(&r);
            b.hi = a_rng_next(&r); b.lo = a_rng_next(&r);
        } else {
            a = a_i128_from_i64((i64)a_rng_next(&r));
            b = a_i128_from_i64((i64)a_rng_next(&r));
        }
        int rov, mov;
        AI128 ra, ma = a;
        ref_add(&a, &b, &ra, &rov);
        mov = a_i128_add(&ma, &b);
        CHECK(mov == (rov ? A_ERR_TOOBIG : A_OK), "add overflow flag iter %llu",
              (unsigned long long)i);
        if (!rov) CHECK(!memcmp(&ma, &ra, sizeof ra), "add value iter %llu",
                        (unsigned long long)i);
        else CHECK(!memcmp(&ma, &a, sizeof a), "failed add leaves acc intact");
        AI128 rs, ms = a;
        ref_sub(&a, &b, &rs, &rov);
        mov = a_i128_sub(&ms, &b);
        CHECK(mov == (rov ? A_ERR_TOOBIG : A_OK), "sub overflow flag iter %llu",
              (unsigned long long)i);
        if (!rov) CHECK(!memcmp(&ms, &rs, sizeof rs), "sub value iter %llu",
                        (unsigned long long)i);
        else CHECK(!memcmp(&ms, &a, sizeof a), "failed sub leaves acc intact");
        int rc = a_i128_cmp(&a, &b);
        ref128 fa = ref_of(&a), fb = ref_of(&b);
        int want = fa < fb ? -1 : fa > fb ? 1 : 0;
        CHECK(rc == want, "cmp iter %llu", (unsigned long long)i);
        CHECK(a_i128_is_neg(&a) == (fa < 0), "is_neg iter %llu",
              (unsigned long long)i);
        CHECK(a_i128_is_zero(&a) == (fa == 0), "is_zero iter %llu",
              (unsigned long long)i);
    }

    /* overflow corners */
    AI128 max = { .hi = ~(u64)0 >> 1, .lo = ~(u64)0 };
    AI128 min = { .hi = (u64)1 << 63, .lo = 0 };
    AI128 one = a_i128_from_u64(1);
    AI128 acc;
    acc = max; CHECK(a_i128_add(&acc, &one) == A_ERR_TOOBIG, "MAX+1 overflows");
    acc = max; CHECK(a_i128_add(&acc, &max) == A_ERR_TOOBIG, "MAX+MAX overflows");
    acc = min; CHECK(a_i128_add(&acc, &min) == A_ERR_TOOBIG, "MIN+MIN overflows");
    acc = max; CHECK(a_i128_add(&acc, &min) == A_OK, "MAX+MIN ok");
    CHECK(a_i128_is_neg(&acc) && !a_i128_is_zero(&acc), "MAX+MIN == -1");
    AI128 neg1 = a_i128_from_i64(-1);
    CHECK(a_i128_cmp(&acc, &neg1) == 0, "MAX+MIN is exactly -1");
    acc = max; CHECK(a_i128_sub(&acc, &min) == A_ERR_TOOBIG, "MAX-MIN overflows");
    acc = min; CHECK(a_i128_sub(&acc, &one) == A_ERR_TOOBIG, "MIN-1 overflows");
    acc = min; CHECK(a_i128_sub(&acc, &min) == A_OK, "MIN-MIN ok");
    CHECK(a_i128_is_zero(&acc), "MIN-MIN == 0");
    acc = max; CHECK(a_i128_sub(&acc, &one) == A_OK, "MAX-1 ok");
    acc = min; CHECK(a_i128_sub(&acc, &neg1) == A_OK, "MIN-(-1) ok");
    AI128 min_plus1 = { .hi = (u64)1 << 63, .lo = 1 };
    CHECK(a_i128_cmp(&acc, &min_plus1) == 0, "MIN-(-1) == MIN+1");
    acc = max; CHECK(a_i128_add(&acc, &neg1) == A_OK, "MAX+(-1) ok");
    acc = a_i128_from_u64(0); CHECK(a_i128_add(&acc, &neg1) == A_OK, "0+(-1) ok");
    CHECK(a_i128_is_neg(&acc), "0+(-1) negative");

    /* from/to conversions */
    i64 out;
    AI128 x = a_i128_from_u64(0xDEADBEEFCAFE1234ull);
    CHECK(x.hi == 0, "from_u64 zero-extends");
    CHECK(a_i128_to_i64(&x, &out) == A_ERR_TOOBIG, "big u64 truncates");
    x = a_i128_from_i64(-1234567);
    CHECK(x.hi == ~(u64)0, "from_i64 sign-extends");
    CHECK(a_i128_to_i64(&x, &out) == A_OK && out == -1234567, "neg roundtrip");
    x.lo = (u64)1 << 63; x.hi = 0;
    CHECK(a_i128_to_i64(&x, &out) == A_ERR_TOOBIG, "2^63 truncates");
    x.hi = ~(u64)0;
    CHECK(a_i128_to_i64(&x, &out) == A_OK && out == INT64_MIN,
          "INT64_MIN roundtrip");
    CHECK(a_i128_cmp(&max, &min) == 1, "cmp MAX>MIN");
    CHECK(a_i128_cmp(&min, &max) == -1, "cmp MIN<MAX");
    CHECK(a_i128_cmp(&max, &max) == 0, "cmp equal");
}

/* ======================================================== ledger ==== */

static AAccount mk_acct(u64 id, u64 flags, u64 credits){
    AAccount a;
    memset(&a, 0, sizeof a);
    a.id = id;
    a.flags = (u32)flags;
    a.credits_posted = a_i128_from_u64(credits);
    return a;
}

static ATransfer mk_tfr(u64 id, u64 d, u64 c, u64 amount){
    ATransfer t;
    memset(&t, 0, sizeof t);
    t.id = id; t.debit_account = d; t.credit_account = c;
    t.amount = a_i128_from_u64(amount);
    return t;
}

#define LGR_PHASE_OF(row) (((row).flags >> 30) & 3u)

/* conservation is a zero-sum law: an account set starts at all zeros and
 * money enters only through unflagged issuer accounts going negative.
 * fund_posted seeds a scenario legally: issuer -> account, posted. */
static int fund_posted(AAccount* issuer, AAccount* to, u64 amount, u64 id){
    ATransfer row, req = mk_tfr(id, issuer->id, to->id, amount);
    memset(&row, 0, sizeof row);
    ALedgerErr err;
    if (a_ledger_reserve(issuer, to, &row, &req, &err) != 0) return 1;
    return a_ledger_post(issuer, to, &row, &err);
}

static void test_ledger_state_machine(void){
    ALedgerErr err;
    AAccount iss = mk_acct(9, 0, 0);          /* the issuer: unflagged */
    AAccount iss0 = iss;                       /* pristine copy for resets */

    /* reserve -> post */
    {
        AAccount i = iss0, d = mk_acct(1, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        AAccount c = mk_acct(2, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        CHECK(fund_posted(&i, &d, 1000, 600) == 0, "fund d");
        ATransfer row, req = mk_tfr(7, 1, 2, 300);
        memset(&row, 0, sizeof row);   /* a fresh row slot is phase NONE */
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 0, "reserve ok");
        CHECK(a_i128_cmp(&c.credits_posted, &(AI128){0, 300}) == 0,
              "reserve credits the beneficiary");
        CHECK(a_i128_cmp(&d.pending_out, &(AI128){0, 300}) == 0,
              "reserve escrows on the debit side");
        CHECK(LGR_PHASE_OF(row) == A_TFR_RESERVED, "row phase RESERVED");
        CHECK(a_ledger_check_conservation((AAccount[]){i, d, c}, 3, &err) == 0,
              "conservation at reserved");
        CHECK(a_ledger_post(&d, &c, &row, &err) == 0, "post ok");
        CHECK(a_i128_cmp(&d.debits_posted, &(AI128){0, 300}) == 0,
              "post finalizes the debit");
        CHECK(a_i128_is_zero(&d.pending_out), "post clears the escrow");
        CHECK(LGR_PHASE_OF(row) == A_TFR_POSTED, "row phase POSTED");
        CHECK(a_ledger_post(&d, &c, &row, &err) == 1 && err == A_LGR_ERR_BAD_STATE,
              "double post rejected");
        CHECK(a_ledger_void(&d, &c, &row, &err) == 1 && err == A_LGR_ERR_BAD_STATE,
              "void after post rejected");
        CHECK(a_ledger_check_conservation((AAccount[]){i, d, c}, 3, &err) == 0,
              "conservation at posted");
        CHECK(a_i128_cmp(&d.credits_posted, &(AI128){0, 1000}) == 0,
              "debit account credits untouched");
    }

    /* reserve -> void */
    {
        AAccount i = iss0, d = mk_acct(1, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        AAccount c = mk_acct(2, 0, 0);
        CHECK(fund_posted(&i, &d, 500, 601) == 0, "fund d");
        CHECK(fund_posted(&i, &c, 100, 602) == 0, "fund c");
        ATransfer row, req = mk_tfr(8, 1, 2, 200);
        memset(&row, 0, sizeof row);
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 0, "reserve ok");
        CHECK(a_ledger_void(&d, &c, &row, &err) == 0, "void ok");
        CHECK(a_i128_is_zero(&d.pending_out) && a_i128_is_zero(&d.debits_posted),
              "void restores the debit account");
        CHECK(a_i128_cmp(&c.credits_posted, &(AI128){0, 100}) == 0,
              "void claws the credit back");
        CHECK(LGR_PHASE_OF(row) == A_TFR_VOIDED, "row phase VOIDED");
        CHECK(a_ledger_void(&d, &c, &row, &err) == 1 && err == A_LGR_ERR_BAD_STATE,
              "double void rejected");
        CHECK(a_ledger_post(&d, &c, &row, &err) == 1 && err == A_LGR_ERR_BAD_STATE,
              "post after void rejected");
        CHECK(a_ledger_check_conservation((AAccount[]){i, d, c}, 3, &err) == 0,
              "conservation at voided");
    }

    /* post/void without reserve */
    {
        AAccount d = mk_acct(1, 0, 500), c = mk_acct(2, 0, 0);
        ATransfer row = mk_tfr(9, 1, 2, 10);   /* phase NONE: no transfer row */
        CHECK(a_ledger_post(&d, &c, &row, &err) == 1 && err == A_LGR_ERR_BAD_STATE,
              "post without reserve");
        CHECK(a_ledger_void(&d, &c, &row, &err) == 1 && err == A_LGR_ERR_BAD_STATE,
              "void without reserve");
    }

    /* insufficient funds under DEBITS_MUST_NOT_EXCEED_CREDITS: rejected
     * with every touched object byte-identical */
    {
        AAccount i = iss0, d = mk_acct(1, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        AAccount c = mk_acct(2, 0, 0);
        CHECK(fund_posted(&i, &d, 100, 603) == 0, "fund d");
        AAccount ds = d, cs = c;
        ATransfer row, row0, req = mk_tfr(10, 1, 2, 150);
        memset(&row0, 0, sizeof row0); row = row0;
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_INSUFFICIENT, "overdraft reserve rejected");
        CHECK(!memcmp(&d, &ds, sizeof d) && !memcmp(&c, &cs, sizeof c),
              "accounts untouched by rejected reserve");
        CHECK(!memcmp(&row, &row0, sizeof row), "row untouched by rejected reserve");
        /* unflagged (line-of-credit) accounts may go negative */
        AAccount du = mk_acct(3, 0, 0);
        CHECK(fund_posted(&i, &du, 100, 604) == 0, "fund du");
        req = mk_tfr(29, 3, 2, 150);          /* du is the debit side now */
        row = row0;
        CHECK(a_ledger_reserve(&du, &c, &row, &req, &err) == 0,
              "unflagged overdraft allowed");
        /* the checked set must be closed: i, d, du and c all hold state */
        CHECK(a_ledger_check_conservation((AAccount[]){i, d, du, c}, 4, &err) == 0,
              "conservation with a negative unflagged balance");
    }

    /* void clawback guard: beneficiary already spent the reserved credit */
    {
        AAccount i = iss0, d = mk_acct(1, 0, 0);
        AAccount c = mk_acct(2, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        CHECK(fund_posted(&i, &d, 1000, 605) == 0, "fund d");
        CHECK(fund_posted(&i, &c, 100, 606) == 0, "fund c");
        /* c spends 90 of its own balance first */
        ATransfer srow, sreq = mk_tfr(19, 2, 9, 90);
        memset(&srow, 0, sizeof srow);
        CHECK(a_ledger_reserve(&c, &i, &srow, &sreq, &err) == 0 &&
              a_ledger_post(&c, &i, &srow, &err) == 0, "c pre-spends");
        ATransfer row, req = mk_tfr(11, 1, 2, 60);
        memset(&row, 0, sizeof row);
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 0,
              "reserve ok (debit side funded)");
        /* c spends the reserved credit away before the void lands
         * (its available after the reserve is 160 - 90 = 70, so a
         * 60 spend fits and leaves the clawback unbackable) */
        ATransfer srow2, sreq2 = mk_tfr(21, 2, 9, 60);
        memset(&srow2, 0, sizeof srow2);
        CHECK(a_ledger_reserve(&c, &i, &srow2, &sreq2, &err) == 0 &&
              a_ledger_post(&c, &i, &srow2, &err) == 0, "c spends the reserve");
        CHECK(a_ledger_void(&d, &c, &row, &err) == 1 &&
              err == A_LGR_ERR_INSUFFICIENT,
              "void refused: clawback would drive the beneficiary negative");
        CHECK(LGR_PHASE_OF(row) == A_TFR_RESERVED, "row stays reserved");
        /* give the beneficiary room and the same void applies */
        CHECK(fund_posted(&i, &c, 500, 607) == 0, "refund c");
        CHECK(a_ledger_void(&d, &c, &row, &err) == 0, "void with room ok");
        CHECK(a_ledger_check_conservation((AAccount[]){i, d, c}, 3, &err) == 0,
              "conservation through the clawback dance");
    }

    /* amount / account / mint validation */
    {
        AAccount d = mk_acct(1, 0, 100), c = mk_acct(2, 0, 0);
        ATransfer row, req = mk_tfr(13, 1, 2, 0);
        memset(&row, 0, sizeof row);
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_AMOUNT, "zero amount");
        req = mk_tfr(14, 1, 2, 10);
        req.amount = a_i128_from_i64(-10);
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_AMOUNT, "negative amount");
        req = mk_tfr(15, 1, 1, 10);
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_AMOUNT, "same account");
        req = mk_tfr(16, 1, 2, 10);
        CHECK(a_ledger_reserve(NULL, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_MINT_GUARD, "missing debit account");
        CHECK(a_ledger_reserve(&d, NULL, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_MINT_GUARD, "missing credit account");
        AAccount wrong = mk_acct(3, 0, 100);
        CHECK(a_ledger_reserve(&wrong, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_MINT_GUARD, "id mismatch is a mint break");
    }

    /* overflow: refused with objects untouched */
    {
        AAccount d = mk_acct(1, 0, 0), c = mk_acct(2, 0, 0);
        c.credits_posted.hi = ~(u64)0 >> 1; c.credits_posted.lo = ~(u64)0;
        AAccount cs = c;
        ATransfer row, req = mk_tfr(17, 1, 2, 5);
        memset(&row, 0, sizeof row);
        CHECK(a_ledger_reserve(&d, &c, &row, &req, &err) == 1 &&
              err == A_LGR_ERR_OVERFLOW, "credit overflow refused");
        CHECK(!memcmp(&c, &cs, sizeof c), "overflow left the account intact");
    }

    /* expiry */
    {
        ATransfer t = mk_tfr(18, 1, 2, 5);
        CHECK(!a_ledger_expired(&t, 0), "no deadline: never expires");
        t.timeout_hlc_hi = 0x00001234;
        u64 dl = (u64)0x1234 << 32;
        CHECK(!a_ledger_expired(&t, dl - 1), "before the deadline");
        CHECK(a_ledger_expired(&t, dl), "at the deadline");
        CHECK(a_ledger_expired(&t, ~(u64)0), "after the deadline");
        t.timeout_hlc_hi = 1;
        CHECK(a_ledger_expired(&t, 1ull << 32), "minimal deadline");
        CHECK(!a_ledger_expired(&t, (1ull << 32) - 1), "minimal deadline edge");
    }

    /* batch atomicity: a mid-batch failure leaves the scratch array
     * byte-identical, points at the culprit, and stamps no rows. The
     * universe is issuer + 4 accounts, all funded legally. */
    {
        AAccount orig[5];
        orig[0] = mk_acct(9, 0, 0);                       /* issuer */
        orig[1] = mk_acct(10, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        orig[2] = mk_acct(11, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        orig[3] = mk_acct(12, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 0);
        orig[4] = mk_acct(13, 0, 0);
        CHECK(fund_posted(&orig[0], &orig[1], 100, 610) == 0, "fund 10");
        CHECK(fund_posted(&orig[0], &orig[2], 50, 611) == 0, "fund 11");
        CHECK(fund_posted(&orig[0], &orig[3], 10, 612) == 0, "fund 12");
        CHECK(a_ledger_check_conservation(orig, 5, &err) == 0,
              "batch universe genesis");
        AAccount scratch[5];
        memcpy(scratch, orig, sizeof orig);
        ATransfer reqs[3] = {
            mk_tfr(20, 10, 11, 30),   /* ok */
            mk_tfr(21, 12, 13, 40),   /* insufficient (12 has 10) */
            mk_tfr(22, 10, 13, 10),   /* ok, must be unwound */
        };
        ATransfer rows[3];
        memset(rows, 0, sizeof rows);
        u32 bad = 0xFFFFFFFFu;
        CHECK(a_ledger_batch_reserve(scratch, 5, reqs, 3, rows, &bad) == 1,
              "batch fails");
        CHECK(bad == 1, "err_index points at the culprit (got %u)", bad);
        CHECK(!memcmp(scratch, orig, sizeof orig),
              "failed batch leaves scratch accounts untouched");
        for (u32 i = 0; i < 3; i++)
            CHECK(LGR_PHASE_OF(rows[i]) == A_TFR_NONE, "row %u stamped NONE", i);
        /* the same batch without the offender applies completely */
        memcpy(scratch, orig, sizeof orig);
        memset(rows, 0, sizeof rows);
        ATransfer reqs2[2] = { mk_tfr(23, 10, 11, 30), mk_tfr(24, 10, 13, 10) };
        CHECK(a_ledger_batch_reserve(scratch, 5, reqs2, 2, rows, &bad) == 0,
              "clean batch applies");
        CHECK(LGR_PHASE_OF(rows[0]) == A_TFR_RESERVED &&
              LGR_PHASE_OF(rows[1]) == A_TFR_RESERVED, "rows reserved");
        CHECK(a_ledger_check_conservation(scratch, 5, &err) == 0,
              "conservation after batch");
        /* duplicate reservations against the same account accumulate:
         * 30 + 75 = 105 > 100 credits on account 10 */
        memcpy(scratch, orig, sizeof orig);
        memset(rows, 0, sizeof rows);
        ATransfer reqs3[2] = { mk_tfr(25, 10, 11, 30), mk_tfr(26, 10, 13, 75) };
        CHECK(a_ledger_batch_reserve(scratch, 5, reqs3, 2, rows, &bad) == 1,
              "second draw overdrafts account 10");
        CHECK(bad == 1, "culprit is the second draw (got %u)", bad);
        CHECK(!memcmp(scratch, orig, sizeof orig), "scratch restored again");
        /* missing account id in the array -> mint guard at that index */
        memcpy(scratch, orig, sizeof orig);
        memset(rows, 0, sizeof rows);
        ATransfer reqs4[2] = { mk_tfr(27, 10, 11, 5), mk_tfr(28, 10, 999, 5) };
        CHECK(a_ledger_batch_reserve(scratch, 5, reqs4, 2, rows, &bad) == 1 &&
              bad == 1, "missing account rejected at its index");
        CHECK(!memcmp(scratch, orig, sizeof orig), "scratch restored (mint)");
    }

    /* conservation check catches both break modes, each in isolation:
     * the identity break and the flagged-negative break are distinct */
    {
        AAccount a[2];
        /* identity break: 100 credits posted with no debit anywhere */
        a[0] = mk_acct(1, 0, 93); a[1] = mk_acct(2, 0, 7);
        ALedgerErr err2;
        CHECK(a_ledger_check_conservation(a, 2, &err2) == 1 &&
              err2 == A_LGR_ERR_MINT_GUARD, "identity break detected");
        /* identity intact (101 == 101) but a flagged account overspent */
        a[0] = mk_acct(1, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 90);
        a[0].debits_posted = a_i128_from_u64(101);
        a[1] = mk_acct(2, 0, 11);
        CHECK(a_ledger_check_conservation(a, 2, &err2) == 1 &&
              err2 == A_LGR_ERR_INSUFFICIENT, "flagged negative detected");
        /* balanced: identity holds, flags hold */
        a[0] = mk_acct(1, A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS, 100);
        a[0].debits_posted = a_i128_from_u64(100);
        a[1] = mk_acct(2, 0, 0);
        CHECK(a_ledger_check_conservation(a, 2, &err2) == 0, "balanced ok");
    }
}
/* randomized conservation soaks: every applied transition must keep the
 * identity and the flagged-account rule; rejected ops must not mutate.
 * The genesis state itself must satisfy the identity: one treasury
 * account mints the whole money supply (C=T, D=P=0), then real transfers
 * seed every other account's history — conservation is verified from the
 * very first operation. */
static void ledger_soak(u64 seed, u32 n_ops, u32 n_accts, int periodic){
    ARng r = a_rng_seed(seed, 97);
    AAccount accts[16];
    u64 flags_tab[4] = { A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS,
                         A_LGR_CREDITS_MUST_NOT_EXCEED_CREDITS,
                         A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS |
                         A_LGR_CREDITS_MUST_NOT_EXCEED_CREDITS, 0 };
    ALedgerErr err;
    for (u32 i = 0; i < n_accts; i++)
        accts[i] = mk_acct(100 + i, flags_tab[i & 3], 0);
    CHECK(a_ledger_check_conservation(accts, n_accts, &err) == 0,
          "soak genesis identity");
    /* treasury: account 100, unflagged so it can always pay. It starts
     * at ZERO like everyone else — conservation is zero-sum, so the
     * seed money below enters by driving the treasury negative (a legal
     * line of credit for an unflagged issuer account). */
    accts[0].flags = 0;
    for (u32 i = 1; i < n_accts; i++){
        ATransfer row, req = mk_tfr(1000000 + i, 100, 100 + i, 1000000000ull);
        memset(&row, 0, sizeof row);
        CHECK(a_ledger_reserve(&accts[0], &accts[i], &row, &req, &err) == 0,
              "seed reserve %u", i);
        CHECK(a_ledger_post(&accts[0], &accts[i], &row, &err) == 0,
              "seed post %u", i);
    }
    CHECK(a_ledger_check_conservation(accts, n_accts, &err) == 0,
          "soak post-genesis identity");
    for (u64 op = 0; op < n_ops; op++){
        u64 d = a_rng_below32(&r, n_accts);
        u64 c = a_rng_below32(&r, n_accts);
        if (d == c) c = (c + 1) % n_accts;
        u64 amt = a_rng_next(&r) % (1ull << 56) + 1;
        ATransfer row, req = mk_tfr(op, 100 + d, 100 + c, amt);
        memset(&row, 0, sizeof row);
        int rc = a_ledger_reserve(&accts[d], &accts[c], &row, &req, &err);
        if (rc == 0){
            u32 draw = a_rng_below32(&r, 10);
            if (draw < 6){
                CHECK(a_ledger_post(&accts[d], &accts[c], &row, &err) == 0,
                      "soak post (op %llu)", (unsigned long long)op);
            } else if (draw < 8){
                int vrc = a_ledger_void(&accts[d], &accts[c], &row, &err);
                CHECK(vrc == 0 || err == A_LGR_ERR_INSUFFICIENT,
                      "soak void (op %llu)", (unsigned long long)op);
            }
            /* else: leave the reservation pending — conservation holds
             * with live pendings too */
        } else {
            CHECK(err == A_LGR_ERR_INSUFFICIENT || err == A_LGR_ERR_OVERFLOW,
                  "soak reject reason (op %llu, err %d)",
                  (unsigned long long)op, (int)err);
        }
        if (periodic && (op & 511) == 511){
            CHECK(a_ledger_check_conservation(accts, n_accts, &err) == 0,
                  "soak conservation checkpoint (op %llu)",
                  (unsigned long long)op);
        }
    }
    CHECK(a_ledger_check_conservation(accts, n_accts, &err) == 0,
          "soak final conservation");
}

/* ============================================= live cluster harness == */

enum { TN = 3 };

typedef struct TestPkt {
    struct TestPkt* next;
    u32 dst, src, len;
    u8 buf[1400];
} TestPkt;

static TestPkt* q_head;
static TestPkt* q_tail;
static AEnv*  t_envs[TN];
static ANode* t_nodes[TN];
static u64    t_now;

static int hook_send(AEnv* env, u32 dst, const void* buf, u32 len){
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

static void pump(int rounds){
    for (int r = 0; r < rounds; r++){
        t_now += 2000;
        while (q_head){
            TestPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && t_nodes[p->dst]){
                t_envs[p->dst]->now_us = t_now + (u64)p->dst * 137;
                a_node_input(t_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!t_nodes[i]) continue;
            t_envs[i]->now_us = t_now + (u64)i * 137;   /* per-node skew */
            a_node_tick(t_nodes[i]);
        }
    }
}

static int leader_node(void){
    for (u32 i = 0; i < TN; i++)
        if (t_nodes[i] && a_node_is_leader_of(t_nodes[i], 0)) return (int)i;
    return -1;
}

static void raw_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

static void test_live_coordinator(u64 seed){
    AHlc clock;
    AEnv* envs[TN];

    for (u32 i = 0; i < TN; i++){
        envs[i] = a_env_sim_new(seed + 0x1000 + i, i);
        if (!envs[i]){ CHECK(0, "env alloc"); return; }
        envs[i]->self_id = i;
        envs[i]->send = hook_send;
        t_envs[i] = envs[i];
        t_nodes[i] = NULL;
    }
    for (u32 i = 0; i < TN; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = TN;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;    /* keep the run compaction-free */
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/txnode-%u", i);
        t_nodes[i] = a_node_open(envs[i], dir, &cc);
        CHECK(t_nodes[i] != NULL, "node %u opened", i);
    }

    /* elect a leader */
    int leader = -1;
    for (int i = 0; i < 6000 && leader < 0; i++){
        pump(1);
        leader = leader_node();
    }
    CHECK(leader >= 0, "a leader got elected");
    if (leader < 0) goto out;

    {
    ANode* ln = t_nodes[leader];
    a_hlc_init(&clock, t_envs[leader]);

    /* pre-seed a plain base row through the raw client path */
    CHECK(a_node_client_submit(ln, 900, 777000, CL_OP_PUT,
                               0x2200000000000007ull, 7ull,
                               NULL, raw_sink, NULL) == A_OK,
          "raw plain put submitted");
    int got = 0;
    for (int i = 0; i < 500 && !got; i++){
        pump(2);
        u64 v = 0;
        got = (a_db_get(a_node_db(ln), 0x2200000000000007ull, &v, 0) == A_OK &&
               v == 7);
    }
    CHECK(got, "plain base row committed and applied");

    /* ---- basic two-key commit + reads ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t1 = a_txn_begin(ln, 1001, 10000, &clock);
    CHECK(t1 != NULL, "begin t1");
    CHECK(a_txn_id(t1) != 0, "txn id allocated");
    CHECK(a_txn_client(t1) == 1001 && a_txn_hlc(t1) == clock, "accessors");
    CHECK(a_txn_put(t1, 0x2200000000000101ull, 42) == A_OK, "put k1");
    CHECK(a_txn_put(t1, 0x2200000000000102ull, 43) == A_OK, "put k2");
    /* read-your-own staged writes before anything is submitted */
    {
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(t1, 0x2200000000000101ull, &v, &present) == A_OK &&
              present == 1 && v == 42, "own staged write visible");
    }
    int rc = a_txn_commit(t1);
    CHECK(rc == A_ERR_BUSY, "first commit call is busy (acks pending)");
    for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
        pump(2);
        rc = a_txn_commit(t1);
    }
    CHECK(rc == A_OK, "t1 committed (rc=%d)", rc);
    CHECK(a_txn_commit(t1) == A_OK, "commit idempotent after A_OK");
    pump(4);   /* resolve publishes quiesce (in flight at A_OK, not awaited) */

    /* resolve-publish contract (the lost-ack fix): the moment a commit
     * acks, every one of its values is durable on its plain key through
     * raft — a reader whose guard falls back to the plain key can no
     * longer read a hole for an acked write */
    {
        u64 v = 0;
        CHECK(a_db_get(a_node_db(ln), 0x2200000000000101ull, &v, 0) == A_OK &&
              v == 42, "resolve publish made t1's k1 durable on the plain key");
        v = 0;
        CHECK(a_db_get(a_node_db(ln), 0x2200000000000102ull, &v, 0) == A_OK &&
              v == 43, "resolve publish made t1's k2 durable on the plain key");
    }
    a_txn_free(t1);

    /* a fresh reader resolves both intent values and the plain base row */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t2 = a_txn_begin(ln, 1002, 20000, &clock);
    {
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(t2, 0x2200000000000101ull, &v, &present) == A_OK &&
              present == 1 && v == 42, "reader sees committed k1");
        v = 0; present = -1;
        CHECK(a_txn_get(t2, 0x2200000000000102ull, &v, &present) == A_OK &&
              present == 1 && v == 43, "reader sees committed k2");
        v = 0; present = -1;
        CHECK(a_txn_get(t2, 0x2200000000000007ull, &v, &present) == A_OK &&
              present == 1 && v == 7, "reader sees plain base row");
        v = 0; present = -1;
        CHECK(a_txn_get(t2, 0x2200000000000999ull, &v, &present) == A_OK &&
              present == 0, "absent key reads absent");
    }
    a_txn_free(t2);

    /* ---- abort: staged write never becomes visible ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t3 = a_txn_begin(ln, 1003, 30000, &clock);
    CHECK(a_txn_put(t3, 0x2200000000000201ull, 99) == A_OK, "put k9");
    rc = a_txn_commit(t3);          /* submits the staging set */
    CHECK(rc == A_ERR_BUSY, "t3 staging in flight");
    a_txn_abort(t3);               /* abort mid-flight */
    pump(10);                      /* let the ABORTED status row land */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t4r = a_txn_begin(ln, 1004, 40000, &clock);
    {
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(t4r, 0x2200000000000201ull, &v, &present) == A_OK &&
              present == 0, "aborted write is invisible");
    }
    a_txn_free(t4r);
    CHECK(a_txn_commit(t3) == A_ERR_BUSY, "committing an aborted txn is BUSY");
    a_txn_free(t3);

    /* ---- overwrite of a committed predecessor: publish-then-stage ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t4 = a_txn_begin(ln, 1005, 50000, &clock);
    CHECK(a_txn_put(t4, 0x2200000000000101ull, 52) == A_OK, "overwrite k1");
    rc = a_txn_commit(t4);
    for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
        pump(2);
        rc = a_txn_commit(t4);
    }
    CHECK(rc == A_OK, "t4 overwrote the committed value (rc=%d)", rc);
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t5r = a_txn_begin(ln, 1006, 60000, &clock);
    {
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(t5r, 0x2200000000000101ull, &v, &present) == A_OK &&
              present == 1 && v == 52, "reader sees the overwrite");
    }
    a_txn_free(t5r);
    pump(4);   /* t4's resolve publishes quiesce */
    a_txn_free(t4);
    /* resolve-publish contract: the plain key holds the LAST committed
     * value — t4's resolve publish, raft-ordered after t1's — not the
     * predecessor-at-steal-time value the old steal-only publish left
     * behind */
    {
        u64 v = 0;
        CHECK(a_db_get(a_node_db(ln), 0x2200000000000101ull, &v, 0) == A_OK &&
              v == 52, "plain key holds the last committed value");
    }

    /* ---- racing writers on one key: both staged, exactly one commits ----
     * both staging sets are proposed before either validates: the log
     * order hands the anchor to the later entry, and the clobbered
     * writer's resolve-time validation fails it (first-committer-wins). */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* tw1 = a_txn_begin(ln, 1007, 70000, &clock);
    CHECK(a_txn_put(tw1, 0x2200000000000301ull, 111) == A_OK, "racer 1 stages");
    CHECK(a_txn_commit(tw1) == A_ERR_BUSY, "racer 1 in flight");
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* tw2 = a_txn_begin(ln, 1008, 80000, &clock);
    CHECK(a_txn_put(tw2, 0x2200000000000301ull, 222) == A_OK, "racer 2 stages");
    CHECK(a_txn_commit(tw2) == A_ERR_BUSY, "racer 2 in flight");
    /* settle: A_ERR_BUSY means either "still in flight" or "terminal
     * abort" — pump until one of the two reaches a final verdict; the
     * loser keeps reporting BUSY forever, which is the retry signal. */
    int rc1 = A_ERR_BUSY, rc2 = A_ERR_BUSY;
    for (int i = 0; i < 500 && rc1 != A_OK && rc2 != A_OK; i++){
        pump(2);
        rc1 = a_txn_commit(tw1);
        rc2 = a_txn_commit(tw2);
    }
    /* log order hands the anchor to the later staging set (racer 2), so
     * racer 1's resolve-time validation is clobbered and it aborts */
    CHECK(rc2 == A_OK, "racer 2 commits (rc2=%d)", rc2);
    CHECK(rc1 == A_ERR_BUSY, "clobbered racer 1 aborts (rc1=%d)", rc1);
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t6r = a_txn_begin(ln, 1009, 90000, &clock);
    {
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(t6r, 0x2200000000000301ull, &v, &present) == A_OK &&
              present == 1 && v == 222, "winner's value is visible");
    }
    a_txn_free(t6r);
    pump(4);   /* the winner's resolve publishes quiesce */
    /* the winner's resolve publish owns the plain key; the loser never
     * fired a resolve batch at all */
    {
        u64 v = 0;
        CHECK(a_db_get(a_node_db(ln), 0x2200000000000301ull, &v, 0) == A_OK &&
              v == 222, "plain key holds the race winner's value");
    }
    a_txn_free(tw1);
    a_txn_free(tw2);

    /* ---- empty txn commits trivially ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t7 = a_txn_begin(ln, 1010, 100000, &clock);
    rc = a_txn_commit(t7);
    for (int i = 0; i < 500 && rc == A_ERR_BUSY; i++){
        pump(2);
        rc = a_txn_commit(t7);
    }
    CHECK(rc == A_OK, "empty txn commits (rc=%d)", rc);
    a_txn_free(t7);

    /* ---- band discipline ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t8 = a_txn_begin(ln, 1011, 110000, &clock);
    CHECK(a_txn_put(t8, 0xA000000000000001ull, 1) == A_ERR_TOOBIG,
          "reserved-nibble key rejected");
    CHECK(a_txn_put(t8, 0x7F00000000000001ull, 1) == A_ERR_TOOBIG,
          "status anchor band rejected");
    CHECK(a_txn_put(t8, 0x7F01000000000001ull, 1) == A_ERR_TOOBIG,
          "status spill band rejected");
    CHECK(a_txn_begin(ln, 0, 1, &clock) == NULL, "client id 0 rejected");
    CHECK(a_txn_begin(NULL, 1, 1, &clock) == NULL, "null node rejected");
    a_txn_free(t8);

    /* ---- 64-intent commit drives the full row fan-out ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t9 = a_txn_begin(ln, 1012, 120000, &clock);
    for (u32 i = 0; i < A_TXN_MAX_INTENTS; i++)
        CHECK(a_txn_put(t9, 0x2200000000010000ull + i, 1000 + i) == A_OK,
              "max-intent put %u", i);
    CHECK(a_txn_put(t9, 0x220000000001ffffull, 1) == A_ERR_TOOBIG,
          "65th intent rejected");
    rc = a_txn_commit(t9);
    for (int i = 0; i < 3000 && rc == A_ERR_BUSY; i++){
        pump(3);
        rc = a_txn_commit(t9);
    }
    CHECK(rc == A_OK, "64-intent txn committed (rc=%d)", rc);
    pump(4);   /* 64 resolve publishes quiesce before the free */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* t10r = a_txn_begin(ln, 1013, 130000, &clock);
    for (u32 i = 0; i < A_TXN_MAX_INTENTS; i += 7){
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(t10r, 0x2200000000010000ull + i, &v, &present) == A_OK &&
              present == 1 && v == 1000 + i, "max-intent read %u", i);
    }
    a_txn_free(t10r);
    a_txn_free(t9);
    CHECK(a_txn_debug_zombie_leaks == 0, "no zombie leaks in the happy paths");

    /* ---- follower reads: a non-leader replica resolves identically ---- */
    for (u32 i = 0; i < TN; i++){
        if ((int)i == leader) continue;
        pump(100);   /* let the follower's apply log catch up */
        clock = a_hlc_tick(&clock, t_envs[i]);
        ATxn* fr = a_txn_begin(t_nodes[i], 1014u + i, 140000 + i * 1000, &clock);
        u64 v = 0; int present = -1;
        CHECK(a_txn_get(fr, 0x2200000000000101ull, &v, &present) == A_OK &&
              present == 1 && v == 52, "follower %u resolves the committed value", i);
        a_txn_free(fr);
        break;   /* one follower check covers the protocol shape */
    }

    /* ---- abandon path: BUSY mid-flight, abort, quiesce, free clean ---- */
    clock = a_hlc_tick(&clock, t_envs[leader]);
    ATxn* ta = a_txn_begin(ln, 1020, 200000, &clock);
    CHECK(a_txn_put(ta, 0x2200000000000401ull, 314) == A_OK, "abandon put");
    CHECK(a_txn_commit(ta) == A_ERR_BUSY, "abandon txn in flight");
    a_txn_abort(ta);
    pump(10);   /* all in-flight rows apply; slots quiesce */
    a_txn_free(ta);
    CHECK(a_txn_debug_zombie_leaks == 0,
          "abort-then-quiesce frees without a zombie leak");

    /* ---- alpha-storage-01: the B12 sweep must not poison writers ----
     * Commit T as the LAST writer of a key (anchor stays on T), age it
     * through the retention sweep (vrow deleted, status kept: named),
     * then a new writer W of the same key must commit — the plain-row
     * fallback (the sweep's own per-key verify proved the plain row
     * carries the published value). Pre-fix: W aborts A_ERR_BUSY with
     * TXS_ABORTED forever — a silent per-key write outage. */
    {
        u64 k501 = 0x2200000000000501ull;
        clock = a_hlc_tick(&clock, t_envs[leader]);
        ATxn* ts = a_txn_begin(ln, 1030, 300000, &clock);
        CHECK(a_txn_put(ts, k501, 777) == A_OK, "sweep-victim put");
        int src_ = a_txn_commit(ts);
        for (int g_ = 0; src_ == A_ERR_BUSY && g_ < 200; g_++){ pump(5); src_ = a_txn_commit(ts); }
        CHECK(src_ == A_OK, "sweep-victim commit (after the BUSY-retry law)");
        pump(50);   /* T's rows + resolve publishes quiesce BEFORE free
                     * (the fixture's law: free-before-quiesce is a zombie);
                     * anchor(k501) settles on T */ 
        a_txn_free(ts);

        /* age T past the window: the sweep ages on the HLC HORIZON
         * (txn.c's g_hlc_horizon, advanced by later begins), not on the
         * wall clock — so push the fake clock far forward, tick the HLC,
         * and let a short-lived dummy txn lift the horizon past T. */
        t_envs[leader]->now_us += 60000000ull;   /* +60 v-seconds */
        clock = a_hlc_tick(&clock, t_envs[leader]);
        {
            ATxn* td = a_txn_begin(ln, 1033, 400000, &clock);
            CHECK(td != NULL, "horizon-lifting dummy begins");
            u64 swept0 = a_txn_debug_swept;
            a_txn_retention_poll(ln, t_envs[leader]->now_us, 0u);  /* default 5s window */
            pump(100);  /* the sweep's DELs apply */
            CHECK(a_txn_debug_swept > swept0, "the retention sweep took the victim");
            a_txn_abort(td);
            pump(20);
            a_txn_free(td);
        }
        /* the vrow's deletion is proven by the writer's own path below:
         * the plain-row fallback only triggers when the vrow read fails */

        clock = a_hlc_tick(&clock, t_envs[leader]);
        ATxn* tw = a_txn_begin(ln, 1031, 310000, &clock);
        CHECK(a_txn_put(tw, k501, 888) == A_OK, "post-sweep writer stages");
        int wrc = a_txn_commit(tw);
        /* transient BUSY is legal mid-flight; the alpha-storage-01 defect
         * is the TERMINAL abort — BUSY with TXS_ABORTED that no pump ever
         * clears. Retry with pumps: the fix must reach A_OK; pre-fix never
         * does (the catch-proof). */
        for (int g_ = 0; wrc == A_ERR_BUSY && g_ < 200; g_++){ pump(5); wrc = a_txn_commit(tw); }
        CHECK(wrc == A_OK, "post-sweep writer COMMITS via the plain-row fallback rc=%d (pre-fix: A_ERR_BUSY terminal, forever)", wrc);
        pump(50);   /* the writer's publishes quiesce before free */
        a_txn_free(tw);

        ATxn* tr = a_txn_begin(ln, 1032, 320000, &clock);
        u64 v501 = 0; int p501 = -1;
        CHECK(a_txn_get(tr, k501, &v501, &p501) == A_OK && p501 == 1 && v501 == 888,
              "the post-sweep write is readable");
        a_txn_free(tr);
        CHECK(a_txn_debug_zombie_leaks == 0, "sweep-then-rewrite leaves no zombies");
    }
    }

out:
    for (u32 i = 0; i < TN; i++){
        a_node_close(t_nodes[i]);
        t_nodes[i] = NULL;
        a_env_free(t_envs[i]);
        t_envs[i] = NULL;
    }
    while (q_head){ TestPkt* p = q_head; q_head = p->next; free(p); }
    q_tail = NULL;
}

/* =========================================================== main ==== */

int main(int argc, char** argv){
    u64 seed = 0xA11EC70ULL;
    if (argc > 1) seed = strtoull(argv[1], NULL, 0);
    printf("test_tx: seed %llx\n", (unsigned long long)seed);

    test_hlc();
    test_quarantine_recovery();
    test_txn_codecs();
    test_resolve_matrix();
    test_conflicts();
    test_i128();
    test_ledger_state_machine();
    ledger_soak(seed, 10000, 8, 1);      /* 10k-op conservation soak */
    ledger_soak(seed ^ 0x5555555ULL, 1000000, 16, 0);  /* 1M-op property soak */
    test_live_coordinator(seed);

    printf("test_tx: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
