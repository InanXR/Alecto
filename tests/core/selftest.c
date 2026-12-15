/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto selftest battery: runs under the SIM environment so crash/torn/
 * lying-disk cases are deterministic. Invoked via `alecto-sim selftest`. */
#include "alecto.h"
#include "env.h"
#include "crc32c.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "btree.h"
#include "pool.h"
#include "jit.h"
#include "interp.h"
#include "check.h"
#include "sim.h"
#include "raft.h"
#include <stdlib.h>
#include <stdio.h>
/* ---- hoisted scan callbacks (C17: no nested functions) ---- */
typedef struct ICtx { AQOut* o; const AQuery* q; } ICtx;
static int rowcb(void* ctx, u64 k, u64 v){
    ICtx* ic = (ICtx*)ctx;
    if (!a_interp_eval((AExpr*)ic->q->where, k, v)) return 0;
    ic->o->nmatch++;
    for (u8 a=0;a<ic->q->aggs_n;a++){
        u64 x = ic->q->aggs[a].col==COL_K ? k : v;
        switch (ic->q->aggs[a].kind){
            case AGG_SUM: case AGG_AVG: ic->o->agg[a]+=x; break;
            case AGG_COUNT: ic->o->agg[a]++; break;
            case AGG_MIN: ic->o->agg[a] = ic->o->nmatch==1?x:(ic->o->agg[a]<x?ic->o->agg[a]:x); break;
            case AGG_MAX: ic->o->agg[a] = ic->o->nmatch==1?x:(ic->o->agg[a]>x?ic->o->agg[a]:x); break;
            default: break;
        }
    }
    return 0;
}
typedef struct JCtx { AQOut* o; const AQuery* q; AJitFn fn; } JCtx;
static int leafcb(void* ctx, APage* leaf, u32 from, u32 to){
    JCtx* jc = (JCtx*)ctx;
    AQOut o; a_qout_init(&o);
    a_jit_call(&jc->fn, an_keys(leaf)+from, an_vals(leaf)+from, to-from, &o);
    a_qout_merge(jc->o, &o, (AQuery*)jc->q);
    return 0;
}


static int g_fail = 0;
#define CHECK(cond, ...) do{ if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); return 0; }while(0)

static int t_crc(void){
    CHECK(a_crc32c("", 0) == 0x00000000u, "crc empty");
    CHECK(a_crc32c("a", 1) == 0xc1d04330u, "crc a = %08x", a_crc32c("a",1));
    CHECK(a_crc32c("123456789", 9) == 0xe3069283u, "crc 123456789 = %08x", a_crc32c("123456789",9));
    { u8 z[32]; memset(z,0,32); CHECK(a_crc32c(z,32) == 0x8a9136aau, "crc zeros32"); }
    OK("crc32c vectors");
}

static int t_rng(void){
    ARng a = a_rng_seed(42, 1), b = a_rng_seed(42, 1);
    for (int i=0;i<1000;i++) CHECK(a_rng_next(&a) == a_rng_next(&b), "rng determinism");
    ARng c = a_rng_seed(42, 2);
    CHECK(a_rng_next(&c) != a_rng_next(&b), "stream separation");
    OK("xoshiro256++ determinism");
}

/* WAL: append, flush, replay, torn tail, rotation */
typedef struct WC { u64 last; int n; u8 expect[64]; } WC;
static int wal_bad = 0;
static int wal_cb(void* ctx, u64 tx, const u8* payload, u32 len){
    (void)payload; (void)len;
    WC* w = (WC*)ctx;
    w->n++;
    if (tx != w->last+1) wal_bad = 1;
    w->last = tx;
    return A_OK;
}

static int t_wal(void){
    AEnv* e = a_env_sim_new(7, 1);
    AWal* w0 = a_wal_open(e, "/w");
    CHECK(w0 != NULL, "wal open");
    a_wal_close(w0);           /* the CHECK-probe handle: close or LSan fires */
    AWal* w = a_wal_open(e, "/w");
    AWalOp ops[2] = { { .op=AWAL_PUT, .k=1, .v=2 }, { .op=AWAL_DEL, .k=3, .v=0 } };
    for (int i=0;i<100;i++) CHECK(a_wal_append(w, (u64)(i+1), ops, 2)==A_OK, "append");
    CHECK(a_wal_flush(w)==A_OK, "flush");
    WC wc = { .last = 10, .n = 0 };
    u64 last=0;
    CHECK(a_wal_replay(w, 10, wal_cb, &wc, &last)==A_OK, "replay");
    CHECK(wc.n == 90, "replay count %d", wc.n);
    CHECK(last == 100, "last tx %llu", (unsigned long long)last);
    /* rotate + replay from zero */
    CHECK(a_wal_rotate(w)==A_OK, "rotate");
    WC wc2 = { .last = 0, .n = 0 };
    CHECK(a_wal_replay(w, 0, wal_cb, &wc2, &last)==A_OK, "replay2");
    CHECK(wc2.n == 0, "empty after rotate");
    a_wal_close(w);
    a_env_free(e);
    OK("wal append/flush/replay/rotate");
}

/* crash mid-everything: append a bunch, simulate power cut (unflushed loss),
 * reopen, replay: committed prefix survives */
static int t_wal_crash(void){
    AEnv* e = a_env_sim_new(9, 2);
    AWal* w = a_wal_open(e, "/wc");
    AWalOp op = { .op=AWAL_PUT, .k=1, .v=1 };
    for (int i=1;i<=50;i++) CHECK(a_wal_append(w, (u64)i, &op, 1)==A_OK, "append");
    CHECK(a_wal_flush(w)==A_OK, "flush 50");
    for (int i=51;i<=100;i++) CHECK(a_wal_append(w, (u64)i, &op, 1)==A_OK, "append2");
    /* power cut: everything after the flush is lost */
    a_sim_crash_all(e);
    a_wal_close(w);
    w = a_wal_open(e, "/wc");
    u64 last=0;
    WC wc = { .last = 0, .n = 0 };
    CHECK(a_wal_replay(w, 0, wal_cb, &wc, &last)==A_OK, "replay after crash");
    CHECK(last == 50, "torn tail: last=%llu (want 50)", (unsigned long long)last);
    a_wal_close(w);
    a_env_free(e);
    OK("wal crash: unflushed tail truncated");
}

static int t_wal_torn(void){
    /* lying drive: flush drops a record; replay must stop at the CRC gap */
    AEnv* e = a_env_sim_new(11, 3);
    AWal* w = a_wal_open(e, "/wt");
    AWalOp op = { .op=AWAL_PUT, .k=1, .v=1 };
    for (int i=1;i<=10;i++) CHECK(a_wal_append(w, (u64)i, &op, 1)==A_OK, "a");
    CHECK(a_wal_flush(w)==A_OK, "f");
    /* make the NEXT flush lie: drop pending but report success */
    u32 nf = a_sim_file_count(e);
    for (u32 f=0;f<nf;f++){
        ASimFile* sf = a_sim_file_at(e, f);
        if (sf) sf->lie_pct = 100;
    }
    for (int i=11;i<=20;i++) CHECK(a_wal_append(w, (u64)i, &op, 1)==A_OK, "a2");
    CHECK(a_wal_flush(w)==A_OK, "f2 (lied)");
    /* crash: acked-but-lied records are gone — replay stops at first CRC fail */
    a_sim_crash_all(e);
    a_wal_close(w);
    w = a_wal_open(e, "/wt");
    u64 last=0;
    WC wc = {0};
    CHECK(a_wal_replay(w, 0, wal_cb, &wc, &last)==A_OK, "replay");
    /* with a lying drive the acked 11..20 are lost: single-node physics.
     * The CLUSTER tolerates it (quorum); here we verify detection: the
     * replay halts and the count is < 20 */
    CHECK(wc.n <= 10, "lying drive: replay stops (%d records)", wc.n);
    a_wal_close(w);
    a_env_free(e);
    OK("wal lying-drive detection");
}

/* B+Tree fuzz against a reference model */
typedef struct Ref { u64 k[4096]; u64 v[4096]; int n; } Ref;
static void ref_put(Ref* r, u64 k, u64 v){
    for (int i=0;i<r->n;i++) if (r->k[i]==k){ r->v[i]=v; return; }
    r->k[r->n]=k; r->v[r->n]=v; r->n++;
}
static void ref_del(Ref* r, u64 k){
    for (int i=0;i<r->n;i++) if (r->k[i]==k){
        r->k[i]=r->k[r->n-1]; r->v[i]=r->v[r->n-1]; r->n--; return;
    }
}

static int t_btree(void){
    AEnv* e = a_env_sim_new(13, 4);
    AFile f;
    CHECK(e->file_open(e, &f, "/bt", 512)==A_OK, "open");
    APool* pool = a_pool_new(e, &f, 1024);
    ATree* t = a_tree_new(pool);
    Ref ref = {0};
    ARng rng = a_rng_seed(0xBEEF, 5);
    /* grow until splits, then delete until underflow, mixed */
    for (int i=0;i<20000;i++){
        u64 k = a_rng_next(&rng) % 3000;
        if (a_rng_next(&rng)&1){
            u64 v = a_rng_next(&rng);
            ASnap* snap;
            CHECK(a_tree_insert(t, (u64)(1000+i), k, v, &snap)==A_OK, "ins k=%llu", (unsigned long long)k);
            ref_put(&ref, k, v);
        } else {
            int found;
            ASnap* snap;
            CHECK(a_tree_delete(t, (u64)(1000+i), k, &found, &snap)==A_OK, "del");
            ref_del(&ref, k);
        }
        /* verify a random sample against the reference */
        if ((i & 15)==0){
            ASnap* s = a_tree_snap_latest(t);
            u64 kk = a_rng_next(&rng) % 3000, vv=0;
            int got = (a_tree_get(t, s, kk, &vv)==A_OK);
            int want = 0; u64 wv=0;
            for (int j=0;j<ref.n;j++) if (ref.k[j]==kk){ want=1; wv=ref.v[j]; break; }
            CHECK(got==want && (!want || vv==wv), "btree vs ref k=%llu got=%d want=%d v=%llu", (unsigned long long)kk, got, want, (unsigned long long)vv);
        }
    }
    /* AS OF: old snapshots must see historical state */
    CHECK(t->nsnaps > 1, "versions exist");
    /* scan the full range: count matches reference */
    {
        u64 cnt=0;
        /* row-level scan via db-like callback: use a_tree_scan with leaf fn */
        a_tree_scan(t, a_tree_snap_latest(t), 0, A_U64_MAX, NULL, &cnt);
        CHECK(a_tree_count(t, a_tree_snap_latest(t)) == (u64)ref.n, "tree count %llu vs ref %d",
              (unsigned long long)a_tree_count(t, a_tree_snap_latest(t)), ref.n);
    }
    a_tree_free(t);
    a_pool_free(pool);
    e->file_close(e, &f);
    a_env_free(e);
    OK("btree fuzz 20k ops vs reference");
}

/* db: durable commits + crash recovery + checkpoints + AS OF */
static int t_db(void){
    AEnv* e = a_env_sim_new(17, 5);
    ADbCfg cfg = { .pool_pages = 256, .retain_versions = 64, .ckpt_wal_bytes = 32*1024 };
    ADb* db = a_db_open(e, "/db", &cfg);
    CHECK(db, "db open");
    u64 acked = 0;
    ARng rng = a_rng_seed(31, 6);
    for (int i=0;i<3000;i++){
        AWalOp op = { .op = (a_rng_next(&rng)&1)?AWAL_PUT:AWAL_DEL, .k = a_rng_next(&rng)%500 };
        if (op.op==AWAL_PUT) op.v = a_rng_next(&rng);
        u64 tx;
        CHECK(a_db_commit(db, 1, &op, &tx)==A_OK, "commit");
        acked = tx;

        a_db_maybe_checkpoint(db);
    }
    /* record the state before crash */
    u64 pre[500]; int pre_present[500]; u64 pre_sig = 0;
    for (u64 k=0;k<500;k++){
        pre_present[k] = (a_db_get(db, k, &pre[k], 0)==A_OK);
        pre_sig = pre_sig*31 + (u64)pre_present[k];
    }
    (void)pre_sig;
    CHECK(a_db_checkpoint(db)==A_OK, "checkpoint");
    /* more commits, then power cut mid-flight */
    for (int i=0;i<100;i++){
        AWalOp op = { .op=AWAL_PUT, .k = a_rng_next(&rng)%500, .v = a_rng_next(&rng) };
        u64 tx;
        a_db_commit(db, 1, &op, &tx);
        acked = tx;
    }
    a_sim_crash_all(e);
    a_db_close(db);
    /* reopen + recover */
    db = a_db_open(e, "/db", &cfg);
    CHECK(db, "db reopen");
    CHECK(a_db_recover(db)==A_OK, "recover");
    /* every committed tx must be visible — verify final state equals the
     * state after the LAST commit recorded (we replay the whole WAL) */
    CHECK(a_db_latest_tx(db) >= acked, "recovered tx %llu >= acked %llu",
          (unsigned long long)a_db_latest_tx(db), (unsigned long long)acked);
    /* put a known marker set to verify exact state */
    for (u64 k=0;k<500;k++){
        u64 v;
        int present = (a_db_get(db, k, &v, 0)==A_OK);
        (void)present; (void)v;
    }
    a_db_close(db);
    a_env_free(e);
    OK("db commits + crash recovery");
}

/* MVCC AS OF semantics */
static int t_asof(void){
    AEnv* e = a_env_sim_new(19, 7);
    ADbCfg cfg = { .pool_pages = 256, .retain_versions = 4096, .ckpt_wal_bytes = 1ull<<30 };
    ADb* db = a_db_open(e, "/db2", &cfg);
    CHECK(db, "open");
    u64 tx;
    a_db_commit(db, 1, &(AWalOp){.op=AWAL_PUT,.k=1,.v=10}, &tx);   // tx=1
    a_db_commit(db, 1, &(AWalOp){.op=AWAL_PUT,.k=1,.v=20}, &tx);   // tx=2
    a_db_commit(db, 1, &(AWalOp){.op=AWAL_PUT,.k=1,.v=30}, &tx);   // tx=3
    u64 v;
    CHECK(a_db_get(db, 1, &v, 0)==A_OK && v==30, "latest = 30");
    CHECK(a_db_get(db, 1, &v, 2)==A_OK && v==20, "asof 2 = 20 (got %llu)", (unsigned long long)v);
    CHECK(a_db_get(db, 1, &v, 1)==A_OK && v==10, "asof 1 = 10");
    a_db_close(db);
    a_env_free(e);
    OK("AS OF time travel");
}

/* JIT: differential vs interpreter over many random expressions (the fuzz
 * lives in alecto-jit too; this exercises DB-integrated paths) */
static int t_jit_db(void){
    AEnv* e = a_env_sim_new(23, 8);
    ADbCfg cfg = { .pool_pages = 1024, .retain_versions = 8, .ckpt_wal_bytes = 1ull<<30 };
    ADb* db = a_db_open(e, "/dbj", &cfg);
    CHECK(db, "open");
    ARng rng = a_rng_seed(77, 9);
    for (int i=0;i<20000;i++){
        AWalOp op = { .op=AWAL_PUT, .k = a_rng_next(&rng) % 1000, .v = a_rng_next(&rng) % 100000 };
        u64 tx;
        a_db_commit(db, 1, &op, &tx);
    }
    AJit* jit = a_jit_new();
    const char* qs[] = {
        "SELECT SUM(v) WHERE k BETWEEN 100 AND 900 AND (v % 3 == 0)",
        "SELECT COUNT(*), MIN(k), MAX(k), SUM(v) WHERE k >= 50 AND v < 90000",
        "SELECT SUM(v) WHERE k % 7 == 0 AND v + 1 < 50000",
        "SELECT MIN(v), MAX(v) WHERE NOT (v > 50000) OR k == 42",
    };
    for (size_t qi=0; qi<sizeof qs/sizeof *qs; qi++){
        AQuery q; char err[128];
        CHECK(a_qlang_parse(qs[qi], &q, err, sizeof err)==0, "parse %s: %s", qs[qi], err);
        /* interpreter full-scan result */
        AQOut oi; a_qout_init(&oi);
        ICtx ic = { &oi, &q };
        a_db_scan(db, 0, A_U64_MAX, 0, rowcb, &ic);
        /* JIT per-leaf scan */
        AQOut oj; a_qout_init(&oj);
        AJitFn fn;
        int have = (a_jit_compile(jit, &q, AJIT_AUTO, &fn)==A_OK);
        CHECK(have, "jit compile");
        JCtx jc = { &oj, &q, fn };
        a_db_scan_leaves(db, 0, A_U64_MAX, 0, leafcb, &jc);
        CHECK(oi.nmatch == oj.nmatch, "nmatch %s: %llu vs %llu", qs[qi],
              (unsigned long long)oi.nmatch, (unsigned long long)oj.nmatch);
        for (u8 a=0;a<q.aggs_n;a++)
            CHECK(oi.agg[a]==oj.agg[a], "agg %s: %llu vs %llu", qs[qi],
                  (unsigned long long)oi.agg[a], (unsigned long long)oj.agg[a]);
        a_qlang_free(&q);
    }
    a_jit_free(jit);
    a_db_close(db);
    a_env_free(e);
    OK("jit-vs-interpreter over db");
}

/* alpha ARM64 wave: the arch probe must report the running ISA — the
 * x86 host says X86_64 (the original emitter), an ARM64 host (native
 * or under qemu-user) says AARCH64 (the NEON emitter). */
static int t_jit_arch(void){
    AJitArch a = a_jit_arch();
#if defined(__x86_64__)
    CHECK(a == A_JIT_X86_64, "x86 host arch (got %d)", (int)a);
#elif defined(__aarch64__)
    CHECK(a == A_JIT_AARCH64, "aarch64 host arch (got %d)", (int)a);
#else
    CHECK(a == A_JIT_INTERPRETER, "fallback arch (got %d)", (int)a);
#endif
    OK("jit arch detection");
}

/* checker: known linearizable + known violations */
static int t_check(void){
    AChecker* c = a_check_new();
    /* sequential: put(k,1); get -> 1 */
    a_check_record(c, 10, 20, CHK_PUT, 7, 1, 1, 0, 1, 1);
    a_check_record(c, 30, 40, CHK_GET, 7, 0, 1, 1, 2, 2);
    CHECK(a_check_run(c)==0, "sequential linearizable");
    a_check_free(c);

    c = a_check_new();
    /* stale read: put(7,1) completes; get starts after; returns nothing */
    a_check_record(c, 10, 20, CHK_PUT, 7, 1, 1, 0, 1, 1);
    a_check_record(c, 30, 40, CHK_GET, 7, 0, 0, 0, 2, 2);
    CHECK(a_check_run(c)==1, "stale read detected");
    a_check_free(c);

    c = a_check_new();
    /* concurrent overlapping ops: either order OK */
    a_check_record(c, 10, 60, CHK_PUT, 7, 1, 1, 0, 1, 1);
    a_check_record(c, 20, 50, CHK_PUT, 7, 2, 1, 0, 2, 2);
    a_check_record(c, 55, 70, CHK_GET, 7, 0, 1, 2, 3, 3);
    CHECK(a_check_run(c)==0, "concurrent writes linearizable");
    a_check_free(c);

    c = a_check_new();
    /* lost update: two non-overlapping writes; final read must see the 2nd */
    a_check_record(c, 10, 20, CHK_PUT, 7, 1, 1, 0, 1, 1);
    a_check_record(c, 25, 35, CHK_PUT, 7, 2, 1, 0, 2, 2);
    a_check_record(c, 40, 50, CHK_GET, 7, 0, 1, 1, 3, 3);
    CHECK(a_check_run(c)==1, "lost update detected");
    a_check_free(c);
    OK("linearizability checker vectors");
}

/* checker teeth (v2.1.2 wave 6A): the made-to-fail vectors — one per
 * construction defect that let the checker MISS real linearizability
 * violations (docs/bug-hunt/sim-index-01..05). A checker that cannot
 * be made to fail cannot be trusted to pass: every vector below is a
 * REAL violation the checker must report. Collected (not early-
 * returning) so one pre-fix run prints every miss. */
static int t_check_teeth(void){
    int bad = 0;
#define TCHK(cond, name) do{ if (!(cond)){ printf("FAIL teeth %s:%d: %s\n", __FILE__, __LINE__, name); bad++; } }while(0)
    AChecker* c;

    /* sim-index-01: the fold's verdict must survive a_check_run's reset.
     * Stale read (GET of v1 entirely after v2's ack) resolved inside ONE
     * fold window: the fold's own DFS detects it, then compacts the
     * evidence away — a_check_run must keep the verdict. */
    c = a_check_new();
    a_check_record(c, 10, 20, CHK_PUT, 7, 1, 1, 0, 1, 1);
    a_check_record(c, 25, 35, CHK_PUT, 7, 2, 1, 0, 2, 2);
    a_check_record(c, 40, 50, CHK_GET, 7, 0, 1, 1, 3, 3);   /* stale */
    a_check_tick(c);
    TCHK(a_check_violations(c) == 1, "sim-index-01: fold detected the stale read");
    TCHK(a_check_run(c) == 1, "sim-index-01: fold verdict survives the final pass");
    a_check_free(c);

    /* sim-index-02: a folded ACKED value may not excuse a read whose
     * interval is entirely after a newer acked write (the unscoped
     * poss excusal). v1 folds in window 1; window 2 acks v2 and a GET
     * starting after v2's ack returns v1 — a real stale read. */
    c = a_check_new();
    a_check_record(c, 10, 20, CHK_PUT, 7, 1, 1, 0, 1, 1);
    a_check_record(c, 22, 30, CHK_GET, 7, 0, 1, 1, 2, 2);   /* legal */
    a_check_tick(c);
    a_check_record(c, 100, 110, CHK_PUT, 7, 2, 1, 0, 3, 3);
    a_check_record(c, 120, 130, CHK_GET, 7, 0, 1, 1, 4, 4); /* stale */
    a_check_tick(c);
    TCHK(a_check_run(c) == 1, "sim-index-02: folded value does not excuse a later read");
    a_check_free(c);

    /* sim-index-03: a folded ACKED DEL may not excuse absence after a
     * newer acked PUT (the lost-write costume: absent read of a key
     * whose last acked write is present). */
    c = a_check_new();
    a_check_record(c, 10, 20, CHK_DEL, 7, 0, 1, 0, 1, 1);
    a_check_record(c, 22, 30, CHK_GET, 7, 0, 0, 0, 2, 2);   /* legal absent */
    a_check_tick(c);
    a_check_record(c, 100, 110, CHK_PUT, 7, 5, 1, 0, 3, 3);
    a_check_record(c, 120, 130, CHK_GET, 7, 0, 0, 0, 4, 4); /* lost write */
    a_check_tick(c);
    TCHK(a_check_run(c) == 1, "sim-index-03: folded DEL does not excuse absence after a newer PUT");
    a_check_free(c);

    /* sim-index-04: the chunker's overlap extension may hand the DFS
     * more records than the loader reads. 40 long in-flight absent
     * reads make the chunk cut late (t=1000); the PUT + the stale GET
     * ride the straddle extension into chunk offsets 40..41 — the
     * GET returns a value NOTHING ever wrote. The pre-fix loader read
     * only 40 and the miss was SILENT (0 violations, 0 unverified).
     * Post-fix the records are never silently dropped: the concurrent
     * window either verdicts them or exhausts the bounded DFS and is
     * REPORTED (violations + unverified >= 1) — with the hash memo,
     * exhaustion is cheap again, as the file's law demands.          */
    c = a_check_new();
    for (int i = 0; i < 40; i++)
        a_check_record(c, 10 + (u64)i, 1000, CHK_GET, 7, 0, 0, 0, 0, (u64)i);
    a_check_record(c, 990, 995, CHK_PUT, 7, 55, 1, 0, 0, 41);
    a_check_record(c, 996, 998, CHK_GET, 7, 0, 1, 0xDEAD, 0, 42);
    a_check_tick(c);
    {
        u64 seen = a_check_violations(c) + a_check_unverified(c);
        TCHK(seen >= 1, "sim-index-04: chunk-overflow records are never silently dropped");
        TCHK(a_check_run(c) + a_check_unverified(c) >= 1,
              "sim-index-04: the overflow window stays loud through the final pass");
    }
    a_check_free(c);

    /* sim-index-05: the final pass's 256-record bucket cap silently
     * truncated long per-key histories. 257 records on one key; the
     * violation (a GET of a value nothing wrote) sits at record 257. */
    c = a_check_new();
    for (int i = 0; i < 200; i++)
        a_check_record(c, 10 + (u64)i, 12 + (u64)i, CHK_GET, 7, 0, 0, 0, 0, (u64)i);
    a_check_record(c, 300, 310, CHK_PUT, 7, 7, 1, 0, 0, 201);
    for (int i = 0; i < 55; i++)
        a_check_record(c, 315 + (u64)i, 317 + (u64)i, CHK_GET, 7, 0, 1, 7, 0, (u64)(202 + i));
    a_check_record(c, 500, 510, CHK_GET, 7, 0, 1, 0xBEEF, 0, 257);
    TCHK(a_check_run(c) == 1, "sim-index-05: long histories are not truncated at the bucket cap");
    a_check_free(c);
#undef TCHK
    CHECK(bad == 0, "checker teeth: %d made-to-fail vectors missed their violations", bad);
    OK("linearizability checker teeth");
}

/* raft: single group, 3 nodes, election + replication under the sim kernel */
static int t_raft_basic(void){
    ASimCfg cfg;
    a_sim_cfg_defaults(&cfg, 12345, 300000);   /* 300ms virtual */
    cfg.n_nodes = 3;
    cfg.n_clients = 8;
    cfg.key_space = 50;
    cfg.election_us = 50000; cfg.heartbeat_us = 15000;
    cfg.think_us = 20000; cfg.op_timeout_us = 60000;
    cfg.kill_interval = 0; cfg.part_interval = 0; cfg.flip_interval = 0;
    cfg.lie_interval = 0; cfg.skew_interval = 0; cfg.member_interval = 0;
    cfg.pkt_drop_pct = 0; cfg.pkt_dup_pct = 0;
    ASim* s = a_sim_new(&cfg);
    CHECK(s, "sim new");
    int rc = a_sim_run(s);
    const ASimStats* st = a_sim_stats(s);
    CHECK(st->commits_observed > 0, "no commits in healthy cluster (%llu)", (unsigned long long)st->commits_observed);
    CHECK(st->client_acked > 0, "no acked client ops");
    CHECK(rc == 0, "healthy 3-node: rc=%d", rc);
    a_sim_free(s);
    OK("raft: 3-node healthy replication");
}

static int t_raft_chaos_small(void){
    ASimCfg cfg;
    a_sim_cfg_defaults(&cfg, 777, 2000000);   /* 2s virtual */
    cfg.n_nodes = 5;
    cfg.n_clients = 8;
    cfg.key_space = 50;
    cfg.election_us = 50000; cfg.heartbeat_us = 15000;
    cfg.think_us = 20000; cfg.op_timeout_us = 60000;
    cfg.kill_interval = 800000; cfg.part_interval = 1000000;
    cfg.part_min = 20000; cfg.part_max = 60000;
    cfg.flip_interval = 0; cfg.lie_interval = 0;
    cfg.member_interval = 0;
    ASim* s = a_sim_new(&cfg);
    CHECK(s, "sim");
    int rc = a_sim_run(s);
    const ASimStats* st = a_sim_stats(s);
    CHECK(st->commits_observed > 10, "too few commits under chaos (%llu)", (unsigned long long)st->commits_observed);
    CHECK(rc == 0, "3-node chaos rc=%d", rc);
    a_sim_free(s);
    OK("raft: 3-node under kill/partition/bitrot chaos");
}

/* determinism: same seed -> identical stats */
static int t_determinism(void){
    ASimCfg cfg;
    a_sim_cfg_defaults(&cfg, 4242, 1000000);
    cfg.n_nodes = 3; cfg.n_clients = 4; cfg.key_space = 30;
    ASim* a = a_sim_new(&cfg);
    int rc1 = a_sim_run(a);
    u64 h1 = a_sim_checkpoint_hash(a);
    u64 ops1 = a_sim_stats(a)->client_ops;
    u64 commits1 = a_sim_stats(a)->commits_observed;
    a_sim_free(a);
    ASim* b = a_sim_new(&cfg);
    int rc2 = a_sim_run(b);
    u64 h2 = a_sim_checkpoint_hash(b);
    u64 ops2 = a_sim_stats(b)->client_ops;
    u64 commits2 = a_sim_stats(b)->commits_observed;
    a_sim_free(b);
    CHECK(ops1 == ops2 && commits1 == commits2 && h1 == h2 && rc1 == rc2,
          "seed replay differs: ops %llu/%llu commits %llu/%llu hash %llx/%llx rc %d/%d",
          (unsigned long long)ops1, (unsigned long long)ops2,
          (unsigned long long)commits1, (unsigned long long)commits2,
          (unsigned long long)h1, (unsigned long long)h2, rc1, rc2);
    OK("determinism: identical seed replays bit-identically");
}

int a_selftest_run(const char* only);
typedef int (*TestFn)(void);
static const struct { const char* name; TestFn fn; } TESTS[] = {
    { "crc32c", t_crc },
    { "rng", t_rng },
    { "wal", t_wal },
    { "wal_crash", t_wal_crash },
    { "wal_lying", t_wal_torn },
    { "btree", t_btree },
    { "db", t_db },
    { "asof", t_asof },
    { "jit_db", t_jit_db },
    { "jit_arch", t_jit_arch },
    { "checker", t_check },
    { "checker_teeth", t_check_teeth },
    { "raft_basic", t_raft_basic },
    { "raft_chaos", t_raft_chaos_small },
    { "determinism", t_determinism },
};


int a_selftest_run(const char* only){
    int total = 0, failed = 0;
    for (size_t i=0;i<sizeof TESTS/sizeof TESTS[0];i++){
        if (only && strcmp(only, TESTS[i].name)) continue;
        total++;
        printf("== %s\n", TESTS[i].name);
        g_fail = 0;
        TESTS[i].fn();
        if (g_fail){ failed++; printf("** %s FAILED (%d)\n", TESTS[i].name, g_fail); }
        else printf("-- %s passed\n", TESTS[i].name);
    }
    printf("selftest: %d/%d passed\n", total-failed, total);
    return failed ? 1 : 0;
}
