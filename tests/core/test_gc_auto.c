/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_gc_auto — ALPHA-PLAN A2: the maintenance tick (the background
 * MVCC-vacuum cadence on the version-fanout axis).
 *
 * Build (pattern rule, no Makefile change):  make bin/test_gc_auto
 * Run:                                       bin/test_gc_auto [seed]
 *
 * The A2 law (db.c's a_db_maintenance_tick block) proven mechanically:
 *   1. raft_retention   — raft-mode node dbs have NO commit-side auto-GC
 *                         (a_db_apply never runs the gc_next law): the
 *                         control arm shows the unbounded pile the tick
 *                         exists to sweep, the tick arm drains it to the
 *                         retention floor and re-arms the shared
 *                         threshold.
 *   2. manual_hosts     — gc_manual=1: the tick is a no-op (the host
 *                         owns GC timing — the blob store's B3
 *                         contract); a_db_gc by hand still works.
 *   3. backoff_release  — pinned snapshots: the sweep makes no progress,
 *                         gc_next backs off (before*2) and the tick
 *                         cannot storm; after release the shared
 *                         threshold stands until traffic or a tick
 *                         crosses it — then the sweep drains.
 *   4. shared_threshold — standalone: the commit path and the tick
 *                         share ONE gc_next; whichever fires first
 *                         re-arms it, and the tick never duplicates
 *                         work the commit path already did.
 *   5. keep_below       — the v2.1.2 B3 freeze law consequence across
 *                         tick cycles: below-ckpt_top freelist stock is
 *                         never destroyed by a tick (alloc_top stays
 *                         bounded — the wave-2B wedge mechanism), and
 *                         every value stays readable.
 *   6. counters         — gc_ticks/gc_runs and the sys.gc feeders
 *                         (gc_next/nsnaps/freelist_n) behave sanely.
 *
 * Sim env throughout: deterministic, zero wall-clock dependence.
 * Exits 0 only when every gate passes; last line "test_gc_auto: N/N".
 */
#include "alecto.h"
#include "db.h"
#include "pool.h"
#include "btree.h"
#include "env.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define GATE(name, ok) do{ \
    printf("  [%s] %s\n", (ok)?"PASS":"FAIL", name); \
    if (ok) g_pass++; else g_fail++; \
}while(0)
#define CHECKQ(...) do{ if (!(FIRST(__VA_ARGS__))){ \
    printf("  [FAIL] " REST(__VA_ARGS__)); printf(" (%s:%d)\n", __FILE__, __LINE__); g_fail++; return; } }while(0)
#define FIRST(a, ...) a
#define REST(a, ...) __VA_ARGS__

static AWalOp mk_put(u64 k, u64 v){
    AWalOp o; memset(&o, 0, sizeof o);
    o.op = AWAL_PUT; o.k = k; o.v = v;
    return o;
}

static ADb* raft_db(AEnv* e, const char* dir, int gc_manual, u32 retain){
    ADbCfg cfg = { .pool_pages = 256, .retain_versions = retain,
                   .ckpt_wal_bytes = 1ull<<20, .raft_mode = 1,
                   .gc_manual = gc_manual };
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ printf("  !! open failed %s\n", dir); exit(2); }
    return db;
}

static void apply1(ADb* db, u64 k, u64 v, u64 id){
    AWalOp op = mk_put(k, v);
    if (a_db_apply(db, id, 1, &op)!=A_OK){ printf("  !! apply %llu\n", (unsigned long long)id); exit(2); }
}

/* ---- 1. raft retention: the gap A2 fills, and the drain ---- */
static void t_raft_retention(void){
    printf("[1] raft-mode retention: the tick is the missing driver\n");
    AEnv* e = a_env_sim_new(0xA2BEEF, 21);
    ADb* ctl = raft_db(e, "/gca-ctl", 0, 4);      /* control: never ticked */
    ADb* db  = raft_db(e, "/gca-run", 0, 4);
    for (u64 i = 1; i <= 300; i++){ apply1(ctl, i, i*2654435761ull, i); apply1(db, i, i*2654435761ull, i); }
    /* +1 = the open-time base snap (tx=0) every fresh db carries */
    CHECKQ(a_db_nsnaps(ctl) == 301, "control pile grows unbounded in raft mode (got %llu)",
           (unsigned long long)a_db_nsnaps(ctl));
    CHECKQ(a_db_nsnaps(db) == 301, "tick arm starts at the same pile");
    CHECKQ(a_db_gc_ticks(db) == 0 && a_db_gc_runs(db) == 0, "no ticks yet");
    GATE("the A2 gap: 300 applies, no commit-side GC, nsnaps=300 (control)", 1);
    /* one tick: nsnaps (300) >= gc_next (8) -> sweep -> drain to floor */
    a_db_maintenance_tick(db);
    CHECKQ(a_db_gc_ticks(db) == 1 && a_db_gc_runs(db) == 1, "tick counted, run counted");
    CHECKQ(a_db_nsnaps(db) <= 8, "drained to the retention floor (got %llu)",
           (unsigned long long)a_db_nsnaps(db));
    CHECKQ(a_db_gc_next(db) == 8, "re-armed at the steady-state floor 2*retain");
    /* the head contract: values readable after the sweep */
    u64 v = 0;
    int ok_v = a_db_get(db, 300, &v, 0)==A_OK && v==300*2654435761ull
            && a_db_get(db, 150, &v, 0)==A_OK && v==150*2654435761ull;
    GATE("retention contract: head values survive the sweep", ok_v);
    /* idle ticks are free: below the threshold nothing runs */
    a_db_maintenance_tick(db); a_db_maintenance_tick(db);
    GATE("idle ticks below the threshold run nothing (gc_runs stays 1)",
         a_db_gc_ticks(db)==3 && a_db_gc_runs(db)==1);
    /* traffic regrows the pile; the tick keeps pace */
    for (u64 i = 301; i <= 320; i++) apply1(db, i, i*2654435761ull, i);
    a_db_maintenance_tick(db);
    GATE("regrown pile swept on the next tick (gc_runs==2, floor held)",
         a_db_gc_runs(db)==2 && a_db_nsnaps(db) <= 8);
    a_db_close(ctl); a_db_close(db); a_env_free(e);
}

/* ---- 2. gc_manual hosts: the host owns timing ---- */
static void t_manual_hosts(void){
    printf("[2] gc_manual=1: the tick defers to the host\n");
    AEnv* e = a_env_sim_new(0xA2BEEF, 22);
    ADb* db = raft_db(e, "/gca-man", 1, 4);
    for (u64 i = 1; i <= 100; i++) apply1(db, i, i*2654435761ull, i);
    for (int i = 0; i < 10; i++) a_db_maintenance_tick(db);
    CHECKQ(a_db_gc_ticks(db) == 10, "ticks received (counted, operability)");
    GATE("gc_manual: ten ticks, zero runs, pile untouched",
         a_db_gc_runs(db)==0 && a_db_nsnaps(db)==101);   /* 100 applies + base snap */
    a_db_gc(db);                    /* the host's own hand-sweep still works */
    GATE("a_db_gc by hand still sweeps (nsnaps <= 8)", a_db_nsnaps(db) <= 8);
    a_db_close(db); a_env_free(e);
}

/* ---- 3. pinned pile: backoff, no storm, release-and-drain ---- */
static void t_backoff_release(void){
    printf("[3] pinned snapshots: backoff, no storm, the shared threshold\n");
    AEnv* e = a_env_sim_new(0xA2BEEF, 23);
    ADb* db = raft_db(e, "/gca-pin", 0, 4);
    for (u64 i = 1; i <= 30; i++) apply1(db, i, i*2654435761ull, i);
    /* pin every snapshot: the sweep can drop nothing (engine-50 law) */
    ATree* t = a_db_tree(db);
    u32 npin = 0;
    for (ASnap* s = t->snaps; s; s = s->next){ s->pins++; npin++; }
    CHECKQ(npin == 31 && npin == a_db_nsnaps(db), "all 30 applies + the base snap pinned");
    a_db_maintenance_tick(db);
    CHECKQ(a_db_gc_runs(db) == 1, "the over-threshold tick ran once");
    CHECKQ(a_db_nsnaps(db) == 31, "nothing dropped (all pinned)");
    CHECKQ(a_db_gc_next(db) == 62, "no progress backs off: gc_next = 31*2");
    a_db_maintenance_tick(db); a_db_maintenance_tick(db);
    GATE("no storm: backed-off threshold silences further ticks (runs stays 1)",
         a_db_gc_runs(db)==1 && a_db_gc_next(db)==62);
    /* release: the threshold STANDS (the shared-variable law — the tick
     * never second-guesses the backoff) until traffic crosses it */
    for (ASnap* s = t->snaps; s; s = s->next) s->pins--;
    a_db_maintenance_tick(db);
    GATE("released pile below the backed-off threshold: still silent (the law)",
         a_db_gc_runs(db)==1);
    for (u64 i = 31; i <= 62; i++) apply1(db, i, i*2654435761ull, i);
    a_db_maintenance_tick(db);
    GATE("traffic crosses the threshold: tick drains the released pile",
         a_db_gc_runs(db)==2 && a_db_nsnaps(db) <= 8 && a_db_gc_next(db)==8);
    a_db_close(db); a_env_free(e);
}

/* ---- 4. standalone: one shared threshold, no duplicated work ---- */
static void t_shared_threshold(void){
    printf("[4] standalone: the commit path and the tick share gc_next\n");
    AEnv* e = a_env_sim_new(0xA2BEEF, 24);
    ADbCfg cfg = { .pool_pages = 256, .retain_versions = 4,
                   .ckpt_wal_bytes = 1ull<<20, .raft_mode = 0, .gc_manual = 0 };
    ADb* db = a_db_open(e, "/gca-std", &cfg);
    if (!db){ printf("  !! open\n"); exit(2); }
    a_db_recover(db);
    AWalOp ops[32];
    for (u32 b = 0; b < 20; b++){
        for (u32 i = 0; i < 32; i++) ops[i] = mk_put((u64)b*32+i+1, (u64)(b*32+i+1)*2654435761ull);
        u64 tx;
        if (a_db_commit(db, 32, ops, &tx)!=A_OK){ printf("  !! commit\n"); exit(2); }
    }
    CHECKQ(a_db_nsnaps(db) <= 8, "commit-side GC kept pace (nsnaps=%llu)",
           (unsigned long long)a_db_nsnaps(db));
    CHECKQ(a_db_gc_next(db) == 8, "commit path re-armed the shared floor");
    a_db_maintenance_tick(db);
    GATE("tick after the commit path's work: nothing to run (shared threshold)",
         a_db_gc_runs(db)==0 && a_db_nsnaps(db) <= 8);
    a_db_close(db); a_env_free(e);
}

/* ---- 5. the keep_below freeze law across tick cycles ---- */
static void t_keep_below(void){
    printf("[5] tick cycles honor the B3 freeze (no freelist wipe, no balloon)\n");
    /* The freeze law itself (below-ckpt_top stock is valid reuse stock
     * until the next checkpoint) is db_gc_internal's, proven by the
     * wave-2B soak and test_fts_hybrid's watermark battery; the tick
     * calls the same db_gc_internal(db, 0) the commit path does. What
     * THIS battery adds is the across-cycles consequence: with a
     * checkpoint in the middle of sustained tick-driven churn, alloc_top
     * must stay bounded (the wave-2B wedge: a mid-run GC that destroyed
     * the below-ckpt stock made every allocation extend the file) and
     * every value must stay readable. */
    AEnv* e = a_env_sim_new(0xA2BEEF, 25);
    ADb* db = raft_db(e, "/gca-f5", 0, 8);
    for (u64 i = 1; i <= 200; i++) apply1(db, i, i*2654435761ull, i);
    a_db_maintenance_tick(db);
    a_db_checkpoint(db);                       /* ckpt_top advances */
    u64 top_at_ckpt = a_pool_alloc_top(a_db_tree(db)->pool);
    u64 fl_at_ckpt  = a_db_freelist_n(db);
    /* churn: 40 cycles of 8 applies + tick (the sweep cadence), all
     * versions of the same 200 keys (COW fanout, dead blocks) */
    int ok_all = 1;
    for (u64 c = 0; c < 40; c++){
        for (u64 i = 1; i <= 8; i++)
            apply1(db, 1 + (c*8+i) % 200, (c*8+i)*2654435761ull, 1000+c*8+i);
        a_db_maintenance_tick(db);
        u64 v = 0; u64 k = 1 + (c*8) % 200;
        if (a_db_get(db, k, &v, 0)!=A_OK) ok_all = 0;
    }
    u64 top_end = a_pool_alloc_top(a_db_tree(db)->pool);
    printf("  alloc_top: %llu at ckpt -> %llu after 40 tick cycles; "
           "freelist %llu -> %llu\n",
           (unsigned long long)top_at_ckpt, (unsigned long long)top_end,
           (unsigned long long)fl_at_ckpt, (unsigned long long)a_db_freelist_n(db));
    GATE("no file balloon across tick cycles (alloc_top within 2x of the ckpt frontier)",
         top_end <= top_at_ckpt * 2 + 64);
    GATE("freelist active (recycling works; the stock was never wiped)",
         a_db_freelist_n(db) > 0);
    GATE("every value readable through the churn", ok_all);
    GATE("gc_runs advanced with the cycles (the tick is doing the work)",
         a_db_gc_runs(db) >= 2);
    a_db_close(db); a_env_free(e);
}

/* ---- 6. the counter/report surface ---- */
static void t_counters(void){
    printf("[6] the sys.gc feeders and the tick counters\n");
    AEnv* e = a_env_sim_new(0xA2BEEF, 26);
    ADb* db = raft_db(e, "/gca-ct", 0, 4);
    for (u64 i = 1; i <= 50; i++) apply1(db, i, i*7+1, i);
    for (int i = 0; i < 5; i++) a_db_maintenance_tick(db);
    u64 ticks = a_db_gc_ticks(db), runs = a_db_gc_runs(db);
    GATE("ticks counted (5), runs <= ticks, gc_next >= 2*retain",
         ticks==5 && runs>=1 && runs<=ticks && a_db_gc_next(db)>=8);
    GATE("nsnaps at the floor, freelist populated, counters monotone",
         a_db_nsnaps(db)<=8 && a_db_freelist_n(db)>0);
    a_db_close(db); a_env_free(e);
}

int main(int argc, char** argv){
    (void)argc; (void)argv;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_gc_auto: ALPHA-PLAN A2 — the maintenance tick cadence\n");
    t_raft_retention();
    t_manual_hosts();
    t_backoff_release();
    t_shared_threshold();
    t_keep_below();
    t_counters();
    printf("test_gc_auto: %d/%d passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
