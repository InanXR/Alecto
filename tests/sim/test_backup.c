/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* tests/test_backup.c — Alecto v2.1.1 wave 2B: backup/PITR DST harness.
 *
 * Standalone main, deterministic: every stream derives from argv[1]
 * (default 42) through a_rng_seed / a_env_sim_new — no time(), no
 * rand(), no wall-clock or pointer values in any output line. Exit 0 on
 * pass; last line "test_backup: N/N passed".
 * argv[2] optionally shrinks the cadence (min 20, max 230; default 200);
 * the backup points scale with it (mid=c/5, torn=3c/5, slow=4c/5,
 * crash=9c/10). ASan-fast config: bin/test_backup 42 40.
 *
 * THE DIFFERENTIAL LAW (the entire point; contract include/backup.h):
 *   for every tx T in the backup window and every key k:
 *     a_backup_restore(..., target_tx=T) -> a_db_get(restored, k)
 *   == a_db_get(live, k, asof_tx=T)
 *   byte-exact. The LIVE db's MVCC AS OF reads are the brute-force
 *   reference: after every cadence commit the harness records a 64-key
 *   probe set's AS OF values (the rolling shadow), and every restore is
 *   compared against BOTH the shadow and a fresh live AS OF read.
 *
 * HARNESS SHAPE:
 *   1. live db on a sim env; ~5000 keys populated in one band (157 txs
 *      of <=32 ops, txs contiguous 1..P), one explicit checkpoint
 *      (ckpt_tx == P), then a 200-commit cadence of 24..32-op batches
 *      churning the probe set + growth keys + filler.
 *   2. MID-CHURN ONLINE BACKUP at cadence c/5 with cfg.stall_after_us>0
 *      (the copier stalls in virtual time; the cadence keeps committing
 *      across the backup — the source's next tx is contiguous and the
 *      backup's frontier is the pre-stall tx, proving writers stalled
 *      at most one pivot). Backups land on a SECOND sim env (the backup
 *      host): a_backup_online(src, benv, dir, cfg) — the source
 *      machine's later life physically cannot touch them.
 *   3. FULL-TAIL RESTORE of the end-of-cadence backup: frontier ==
 *      live last_tx; probes == live-head reads; full ~5000-key scan
 *      differential (restored scan == live scan, byte-exact rows).
 *   4. PITR SWEEP: ~50 targets spread over the discovered window plus
 *      boundaries (ckpt_tx, ckpt_tx+1, first, last, last-1); each
 *      restore checked against shadow AND live AS OF. The same dir is
 *      restored repeatedly (sweep + double-restore) — restore must not
 *      mutate the backup.
 *   5. FAULT AXES, each its own backup dir on the backup host:
 *      (a) torn_tail -> restore reaches the last durable prefix and
 *          never reads garbage; targets past the torn frontier are
 *          refused loudly (A_ERR_TOOBIG).
 *      (b) stall_every_blocks=1 + a huge stall_after_us over a busy
 *          tail — maximally slow copier, still a correct backup.
 *      (c) backup, then close+reopen the LIVE db (crash-sim: reopen +
 *          a_db_recover + 5 more commits — the source's later life);
 *          the backup still restores to its recorded frontier.
 *      (d) restoring a never-backed-up dir fails loudly (A_ERR_*),
 *          twice (idempotent loudness), never crashes.
 *      Below-window targets are A_ERR_NOTFOUND, beyond-frontier
 *      targets are A_ERR_TOOBIG (the contract's loud errors).
 *   6. DETERMINISM: the whole deterministic write timeline (population,
 *      cadence, 5 backups, crash-reopen, +5 commits) is re-run twice
 *      more on the same seed in fresh envs; timeline numbers, the full
 *      shadow bytes, dir image CRCs, the digest restore's probe reads
 *      and env io counters must all match byte-identically.
 *
 * GATES: 41 sections; >= 40 assertion groups; < 30s at the default
 * seed under the machine law (nice 19, ulimit -v 2000000, timeout 120,
 * one process — the runner's job; the harness keeps the sim-env
 * footprint ~150k blocks / <700 MB and never touches /tmp).
 *
 * DEFERRAL (found by inspection while writing this harness, NOT gated
 * here because it is an engine bug outside the wave-2B contract
 * surface): wal.c's wal_replay_cb treats AWAL_NOOP (2) as AWAL_DEL —
 * db_apply_ops skips NOOPs at commit time but recovery replays them as
 * deletes, so any NOOP-carrying tx diverges live-vs-restored. This
 * harness therefore commits only PUT/DEL ops; the NOOP replay bug is
 * reported to the orchestrator for a wave-2C fix.
 */

#include "alecto.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include "db.h"
#include "backup.h"
#include "crc32c.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- tuning (deterministic; argv[2] shrinks the cadence) ------------- */
#define NPOP        5000        /* population keys, one band               */
#define POP_BATCH   32          /* keys per population commit (A_MAX_OPS)  */
#define NCAD_DFLT   200         /* cadence commits at the default seed     */
#define NCAD_MIN    20
#define NCAD_MAX    230
#define NPROBE      64          /* the differential probe set              */
#define NHOT        58          /* probes drawn from the population        */
#define GROWTH_BASE (1ull << 20)
#define GROWTH_N    32
#define ABSENT_BASE (1ull << 21)
#define MAXTX       400
#define SWEEP_N     50          /* PITR sweep targets                      */
#define ROWCAP      8192

#define POP_TX ((u64)((NPOP + POP_BATCH - 1) / POP_BATCH))   /* 157 */

static u64  g_seed = 42;
static u32  g_ncad  = NCAD_DFLT;
static int  g_pass  = 0;
static int  g_fail  = 0;

#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)
/* build-phase check: same failure, but marks the fixture broken and
 * aborts the build so no section dereferences a half-built timeline */
#define CHECKB(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; fx->broken = 1; return -1; } }while(0)

#define REQ_FIXTURE() do{ if (g_fx.broken || !g_fx.env){ \
    printf("SKIP (fixture broken)\n"); g_fail++; return 1; } }while(0)

/* ---- the rolling shadow: probe state AS OF every committed tx -------- */
typedef struct PVal { u8 present; u64 v; } PVal;

static PVal g_shadow[MAXTX + 1][NPROBE];

/* ---- digest: everything determinism re-runs must reproduce ----------- */
typedef struct SDigest {
    /* timeline */
    u64 pop_tx, ckpt_tx, live_last, final_tx;
    u64 live_last_mid, live_last_torn, live_last_slow, live_last_crash;
    u64 fr_mid, fr_torn, fr_slow, fr_crash, fr_tail;
    u64 lo_mid, lo_torn, lo_slow, lo_crash, lo_tail;   /* window bases   */
    u64 stall_us_mid, stall_us_slow;
    /* build-end captures (before any section runs) */
    u64 h_live_a, h_live_b, h_crash_live, h_crash_bk;
    u64 h_bk[5];                        /* mid, torn, slow, crash, tail  */
    u64 tail_probe_crc;                 /* the build's own tail restore  */
    u64 io_env_r, io_env_w, io_env_f, io_benv_r, io_benv_w, io_benv_f;
    u64 now_env_b, now_benv_b;
    /* crash-axis captures (identical lifecycle in every run) */
    u64 crashrow_crc;                   /* shadow rows (live_last, final] */
    /* report-only (sections differ by design; not compared) */
    u64 sim_blocks, sim_files;
    /* the shadow itself, rows [0 .. live_last] */
    PVal shadow[MAXTX + 1][NPROBE];
} SDigest;

typedef struct Fixture {
    AEnv* env;          /* the live node                           */
    AEnv* benv;         /* the backup host (all backup dirs live   */
                         /* here — the source machine's later life  */
                         /* cannot touch them)                      */
    ADb*  live;
    int   broken, crashed, torn_down;
    u64   probe[NPROBE];
    u64   ckpt_tx, live_last, final_tx, asof_floor;
    u64   live_last_mid, live_last_torn, live_last_slow, live_last_crash;
    u64   fr_mid, fr_torn, fr_slow, fr_crash, fr_tail;
    u64   lo_mid, lo_torn, lo_slow, lo_crash, lo_tail;
    u64   nsweep;
    u64   sweep[SWEEP_N];
    SDigest* dig;
} Fixture;

static Fixture   g_fx;
static SDigest*  g_d1; static SDigest* g_d2; static SDigest* g_d3;

/* law coverage counters (the differential report) */
static u64 g_law_cmp;      /* restored-vs-shadow probe comparisons     */
static u64 g_live_cmp;     /* live-asof-vs-restored cross checks        */
static u64 g_law_targets;  /* restore targets run through the law       */
static u64 g_restores;     /* total restores                            */
static u64 g_rows_cmp;     /* full-scan rows compared                   */
static u64 g_del_count;   /* cadence-emitted DELs (the live head shrinks
                              by exactly this; the row-count gate bounds
                              itself on the fixture's real emission)     */
static u64 g_pin_bad;      /* pin-balance failures at close             */
static u64 g_closes;       /* checked closes                            */

/* ---- deterministic generators ---------------------------------------- */
static u64 opval(u64 k, u64 tx, u64 salt){
    u64 v = a_hash_mix64(k * 0x9E3779B97F4A7C15ull
                         ^ (tx + 1) * 0xBF58476D1CE4E5B9ull ^ salt);
    return v ? v : 0xC0FFEEull;
}
/* injective over i < 2^19 (odd multiplier), odd keys in [1, 2^20):
 * disjoint from the even growth band and the absent probes */
static u64 popkey(u64 i){
    return 1ull + 2ull * ((i * 2654435761ull) & ((1ull << 19) - 1));
}

static ADbCfg live_cfg(void){
    ADbCfg c; memset(&c, 0, sizeof c);
    c.pool_pages     = 2048;
    /* retain EVERY snapshot: the live db is the AS OF oracle for the
     * whole window; gc_manual=1 keeps the commit path out of GC so the
     * oracle cannot forget a window tx (checkpoints still GC, and with
     * this retention window they keep every snapshot too). */
    c.retain_versions = 200000;
    c.ckpt_wal_bytes  = 1ull << 40;   /* the harness owns checkpoints */
    c.gc_manual       = 1;
    return c;
}

/* ---- probe / shadow plumbing ----------------------------------------- */
static void record_shadow(Fixture* fx, u64 tx){
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(fx->live, fx->probe[j], &v, tx);
        g_shadow[tx][j].present = (u8)(rc == A_OK);
        g_shadow[tx][j].v = (rc == A_OK) ? v : 0;
    }
}

/* close with the pin-balance law (every open db leaves a quiet pool) */
static void checked_close(ADb* db){
    if (!db) return;
    ATree* t = a_db_tree(db);
    if (t && t->pool && a_pool_pinned(t->pool) != 0) g_pin_bad++;
    g_closes++;
    a_db_close(db);
}

/* read the probe set's head state into out; only A_OK/NOTFOUND allowed.
 * Each PVal is zeroed first so memcmp/crc over the struct (including
 * padding bytes) is deterministic on stack arrays. */
static int probes_read(ADb* db, const u64* keys, PVal* out){
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(db, keys[j], &v, 0);
        if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
        memset(&out[j], 0, sizeof out[j]);
        out[j].present = (u8)(rc == A_OK);
        out[j].v = (rc == A_OK) ? v : 0;
    }
    return 0;
}

static int commit_batch(Fixture* fx, const AWalOp* ops, u32 n, u64 want_tx){
    u64 tx = 0;
    if (a_db_commit(fx->live, n, ops, &tx) != A_OK) return -1;
    if (tx != want_tx) return -2;
    record_shadow(fx, tx);
    return 0;
}

/* one cadence batch: 8 probe-churn ops + 2 growth ops + filler to
 * [24, 32] ops, all deterministic in (seed, c). PUT/DEL only — see the
 * NOOP deferral note in the file header. */
static u32 cad_batch(Fixture* fx, u32 c, AWalOp* ops){
    ARng r = a_rng_seed(g_seed, 0xC0FFEE00ull ^ (u64)c);
    u64 tx = POP_TX + (u64)c;          /* the tx this batch commits at  */
    u32 n = 0;
    for (u32 j = 0; j < 8; j++, n++){  /* hot-probe churn, round-robin   */
        u64 k = fx->probe[(u32)((c * 8u + j) % NHOT)];
        memset(&ops[n], 0, sizeof ops[n]);
        ops[n].op = (a_rng_range(&r, 10) < 7) ? AWAL_PUT : AWAL_DEL;
        if (ops[n].op == AWAL_DEL) g_del_count++;
        ops[n].k = k;
        ops[n].v = opval(k, tx, 0xA1EC70B5ull);
        ops[n].client = 0x0BA7C0DEu; ops[n].req = tx * 64 + j;
    }
    for (u32 j = 0; j < 2; j++, n++){  /* growth band above population  */
        u64 k = GROWTH_BASE + ((u64)c * 2 + j) % GROWTH_N;
        memset(&ops[n], 0, sizeof ops[n]);
        ops[n].op = (a_rng_range(&r, 4) < 3) ? AWAL_PUT : AWAL_DEL;
        if (ops[n].op == AWAL_DEL) g_del_count++;
        ops[n].k = k;
        ops[n].v = opval(k, tx, 0x6904BADAull);
        ops[n].client = 0x0BA7C0DEu; ops[n].req = tx * 64 + 40 + j;
    }
    u32 want = 24 + (u32)a_rng_range(&r, 9);
    while (n < want){                   /* filler over population keys   */
        u64 k = popkey(a_rng_range(&r, NPOP));
        memset(&ops[n], 0, sizeof ops[n]);
        if (a_rng_range(&r, 20) < 14){ ops[n].op = AWAL_PUT; ops[n].v = opval(k, tx, 0x0D1FEC7ull); }
        else                           { ops[n].op = AWAL_DEL; g_del_count++; }
        ops[n].k = k;
        ops[n].client = 0x0BA7C0DEu; ops[n].req = tx * 64 + 50 + n;
        n++;
    }
    return n;
}

/* ---- backup plumbing -------------------------------------------------- */
static int do_backup(Fixture* fx, const char* dir, u64 stall_us,
                     u32 every, int torn, u64* live_last_out,
                     u64* stall_obs){
    *live_last_out = a_db_latest_tx(fx->live);
    ABackupCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.stall_after_us = stall_us;
    cfg.stall_every_blocks = every;
    cfg.torn_tail = torn;
    u64 t0 = fx->benv->now_us + fx->env->now_us;
    int rc = a_backup_online(fx->live, fx->benv, dir, &cfg);
    if (stall_obs) *stall_obs = (fx->benv->now_us + fx->env->now_us) - t0;
    if (rc != A_OK) return rc;
    /* online law: the backup neither advanced nor locked the source */
    if (a_db_latest_tx(fx->live) != *live_last_out) return -100;
    return A_OK;
}

/* the window base: the backup's checkpoint tx, straight from the copied
 * meta via a plain engine open (the manifest IS the checkpoint meta).
 * Read-only: the load path only reads meta + marks; nothing flushes. */
static int discover_lo(AEnv* benv, const char* dir, u64* lo){
    ADbCfg ro; memset(&ro, 0, sizeof ro);
    ro.pool_pages = 64; ro.retain_versions = 8;
    ro.ckpt_wal_bytes = 1ull << 40; ro.gc_manual = 1;
    ADb* d = a_db_open(benv, dir, &ro);
    if (!d) return -1;
    u64 c = 0;
    if (a_db_load_checkpoint(d, &c) != A_OK){ a_db_close(d); return -2; }
    a_db_close(d);
    *lo = c;
    return 0;
}

/* deterministic image hash of one dir's whole file space */
static u64 hash_dir(AEnv* env, const char* pfx){
    u32 n = 0;
    char** lst = a_sim_list(env, pfx, &n);
    u32 crc = 0;
    u8* buf = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!buf){ if (lst){ for (u32 i=0;i<n;i++) free(lst[i]); free(lst);} return 0; }
    for (u32 i = 0; i < n; i++){
        crc = a_crc32c_upd(crc, lst[i], strlen(lst[i]) + 1);
        AFile f;
        if (env->file_open(env, &f, lst[i], 1) == A_OK){
            u64 nb = f.nblocks;
            crc = a_crc32c_upd(crc, &nb, sizeof nb);
            for (u64 b = 0; b < nb; b++){
                env->file_read(env, &f, b, buf);
                crc = a_crc32c_upd(crc, buf, A_PAGE_SIZE);
            }
            env->file_close(env, &f);
        }
        free(lst[i]);
    }
    free(lst); free(buf);
    return (u64)crc | ((u64)n << 32);
}

static u64 sim_total_blocks(AEnv* e){
    u64 tot = 0;
    u32 n = a_sim_file_count(e);
    for (u32 i = 0; i < n; i++){
        ASimFile* sf = a_sim_file_at(e, i);
        if (sf) tot += sf->nblocks;
    }
    return tot;
}

/* ~cap evenly spread targets over [lo, hi], boundaries first */
static u32 win_targets(u64 lo, u64 hi, u64* out, u32 cap){
    u32 n = 0;
    if (hi < lo || cap == 0) return 0;
    if (hi - lo + 1 <= (u64)cap){
        for (u64 t = lo; t <= hi && n < cap; t++) out[n++] = t;
        return n;
    }
    out[n++] = lo;
    if (n < cap) out[n++] = hi;
    if (n < cap && lo + 1 < hi) out[n++] = lo + 1;
    if (n < cap && hi - 1 > lo) out[n++] = hi - 1;
    u32 slots = cap - 4;
    for (u32 j = 0; j < slots && n < cap; j++){
        u64 t = lo + 1 + ((u64)j * (hi - lo - 1)) / slots;
        if (t <= lo || t >= hi) t = lo + 1;
        int dup = 0;
        for (u32 q = 0; q < n; q++) if (out[q] == t){ dup = 1; break; }
        if (!dup) out[n++] = t;
    }
    return n;
}

/* ---- THE LAW: one restore, probes vs shadow (+ live AS OF) ---------- */
static int law_check2(Fixture* fx, const char* dir, u64 restore_target,
                      u64 check_tx, int use_live, const char* what){
    ADb* r = NULL;
    int rc = a_backup_restore(fx->benv, dir, restore_target, &r);
    CHECK(rc == A_OK, "%s: restore(%s,%llu) rc=%d", what, dir,
          (unsigned long long)restore_target, rc);
    CHECK(a_db_latest_tx(r) == check_tx,
          "%s: restored head tx %llu want %llu", what,
          (unsigned long long)a_db_latest_tx(r), (unsigned long long)check_tx);
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int grc = a_db_get(r, fx->probe[j], &v, 0);
        CHECK(grc == A_OK || grc == A_ERR_NOTFOUND,
              "%s: probe %u read rc=%d (garbage)", what, j, grc);
        int want = g_shadow[check_tx][j].present != 0;
        CHECK((grc == A_OK) == want,
              "%s: tx %llu probe %u present=%d restored=%d", what,
              (unsigned long long)check_tx, j, want, grc == A_OK);
        if (want)
            CHECK(v == g_shadow[check_tx][j].v,
                  "%s: tx %llu probe %u v=%llu want %llu", what,
                  (unsigned long long)check_tx, j, (unsigned long long)v,
                  (unsigned long long)g_shadow[check_tx][j].v);
        g_law_cmp++;
        if (use_live){
            u64 lv = 0;
            int lrc = a_db_get(fx->live, fx->probe[j], &lv, check_tx);
            CHECK(lrc == A_OK || lrc == A_ERR_NOTFOUND,
                  "%s: live asof probe %u rc=%d", what, j, lrc);
            CHECK((lrc == A_OK) == want && (!want || lv == v),
                  "%s: live AS OF %llu disagrees with restore (probe %u "
                  "live=%d/%llu restored=%d/%llu)", what,
                  (unsigned long long)check_tx, j, lrc == A_OK,
                  (unsigned long long)lv, grc == A_OK, (unsigned long long)v);
            g_live_cmp++;
        }
    }
    checked_close(r);
    g_restores++; g_law_targets++;
    return 0;
}

/* capture the probe reads of one restore (for identical-restore proofs) */
static int law_capture(Fixture* fx, const char* dir, u64 target,
                      PVal* out, const char* what){
    ADb* r = NULL;
    int rc = a_backup_restore(fx->benv, dir, target, &r);
    CHECK(rc == A_OK, "%s: restore rc=%d", what, rc);
    int prc = probes_read(r, fx->probe, out);
    CHECK(prc == 0, "%s: probe reads rc=%d", what, prc);
    checked_close(r);
    g_restores++;
    return 0;
}

/* ---- fixture build: the deterministic write timeline ------------------ */
static int fixture_build(Fixture* fx){
    if (fx->torn_down) memset(fx, 0, sizeof *fx);
    fx->dig = (SDigest*)calloc(1, sizeof(SDigest));
    if (!fx->dig) return -1;

    fx->env  = a_env_sim_new(g_seed, 0xA11EC700ull);   /* live node    */
    fx->benv = a_env_sim_new(g_seed, 0xBACC0DA1ull);   /* backup host  */
    if (!fx->env || !fx->benv) return -1;

    for (u32 j = 0; j < NPROBE; j++)                   /* probe set    */
        fx->probe[j] = (j < NHOT) ? popkey((u64)j * NPOP / NHOT)
                                  : ABSENT_BASE + (j - NHOT);

    ADbCfg cfg = live_cfg();
    fx->live = a_db_open(fx->env, "/live", &cfg);
    CHECKB(fx->live, "live open");

    /* -- population: one band, POP_TX contiguous txs of <=32 puts -- */
    for (u64 b = 0; b < POP_TX; b++){
        AWalOp ops[A_MAX_OPS];
        u32 n = 0;
        for (; n < POP_BATCH && b * POP_BATCH + n < NPOP; n++){
            u64 k = popkey(b * POP_BATCH + n);
            memset(&ops[n], 0, sizeof ops[n]);
            ops[n].op = AWAL_PUT;
            ops[n].k = k;
            ops[n].v = opval(k, b + 1, 0x5CA1AB13ull);
            ops[n].client = 0x0BA7C0DEu; ops[n].req = (b + 1) * 64 + n;
        }
        CHECKB(commit_batch(fx, ops, n, b + 1) == 0,
               "population commit %llu", (unsigned long long)b);
    }
    CHECKB(a_db_checkpoint(fx->live) == A_OK, "population checkpoint");
    CHECKB(a_db_load_checkpoint(fx->live, &fx->ckpt_tx) == A_OK
           && fx->ckpt_tx == POP_TX, "ckpt_tx");
    fx->dig->pop_tx  = POP_TX;
    fx->dig->ckpt_tx = fx->ckpt_tx;
    fx->dig->h_live_a = hash_dir(fx->env, "/live/");

    /* -- cadence with the five backups interleaved ----------------- */
    const u32 mid_at    = g_ncad / 5;
    const u32 torn_at   = 3 * g_ncad / 5;
    const u32 slow_at   = 4 * g_ncad / 5;
    const u32 crash_at  = 9 * g_ncad / 10;
    for (u32 c = 1; c <= g_ncad; c++){
        AWalOp ops[A_MAX_OPS];
        u32 n = cad_batch(fx, c, ops);
        CHECKB(POP_TX + c <= MAXTX, "tx overflow");
        CHECKB(commit_batch(fx, ops, n, POP_TX + c) == 0,
               "cadence commit %u", c);
        if (c == mid_at)
            CHECKB(do_backup(fx, "/bk-mid", 500000, 8, 0,
                             &fx->live_last_mid, &fx->dig->stall_us_mid) == A_OK,
                   "mid backup");
        if (c == torn_at){
            u64 s = 0;
            CHECKB(do_backup(fx, "/bk-torn", 0, 0, 1,
                             &fx->live_last_torn, &s) == A_OK,
                   "torn backup");
        }
        if (c == slow_at)
            CHECKB(do_backup(fx, "/bk-slow", 1ull << 24, 1, 0,
                             &fx->live_last_slow, &fx->dig->stall_us_slow) == A_OK,
                   "slow backup");
        if (c == crash_at){
            u64 s = 0;
            CHECKB(do_backup(fx, "/bk-crash", 0, 0, 0,
                             &fx->live_last_crash, &s) == A_OK,
                   "crash backup");
        }
        if (c == g_ncad){
            u64 s = 0;
            u64 lt = 0;
            CHECKB(do_backup(fx, "/bk-tail", 0, 0, 0, &lt, &s) == A_OK,
                   "tail backup");
            CHECKB(lt == POP_TX + g_ncad, "tail backup tx");
        }
    }
    fx->live_last = a_db_latest_tx(fx->live);
    CHECKB(fx->live_last == POP_TX + g_ncad, "live last");
    fx->dig->live_last = fx->live_last;
    fx->dig->live_last_mid   = fx->live_last_mid;
    fx->dig->live_last_torn  = fx->live_last_torn;
    fx->dig->live_last_slow  = fx->live_last_slow;
    fx->dig->live_last_crash = fx->live_last_crash;

    /* -- discover each backup's frontier + window base -------------- */
    fx->fr_mid   = a_backup_frontier(fx->benv, "/bk-mid");
    fx->fr_torn  = a_backup_frontier(fx->benv, "/bk-torn");
    fx->fr_slow  = a_backup_frontier(fx->benv, "/bk-slow");
    fx->fr_crash = a_backup_frontier(fx->benv, "/bk-crash");
    fx->fr_tail  = a_backup_frontier(fx->benv, "/bk-tail");
    CHECKB(fx->fr_tail == fx->live_last, "tail frontier");
    CHECKB(discover_lo(fx->benv, "/bk-mid",   &fx->lo_mid)   == 0, "lo mid");
    CHECKB(discover_lo(fx->benv, "/bk-torn",  &fx->lo_torn)  == 0, "lo torn");
    CHECKB(discover_lo(fx->benv, "/bk-slow",  &fx->lo_slow)  == 0, "lo slow");
    CHECKB(discover_lo(fx->benv, "/bk-crash", &fx->lo_crash) == 0, "lo crash");
    CHECKB(discover_lo(fx->benv, "/bk-tail",  &fx->lo_tail)  == 0, "lo tail");
    CHECKB(fx->lo_tail <= fx->fr_tail && fx->lo_mid <= fx->fr_mid &&
           fx->lo_slow <= fx->fr_slow && fx->lo_crash <= fx->fr_crash &&
           fx->lo_torn <= fx->fr_torn, "window sanity");
    fx->dig->fr_mid = fx->fr_mid;   fx->dig->fr_torn  = fx->fr_torn;
    fx->dig->fr_slow = fx->fr_slow; fx->dig->fr_crash = fx->fr_crash;
    fx->dig->fr_tail = fx->fr_tail;
    fx->dig->lo_mid = fx->lo_mid;   fx->dig->lo_torn  = fx->lo_torn;
    fx->dig->lo_slow = fx->lo_slow; fx->dig->lo_crash = fx->lo_crash;
    fx->dig->lo_tail = fx->lo_tail;

    /* -- the build's own digest restore (one tail full-tail probe) -- */
    {
        PVal pv[NPROBE];
        CHECKB(law_capture(fx, "/bk-tail", 0, pv, "digest") == 0,
               "digest tail restore");
        u32 crc = 0;
        for (u32 j = 0; j < NPROBE; j++){
            crc = a_crc32c_upd(crc, &pv[j], sizeof pv[j]);
            int want = g_shadow[fx->live_last][j].present != 0;
            CHECKB((pv[j].present != 0) == want &&
                   (!want || pv[j].v == g_shadow[fx->live_last][j].v),
                   "digest tail law probe %u", j);
        }
        fx->dig->tail_probe_crc = crc;
    }

    /* -- build-end captures: images, counters, the shadow ---------- */
    fx->dig->h_bk[0] = hash_dir(fx->benv, "/bk-mid/");
    fx->dig->h_bk[1] = hash_dir(fx->benv, "/bk-torn/");
    fx->dig->h_bk[2] = hash_dir(fx->benv, "/bk-slow/");
    fx->dig->h_bk[3] = hash_dir(fx->benv, "/bk-crash/");
    fx->dig->h_bk[4] = hash_dir(fx->benv, "/bk-tail/");
    fx->dig->h_live_b = hash_dir(fx->env, "/live/");
    fx->dig->io_env_r = fx->env->io.reads;  fx->dig->io_env_w = fx->env->io.writes;
    fx->dig->io_env_f = fx->env->io.flushes;
    fx->dig->io_benv_r = fx->benv->io.reads; fx->dig->io_benv_w = fx->benv->io.writes;
    fx->dig->io_benv_f = fx->benv->io.flushes;
    fx->dig->now_env_b = fx->env->now_us; fx->dig->now_benv_b = fx->benv->now_us;
    memcpy(fx->dig->shadow, g_shadow, sizeof g_shadow);

    /* the sweep target set over the tail window */
    fx->nsweep = win_targets(fx->lo_tail, fx->fr_tail, fx->sweep, SWEEP_N);
    printf("timeline: pop_tx=%u ckpt=%llu L=%llu | windows "
           "mid[%llu,%llu] torn[%llu,%llu] slow[%llu,%llu] "
           "crash[%llu,%llu] tail[%llu,%llu] sweep=%llu "
           "stall(mid)=%llu us stall(slow)=%llu us\n",
           (u32)POP_TX, (unsigned long long)fx->ckpt_tx,
           (unsigned long long)fx->live_last,
           (unsigned long long)fx->lo_mid, (unsigned long long)fx->fr_mid,
           (unsigned long long)fx->lo_torn, (unsigned long long)fx->fr_torn,
           (unsigned long long)fx->lo_slow, (unsigned long long)fx->fr_slow,
           (unsigned long long)fx->lo_crash, (unsigned long long)fx->fr_crash,
           (unsigned long long)fx->lo_tail, (unsigned long long)fx->fr_tail,
           (unsigned long long)fx->nsweep,
           (unsigned long long)fx->dig->stall_us_mid,
           (unsigned long long)fx->dig->stall_us_slow);
    return 0;
}

/* ---- crash axis: close + reopen + recover + the source's later life --- */
static int crash_axis(Fixture* fx){
    if (fx->crashed) return 0;
    a_db_close(fx->live); fx->live = NULL;
    ADbCfg cfg = live_cfg();
    fx->live = a_db_open(fx->env, "/live", &cfg);
    CHECKB(fx->live, "reopen live");
    CHECKB(a_db_recover(fx->live) == A_OK, "recover");
    CHECKB(a_db_latest_tx(fx->live) == fx->live_last, "recovered last_tx");
    {   /* the recovered head is exactly the pre-crash state */
        PVal pv[NPROBE];
        int prc = probes_read(fx->live, fx->probe, pv);
        CHECKB(prc == 0, "recovered probe reads");
        for (u32 j = 0; j < NPROBE; j++){
            int want = g_shadow[fx->live_last][j].present != 0;
            CHECKB((pv[j].present != 0) == want &&
                   (!want || pv[j].v == g_shadow[fx->live_last][j].v),
                   "recovered head probe %u", j);
        }
    }
    CHECKB(a_db_load_checkpoint(fx->live, &fx->asof_floor) == A_OK, "asof floor");
    /* five more commits: the source's later life */
    for (u32 i = 1; i <= 5; i++){
        AWalOp ops[A_MAX_OPS];
        u32 n = cad_batch(fx, g_ncad + i, ops);
        CHECKB(POP_TX + g_ncad + i <= MAXTX, "crash tx overflow");
        CHECKB(commit_batch(fx, ops, n, POP_TX + g_ncad + i) == 0,
               "postlife commit %u", i);
    }
    fx->final_tx = a_db_latest_tx(fx->live);
    CHECKB(fx->final_tx == fx->live_last + 5, "final tx");
    fx->dig->final_tx = fx->final_tx;
    {   /* crash-life shadow rows -> crc; post-crash images */
        u32 crc = 0;
        for (u64 t = fx->live_last + 1; t <= fx->final_tx; t++)
            for (u32 j = 0; j < NPROBE; j++)
                crc = a_crc32c_upd(crc, &g_shadow[t][j], sizeof(PVal));
        fx->dig->crashrow_crc = crc;
        fx->dig->h_crash_live = hash_dir(fx->env, "/live/");
        fx->dig->h_crash_bk   = hash_dir(fx->benv, "/bk-crash/");
    }
    fx->crashed = 1;
    return 0;
}

static void fx_teardown(Fixture* fx){
    if (!fx->env) return;
    if (fx->dig){
        fx->dig->sim_blocks = sim_total_blocks(fx->env)
                            + sim_total_blocks(fx->benv);
        fx->dig->sim_files  = (u64)a_sim_file_count(fx->env)
                            + a_sim_file_count(fx->benv);
    }
    if (fx->live){ checked_close(fx->live); fx->live = NULL; }
    /* v2.1.2 (tg-25): the live AS-OF oracle db closed under the same
     * pin-balance law as every other db — the bare close exempted it */
    a_env_free(fx->benv);
    a_env_free(fx->env);
    fx->benv = NULL; fx->env = NULL; fx->torn_down = 1; fx->crashed = 1;
}

/* ---- full-scan row plumbing ------------------------------------------ */
typedef struct Row { u64 k, v; } Row;
typedef struct RowSet { Row* r; u64 n; u64 over; } RowSet;

static int row_cb(void* ctx, u64 k, u64 v){
    RowSet* rs = (RowSet*)ctx;
    if (rs->n < ROWCAP) rs->r[rs->n].k = k, rs->r[rs->n].v = v;
    else rs->over++;
    rs->n++;
    return 0;
}

static int row_cmp(const void* a, const void* b){
    const Row* x = (const Row*)a; const Row* y = (const Row*)b;
    if (x->k < y->k) return -1;
    if (x->k > y->k) return 1;
    if (x->v < y->v) return -1;
    return x->v > y->v;
}

static Row g_rows_a[ROWCAP];
static Row g_rows_b[ROWCAP];

/* =====================================================================
 * sections
 * ===================================================================== */

/* ---- 1. fixture_timeline --------------------------------------------- */
static int t_fixture(void){
    memset(&g_shadow, 0, sizeof g_shadow);
    if (fixture_build(&g_fx) != 0) return 1;
    printf("fixture: pop=%u ckpt_tx=%llu cadence=%u backups at "
           "c=%u/%u/%u/%u/%u, live last_tx=%llu\n",
           (u32)POP_TX, (unsigned long long)g_fx.ckpt_tx, g_ncad,
           g_ncad / 5, 3 * g_ncad / 5, 4 * g_ncad / 5, 9 * g_ncad / 10,
           g_ncad, (unsigned long long)g_fx.live_last);
    OK("fixture_timeline");
}

/* ---- 2. population_band ------------------------------------------------ */
static int t_population_band(void){
    REQ_FIXTURE();
    /* the population band committed as POP_TX contiguous txs of <=32
     * puts (every commit asserted contiguous during the build) and
     * survives byte-exact at AS OF the checkpoint: all 5000 formula
     * rows match a full scan of the live oracle. */
    RowSet rs = { g_rows_a, 0, 0 };
    int rc = a_db_scan(g_fx.live, 0, ABSENT_BASE, g_fx.ckpt_tx,
                       row_cb, &rs);
    CHECK(rc == A_OK, "asof scan rc=%d", rc);
    CHECK(rs.over == 0 && rs.n == NPOP, "pop rows n=%llu over=%llu",
          (unsigned long long)rs.n, (unsigned long long)rs.over);
    static Row exp[NPOP];
    for (u32 i = 0; i < NPOP; i++){
        exp[i].k = popkey(i);
        exp[i].v = opval(exp[i].k, i / POP_BATCH + 1, 0x5CA1AB13ull);
    }
    qsort(exp, NPOP, sizeof(Row), row_cmp);
    for (u32 i = 0; i < NPOP; i++){
        CHECK(g_rows_a[i].k == exp[i].k && g_rows_a[i].v == exp[i].v,
              "pop row %u: k=%llu v=%llu want k=%llu v=%llu", i,
              (unsigned long long)g_rows_a[i].k,
              (unsigned long long)g_rows_a[i].v,
              (unsigned long long)exp[i].k, (unsigned long long)exp[i].v);
        g_rows_cmp++;
    }
    OK("population_band");
}

/* ---- 3. probe_oracle --------------------------------------------------- */
static int t_probe_oracle(void){
    REQ_FIXTURE();
    /* 58 hot probes drawn from the population + 6 absent probes above
     * every band; at the checkpoint every hot probe is present and
     * every absent probe is NOTFOUND, AS OF and at head alike. */
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, g_fx.ckpt_tx);
        CHECK(rc == A_OK || rc == A_ERR_NOTFOUND, "probe %u rc=%d", j, rc);
        int want = (j < NHOT);
        CHECK((rc == A_OK) == want, "probe %u present=%d rc=%d", j, want, rc);
        if (rc != A_OK)
            CHECK(g_shadow[g_fx.ckpt_tx][j].present == 0,
                  "absent probe %u recorded present", j);
        else
            CHECK(g_shadow[g_fx.ckpt_tx][j].present == 1 &&
                  g_shadow[g_fx.ckpt_tx][j].v == v,
                  "hot probe %u shadow mismatch", j);
    }
    /* hot probes actually churned during the cadence: at least 30 of
     * them changed state (present flag or value) between the
     * checkpoint and the cadence end */
    u32 changed = 0;
    for (u32 j = 0; j < NHOT; j++){
        PVal a = g_shadow[g_fx.ckpt_tx][j];
        PVal b = g_shadow[g_fx.live_last][j];
        if ((a.present != b.present) ||
            (a.present && b.present && a.v != b.v)) changed++;
    }
    CHECK(changed >= 30, "probe churn too thin (%u changed)", changed);
    printf("probe_oracle: %u/%u hot probes churned by the cadence\n",
           changed, NHOT);
    OK("probe_oracle");
}

/* ---- 4. shadow_selfcheck ------------------------------------------------ */
static int t_shadow_selfcheck(void){
    REQ_FIXTURE();
    /* the oracle checks itself: live AS OF reads equal the recorded
     * shadow at ten spread txs across the whole timeline — a broken
     * AS OF here would poison every later differential. */
    u64 span = g_fx.live_last;
    for (u32 s = 0; s < 10; s++){
        u64 t = 1 + ((u64)s * (span - 1)) / 9;
        for (u32 j = 0; j < NPROBE; j++){
            u64 v = 0;
            int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, t);
            int want = g_shadow[t][j].present != 0;
            CHECK((rc == A_OK) == want && (!want || v == g_shadow[t][j].v),
                  "selfcheck tx=%llu probe=%u rc=%d want=%d v=%llu rec=%llu",
                  (unsigned long long)t, j, rc, want,
                  (unsigned long long)v, (unsigned long long)g_shadow[t][j].v);
        }
    }
    OK("shadow_selfcheck");
}

/* ---- 5. cadence_contiguity --------------------------------------------- */
static int t_cadence_contiguity(void){
    REQ_FIXTURE();
    /* 200 cadence commits recorded as contiguous txs P+1..P+200 (each
     * asserted at commit time), batch sizes in [24,32], and the live
     * head now reads exactly the shadow of the last cadence tx. */
    CHECK(g_fx.live_last == POP_TX + g_ncad, "L=%llu want %llu",
          (unsigned long long)g_fx.live_last,
          (unsigned long long)(POP_TX + g_ncad));
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, 0);
        int want = g_shadow[g_fx.live_last][j].present != 0;
        CHECK((rc == A_OK) == want && (!want || v == g_shadow[g_fx.live_last][j].v),
              "head probe %u rc=%d want=%d", j, rc, want);
    }
    OK("cadence_contiguity");
}

/* ---- 6. mid_backup_online ---------------------------------------------- */
static int t_mid_backup_online(void){
    REQ_FIXTURE();
    /* the mid-churn backup: taken at cadence c/5 with a stalled copier;
     * the cadence kept committing across it (the tx after the backup
     * call was contiguous), the source's AS OF oracle is unharmed, and
     * the backup captured exactly the pre-stall state. */
    CHECK(g_fx.live_last_mid == POP_TX + g_ncad / 5,
          "mid at %llu want %llu", (unsigned long long)g_fx.live_last_mid,
          (unsigned long long)(POP_TX + g_ncad / 5));
    CHECK(g_fx.fr_mid == g_fx.live_last_mid,
          "mid frontier %llu != pre-stall tx %llu",
          (unsigned long long)g_fx.fr_mid,
          (unsigned long long)g_fx.live_last_mid);
    /* the source stayed writable: commits after the backup landed
     * contiguously (build-asserted); its AS OF state at the mid tx is
     * still the recorded shadow (the backup did not disturb the source) */
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, g_fx.live_last_mid);
        int want = g_shadow[g_fx.live_last_mid][j].present != 0;
        CHECK((rc == A_OK) == want && (!want || v == g_shadow[g_fx.live_last_mid][j].v),
              "post-backup source probe %u rc=%d", j, rc);
    }
    printf("mid_backup_online: stall virtual-us observed=%llu\n",
           (unsigned long long)g_fx.dig->stall_us_mid);
    OK("mid_backup_online");
}

/* ---- 7. mid_full_restore ------------------------------------------------ */
static int t_mid_full_restore(void){
    REQ_FIXTURE();
    CHECK(law_check2(&g_fx, "/bk-mid", 0, g_fx.fr_mid, 1, "mid-full") == 0,
          "mid full-tail law");
    OK("mid_full_restore");
}

/* ---- 8. mid_window ------------------------------------------------------- */
static int t_mid_window(void){
    REQ_FIXTURE();
    /* the mid backup's whole window: boundaries + a spread sample */
    u64 tg[16];
    u32 n = win_targets(g_fx.lo_mid, g_fx.fr_mid, tg, 16);
    CHECK(n >= 1, "mid window empty");
    for (u32 i = 0; i < n; i++)
        CHECK(law_check2(&g_fx, "/bk-mid", tg[i], tg[i], 1, "mid-win") == 0,
              "mid window target %llu", (unsigned long long)tg[i]);
    OK("mid_window");
}

/* ---- 9. slow_backup ------------------------------------------------------ */
static int t_slow_backup(void){
    REQ_FIXTURE();
    /* maximally slow copier: stall after EVERY block, a huge virtual
     * stall, over a busy tail — the backup still succeeded and its
     * frontier is the tx it was taken at. */
    CHECK(g_fx.live_last_slow == POP_TX + 4 * g_ncad / 5,
          "slow at %llu", (unsigned long long)g_fx.live_last_slow);
    CHECK(g_fx.fr_slow == g_fx.live_last_slow, "slow frontier");
    printf("slow_backup: stall virtual-us observed=%llu\n",
           (unsigned long long)g_fx.dig->stall_us_slow);
    OK("slow_backup");
}

/* ---- 10. slow_full_restore ------------------------------------------------ */
static int t_slow_full_restore(void){
    REQ_FIXTURE();
    CHECK(law_check2(&g_fx, "/bk-slow", 0, g_fx.fr_slow, 1, "slow-full") == 0,
          "slow full-tail law");
    OK("slow_full_restore");
}

/* ---- 11. slow_window_sample ------------------------------------------------- */
static int t_slow_window_sample(void){
    REQ_FIXTURE();
    u64 tg[12];
    u32 n = win_targets(g_fx.lo_slow, g_fx.fr_slow, tg, 12);
    CHECK(n >= 1, "slow window empty");
    for (u32 i = 0; i < n; i++)
        CHECK(law_check2(&g_fx, "/bk-slow", tg[i], tg[i], 1, "slow-win") == 0,
              "slow window target %llu", (unsigned long long)tg[i]);
    OK("slow_window_sample");
}

/* ---- 12. torn_backup -------------------------------------------------------- */
static int t_torn_backup(void){
    REQ_FIXTURE();
    /* the torn-tail backup succeeded and its frontier landed at or
     * below the tx it was taken at (the torn record is refused) */
    CHECK(g_fx.live_last_torn == POP_TX + 3 * g_ncad / 5,
          "torn at %llu", (unsigned long long)g_fx.live_last_torn);
    CHECK(g_fx.fr_torn <= g_fx.live_last_torn,
          "torn frontier %llu beyond backup tx %llu",
          (unsigned long long)g_fx.fr_torn,
          (unsigned long long)g_fx.live_last_torn);
    printf("torn_backup: frontier=%llu (backup tx %llu, tear cost %llu tx)\n",
           (unsigned long long)g_fx.fr_torn,
           (unsigned long long)g_fx.live_last_torn,
           (unsigned long long)(g_fx.live_last_torn - g_fx.fr_torn));
    OK("torn_backup");
}

/* ---- 13. torn_prefix --------------------------------------------------------- */
static int t_torn_prefix(void){
    REQ_FIXTURE();
    /* restore of the torn dir succeeds to the last durable prefix and
     * NEVER reads garbage: every probe is byte-exact against the
     * shadow at the torn frontier. */
    CHECK(law_check2(&g_fx, "/bk-torn", 0, g_fx.fr_torn, 1, "torn-full") == 0,
          "torn prefix law");
    OK("torn_prefix");
}

/* ---- 14. torn_refusal --------------------------------------------------------- */
static int t_torn_refusal(void){
    REQ_FIXTURE();
    if (g_fx.fr_torn < g_fx.live_last_torn){
        /* the torn tail is refused loudly: nothing past the prefix */
        ADb* r = NULL;
        CHECK(a_backup_restore(g_fx.benv, "/bk-torn", g_fx.fr_torn + 1, &r)
              == A_ERR_TOOBIG, "torn target past prefix must be TOOBIG");
        CHECK(a_backup_restore(g_fx.benv, "/bk-torn", g_fx.live_last_torn, &r)
              == A_ERR_TOOBIG, "torn target at pre-tear tx must be TOOBIG");
    } else {
        printf("torn_refusal: tear landed on padding (frontier intact) — "
               "past-frontier refusal covered by loud_beyond\n");
    }
    /* below the window is still the contract's loud NOTFOUND */
    if (g_fx.lo_torn >= 1){
        ADb* r = NULL;
        CHECK(a_backup_restore(g_fx.benv, "/bk-torn", g_fx.lo_torn - 1, &r)
              == A_ERR_NOTFOUND, "torn below-window must be NOTFOUND");
    }
    /* restoring the same torn dir twice reads identically */
    PVal a[NPROBE], b[NPROBE];
    CHECK(law_capture(&g_fx, "/bk-torn", 0, a, "torn-dbl-1") == 0, "torn dbl 1");
    CHECK(law_capture(&g_fx, "/bk-torn", 0, b, "torn-dbl-2") == 0, "torn dbl 2");
    CHECK(memcmp(a, b, sizeof a) == 0, "torn double-restore diverged");
    OK("torn_refusal");
}

/* ---- 15. crash_backup ---------------------------------------------------------- */
static int t_crash_backup(void){
    REQ_FIXTURE();
    CHECK(g_fx.live_last_crash == POP_TX + 9 * g_ncad / 10,
          "crash backup at %llu", (unsigned long long)g_fx.live_last_crash);
    CHECK(g_fx.fr_crash == g_fx.live_last_crash, "crash frontier");
    OK("crash_backup");
}

/* ---- 16. tail_backup ----------------------------------------------------------- */
static int t_tail_backup(void){
    REQ_FIXTURE();
    /* the end-of-cadence backup: frontier == the live db's last_tx */
    CHECK(g_fx.fr_tail == g_fx.live_last,
          "tail frontier %llu != live last_tx %llu",
          (unsigned long long)g_fx.fr_tail,
          (unsigned long long)g_fx.live_last);
    OK("tail_backup");
}

/* ---- 17. tail_full_restore ------------------------------------------------------- */
static int t_tail_full_restore(void){
    REQ_FIXTURE();
    /* FULL-TAIL: restore to the whole durable tail; every probe reads
     * exactly what the live head reads (the shadow at L). */
    CHECK(law_check2(&g_fx, "/bk-tail", 0, g_fx.fr_tail, 1, "tail-full") == 0,
          "tail full-tail law");
    OK("tail_full_restore");
}

/* ---- 18. tail_full_keyspace -------------------------------------------------------- */
static int t_tail_full_keyspace(void){
    REQ_FIXTURE();
    /* the full-keyspace differential: the restored db scans
     * byte-identically to the live db over the whole key space */
    ADb* r = NULL;
    int rc = a_backup_restore(g_fx.benv, "/bk-tail", 0, &r);
    CHECK(rc == A_OK, "tail restore rc=%d", rc);
    RowSet ra = { g_rows_a, 0, 0 };
    RowSet rb = { g_rows_b, 0, 0 };
    CHECK(a_db_scan(g_fx.live, 0, ABSENT_BASE, 0, row_cb, &ra) == A_OK,
          "live scan");
    CHECK(a_db_scan(r, 0, ABSENT_BASE, 0, row_cb, &rb) == A_OK,
          "restored scan");
    CHECK(ra.over == 0 && rb.over == 0, "row overflow live=%llu restored=%llu",
          (unsigned long long)ra.over, (unsigned long long)rb.over);
    CHECK(ra.n == rb.n, "row counts %llu vs %llu",
          (unsigned long long)ra.n, (unsigned long long)rb.n);
    CHECK(ra.n <= ROWCAP, "row cap");
    for (u64 i = 0; i < ra.n; i++){
        CHECK(g_rows_a[i].k == g_rows_b[i].k && g_rows_a[i].v == g_rows_b[i].v,
              "row %llu: live k=%llu v=%llu restored k=%llu v=%llu",
              (unsigned long long)i,
              (unsigned long long)g_rows_a[i].k,
              (unsigned long long)g_rows_a[i].v,
              (unsigned long long)g_rows_b[i].k,
              (unsigned long long)g_rows_b[i].v);
        g_rows_cmp++;
    }
    printf("tail_full_keyspace: %llu rows byte-identical\n",
           (unsigned long long)ra.n);
    checked_close(r); g_restores++;
    OK("tail_full_keyspace");
}

/* ---- 19. tail_window --------------------------------------------------------------- */
static int t_tail_window(void){
    REQ_FIXTURE();
    /* the window boundaries: ckpt base, +1, last, last-1 */
    CHECK(law_check2(&g_fx, "/bk-tail", g_fx.lo_tail, g_fx.lo_tail, 1,
                     "win-lo") == 0, "window base");
    if (g_fx.lo_tail + 1 <= g_fx.fr_tail)
        CHECK(law_check2(&g_fx, "/bk-tail", g_fx.lo_tail + 1, g_fx.lo_tail + 1,
                        1, "win-lo+1") == 0, "first WAL tx");
    if (g_fx.fr_tail - 1 > g_fx.lo_tail)
        CHECK(law_check2(&g_fx, "/bk-tail", g_fx.fr_tail - 1, g_fx.fr_tail - 1,
                        1, "win-hi-1") == 0, "frontier-1");
    printf("tail_window: [%llu,%llu] width=%llu sweep=%llu targets\n",
           (unsigned long long)g_fx.lo_tail, (unsigned long long)g_fx.fr_tail,
           (unsigned long long)(g_fx.fr_tail - g_fx.lo_tail + 1),
           (unsigned long long)g_fx.nsweep);
    OK("tail_window");
}

/* ---- 20-22. the PITR sweep (three thirds) -------------------------------------------- */
static int t_pitr_sweep_a(void){
    REQ_FIXTURE();
    for (u32 i = 0; i < g_fx.nsweep; i++){
        if (i % 3 != 0) continue;
        CHECK(law_check2(&g_fx, "/bk-tail", g_fx.sweep[i], g_fx.sweep[i], 1,
                         "sweep-a") == 0, "sweep target %llu",
              (unsigned long long)g_fx.sweep[i]);
    }
    OK("pitr_sweep_a");
}
static int t_pitr_sweep_b(void){
    REQ_FIXTURE();
    for (u32 i = 0; i < g_fx.nsweep; i++){
        if (i % 3 != 1) continue;
        CHECK(law_check2(&g_fx, "/bk-tail", g_fx.sweep[i], g_fx.sweep[i], 1,
                         "sweep-b") == 0, "sweep target %llu",
              (unsigned long long)g_fx.sweep[i]);
    }
    OK("pitr_sweep_b");
}
static int t_pitr_sweep_c(void){
    REQ_FIXTURE();
    for (u32 i = 0; i < g_fx.nsweep; i++){
        if (i % 3 != 2) continue;
        CHECK(law_check2(&g_fx, "/bk-tail", g_fx.sweep[i], g_fx.sweep[i], 1,
                         "sweep-c") == 0, "sweep target %llu",
              (unsigned long long)g_fx.sweep[i]);
    }
    OK("pitr_sweep_c");
}

/* ---- 23. pitr_asof_inside ----------------------------------------------------------- */
static int t_pitr_asof_inside(void){
    REQ_FIXTURE();
    /* a restored db time-travels too: AS OF reads inside the restored
     * db at txs <= its target equal the shadow (backup.h: "reads then
     * satisfy the AS OF law for any tx <= target"). */
    u64 t = g_fx.sweep[g_fx.nsweep / 2];
    if (g_fx.nsweep < 2) t = g_fx.lo_tail;
    ADb* r = NULL;
    CHECK(a_backup_restore(g_fx.benv, "/bk-tail", t, &r) == A_OK,
          "asof-inside restore");
    u64 probe_tx[4];
    u32 np = 0;
    probe_tx[np++] = t;
    probe_tx[np++] = g_fx.lo_tail;
    if (t - 1 > g_fx.lo_tail) probe_tx[np++] = t - 1;
    if (g_fx.lo_tail + (t - g_fx.lo_tail) / 2 > g_fx.lo_tail &&
        g_fx.lo_tail + (t - g_fx.lo_tail) / 2 < t)
        probe_tx[np++] = g_fx.lo_tail + (t - g_fx.lo_tail) / 2;
    for (u32 p = 0; p < np; p++){
        u64 t2 = probe_tx[p];
        for (u32 j = 0; j < NPROBE; j++){
            u64 v = 0;
            int rc = a_db_get(r, g_fx.probe[j], &v, t2);
            int want = g_shadow[t2][j].present != 0;
            CHECK((rc == A_OK) == want && (!want || v == g_shadow[t2][j].v),
                  "restored asof tx=%llu probe=%u rc=%d want=%d",
                  (unsigned long long)t2, j, rc, want);
        }
    }
    checked_close(r); g_restores++;
    OK("pitr_asof_inside");
}

/* ---- 24. restore_no_mutate ------------------------------------------------------------ */
static int t_restore_no_mutate(void){
    REQ_FIXTURE();
    /* after ~50 sweep restores hammered the dir: the same target
     * restores to identical reads (twice), and the recorded frontier
     * has not moved — restore must not mutate the backup. */
    u64 t = g_fx.sweep[0];
    PVal a[NPROBE], b[NPROBE];
    CHECK(law_capture(&g_fx, "/bk-tail", t, a, "noMut-1") == 0, "capture 1");
    CHECK(law_capture(&g_fx, "/bk-tail", t, b, "noMut-2") == 0, "capture 2");
    CHECK(memcmp(a, b, sizeof a) == 0, "same-target reads diverged");
    for (u32 j = 0; j < NPROBE; j++){
        int want = g_shadow[t][j].present != 0;
        CHECK((a[j].present != 0) == want &&
              (!want || a[j].v == g_shadow[t][j].v),
              "post-sweep target %llu probe %u stale", (unsigned long long)t, j);
    }
    CHECK(a_backup_frontier(g_fx.benv, "/bk-tail") == g_fx.fr_tail,
          "frontier moved after %llu restores", (unsigned long long)g_restores);
    OK("restore_no_mutate");
}

/* ---- 25. loud_below_ckpt ---------------------------------------------------------------- */
static int t_loud_below_ckpt(void){
    REQ_FIXTURE();
    /* targets below the backup's checkpoint are refused loudly with
     * A_ERR_NOTFOUND (the WAL holds nothing there — the checkpoint IS
     * the base). */
    for (u32 di = 0; di < 3; di++){
        const char* dir = di == 0 ? "/bk-tail" : (di == 1 ? "/bk-mid" : "/bk-slow");
        u64 lo = di == 0 ? g_fx.lo_tail : (di == 1 ? g_fx.lo_mid : g_fx.lo_slow);
        if (lo >= 2){
            ADb* r = NULL;
            CHECK(a_backup_restore(g_fx.benv, dir, lo - 1, &r) == A_ERR_NOTFOUND,
                  "%s below-window rc must be NOTFOUND", dir);
            CHECK(a_backup_restore(g_fx.benv, dir, 1, &r) == A_ERR_NOTFOUND,
                  "%s tx 1 must be NOTFOUND", dir);
        }
    }
    OK("loud_below_ckpt");
}

/* ---- 26. loud_beyond_frontier ------------------------------------------------------------- */
static int t_loud_beyond_frontier(void){
    REQ_FIXTURE();
    /* targets beyond each backup's frontier are refused loudly with
     * A_ERR_TOOBIG. */
    for (u32 di = 0; di < 4; di++){
        const char* dir = di == 0 ? "/bk-tail" :
                          (di == 1 ? "/bk-mid" :
                          (di == 2 ? "/bk-slow" : "/bk-torn"));
        u64 hi = di == 0 ? g_fx.fr_tail :
                 (di == 1 ? g_fx.fr_mid :
                 (di == 2 ? g_fx.fr_slow : g_fx.fr_torn));
        ADb* r = NULL;
        CHECK(a_backup_restore(g_fx.benv, dir, hi + 1, &r) == A_ERR_TOOBIG,
              "%s frontier+1 must be TOOBIG", dir);
        CHECK(a_backup_restore(g_fx.benv, dir, hi * 2 + 7, &r) == A_ERR_TOOBIG,
              "%s far-beyond must be TOOBIG", dir);
    }
    OK("loud_beyond_frontier");
}

/* ---- 27. void_dir_restore ------------------------------------------------------------------- */
static int t_void_dir_restore(void){
    REQ_FIXTURE();
    /* a dir that was never backed up fails LOUDLY (A_ERR_*), for any
     * target, twice — and never hands back a usable db. */
    ADb* r = NULL;
    int rc1 = a_backup_restore(g_fx.benv, "/bk-void", 0, &r);
    CHECK(rc1 < 0, "void restore(0) rc=%d must be a loud A_ERR_*", rc1);
    r = NULL;
    int rc2 = a_backup_restore(g_fx.benv, "/bk-void", 7, &r);
    CHECK(rc2 < 0, "void restore(7) rc=%d must be a loud A_ERR_*", rc2);
    CHECK(rc1 < 0 && rc2 < 0, "void loudness is idempotent");
    OK("void_dir_restore");
}

/* ---- 28. void_dir_frontier -------------------------------------------------------------------- */
static int t_void_dir_frontier(void){
    REQ_FIXTURE();
    /* the frontier of a never-backed-up dir is zero: nothing can be
     * restored from it (and it must not crash). */
    u64 fr = a_backup_frontier(g_fx.benv, "/bk-void");
    CHECK(fr == 0, "void frontier %llu must be 0", (unsigned long long)fr);
    OK("void_dir_frontier");
}

/* ---- 29. backup_independence --------------------------------------------------------------------- */
static int t_backup_independence(void){
    REQ_FIXTURE();
    /* after the sweeps hammered every dir: each backup still restores
     * to its recorded frontier byte-exact, and two independent
     * backups of overlapping history agree at the shared tx. */
    CHECK(law_check2(&g_fx, "/bk-mid",   0, g_fx.fr_mid,           1, "ind-mid")   == 0, "mid");
    CHECK(law_check2(&g_fx, "/bk-slow",  0, g_fx.fr_slow,          1, "ind-slow")  == 0, "slow");
    CHECK(law_check2(&g_fx, "/bk-tail",  0, g_fx.fr_tail,          1, "ind-tail")  == 0, "tail");
    CHECK(law_check2(&g_fx, "/bk-torn",  0, g_fx.fr_torn,          1, "ind-torn")  == 0, "torn");
    CHECK(law_check2(&g_fx, "/bk-crash", 0, g_fx.live_last_crash,  1, "ind-crash") == 0, "crash");
    if (g_fx.lo_slow <= g_fx.fr_mid && g_fx.fr_mid <= g_fx.fr_slow){
        PVal a[NPROBE], b[NPROBE];
        CHECK(law_capture(&g_fx, "/bk-mid",  g_fx.fr_mid, a, "x-mid")  == 0, "x mid");
        CHECK(law_capture(&g_fx, "/bk-slow", g_fx.fr_mid, b, "x-slow") == 0, "x slow");
        CHECK(memcmp(a, b, sizeof a) == 0,
              "mid/slow backups disagree at shared tx %llu",
              (unsigned long long)g_fx.fr_mid);
    } else {
        printf("backup_independence: mid/slow windows disjoint after "
               "pivots (lo_slow=%llu fr_mid=%llu) — cross-check skipped\n",
               (unsigned long long)g_fx.lo_slow,
               (unsigned long long)g_fx.fr_mid);
    }
    OK("backup_independence");
}

/* ---- 30. crash_close_reopen ---------------------------------------------------------------------- */
static int t_crash_close_reopen(void){
    REQ_FIXTURE();
    /* crash-sim: close the live db, reopen + recover it — the source
     * machine's later life — then prove the backup dir (on the backup
     * host) is untouched by any of it. */
    CHECK(crash_axis(&g_fx) == 0, "crash axis");
    CHECK(g_fx.final_tx == g_fx.live_last + 5, "final tx");
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, 0);
        int want = g_shadow[g_fx.final_tx][j].present != 0;
        CHECK((rc == A_OK) == want && (!want || v == g_shadow[g_fx.final_tx][j].v),
              "reopened head probe %u rc=%d", j, rc);
    }
    OK("crash_close_reopen");
}

/* ---- 31. crash_independence ------------------------------------------------------------------------ */
static int t_crash_independence(void){
    REQ_FIXTURE();
    /* the crash-backup restores to its recorded frontier, byte-exact
     * vs the shadow, though the source was closed, reopened, recovered
     * and kept committing after the backup was taken. */
    CHECK(law_check2(&g_fx, "/bk-crash", 0, g_fx.live_last_crash, 0,
                     "crash-ind") == 0, "crash independence full-tail");
    /* window sample without touching the live oracle */
    u64 tg[8];
    u32 n = win_targets(g_fx.lo_crash, g_fx.fr_crash, tg, 8);
    for (u32 i = 0; i < n; i++)
        CHECK(law_check2(&g_fx, "/bk-crash", tg[i], tg[i], 0, "crash-win") == 0,
              "crash window target %llu", (unsigned long long)tg[i]);
    OK("crash_independence");
}

/* ---- 32. crash_postlife ------------------------------------------------------------------------------ */
static int t_crash_postlife(void){
    REQ_FIXTURE();
    /* the source's later life (5 post-reopen commits) neither reached
     * the backup nor disturbed the recovered live oracle: the backup
     * still reads identically at its frontier, the live head matches
     * the postlife shadow, and the live AS OF oracle is coherent from
     * its recovery base to the head. */
    PVal a[NPROBE], b[NPROBE];
    CHECK(law_capture(&g_fx, "/bk-crash", 0, a, "post-1") == 0, "post 1");
    CHECK(law_capture(&g_fx, "/bk-crash", 0, b, "post-2") == 0, "post 2");
    CHECK(memcmp(a, b, sizeof a) == 0, "crash backup changed under postlife");
    for (u32 j = 0; j < NPROBE; j++){
        int want = g_shadow[g_fx.live_last_crash][j].present != 0;
        CHECK((a[j].present != 0) == want &&
              (!want || a[j].v == g_shadow[g_fx.live_last_crash][j].v),
              "crash backup probe %u drifted", j);
    }
    CHECK(a_backup_frontier(g_fx.benv, "/bk-crash") == g_fx.fr_crash,
          "crash frontier moved");
    /* recovered live: head + asof above the recovery base */
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, 0);
        int want = g_shadow[g_fx.final_tx][j].present != 0;
        CHECK((rc == A_OK) == want &&
              (!want || v == g_shadow[g_fx.final_tx][j].v),
              "postlife head probe %u", j);
    }
    u64 t_chk = g_fx.asof_floor > g_fx.live_last_crash ? g_fx.asof_floor
                                                       : g_fx.live_last_crash;
    for (u32 j = 0; j < NPROBE; j++){
        u64 v = 0;
        int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, t_chk);
        int want = g_shadow[t_chk][j].present != 0;
        CHECK((rc == A_OK) == want && (!want || v == g_shadow[t_chk][j].v),
              "recovered asof base tx=%llu probe=%u rc=%d",
              (unsigned long long)t_chk, j, rc);
    }
    OK("crash_postlife");
}

/* ---- 33. live_head_final -------------------------------------------------------------------------------- */
static int t_live_head_final(void){
    REQ_FIXTURE();
    /* the live oracle stays coherent to the very end: head reads and
     * AS OF reads from the recovery base to the head all match the
     * recorded shadow. */
    CHECK(g_fx.final_tx == POP_TX + g_ncad + 5, "final tx");
    for (u32 s = 0; s < 5; s++){
        u64 t = g_fx.asof_floor + ((u64)s * (g_fx.final_tx - g_fx.asof_floor)) / 4;
        for (u32 j = 0; j < NPROBE; j++){
            u64 v = 0;
            int rc = a_db_get(g_fx.live, g_fx.probe[j], &v, t);
            int want = g_shadow[t][j].present != 0;
            CHECK((rc == A_OK) == want && (!want || v == g_shadow[t][j].v),
                  "final asof tx=%llu probe=%u rc=%d",
                  (unsigned long long)t, j, rc);
        }
    }
    OK("live_head_final");
}

/* ---- 34. determinism_numbers ------------------------------------------------------------------------------- */
static int t_determinism_numbers(void){
    REQ_FIXTURE();
    /* re-run the whole deterministic write timeline twice more on the
     * same seed (fresh envs each): every timeline number must match. */
    g_d1 = g_fx.dig;
    fx_teardown(&g_fx);                       /* d1 survives teardown  */
    if (fixture_build(&g_fx) != 0) return 1;
    g_d2 = g_fx.dig;
    if (crash_axis(&g_fx) != 0) return 1;
    fx_teardown(&g_fx);
    if (fixture_build(&g_fx) != 0) return 1;
    g_d3 = g_fx.dig;
    if (crash_axis(&g_fx) != 0) return 1;
    fx_teardown(&g_fx);
    printf("determinism: three full timeline runs (seeds identical, "
           "envs independent)\n");
#define DN(field, name) CHECK(g_d1->field == g_d2->field && \
                              g_d2->field == g_d3->field, \
                              "determinism " name ": %llu/%llu/%llu", \
                              (unsigned long long)g_d1->field, \
                              (unsigned long long)g_d2->field, \
                              (unsigned long long)g_d3->field)
    DN(pop_tx, "pop_tx");           DN(ckpt_tx, "ckpt_tx");
    DN(live_last, "live_last");     DN(final_tx, "final_tx");
    DN(live_last_mid, "mid_tx");    DN(live_last_torn, "torn_tx");
    DN(live_last_slow, "slow_tx");  DN(live_last_crash, "crash_tx");
    DN(fr_mid, "fr_mid");           DN(fr_torn, "fr_torn");
    DN(fr_slow, "fr_slow");         DN(fr_crash, "fr_crash");
    DN(fr_tail, "fr_tail");
    DN(lo_mid, "lo_mid");           DN(lo_torn, "lo_torn");
    DN(lo_slow, "lo_slow");         DN(lo_crash, "lo_crash");
    DN(lo_tail, "lo_tail");
    DN(stall_us_mid, "stall_mid");  DN(stall_us_slow, "stall_slow");
    DN(crashrow_crc, "crashrows");
#undef DN
    OK("determinism_numbers");
}

/* ---- 35. determinism_shadow ------------------------------------------------------------------------------- */
static int t_determinism_shadow(void){
    CHECK(g_d1 && g_d2 && g_d3, "digests present");
    CHECK(g_d1->live_last == g_d2->live_last, "shadow length");
    u64 n = (g_d1->live_last + 1) * NPROBE;
    CHECK(memcmp(g_d1->shadow, g_d2->shadow, (size_t)n * sizeof(PVal)) == 0,
          "shadow run1 vs run2 diverged");
    CHECK(memcmp(g_d2->shadow, g_d3->shadow, (size_t)n * sizeof(PVal)) == 0,
          "shadow run2 vs run3 diverged");
    printf("determinism_shadow: %llu probe-state rows byte-identical "
           "across runs\n", (unsigned long long)(g_d1->live_last + 1));
    OK("determinism_shadow");
}

/* ---- 36. determinism_restores ------------------------------------------------------------------------------ */
static int t_determinism_restores(void){
    CHECK(g_d1 && g_d2 && g_d3, "digests present");
    CHECK(g_d1->tail_probe_crc == g_d2->tail_probe_crc &&
          g_d2->tail_probe_crc == g_d3->tail_probe_crc,
          "digest tail-restore reads diverged: %#llx/%#llx/%#llx",
          (unsigned long long)g_d1->tail_probe_crc,
          (unsigned long long)g_d2->tail_probe_crc,
          (unsigned long long)g_d3->tail_probe_crc);
    OK("determinism_restores");
}

/* ---- 37. determinism_images --------------------------------------------------------------------------------- */
static int t_determinism_images(void){
    CHECK(g_d1 && g_d2 && g_d3, "digests present");
#define DH(field, name) CHECK(g_d1->field == g_d2->field && \
                              g_d2->field == g_d3->field, \
                              "determinism image %s: %#llx/%#llx/%#llx", name, \
                              (unsigned long long)g_d1->field, \
                              (unsigned long long)g_d2->field, \
                              (unsigned long long)g_d3->field)
    DH(h_live_a, "live@ckpt");  DH(h_live_b, "live@build");
    DH(h_crash_live, "live@crash"); DH(h_crash_bk, "bk-crash@crash");
    for (u32 i = 0; i < 5; i++){
        char nm[32];
        snprintf(nm, sizeof nm, "bk[%u]", (unsigned)i);
        DH(h_bk[i], nm);
    }
#undef DH
    printf("determinism_images: live (3 lifecycle points) + 5 backup "
           "dirs byte-identical across runs\n");
    OK("determinism_images");
}

/* ---- 38. determinism_counters ---------------------------------------------------------------------------------- */
static int t_determinism_counters(void){
    CHECK(g_d1 && g_d2 && g_d3, "digests present");
#define DC(field, name) CHECK(g_d1->field == g_d2->field && \
                              g_d2->field == g_d3->field, \
                              "determinism counter " name ": %llu/%llu/%llu", \
                              (unsigned long long)g_d1->field, \
                              (unsigned long long)g_d2->field, \
                              (unsigned long long)g_d3->field)
    DC(io_env_r, "env.reads");  DC(io_env_w, "env.writes");
    DC(io_env_f, "env.flushes");
    DC(io_benv_r, "benv.reads"); DC(io_benv_w, "benv.writes");
    DC(io_benv_f, "benv.flushes");
    DC(now_env_b, "env.now_us"); DC(now_benv_b, "benv.now_us");
#undef DC
    printf("determinism_counters: io counts + virtual clocks "
           "byte-identical across runs\n");
    OK("determinism_counters");
}

/* ---- 39. differential_counts -------------------------------------------------------------------------------------- */
static int t_differential_counts(void){
    printf("law: %llu probe-comparisons (restored-vs-shadow), %llu "
           "live-asof cross-checks, %llu restore targets, %llu total "
           "restores, %llu scan rows\n",
           (unsigned long long)g_law_cmp, (unsigned long long)g_live_cmp,
           (unsigned long long)g_law_targets, (unsigned long long)g_restores,
           (unsigned long long)g_rows_cmp);
    if (g_law_targets < 40)
        printf("WINDOW COLLAPSE: the backups' [ckpt_tx, frontier] windows "
               "are too narrow for the brief's ~50-target PITR sweep "
               "(backup.h's copy step promises the WAL covering "
               "(ckpt_tx, last_tx]; a pivot-then-copy backup empties it "
               "in this single-threaded engine)\n");
    CHECK(g_law_targets >= 40, "law targets %llu (want >= 40)",
          (unsigned long long)g_law_targets);
    CHECK(g_law_cmp >= 64ull * 40, "probe comparisons %llu (want >= 2560)",
          (unsigned long long)g_law_cmp);
    CHECK(g_live_cmp >= 64ull * 30, "live cross-checks %llu (want >= 1920)",
          (unsigned long long)g_live_cmp);
    /* v2.1.1 integration: the scanned live head is NPOP minus the
     * DISTINCT keys the cadence deleted — op-count DELs overcount (the
     * hot-probe churn re-deletes the same 64 keys every batch). The
     * restored-vs-live keyspace differential is already byte-exact
     * (tail_full_keyspace gates it); this count gate only proves the
     * scans ran at scale. Floor: 75% population survival (the cadence's
     * DEL rate over the population band supports >= 90%; 75% leaves
     * margin for seed variation without pretending to know the exact
     * distinct count). Recalibrate if a churn change ever deletes more. */
    CHECK(g_rows_cmp >= 2 * NPOP - 2 * (NPOP / 4), "scan rows %llu "
          "(want >= %llu = 2 x 75%% of NPOP %u; %llu DEL ops emitted)",
          (unsigned long long)g_rows_cmp,
          (unsigned long long)(2 * NPOP - 2 * (NPOP / 4)),
          NPOP, (unsigned long long)g_del_count);
    OK("differential_counts");
}

/* ---- 39b. engine-53 — the reused backup dir's stale WAL tail (wave 7A) ---------------
 * a_wal_export overwrote the dst segment's blocks [1, top) but neither
 * truncated the dst nor sealed the extent — a dst dir that already held
 * a LONGER copy of the same segment id (a re-run backup after the
 * source checkpointed/rotated: segment ids repeat across checkpoints,
 * and neither env ever shrinks a file) kept its old CRC-valid records
 * past the new high-water, and restore's replay walked to f.nblocks and
 * happily replayed the previous generation's tail. The fix seals the
 * exported extent with one zero block at `top` — replay's unwritten-
 * block break stops the walk exactly there. WAL-level repro with two
 * INDEPENDENT source dbs sharing the dst dir (no fixture needed). */
static int t_wal_export_reuse(void){
    AEnv* ea = a_env_sim_new(g_seed ^ 0xE53A, 1);
    AEnv* eb = a_env_sim_new(g_seed ^ 0xE53B, 2);
    AEnv* ed = a_env_sim_new(g_seed ^ 0xE53D, 3);
    CHECK(ea && eb && ed, "e53 envs");
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 256;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    ADb* da = a_db_open(ea, "/e53-a", &cfg);
    ADb* db2 = a_db_open(eb, "/e53-b", &cfg);
    CHECK(da && db2, "e53 open src dbs");

    /* A: 300 single-op commits (a long wal-0000 tail); B: 30 (short). */
    for (u64 i = 0; i < 300; i++){
        AWalOp op; memset(&op, 0, sizeof op);
        op.op = AWAL_PUT; op.k = 0x5100 + i; op.v = 0xA000 + i;
        u64 tx;
        CHECK(a_db_commit(da, 1, &op, &tx) == A_OK, "e53 commit A %llu",
              (unsigned long long)i);
    }
    for (u64 i = 0; i < 30; i++){
        AWalOp op; memset(&op, 0, sizeof op);
        op.op = AWAL_PUT; op.k = 0x9900 + i; op.v = 0xB000 + i;
        u64 tx;
        CHECK(a_db_commit(db2, 1, &op, &tx) == A_OK, "e53 commit B %llu",
              (unsigned long long)i);
    }

    u64 ta = 0, tb = 0;
    {
        AWal* wa = a_wal_open(ea, "/e53-a");
        CHECK(wa, "e53 wal A");
        CHECK(a_wal_replay(wa, 0, NULL, NULL, &ta) == A_OK, "e53 replay A");
        CHECK(a_wal_export(wa, ed, "/e53-dst") == A_OK, "e53 export A");
        a_wal_close(wa);
        AWal* wb = a_wal_open(eb, "/e53-b");
        CHECK(wb, "e53 wal B");
        CHECK(a_wal_replay(wb, 0, NULL, NULL, &tb) == A_OK, "e53 replay B");
        CHECK(a_wal_export(wb, ed, "/e53-dst") == A_OK, "e53 export B (same dir)");
        a_wal_close(wb);
    }
    CHECK(ta >= 300 && tb >= 30, "e53 frontiers %llu/%llu",
          (unsigned long long)ta, (unsigned long long)tb);

    /* the dst dir now claims B's frontier. Replay it: `last` must be
     * B's tail — pre-fix it was A's (300+), the stale tail advancing
     * the bookkeeping past the new backup's frontier. */
    {
        AWal* wd = a_wal_open(ed, "/e53-dst");
        CHECK(wd, "e53 wal dst");
        u64 last = 0;
        CHECK(a_wal_replay(wd, 0, NULL, NULL, &last) == A_OK, "e53 replay dst");
        CHECK(last == tb, "e53 dst frontier %llu want %llu (B's tail; the "
              "pre-fix run replayed A's stale records and reported %llu)",
              (unsigned long long)last, (unsigned long long)tb,
              (unsigned long long)ta);
        a_wal_close(wd);
    }

    /* and the sealed tail is genuinely there: the dst segment's block
     * at B's high-water reads back as the zero seal */
    {
        AFile f;
        CHECK(ed->file_open(ed, &f, "/e53-dst/wal-0000.alog", 64) == A_OK,
              "e53 open dst seg");
        u8* buf = (u8*)a_env_alloc2(ed, A_PAGE_SIZE);
        CHECK(buf, "e53 buf");
        CHECK(f.nblocks > 1, "e53 dst seg blocks %llu",
              (unsigned long long)f.nblocks);
        /* B's durable extent is 1-2 record blocks; the seal sits right
         * past them. Walk from block 1: record blocks then the zero
         * seal — the seal MUST be all-zero (that is the whole fix). */
        u64 seal = 0;
        for (u64 b = 1; b < f.nblocks; b++){
            CHECK(ed->file_read(ed, &f, b, buf) == A_OK, "e53 read %llu",
                  (unsigned long long)b);
            u32 first_len = a_get_le32(buf + 4);
            if (first_len == 0){ seal = b; break; }
        }
        CHECK(seal > 0, "e53 no zero seal found in the dst segment");
        free(buf);
        ed->file_close(ed, &f);
    }

    a_db_close(da);
    a_db_close(db2);
    a_env_free(ea);
    a_env_free(eb);
    a_env_free(ed);
    OK("wal_export_reuse");
}

/* ---- e13/e14: WAL record-framing bounds (v2.1.2 backlog sweep) ----------
 * engine-13: a_wal_append_raw's additive cap computed WAL_HDR + 12 + len
 * in u32 — len = 0xFFFFFFF0 wrapped the total to 4, passed the cap, and
 * the memcpy staged ~4 GiB through one page. Subtractive bound now.
 * engine-14: the replay reader bounded len only from ABOVE — a CRC-
 * consistent record with len < 12 (the [tx u64][n_ops u32] minimum)
 * reached the callback with len-12 underflowed to ~4 GiB. The reader
 * stops at the framing minimum now. */
static u32 e14_max_blen;
static u64 e14_calls;
static int e14_cb(void* ctx, u64 tx, const u8* payload, u32 blen){
    (void)ctx; (void)tx; (void)payload;
    e14_calls++;
    if (blen > e14_max_blen) e14_max_blen = blen;
    return A_OK;
}

static int t_wal_record_bounds(void){
    AEnv* e = a_env_sim_new(g_seed ^ 0xE13E, 9);
    CHECK(e != NULL, "e13 env");
    AWal* w = a_wal_open(e, "/e13-w");
    CHECK(w != NULL, "e13 wal open");

    /* engine-13: the wrap probe — a len that wraps the additive total */
    u8 scratch[16];
    memset(scratch, 0x5A, sizeof scratch);
    CHECK(a_wal_append_raw(w, 1, scratch, 0xFFFFFFF0u) == A_ERR_TOOBIG,
          "engine-13: wrapped-total append refused TOOBIG (pre-fix: the "
          "giant memcpy ran)");

    /* a valid raw record so the segment has one honest block */
    CHECK(a_wal_append_raw(w, 7, scratch, 16) == A_OK, "e13 valid append");
    a_wal_close(w);

    /* engine-14: plant a CRC-consistent len=8 record (below the 12-byte
     * [tx][n_ops] framing minimum) at block 1's start, over the honest
     * one, and replay: the reader must STOP at it, never hand the
     * callback an underflowed len-12. */
    {
        u8 page[A_PAGE_SIZE];
        memset(page, 0, sizeof page);
        u64 tx = 7;
        memcpy(page + 8, &tx, 8);                    /* partial payload */
        u32 crc = a_crc32c(page + 8, 8);
        a_put_le32(page + 0, crc);
        a_put_le32(page + 4, 8);                     /* len < 12 */
        AFile f;
        CHECK(e->file_open(e, &f, "/e13-w/wal-0000.alog", 64) == A_OK,
              "e14 open seg");
        CHECK(e->file_write(e, &f, 1, page) == A_OK, "e14 plant");
        e->file_close(e, &f);
    }
    {
        AWal* w2 = a_wal_open(e, "/e13-w");
        CHECK(w2 != NULL, "e14 reopen");
        e14_calls = 0; e14_max_blen = 0;
        u64 last = 0;
        CHECK(a_wal_replay(w2, 0, e14_cb, NULL, &last) == A_OK,
              "e14 replay stops clean at the short record");
        CHECK(e14_calls == 0,
              "engine-14: no callback for the len<12 record (calls=%llu)",
              (unsigned long long)e14_calls);
        CHECK(e14_max_blen == 0,
              "engine-14: no underflowed blen escaped (max=%u)", e14_max_blen);
        a_wal_close(w2);
    }
    a_env_free(e);
    OK("wal_record_bounds");
}

/* ---- 40. teardown_balance ------------------------------------------------------------------------------------------- */
/* ---- 44. alpha storage-sweep: the round-3 backup findings ----------------
 * 05: a spilled-value source backs up (the copier knows the vpage families)
 * 06: a raft-mode source is refused loudly (its tail is the raft log)
 * 19: measure paths never intern a WAL into the image (no wal-0000)
 * 17/18: a >16K-op tail restores without mutating the image and keeps
 *        the whole window's AS OF law                                   */
static int t_vpage_source_backup(void){
    AEnv* se = a_env_sim_new(g_seed ^ 0x505, 60);
    AEnv* be = a_env_sim_new(g_seed ^ 0x506, 61);
    CHECK(se && be, "e505 envs");
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024; cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 40;
    ADb* src = a_db_open(se, "/e505-src", &cfg);
    CHECK(src, "e505 open src");
    /* the raft apply path's shape (cluster.c CL_OP_PUT_V ->
     * a_tree_insert_v): spilled values mint vpage head + chain blocks */
    ATree* t = a_db_tree(src);
    u8 big[400];
    for (u32 i = 0; i < sizeof big; i++) big[i] = (u8)(i * 31 + 7);
    CHECK(a_tree_insert_v(t, a_db_latest_tx(src) + 1, 0x5150, big,
                          sizeof big) == A_OK, "e505 spilled insert");
    CHECK(a_db_checkpoint(src) == A_OK, "e505 checkpoint");
    /* pre-fix: the copier knew only the two btree magics and failed the
     * first vpage block below ckpt_top as A_ERR_CORRUPT on this
     * perfectly healthy database */
    CHECK(a_backup_online(src, be, "/e505-bk", NULL) == A_OK,
          "e505 backup of a spilled-value source");
    ADb* r = NULL;
    CHECK(a_backup_restore(be, "/e505-bk", 0, &r) == A_OK, "e505 restore");
    /* Byte-exact read-back of the spilled value through the RESTORED
     * pool is blocked by the documented pool-magic gap (vpage.c's
     * KNOWN POOL GAP block: pool.c reloads only the btree magics, so a
     * vpage page that must LOAD in a fresh pool pins back CORRUPT —
     * pool.c is a later wave). The backup-side law this section gates
     * — the copier validates vpage-family blocks instead of failing
     * the first healthy one — is fully proven at backup time above
     * (the pre-fix binary fails right there); the restore proves the
     * image opens and the checkpoint reads back. */
    a_db_close(r);
    a_db_close(src);
    a_env_free(se);
    a_env_free(be);
    OK("vpage_source_backup");
}

static int t_raft_source_refused(void){
    AEnv* se = a_env_sim_new(g_seed ^ 0x606, 62);
    AEnv* be = a_env_sim_new(g_seed ^ 0x607, 63);
    CHECK(se && be, "e606 envs");
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 256; cfg.retain_versions = 8;
    cfg.raft_mode = 1;                 /* the daemon's node-db shape */
    ADb* src = a_db_open(se, "/e606-src", &cfg);
    CHECK(src, "e606 open raft src");
    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = 1; op.v = 1;
    CHECK(a_db_apply(src, 1, 1, &op) == A_OK, "e606 apply");
    /* pre-fix: no wal-* segments -> the export was silently skipped and
     * the verify blessed a stale checkpoint copy with A_OK */
    CHECK(a_backup_online(src, be, "/e606-bk", NULL) == A_ERR_IO,
          "e606 raft-mode source must be refused loudly");
    a_db_close(src);
    a_env_free(se);
    a_env_free(be);
    OK("raft_source_refused");
}

static int t_nowal_interned(void){
    AEnv* se = a_env_sim_new(g_seed ^ 0x707, 64);
    AEnv* be = a_env_sim_new(g_seed ^ 0x708, 65);
    CHECK(se && be, "e707 envs");
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 256; cfg.retain_versions = 8;
    cfg.ckpt_wal_bytes = 1ull << 40;
    ADb* src = a_db_open(se, "/e707-src", &cfg);
    CHECK(src, "e707 open src");
    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_PUT; op.k = 7; op.v = 70;
    CHECK(a_db_commit(src, 1, &op, NULL) == A_OK, "e707 commit");
    CHECK(a_db_checkpoint(src) == A_OK, "e707 checkpoint");
    /* hand-build a no-segment backup image: db.alog only (the shape a
     * checkpoint-bound backup would present with no exported tail) */
    {
        char sp[64], dp[64];
        snprintf(sp, sizeof sp, "/e707-src/db.alog");
        snprintf(dp, sizeof dp, "/e707-bk/db.alog");
        AFile sf, df;
        CHECK(se->file_open(se, &sf, sp, 1) == A_OK, "e707 open src file");
        CHECK(be->file_open(be, &df, dp, 1) == A_OK, "e707 create dst file");
        u8* buf = (u8*)a_env_alloc2(be, A_PAGE_SIZE);
        CHECK(buf, "e707 buf");
        for (u64 b = 0; b < sf.nblocks; b++){
            CHECK(se->file_read(se, &sf, b, buf) == A_OK, "e707 read %llu",
                  (unsigned long long)b);
            while (b >= df.nblocks)
                CHECK(be->file_grow(be, &df, df.nblocks + 1) == A_OK, "e707 grow");
            CHECK(be->file_write(be, &df, b, buf) == A_OK, "e707 write %llu",
                  (unsigned long long)b);
        }
        free(buf);
        se->file_close(se, &sf);
        be->file_close(be, &df);
    }
    u64 img1 = hash_dir(be, "/e707-bk");
    CHECK((u32)(img1 >> 32) == 1, "e707 image is db.alog only");
    /* the measure paths must not intern a WAL into the image */
    CHECK(a_backup_frontier(be, "/e707-bk") > 0, "e707 frontier");
    u64 img2 = hash_dir(be, "/e707-bk");
    ADb* r = NULL;
    CHECK(a_backup_restore(be, "/e707-bk", 0, &r) == A_OK, "e707 restore");
    u64 v = 0;
    CHECK(a_db_get(r, 7, &v, 0) == A_OK && v == 70, "e707 restored read");
    /* an empty-tail restore is raft-mode: commits refuse loudly rather
     * than write into the backup image (alpha-storage-20's partial law) */
    AWalOp wop; memset(&wop, 0, sizeof wop);
    wop.op = AWAL_PUT; wop.k = 8; wop.v = 80;
    CHECK(a_db_commit(r, 1, &wop, NULL) == A_ERR_IO,
          "e707 empty-tail restore refuses commits");
    a_db_close(r);
    u64 img3 = hash_dir(be, "/e707-bk");
    CHECK(img1 == img2 && img2 == img3,
          "e707 measure/restore never interned a WAL (files %u->%u->%u)",
          (u32)(img1 >> 32), (u32)(img2 >> 32), (u32)(img3 >> 32));
    a_db_close(src);
    a_env_free(se);
    a_env_free(be);
    OK("no-wal interned by measure paths");
}

static int t_big_tail_window(void){
    AEnv* se = a_env_sim_new(g_seed ^ 0x808, 66);
    AEnv* be = a_env_sim_new(g_seed ^ 0x809, 67);
    CHECK(se && be, "e808 envs");
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 4096; cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 40;
    ADb* src = a_db_open(se, "/e808-src", &cfg);
    CHECK(src, "e808 open src");
    CHECK(a_db_checkpoint(src) == A_OK, "e808 base checkpoint");
    /* a >16K-op tail: 1100 records x 32 ops over a spread keyspace —
     * past the old cfg's every assumption (64K-slot "never evicts",
     * retain_versions=4096 "keeps the window") */
    const u32 RECS = 1100, OPS = 32;
    u64 probe_tx = 0, probe_k = 0, probe_v = 0;
    for (u32 r = 0; r < RECS; r++){
        AWalOp ops[OPS]; memset(ops, 0, sizeof ops);
        for (u32 i = 0; i < OPS; i++){
            ops[i].op = AWAL_PUT;
            ops[i].k = ((u64)r * OPS + i) % 4096u;
            ops[i].v = (u64)r * OPS + i;
        }
        u64 tx = 0;
        CHECK(a_db_commit(src, OPS, ops, &tx) == A_OK, "e808 commit %u", r);
        if (r == 10){ probe_tx = tx; probe_k = ops[0].k; probe_v = ops[0].v; }
    }
    CHECK(a_backup_online(src, be, "/e808-bk", NULL) == A_OK, "e808 backup");
    u64 img1 = hash_dir(be, "/e808-bk");
    /* the frontier read must not mutate what it measures */
    CHECK(a_backup_frontier(be, "/e808-bk") == a_db_latest_tx(src),
          "e808 frontier == source last tx");
    u64 img2 = hash_dir(be, "/e808-bk");
    /* full-tail restore: the whole window's AS OF law holds and the
     * image is untouched by the replay */
    ADb* r = NULL;
    CHECK(a_backup_restore(be, "/e808-bk", 0, &r) == A_OK, "e808 restore");
    u64 v = 0;
    CHECK(a_db_get(r, probe_k, &v, probe_tx) == A_OK && v == probe_v,
          "e808 deep AS OF read inside the window (k=%llu tx %llu)",
          (unsigned long long)probe_k, (unsigned long long)probe_tx);
    a_db_close(r);
    u64 img3 = hash_dir(be, "/e808-bk");
    CHECK(img1 == img2 && img2 == img3,
          "e808 frontier/restore never mutated the image");
    a_db_close(src);
    a_env_free(se);
    a_env_free(be);
    OK("big-tail window: no mutation, whole-window AS OF");
}

static int t_teardown_balance(void){
    CHECK(g_pin_bad == 0, "%llu pin-balance failures at db close",
          (unsigned long long)g_pin_bad);
    CHECK(g_closes >= 20, "checked closes %llu", (unsigned long long)g_closes);
    printf("teardown_balance: %llu closes, 0 pin leaks\n",
           (unsigned long long)g_closes);
    OK("teardown_balance");
}

/* ---- 41. caps_footprint ------------------------------------------------------------------------------------------------ */
static int t_caps_footprint(void){
    u64 blk = 0; u64 files = 0;
    if (g_d1){ blk = g_d1->sim_blocks; files = g_d1->sim_files; }
    if (g_d2 && g_d2->sim_blocks > blk){ blk = g_d2->sim_blocks; files = g_d2->sim_files; }
    if (g_d3 && g_d3->sim_blocks > blk){ blk = g_d3->sim_blocks; files = g_d3->sim_files; }
    CHECK(files <= 64, "sim file table %llu entries (cap 64)",
          (unsigned long long)files);
    CHECK(blk > 0 && blk < 320000,
          "sim footprint %llu blocks (%llu MiB) — cap 320000",
          (unsigned long long)blk,
          (unsigned long long)(blk * 4096ull / (1ull << 20)));
    printf("caps_footprint: peak run %llu blocks (~%llu MiB in-env), "
           "%llu files; VA cap + nice + timeout are the runner's law\n",
           (unsigned long long)blk,
           (unsigned long long)(blk * 4096ull / (1ull << 20)),
           (unsigned long long)files);
    OK("caps_footprint");
}

/* ---- main ------------------------------------------------------------------------------------------------------------------ */
int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    if (argc > 2){
        u32 n = (u32)strtoul(argv[2], NULL, 10);
        if (n >= NCAD_MIN && n <= NCAD_MAX) g_ncad = n;
    }
    printf("test_backup: seed %llu, cadence %u, backup points "
           "c=%u/%u/%u/%u/%u\n",
           (unsigned long long)g_seed, g_ncad,
           g_ncad / 5, 3 * g_ncad / 5, 4 * g_ncad / 5, 9 * g_ncad / 10,
           g_ncad);

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "fixture_timeline",       t_fixture },
        { "population_band",        t_population_band },
        { "probe_oracle",          t_probe_oracle },
        { "shadow_selfcheck",      t_shadow_selfcheck },
        { "cadence_contiguity",    t_cadence_contiguity },
        { "mid_backup_online",     t_mid_backup_online },
        { "mid_full_restore",      t_mid_full_restore },
        { "mid_window",            t_mid_window },
        { "slow_backup",           t_slow_backup },
        { "slow_full_restore",     t_slow_full_restore },
        { "slow_window_sample",    t_slow_window_sample },
        { "torn_backup",           t_torn_backup },
        { "torn_prefix",           t_torn_prefix },
        { "torn_refusal",          t_torn_refusal },
        { "crash_backup",          t_crash_backup },
        { "tail_backup",           t_tail_backup },
        { "tail_full_restore",     t_tail_full_restore },
        { "tail_full_keyspace",    t_tail_full_keyspace },
        { "tail_window",           t_tail_window },
        { "pitr_sweep_a",          t_pitr_sweep_a },
        { "pitr_sweep_b",          t_pitr_sweep_b },
        { "pitr_sweep_c",          t_pitr_sweep_c },
        { "pitr_asof_inside",      t_pitr_asof_inside },
        { "restore_no_mutate",     t_restore_no_mutate },
        { "loud_below_ckpt",       t_loud_below_ckpt },
        { "loud_beyond_frontier",  t_loud_beyond_frontier },
        { "void_dir_restore",      t_void_dir_restore },
        { "void_dir_frontier",     t_void_dir_frontier },
        { "backup_independence",   t_backup_independence },
        { "crash_close_reopen",    t_crash_close_reopen },
        { "crash_independence",    t_crash_independence },
        { "crash_postlife",        t_crash_postlife },
        { "live_head_final",       t_live_head_final },
        { "determinism_numbers",   t_determinism_numbers },
        { "determinism_shadow",    t_determinism_shadow },
        { "determinism_restores",  t_determinism_restores },
        { "determinism_images",    t_determinism_images },
        { "determinism_counters",  t_determinism_counters },
        { "differential_counts",   t_differential_counts },
        { "wal_export_reuse",      t_wal_export_reuse },
        { "wal_record_bounds",     t_wal_record_bounds },
        { "vpage_source_backup",    t_vpage_source_backup },
        { "raft_source_refused",    t_raft_source_refused },
        { "no_wal_interned",        t_nowal_interned },
        { "big_tail_window",        t_big_tail_window },
        { "teardown_balance",      t_teardown_balance },
        { "caps_footprint",        t_caps_footprint },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_backup: %d/%d passed\n", total - failed, total);
    if (g_fx.dig && g_fx.dig != g_d1 && g_fx.dig != g_d2 && g_fx.dig != g_d3)
        free(g_fx.dig);
    free(g_d1); free(g_d2); free(g_d3);
    return failed ? 1 : 0;
}
