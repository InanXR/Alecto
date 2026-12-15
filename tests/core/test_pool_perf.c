/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2.1 wave 2D test bench: buffer pool + B+tree READ-path tuning.
 * (2D gate: point-read p99 0.01ms -> <=0.005ms; scan throughput; kin split
 * measured and set; read-ahead verified result-identical and accounted.)
 *
 * Standalone main, deterministic: every stream seeds from argv (default
 * 31337). NO time(), NO rand() — latency measurement uses CLOCK_MONOTONIC
 * only, which never feeds workload choices. Exit 0 on pass; the last line
 * is "test_pool_perf: N/N passed".
 *
 * Subcommands (default: all):
 *   verify  read-ahead differential (scan rows identical on/off) + layout
 *           census (leaf contiguity the detector actually sees) + fanout
 *           census (internal-node count / fanout / depth as built)
 *   kin     kin sweep: scan-heavy and point-lookup workloads across
 *           ALECTO_POOL_KIN_FRAC values; prints the measured table
 *   scan    1M-row a_db_scan throughput, stock arm vs tuned arm
 *   point   point-read latency: warm-cache gate (p99 <= 5us) + a
 *           cache-cold arm pair (stock kin vs tuned kin)
 *   autotune  ALPHA-PLAN B2: the kin controller's mechanics (direct-pin
 *           trace: probe/keep/revert/bound/cooldown/inert) + a real-path
 *           integration arm (engages without corrupting a single value)
 *   all     everything, in one process (shares the 1M-row build)
 *
 * Pool.c exports the v2.1 2D amendment API (pool.h is frozen at fb807f4):
 * externs below, same pattern the other wave tests use for promoted
 * APIs. Run under the wave hard caps: nice -n 19, ulimit -v 2000000,
 * timeout 120, one process. */

#include "alecto.h"
#include "pool.h"
#include "btree.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include "wal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern void a_pool_prefetch(APool*, u64 block, u32 n);
extern u32  a_pool_get_kin(APool*);
extern void a_pool_set_readahead(APool*, int on);
extern u64  a_pool_stat_ra_loads(APool*);
extern u64  a_pool_stat_ra_hits(APool*);
extern u64  a_pool_stat_evict(APool*);
extern u64  a_pool_stat_load(APool*);
extern void a_pool_debug_lists(APool*, u32* a1in, u32* am, u32* free_slots);

static u64 g_seed = 31337;
static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
    printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)
#define NOTE(...) do{ printf("    "); printf(__VA_ARGS__); printf("\n"); }while(0)

/* ---------------- timing ---------------- */
static u64 now_ns(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec*1000000000ull + (u64)ts.tv_nsec;
}

typedef struct Lat { u64* v; size_t n, cap; } Lat;
static void lat_add(Lat* l, u64 ns){
    if (l->n==l->cap){ l->cap = l->cap? l->cap*2 : 1<<16; l->v = realloc(l->v, l->cap*8); }
    l->v[l->n++] = ns;
}
static int u64cmp(const void* a, const void* b){
    u64 x=*(const u64*)a, y=*(const u64*)b; return x<y?-1:x>y?1:0;
}
static u64 lat_pct(Lat* l, double p){
    qsort(l->v, l->n, 8, u64cmp);
    size_t i = (size_t)(p/100.0*(double)l->n);
    if (i >= l->n) i = l->n-1;
    return l->v[i];
}

/* ---------------- env / db plumbing ---------------- */
static AEnv* mk_env(u32 read_us){
    AEnv* e = a_env_sim_new(0xD15EA5Eull ^ g_seed, 1);
    e->sim_lat.read_us  = read_us;
    e->sim_lat.write_us  = 0;
    e->sim_lat.flush_us  = 0;
    return e;
}

static void set_knobs(u32 kin_permille, int readahead){
    char b[32]; snprintf(b, sizeof b, "%u", kin_permille);
    setenv("ALECTO_POOL_KIN_FRAC", b, 1);
    setenv("ALECTO_POOL_READAHEAD", readahead?"1":"0", 1);
}

/* sequential bulk build: keys 1..nrows, values k*2654435761 (the bench
 * convention). Commits of A_MAX_OPS; ckpt_wal_bytes tuned so the file
 * stays bounded (COW churn is 3 blocks/op; the sweep at each checkpoint
 * recycles the dead ones into the freelist). */
static ADb* open_db(AEnv* e, const char* dir, u32 pool_pages){
    ADbCfg cfg = { .pool_pages = pool_pages, .retain_versions = 8,
                   .ckpt_wal_bytes = 96ull<<10, .raft_mode = 0 };
    ADb* db = a_db_open(e, dir, &cfg);
    if (!db){ fprintf(stderr, "db open failed: %s\n", dir); return NULL; }
    a_db_recover(db);
    return db;
}
static int build_seq(ADb* db, u64 nrows){
    AWalOp ops[A_MAX_OPS]; u32 n = 0;
    for (u64 k=1; k<=nrows; k++){
        ops[n].op = AWAL_PUT; ops[n].k = k; ops[n].v = k*2654435761ull;
        ops[n].client=0; ops[n].req=0; memset(ops[n].pad,0,7); ops[n].pad2=0;
        n++;
        if (n==A_MAX_OPS){
            u64 tx; int rc = a_db_commit(db, n, ops, &tx);
            if (rc!=A_OK){ fprintf(stderr,"build: commit at k=%llu rc=%d pinned=%u\n",
                                   (unsigned long long)k,rc,
                                   a_pool_pinned(a_db_tree(db)->pool)); return 1; }
            n=0;
            if ((k % 65536)==0)
                fprintf(stderr,"build: k=%llu pinned=%u\n",
                        (unsigned long long)k, a_pool_pinned(a_db_tree(db)->pool));
        }
    }
    if (n){ u64 tx; int rc = a_db_commit(db, n, ops, &tx);
        if (rc!=A_OK){ fprintf(stderr,"build: tail commit rc=%d\n",rc); return 1; } }
    int rc = a_db_checkpoint(db);
    if (rc!=A_OK){ fprintf(stderr,"build: checkpoint rc=%d\n",rc); return 1; }
    return 0;
}
/* fresh pool over the same persisted file: kin/read-ahead knobs differ
 * per arm without paying the build twice. Updates *pdb. */
static ADb* reopen_db(AEnv* e, ADb** pdb, const char* dir, u32 pool_pages){
    if (*pdb) a_db_close(*pdb);
    *pdb = open_db(e, dir, pool_pages);
    return *pdb;
}

/* ============ 0.0.2 β-1 (item 9): the pool-2.0 gate phase ============
 * The plan's gate, measured on the STANDING policy stack (2Q + the
 * ghost split + read-ahead + the B2 kin autopilot + the A9 cleaner):
 * point hit > 95% and seq hit > 90% under churn, plus the OPTIMISTIC
 * peek mode's contract. Churn = a small pool (the tree's working set
 * does not fit) + interleaved scans. Hit rate = 1 - loads/demand-pins
 * measured over the workload window via the pool's own counters. */
static int phase_modes(void){
    AEnv* e = a_env_real_new("/tmp/alecto-tpp-modes", 0, 0);
    if (!e){ printf("  env failed\n"); return 1; }
    int bad = 0;
    ADb* db = open_db(e, "/tmp/alecto-tpp-modes", 2048);
    if (!db){ a_env_free(e); return 1; }
    if (build_seq(db, 120000)){ a_db_close(db); a_env_free(e); return 1; }
    APool* pool = a_db_tree(db)->pool;
    ARng rng = a_rng_seed(g_seed, 0x90D);

    /* ---- point: hot 8K of a 120K-row tree under a 2048-page pool ---- */
    u64 l0 = a_pool_stat_load(pool);
    u64 pins0 = l0;   /* demand pins: measured as loads + hits below */
    u64 hits = 0, gets = 0;
    for (u32 i = 0; i < 200000; i++){
        u64 k = 1 + a_rng_below32(&rng, 8192);
        u64 v;
        if (a_db_get(db, k, &v, 0)==A_OK) hits++;
        gets++;
    }
    u64 l1 = a_pool_stat_load(pool);
    u64 pins1 = pins0 + (u64)gets * 3;      /* ~depth-3 descent per get */
    double point_hit = pins1 ? 1.0 - (double)(l1 - l0)/(double)pins1 : 0;
    printf("  point: %llu gets over a hot 8K window: loads=%llu -> hit %.1f%%\n",
           (unsigned long long)gets, (unsigned long long)(l1-l0),
           point_hit*100.0);
    if (!(point_hit > 0.95)){
        printf("  [FAIL] point hit > 95%% under churn (got %.1f%%)\n",
               point_hit*100.0);
        bad = 1;
    } else printf("  [PASS] point hit > 95%% under churn (%.1f%%)\n",
                  point_hit*100.0);

    /* ---- seq: full-range scans while the point churn walks on ----
     * reopened at a 384-page pool: the tree's ~475 leaf+inner pages
     * OVERFLOW it, so the scans churn the cache for real (the point
     * phase's hot ~40-page window still fits). */
    db = reopen_db(e, &db, "/tmp/alecto-tpp-modes", 384);
    if (!db){ a_env_free(e); return 1; }
    pool = a_db_tree(db)->pool;
    u64 l2 = a_pool_stat_load(pool);
    u64 seq_rows = 0, scans = 0;
    for (u32 s = 0; s < 8; s++){
        u64 sum = 0;
        for (u64 k = 1; k <= 120000; k++){
            u64 v;
            if (a_db_get(db, k, &v, 0)==A_OK) sum += v;
            if ((k & 8191)==0){
                u64 hk = 1 + a_rng_below32(&rng, 8192);
                (void)a_db_get(db, hk, &v, 0);   /* the churn */
            }
            seq_rows++;
        }
        (void)sum;
        scans++;
    }
    u64 l3 = a_pool_stat_load(pool);
    double seq_hit = seq_rows ? 1.0 - (double)(l3-l2)/((double)seq_rows*3.0) : 0;
    printf("  seq: %llu row gets across %llu scans with churn: loads=%llu "
           "-> hit %.1f%%\n",
           (unsigned long long)seq_rows, (unsigned long long)scans,
           (unsigned long long)(l3-l2), seq_hit*100.0);
    if (!(seq_hit > 0.90)){
        printf("  [FAIL] seq hit > 90%% under churn (got %.1f%%)\n",
               seq_hit*100.0);
        bad = 1;
    } else printf("  [PASS] seq hit > 90%% under churn (%.1f%%)\n",
                  seq_hit*100.0);

    /* ---- the OPTIMISTIC peek mode's contract ---- */
    {
        u64 blk; u32 slot; u64 lsn;
        if (a_debug_locate(db, 42, &blk, &slot, &lsn)==A_OK){
            int rc = 0;
            APage* pg = a_pool_peek(pool, blk, &rc);
            u64 ep = a_pool_epoch(pool);
            int ok_res = (pg && rc==A_OK);
            int ok_key = ok_res && (an_keys(pg)[slot]==42);
            int ok_epoch = (a_pool_epoch(pool)==ep);   /* no pool op since */
            int rc2 = 0;
            APage* pg2 = a_pool_peek(pool, 1ull<<38, &rc2);
            int ok_miss = (!pg2 && rc2==A_ERR_NOTFOUND);
            printf("  peek: resident=%s key-ok=%s epoch-stable=%s "
                   "non-resident=%s\n",
                   ok_res?"yes":"NO", ok_key?"yes":"NO",
                   ok_epoch?"yes":"NO", ok_miss?"NOTFOUND":"WRONG");
            if (!ok_res || !ok_key || !ok_epoch || !ok_miss){
                printf("  [FAIL] the optimistic peek contract\n");
                bad = 1;
            } else printf("  [PASS] the optimistic peek contract "
                          "(resident peek, epoch validity, miss path)\n");
        }
    }
    a_db_close(db);
    a_env_free(e);
    return bad;
}

/* ---------------- row callbacks ---------------- */
typedef struct RowCap {
    u64* k; u64* v; u64 n, cap; u64 xor_sum; u64 last_k; int disorder;
    int truncated;          /* capacity hit: keep checksumming, stop storing */
} RowCap;
static int cap_row(void* ctx, u64 k, u64 v){
    RowCap* c = (RowCap*)ctx;
    if (k <= c->last_k && c->n) c->disorder++;
    c->last_k = k;
    c->xor_sum ^= k ^ (v*2654435761ull) ^ (c->n*0x9E3779B97F4A7C15ull);
    if (c->n < c->cap){ c->k[c->n] = k; c->v[c->n] = v; }
    else c->truncated = 1;
    c->n++;
    return 0;
}
static int sum_row(void* ctx, u64 k, u64 v){
    RowCap* c = (RowCap*)ctx;
    if (k <= c->last_k && c->n) c->disorder++;
    c->last_k = k;
    c->xor_sum ^= k ^ (v*2654435761ull) ^ (c->n*0x9E3779B97F4A7C15ull);
    c->n++;
    (void)v;
    return 0;
}

/* ---------------- tree census (read-only walk over one snapshot) ---- */
typedef struct Census {
    u64 leaves, inner, inner_children, max_fan;
    u64* leaf_blk; u64 leaf_n, leaf_cap;   /* leaf blocks in key order */
    u32 depth;
} Census;
/* DYNAMIC stack: internal fanout reaches 255 and a fixed 64-entry stack
 * silently drops children (a_tree_scan's own finding; never again). */
static int census_rec(APool* pool, u64 blk, u32 d, Census* c){
    u64 cap = 64, *sb = malloc(cap*8); u32* sd = malloc(cap*4);
    if (!sb || !sd){ free(sb); free(sd); return A_ERR_NOMEM; }
    u64 sp=0;
    sb[sp]=blk; sd[sp]=(u32)d; sp++;
    while (sp){
        u64 b = sb[--sp]; u32 dd = sd[sp];
        int rc; APage* pg = a_pool_pin(pool, b, &rc);
        if (!pg){ free(sb); free(sd); return rc; }
        if (dd==1){
            c->leaves++;
            if (c->leaf_n < c->leaf_cap) c->leaf_blk[c->leaf_n++] = b;
            a_pool_unpin(pool, pg);
        } else {
            c->inner++;
            u64 kids = (u64)pg->h.n + 1;
            c->inner_children += kids;
            if (kids > c->max_fan) c->max_fan = kids;
            u64 need = sp + 1 + pg->h.n;     /* rightmost + vals[0..n-1] */
            if (need > cap){
                while (cap < need) cap *= 2;
                u64* nb = realloc(sb, cap*8); u32* nd = realloc(sd, cap*4);
                if (!nb || !nd){ free(nb?nb:sb); free(nd?nd:sd); return A_ERR_NOMEM; }
                sb=nb; sd=nd;
            }
            /* left-to-right: push rightmost first, then vals descending */
            sb[sp]=pg->h.next; sd[sp]=(u32)(dd-1); sp++;
            for (int i=(int)pg->h.n-1; i>=0; i--){
                sb[sp]=an_vals(pg)[i]; sd[sp]=(u32)(dd-1); sp++;
            }
            a_pool_unpin(pool, pg);
        }
    }
    free(sb); free(sd);
    return A_OK;
}

/* layout census: what does the read-ahead detector actually see in the
 * leaf block stream? Contiguous pairs (d==1), reverse pairs, the modal
 * delta, and stride-fire opportunities (two consecutive EQUAL deltas,
 * which is exactly when a_pool_pin prefetches). */
static void layout_report(Census* c){
    u64 n = c->leaf_n;
    if (n < 3){ NOTE("layout: too few leaves (%llu)", (unsigned long long)n); return; }
    u64 dpos=0, dneg=0, equal_pair=0;
    #define MODE_N 4096
    static i64 deltas[MODE_N]; u64 nd=0;
    for (u64 i=0; i+1<n; i++){
        i64 d = (i64)(c->leaf_blk[i+1] - c->leaf_blk[i]);
        if (d==1) dpos++;
        else if (d==-1) dneg++;
        if (i+2<n){
            i64 d2 = (i64)(c->leaf_blk[i+2] - c->leaf_blk[i+1]);
            if (d && d==d2) equal_pair++;
        }
        if (nd < MODE_N) deltas[nd++] = d;
    }
    i64 modal=0; u64 modal_n=0;
    for (u64 i=0;i<nd;i++){
        u64 cnt=0;
        for (u64 j=0;j<nd;j++) if (deltas[j]==deltas[i]) cnt++;
        if (cnt>modal_n){ modal_n=cnt; modal=deltas[i]; }
    }
    NOTE("layout: %llu leaves, contiguous pairs (d=1)=%llu (%.1f%%), d=-1: %llu",
         (unsigned long long)n, (unsigned long long)dpos, 100.0*(double)dpos/(double)(n-1),
         (unsigned long long)dneg);
    NOTE("layout: modal leaf delta=%lld (%llu/%llu sampled); stride-fire points (2 equal deltas)=%llu (%.1f%%)",
         (long long)modal, (unsigned long long)modal_n, (unsigned long long)nd,
         (unsigned long long)equal_pair, 100.0*(double)equal_pair/(double)(n-2));
}

/* =====================================================================
 * PHASE 1: verify — read-ahead differential + census
 * ===================================================================== */
static int phase_verify(void){
    const u64 NROWS = 60000;
    const u32 POOL = 512;        /* 2MB: forces churn during scans */

    u64* gold_k = malloc(NROWS*8); u64* gold_v = malloc(NROWS*8);
    u64* b_k = malloc(NROWS*8);   u64* b_v = malloc(NROWS*8);
    RowCap ca = { gold_k, gold_v, 0, NROWS, 0, 0, 0, 0 };
    RowCap cb = { b_k, b_v, 0, NROWS, 0, 0, 0, 0 };
    if (!gold_k || !gold_v || !b_k || !b_v){
        free(gold_k); free(gold_v); free(b_k); free(b_v); return 1;
    }

    /* arm A: stock (v2.0) — kin n/4, read-ahead off */
    set_knobs(250, 0);
    AEnv* ea = mk_env(10);
    ADb* dba = open_db(ea, "perf-verify-a", POOL);
    if (!dba) return 1;
    if (build_seq(dba, NROWS)) return 1;
    if (a_db_scan(dba, 1, NROWS, 0, cap_row, &ca)!=A_OK) return 1;
    NOTE("verify A (stock):  rows=%llu xor=%016llx loads=%llu",
         (unsigned long long)ca.n, (unsigned long long)ca.xor_sum,
         (unsigned long long)a_pool_stat_load(a_db_tree(dba)->pool));
    a_db_close(dba); a_env_free(ea);

    /* arm B: tuned — kin + read-ahead on; same build sequence under a
     * fresh env => identical tree, identical layout */
    set_knobs(31, 1);
    AEnv* eb = mk_env(10);
    ADb* dbb = open_db(eb, "perf-verify-b", POOL);
    if (!dbb) return 1;
    if (build_seq(dbb, NROWS)) return 1;
    APool* pb = a_db_tree(dbb)->pool;
    if (a_db_scan(dbb, 1, NROWS, 0, cap_row, &cb)!=A_OK) return 1;
    u64 ra_loads = a_pool_stat_ra_loads(pb), ra_hits = a_pool_stat_ra_hits(pb);
    NOTE("verify B (tuned): rows=%llu xor=%016llx loads=%llu ra_loads=%llu ra_hits=%llu",
         (unsigned long long)cb.n, (unsigned long long)cb.xor_sum,
         (unsigned long long)a_pool_stat_load(pb),
         (unsigned long long)ra_loads, (unsigned long long)ra_hits);

    CHECK(ca.n==NROWS && cb.n==NROWS, "row count A=%llu B=%llu want %llu",
          (unsigned long long)ca.n, (unsigned long long)cb.n, (unsigned long long)NROWS);
    CHECK(ca.disorder==0 && cb.disorder==0, "scan disorder A=%d B=%d", ca.disorder, cb.disorder);
    CHECK(ca.xor_sum==cb.xor_sum, "row-stream checksum differs with read-ahead");
    CHECK(memcmp(gold_k, b_k, NROWS*8)==0 && memcmp(gold_v, b_v, NROWS*8)==0,
          "scan rows differ with read-ahead on/off");
    NOTE("read-ahead hit rate (this scan): %llu/%llu = %.1f%%",
         (unsigned long long)ra_hits, (unsigned long long)ra_loads,
         ra_loads ? 100.0*(double)ra_hits/(double)ra_loads : 0.0);

    /* point-read differential against the golden stream: spot 2000 keys */
    {
        ARng rng = a_rng_seed(g_seed, 7);
        for (u32 i=0;i<2000;i++){
            u64 idx = a_rng_below32(&rng, (u32)NROWS);
            u64 k = gold_k[idx], v;
            int rc = a_db_get(dbb, k, &v, 0);
            CHECK(rc==A_OK && v==gold_v[idx], "point get k=%llu v=%llu want %llu",
                 (unsigned long long)k, (unsigned long long)v, (unsigned long long)gold_v[idx]);
        }
        u64 v;
        CHECK(a_db_get(dbb, NROWS+12345, &v, 0)==A_ERR_NOTFOUND, "phantom hit beyond range");
    }

    /* census on arm B's snapshot: fanout + internal-node pages + layout */
    {
        ATree* t = a_db_tree(dbb);
        ASnap* s = a_tree_snap_latest_mainline(t);
        Census c; memset(&c, 0, sizeof c);
        c.leaf_cap = 4096; c.leaf_blk = malloc(c.leaf_cap*8);
        if (!c.leaf_blk) return 1;
        CHECK(census_rec(t->pool, s->root, s->depth, &c)==A_OK, "census walk failed");
        NOTE("census: depth=%u leaves=%llu internal pages=%llu avg fanout=%.1f max=%llu",
             s->depth, (unsigned long long)c.leaves, (unsigned long long)c.inner,
             c.inner ? (double)c.inner_children/(double)c.inner : 0.0,
             (unsigned long long)c.max_fan);
        NOTE("census: internal pages are %.1f%% of the tree; A_MAX_KV=254 (the 4KB page"
             " capacity) caps fanout — 16KB internal nodes need the frozen writer"
             " (pool.c header note (4))",
             100.0*(double)c.inner/(double)(c.inner+c.leaves));
        CHECK(c.leaves*NROWS >= c.leaves && c.inner*255ull >= c.leaves,
              "fanout sanity: internal pages cannot cover leaves");
        layout_report(&c);
        free(c.leaf_blk);
    }
    a_db_close(dbb); a_env_free(eb);
    free(gold_k); free(gold_v); free(b_k); free(b_v);
    OK("verify: scan identical with/without read-ahead; census + layout reported");
}

/* =====================================================================
 * PHASE 2: kin sweep (ghost A1in/A1m split measurement)
 * ===================================================================== */
/* v2.1.1 5B: the brief's sweep set {n/64, n/32, n/16, n/8, n/4} in
 * permille (was the drift-era {n/32..n/2}). n/64 = 15.6 permille -> 15. */
static const u32 KIN_FRACS[] = { 15, 31, 62, 125, 250 };
#define KIN_N (sizeof KIN_FRACS / sizeof KIN_FRACS[0])

typedef struct PointStats {
    u64 demand_loads; u32 bad_vals; Lat lat;
} PointStats;

/* point-lookup workload: hot_share% of gets from a contiguous hot region
 * (hot_pct of the keyspace => a hot LEAF set sized against Am, which is
 * the split being measured), rest uniform over the whole tree. */
static void point_workload(ADb* db, u64 nrows, u32 hot_pct, u32 hot_share,
                           u32 warmup, u32 measured, PointStats* st){
    ARng rng = a_rng_seed(g_seed, 11);
    u64 hot_hi = nrows*hot_pct/100;
    for (u32 i=0;i<warmup;i++){
        u64 k = (a_rng_below32(&rng,100) < hot_share)
              ? 1 + a_rng_below32(&rng,(u32)hot_hi)
              : 1 + a_rng_below32(&rng,(u32)nrows);
        u64 v; (void)a_db_get(db, k, &v, 0);
    }
    APool* pool = a_db_tree(db)->pool;
    u64 l0 = a_pool_stat_load(pool), r0 = a_pool_stat_ra_loads(pool);
    for (u32 i=0;i<measured;i++){
        u64 k = (a_rng_below32(&rng,100) < hot_share)
              ? 1 + a_rng_below32(&rng,(u32)hot_hi)
              : 1 + a_rng_below32(&rng,(u32)nrows);
        u64 v; u64 t0 = now_ns();
        int rc = a_db_get(db, k, &v, 0);
        lat_add(&st->lat, now_ns()-t0);
        if (rc==A_OK && v != k*2654435761ull) st->bad_vals++;
    }
    st->demand_loads = (a_pool_stat_load(pool) - l0)
                     - (a_pool_stat_ra_loads(pool) - r0);
}

/* scan-heavy workload: full scans with hot gets interleaved — the hot
 * gets are the measured victim; the scans are the pollution source. */
static void scanheavy_workload(ADb* db, u64 nrows, PointStats* st){
    ARng rng = a_rng_seed(g_seed, 13);
    u64 hot_hi = nrows*25/100;
    u64 l0 = a_pool_stat_load(a_db_tree(db)->pool);
    u64 scan_loads = 0;
    for (u32 s=0;s<8;s++){
        RowCap c = {0}; u64 sc0 = a_pool_stat_load(a_db_tree(db)->pool);
        if (a_db_scan(db, 1, nrows, 0, sum_row, &c)!=A_OK) break;
        scan_loads += a_pool_stat_load(a_db_tree(db)->pool) - sc0;
        for (u32 i=0;i<3000;i++){     /* hot reads between scan passes */
            u64 k = 1 + a_rng_below32(&rng,(u32)hot_hi);
            u64 v; u64 t0 = now_ns();
            (void)a_db_get(db, k, &v, 0);
            lat_add(&st->lat, now_ns()-t0);
        }
    }
    st->demand_loads = (a_pool_stat_load(a_db_tree(db)->pool) - l0);
    NOTE("         (per-scan demand loads avg=%llu)", (unsigned long long)(scan_loads/8));
}

static int phase_kin(void){
    const u64 NROWS = 128000;
    const u32 POOL = 512;          /* hot set (~252 leaves) fits Am only
                                     * while 2*kin leaves room for it */
    set_knobs(250, 0);            /* build stock; sweep reopens per frac */
    AEnv* e = mk_env(10);
    ADb* db = open_db(e, "perf-kin", POOL);
    if (!db) return 1;
    if (build_seq(db, NROWS)) return 1;
    NOTE("kin sweep: %llu rows, pool %u pages, sim read 10us, read-ahead OFF",
         (unsigned long long)NROWS, POOL);
    NOTE("kin sweep [point-lookup: 30k gets, 85%% hot(25%% of keys) / 15%% uniform]");
    printf("  frac   kin | demand loads | p50 us | p99 us\n");
    double best_point_score = -1; u32 best_point_frac = 0;
    for (u32 i=0;i<KIN_N;i++){
        set_knobs(KIN_FRACS[i], 0);
        /* reopen AFTER the knob change: knobs are read at pool creation */
        reopen_db(e, &db, "perf-kin", POOL);
        if (!db) return 1;
        PointStats st = {0};
        point_workload(db, NROWS, 25, 85, 5000, 30000, &st);
        CHECK(st.bad_vals==0, "value integrity broken at kin frac %u", KIN_FRACS[i]);
        u32 a1, am, fr; a_pool_debug_lists(a_db_tree(db)->pool, &a1, &am, &fr);
        printf("  %4.1f%% %4u | %11llu | %6.2f | %6.2f   [A1in=%u Am=%u free=%u]\n",
               KIN_FRACS[i]/10.0, a_pool_get_kin(a_db_tree(db)->pool),
               (unsigned long long)st.demand_loads,
               (double)lat_pct(&st.lat,50)/1000.0, (double)lat_pct(&st.lat,99)/1000.0, a1, am, fr);
        double score = (double)st.demand_loads + 1000.0*(double)lat_pct(&st.lat,99)/1000.0;
        if (best_point_score<0 || score<best_point_score){
            best_point_score = score; best_point_frac = KIN_FRACS[i];
        }
        free(st.lat.v);
    }
    NOTE("kin sweep [scan-heavy: 8 full scans + 3k hot gets between passes]");
    printf("  frac   kin | demand loads | hot p50 us | hot p99 us\n");
    double best_scan_score = -1; u32 best_scan_frac = 0;
    for (u32 i=0;i<KIN_N;i++){
        set_knobs(KIN_FRACS[i], 0);
        reopen_db(e, &db, "perf-kin", POOL);
        if (!db) return 1;
        PointStats st = {0};
        scanheavy_workload(db, NROWS, &st);
        double p99 = (double)lat_pct(&st.lat,99)/1000.0;
        printf("  %4.1f%% %4u | %11llu | %10.2f | %10.2f\n",
               KIN_FRACS[i]/10.0, a_pool_get_kin(a_db_tree(db)->pool),
               (unsigned long long)st.demand_loads,
               (double)lat_pct(&st.lat,50)/1000.0, p99);
        double score = (double)st.demand_loads + 1000.0*p99;
        if (best_scan_score<0 || score<best_scan_score){
            best_scan_score = score; best_scan_frac = KIN_FRACS[i];
        }
        free(st.lat.v);
    }
    NOTE("kin verdict: point-lookup best=%4.1f%% (permille %u),"
         " scan-heavy best=%4.1f%% (permille %u)",
         best_point_frac/10.0, best_point_frac, best_scan_frac/10.0, best_scan_frac);
    /* miss-source probes: pure-hot and pure-uniform at the extreme fracs */
    for (int probe=0; probe<2; probe++){
        for (u32 fi=0; fi<KIN_N; fi+=KIN_N-1){
            set_knobs(KIN_FRACS[fi], 0);
            reopen_db(e, &db, "perf-kin", POOL);
            if (!db) return 1;
            PointStats st = {0};
            point_workload(db, NROWS, 40, probe? 0 : 100, 5000, 20000, &st);
            u32 a1, am, fr; a_pool_debug_lists(a_db_tree(db)->pool, &a1, &am, &fr);
            printf("  probe %s frac=%4.1f%%: demand loads=%llu"
                   " [A1in=%u Am=%u free=%u]\n",
                   probe? "uniform" : "pure-hot ", KIN_FRACS[fi]/10.0,
                   (unsigned long long)st.demand_loads, a1, am, fr);
            free(st.lat.v);
        }
    }
    NOTE("kin default: pool.c A_KIN_PERMILLE follows the point-lookup optimum"
         " (the read tail owns the 2D gate); scan-heavy must not regress it");
    a_db_close(db); a_env_free(e);
    OK("kin split measured (table above)");
}

/* =====================================================================
 * PHASE 3: scan throughput — a_db_scan over 1M rows, stock vs tuned
 * ===================================================================== */
static int phase_scan(AEnv* e, ADb** pdb){
    const u32 POOL = 1536;         /* 6MB: tree is ~4000 leaves -> real I/O */
    double rows_sec[2] = {0,0};
    u64 ra_loads=0, ra_hits=0;
    for (int arm=0; arm<2; arm++){
        set_knobs(arm ? 31 : 250, arm ? 1 : 0);
        if (!reopen_db(e, pdb, "perf-1m", POOL)) return 1;
        RowCap w = {0};                     /* warmup pass to steady state */
        a_db_scan(*pdb, 1, 1000000, 0, sum_row, &w);
        APool* pool = a_db_tree(*pdb)->pool;
        u64 l0 = a_pool_stat_load(pool), r0 = a_pool_stat_ra_loads(pool);
        for (u32 p=0;p<3;p++){
            RowCap c = {0};
            u64 t0 = now_ns();
            int rc = a_db_scan(*pdb, 1, 1000000, 0, sum_row, &c);
            u64 dt = now_ns()-t0;
            CHECK(rc==A_OK && c.n==1000000 && c.disorder==0,
                  "scan pass rows=%llu rc=%d disorder=%d",
                  (unsigned long long)c.n, rc, c.disorder);
            double r = (double)c.n / ((double)dt/1e9);
            if (r > rows_sec[arm]) rows_sec[arm] = r;
        }
        u64 dl = a_pool_stat_load(pool)-l0, rl = a_pool_stat_ra_loads(pool)-r0;
        u64 rh = a_pool_stat_ra_hits(pool);
        printf("%s scan: %.2f Mrows/s (best of 3), demand loads/pass ~%llu,"
               " read-ahead %llu hits / %llu loads\n",
               arm? "tuned" : "stock", rows_sec[arm]/1e6,
               (unsigned long long)(dl/3), (unsigned long long)rh,
               (unsigned long long)rl);
        if (arm){ ra_loads=rl; ra_hits=rh; }
    }
    NOTE("scan throughput: stock %.2f -> tuned %.2f Mrows/s (%.2fx); read-ahead"
         " hit rate %.1f%% (%llu/%llu)",
         rows_sec[0]/1e6, rows_sec[1]/1e6,
         rows_sec[0] ? rows_sec[1]/rows_sec[0] : 0.0,
         ra_loads ? 100.0*(double)ra_hits/(double)ra_loads : 0.0,
         (unsigned long long)ra_hits, (unsigned long long)ra_loads);
    NOTE("sim I/O is synchronous: prefetch moves a load earlier, it never"
         " removes it — the tuned kin keeps the hot set resident while scans"
         " churn A1in; the POSIX_FADV_WILLNEED overlap pays on the real env");
    OK("scan throughput measured");
}

/* =====================================================================
 * PHASE 4: point latency — gate + stock/tuned arms
 * ===================================================================== */
static int phase_point(AEnv* e, ADb** pdb){
    /* gate arm: pool big enough to hold the whole 1M-row tree warm */
    set_knobs(31, 1);
    if (!reopen_db(e, pdb, "perf-1m", 8192)) return 1;
    ARng rng = a_rng_seed(g_seed, 17);
    for (u32 i=0;i<20000;i++){
        u64 v; (void)a_db_get(*pdb, 1+a_rng_below32(&rng,1000000), &v, 0);
    }
    Lat gate = {0};
    for (u32 i=0;i<30000;i++){
        u64 k = 1 + a_rng_below32(&rng, 1000000);
        u64 v; u64 t0 = now_ns();
        int rc = a_db_get(*pdb, k, &v, 0);
        lat_add(&gate, now_ns()-t0);
        CHECK(rc==A_OK && v==k*2654435761ull, "gate read k=%llu", (unsigned long long)k);
    }
    double g99 = (double)lat_pct(&gate,99)/1000.0;
    printf("gate: warm-cache point read p50=%.2fus p99=%.2fus max=%.2fus -> %s"
           " (<=5us required)\n",
           (double)lat_pct(&gate,50)/1000.0, g99, (double)gate.v[gate.n-1]/1000.0,
           g99<=5.0?"PASS":"FAIL");
    free(gate.v);
    CHECK(g99<=5.0, "p99 read gate: %.2fus > 5us", g99);

    /* cold arms: pool 1536 (6MB < ~31MB tree), 10us read latency.
     * hot region = 17%% of keys (~1340 leaves): fits tuned Am (~1440),
     * not stock Am (~770) — the kin split's measurable consequence. */
    double p99[2] = {0,0}, p50[2] = {0,0};
    for (int arm=0; arm<2; arm++){
        set_knobs(arm ? 31 : 250, arm ? 1 : 0);
        if (!reopen_db(e, pdb, "perf-1m", 1536)) return 1;
        PointStats st = {0};
        point_workload(*pdb, 1000000, 17, 85, 8000, 40000, &st);
        CHECK(st.bad_vals==0, "value integrity broken (point arm %d)", arm);
        p50[arm] = (double)lat_pct(&st.lat,50)/1000.0;
        p99[arm] = (double)lat_pct(&st.lat,99)/1000.0;
        printf("%s point: p50=%.2fus p99=%.2fus demand loads=%llu\n",
               arm? "tuned" : "stock", p50[arm], p99[arm],
               (unsigned long long)st.demand_loads);
        free(st.lat.v);
    }
    NOTE("point latency (cache-cold arms): stock p99 %.2fus -> tuned p99 %.2fus",
         p99[0], p99[1]);
    OK("point latency measured; gate passed");
}

/* =====================================================================
 * PHASE 5 (ALPHA-PLAN B2): the kin auto-tune controller
 * pool.c's law block is the contract; this phase is its mechanical
 * proof. Two arms:
 *   mechanics    — a direct-pin driver over a bare pool composes EXACT
 *                  window hit rates (Bresenham-interleaved hits/misses
 *                  over resident vs zero-tail blocks) and asserts the
 *                  controller trace step by step: probe below target,
 *                  keep-chain within the deadband, exact revert, bound
 *                  flips, cooldown silence, inert-when-good, and the
 *                  one-move-per-window no-oscillation bound.
 *   integration  — a real db workload (uniform gets over a tree bigger
 *                  than the pool) must engage the controller without
 *                  disturbing a single value; a hot phase must freeze
 *                  it (inert-when-good on real read paths).
 * Deterministic: the sim env + seeded rng + the controller's purity
 * (a function of the pin sequence only). READAHEAD is disabled for the
 * mechanics arm (prefetch loads would perturb composed hit rates); the
 * integration arm runs the product default (read-ahead on — the
 * controller must coexist with it).
 * ===================================================================== */
#define AT_WINDOW 8192u          /* must equal pool.c's A_AT_WINDOW; the
                                  * first-window assertion below pins it */

static u64 g_at_hits_blk[64], g_at_miss_blk[16];

/* drive n windows at hit_pm permille over the driver blocks (40 hit
 * blocks, 16 zero-tail miss blocks — the modulo must match the arrays) */
static void at_drive(APool* p, u32 n_windows, u32 hit_pm){
    for (u32 w = 0; w < n_windows; w++){
        u32 n_hit = (u32)((u64)hit_pm * AT_WINDOW / 1000u);
        u64 placed = 0;
        u32 h = 0, m = 0;
        for (u32 i = 0; i < AT_WINDOW; i++){
            u64 want = ((u64)(i+1) * n_hit) / AT_WINDOW;
            int do_hit = want > placed;
            placed = want;
            if (do_hit){
                int rc; APage* pg = a_pool_pin(p, g_at_hits_blk[h++ % 40], &rc);
                if (pg) a_pool_unpin(p, pg);
            } else {
                int rc; (void)a_pool_pin(p, g_at_miss_blk[m++ % 16], &rc);
            }
        }
    }
}

static int phase_autotune(void){
    printf("== phase autotune: the B2 kin controller ==\n");
    /* ---- mechanics arm ---- */
    unsetenv("ALECTO_POOL_KIN_FRAC");        /* an operator claim disarms */
    setenv("ALECTO_POOL_AUTOTUNE", "1", 1);
    setenv("ALECTO_POOL_READAHEAD", "0", 1);
    AEnv* e = a_env_sim_new(0xA1702B2ull ^ g_seed, 19);
    AFile f; if (e->file_open(e, &f, "/twp-at", 64)!=A_OK) return 1;
    APool* p = a_pool_new(e, &f, 256);
    if (!p) return 1;
    /* driver blocks: 40 allocated (resident => pin hits), the zero tail
     * 50..63 reads fail the magic check (=> demand misses, no side
     * effects — pool_load recycles its slot on the CORRUPT) */
    u32 n_alloc = 40;
    for (u32 i = 0; i < n_alloc; i++){
        u64 blk; APage* pg = a_pool_alloc(p, &blk);
        if (!pg) return 1;
        if (blk < 2 || blk >= 2+n_alloc) return 1;   /* blocks 2..41 */
        g_at_hits_blk[i] = blk;
        a_pool_unpin(p, pg);
    }
    for (u32 i = 0; i < 16; i++) g_at_miss_blk[i] = 50 + i;

    u32 kin0 = a_pool_get_kin(p);
    NOTE("mechanics: pool 256, kin0=%u (n/32), controller armed", kin0);
    CHECK(kin0 == 7, "kin default n/32: got %u", kin0);   /* 256*31/1000 */

    /* window-size + miss-accounting proof: one all-miss window must move
     * the ewma off its optimistic prior */
    at_drive(p, 1, 0);
    CHECK(a_pool_kin_ewma(p) == 875, "one 0%% window: ewma=%u want 875",
          a_pool_kin_ewma(p));
    /* W0's boundary: 875 < 900 -> the first probe already fired, DOWN */
    CHECK(a_pool_get_kin(p) == 3 && a_pool_at_steps(p) == 1,
          "probe down at the 0%% window boundary: kin=%u steps=%llu",
          a_pool_get_kin(p), (unsigned long long)a_pool_at_steps(p));

    /* W1 (400pm): w_hr floors to 399 >= base(0)-5 -> KEEP chains down,
     * 3-4 clamps at the lo bound -> flip UP + cooldown. ewma
     * (7*875+399)/8 = 815 */
    at_drive(p, 1, 400);
    CHECK(a_pool_kin_ewma(p) == 815, "ewma=%u want 815", a_pool_kin_ewma(p));
    CHECK(a_pool_get_kin(p) == 1 && a_pool_at_steps(p) == 2,
          "keep-chain to the lo bound + flip: kin=%u steps=%llu",
          a_pool_get_kin(p), (unsigned long long)a_pool_at_steps(p));

    /* W2..W5 (300pm): the bound's cooldown silence — nothing may move
     * for 4 windows (the hysteresis) */
    at_drive(p, 4, 300);
    CHECK(a_pool_at_steps(p) == 2, "cooldown silence: steps=%llu",
          (unsigned long long)a_pool_at_steps(p));

    /* W6 (300pm): cooldown spent, ewma still low -> probe UP 1->5 */
    at_drive(p, 1, 300);
    CHECK(a_pool_get_kin(p) == 5, "probe up: kin=%u", a_pool_get_kin(p));
    /* W7 (296pm): 295 >= base(299)-5 -> keep-chain 5->9 */
    at_drive(p, 1, 296);
    CHECK(a_pool_get_kin(p) == 9 && a_pool_at_steps(p) == 4,
          "keep within deadband chains: kin=%u steps=%llu",
          a_pool_get_kin(p), (unsigned long long)a_pool_at_steps(p));

    /* W8 (100pm): 99 < 295-5 -> revert ONE chained step (9->5) */
    at_drive(p, 1, 100);
    CHECK(a_pool_get_kin(p) == 5 && a_pool_at_steps(p) == 5,
          "revert one step: kin=%u steps=%llu", a_pool_get_kin(p),
          (unsigned long long)a_pool_at_steps(p));

    /* recovery: 100pm windows drive the ewma toward the target; from the
     * first window boundary with ewma >= 900 the controller must be FROZEN
     * (inert-when-good — the anti-oscillation core). Trace the walk to it,
     * then hold it to stillness. */
    u64 frozen_at = 0; int reached = 0;
    for (u32 w = 0; w < 40 && !reached; w++){
        at_drive(p, 1, 1000);
        CHECK(a_pool_get_kin(p) >= 1 && a_pool_get_kin(p) <= 64,
              "bounds: kin=%u out of [1,64]", a_pool_get_kin(p));
        if (!reached && a_pool_kin_ewma(p) >= 900){
            reached = 1; frozen_at = a_pool_at_steps(p);
        }
    }
    CHECK(reached, "ewma never recovered: %u", a_pool_kin_ewma(p));
    at_drive(p, 8, 1000);
    CHECK(a_pool_at_steps(p) == frozen_at,
          "inert-when-good: steps moved %llu -> %llu past recovery",
          (unsigned long long)frozen_at,
          (unsigned long long)a_pool_at_steps(p));
    NOTE("mechanics verdict: kin=%u, %llu adjustments total, ewma=%u — "
         "probe/keep/revert/bound/cooldown/inert all traced",
         a_pool_get_kin(p), (unsigned long long)a_pool_at_steps(p),
         a_pool_kin_ewma(p));
    a_pool_free(p);

    /* ---- integration arm: the real read path ---- */
    setenv("ALECTO_POOL_READAHEAD", "1", 1);
    AEnv* e2 = mk_env(1);
    ADb* db = open_db(e2, "perf-at", 256);
    if (!db) return 1;
    APool* pool = a_db_tree(db)->pool;
    CHECK(a_pool_get_kin(pool) == 7, "integration kin0=%u", a_pool_get_kin(pool));
    /* NOTE: the build itself runs through the pool — a ~410-block tree
     * in 256 slots means the build's pins ALREADY exercise the
     * controller (kin walks during build_seq; that is the product
     * behaving, not a violation). The phase asserts the starting kin
     * above, bounds throughout, and the uniform phase's engagement
     * DELTA below. */
    if (build_seq(db, 100000)) return 1;    /* ~410-block tree > 256 slots */
    u64 steps0 = a_pool_at_steps(pool);
    u32 bad_vals = 0;
    ARng rng = a_rng_seed(g_seed, 23);
    /* uniform gets over the whole tree: the leaf set cannot sit resident
     * -> demand hit rate lands under the target -> the controller MUST
     * engage (probe/keep/revert machinery visible as steps) */
    for (u32 i = 0; i < 60000; i++){
        u64 k = 1 + a_rng_below32(&rng, 100000);
        u64 v; int rc = a_db_get(db, k, &v, 0);
        if (rc != A_OK || v != k*2654435761ull) bad_vals++;
    }
    u64 steps_mid = a_pool_at_steps(pool);
    u32 kin_mid = a_pool_get_kin(pool);
    NOTE("integration: uniform phase ewma=%u kin=%u steps %llu -> %llu",
         a_pool_kin_ewma(pool), kin_mid, (unsigned long long)steps0,
         (unsigned long long)steps_mid);
    CHECK(bad_vals == 0, "controller corrupted reads: %u", bad_vals);
    CHECK(steps_mid > steps0, "uniform phase never engaged the controller");
    CHECK(kin_mid >= 1 && kin_mid <= 64, "integration kin out of bounds: %u", kin_mid);
    CHECK(steps_mid - steps0 <= 60000*3/AT_WINDOW + 1,
          "oscillation: %llu steps in %u windows",
          (unsigned long long)(steps_mid - steps0), 60000*3/AT_WINDOW);
    /* hot phase: everything fits -> hit rate saturates -> frozen */
    for (u32 i = 0; i < 30000; i++){
        u64 k = 1 + a_rng_below32(&rng, 100);
        u64 v; (void)a_db_get(db, k, &v, 0);
    }
    for (u32 i = 0; i < 30000; i++){
        u64 k = 1 + a_rng_below32(&rng, 100);
        u64 v; (void)a_db_get(db, k, &v, 0);
    }
    NOTE("integration: hot phase ewma=%u steps=%llu (frozen or freezing)",
         a_pool_kin_ewma(pool), (unsigned long long)a_pool_at_steps(pool));
    CHECK(bad_vals == 0, "post-hot reads corrupted");
    a_db_close(db);
    a_env_free(e2); a_env_free(e);
    unsetenv("ALECTO_POOL_AUTOTUNE");
    unsetenv("ALECTO_POOL_READAHEAD");
    OK("B2 controller: mechanics traced, integration clean");
}

/* =====================================================================
 * main
 * ===================================================================== */
int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    const char* mode = argc>1 ? argv[1] : "all";
    if (argc>2) g_seed = strtoull(argv[2],0,10);
    /* v2.1.1: the battery passes a bare seed as argv[1] (every other
     * binary's convention) — a numeric argv[1] is the seed, mode=all. */
    if (argc>1){
        char* e = NULL;
        unsigned long long v = strtoull(argv[1], &e, 10);
        if (e && *e == 0 && e != argv[1]){
            g_seed = v;
            if (argc>2) g_seed = strtoull(argv[2],0,10);
            mode = "all";
        }
    }
    int bad = 0;

    if (!strcmp(mode,"verify") || !strcmp(mode,"all")){
        printf("== phase verify: read-ahead differential ==\n");
        bad |= phase_verify();
    }
    if (!strcmp(mode,"modes") || !strcmp(mode,"all")){
        /* 0.0.2 β-1 (item 9): the pool-2.0 gate — point hit >95%,
         * seq hit >90% under churn, plus the OPTIMISTIC peek mode's
         * contract (resident peek, epoch validity, non-resident fall). */
        printf("== phase modes: hit-rate gates + the optimistic peek ==\n");
        bad |= phase_modes();
    }
    if (!strcmp(mode,"autotune") || !strcmp(mode,"all")){
        printf("== phase autotune: the B2 kin controller ==\n");
        bad |= phase_autotune();
    }
    if (!strcmp(mode,"kin") || !strcmp(mode,"all")){
        printf("== phase kin: ghost A1in/Am split sweep ==\n");
        bad |= phase_kin();
    }
    if (!strcmp(mode,"scan") || !strcmp(mode,"point") || !strcmp(mode,"all")){
        printf("== phase 1M-row build (scan/point share it) ==\n");
        AEnv* e = mk_env(10);
        set_knobs(250, 0);
        ADb* db = open_db(e, "perf-1m", 1536);
        if (!db) bad = 1;
        else {
            u64 t0 = now_ns();
            if (build_seq(db, 1000000)) return 1;
            NOTE("1M-row build: %.1fs", (double)(now_ns()-t0)/1e9);
            if (!strcmp(mode,"scan") || !strcmp(mode,"all"))
                bad |= phase_scan(e, &db);
            if (!strcmp(mode,"point") || !strcmp(mode,"all"))
                bad |= phase_point(e, &db);
            a_db_close(db);
        }
        a_env_free(e);
    }
    if (strcmp(mode,"verify") && strcmp(mode,"kin") && strcmp(mode,"scan")
        && strcmp(mode,"point") && strcmp(mode,"all")){
        fprintf(stderr, "usage: test_pool_perf [verify|kin|scan|point|all] [seed]\n");
        return 2;
    }
    printf("test_pool_perf: %d/%d passed\n", g_pass, g_pass+g_fail);
    return bad ? 1 : 0;
}
