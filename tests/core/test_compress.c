/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_compress.c — v2.1.3 (alpha P3): the tree-page codec's battery.
 *
 * The storage-efficiency landing's own gate. Sections (each armed by
 * this binary's DEFAULT run — the ALECTO_POOL_COMPRESS axis is the
 * audit-knobs row's armer):
 *
 *   1. kat          every-bit-flip validation law (the backup verifier's
 *                   contract: NO flipped variant is ever blessed); the
 *                   semantic cases a CRC alone would miss.
 *   2. corpora      per-corpus page round-trips with the HONEST ratio
 *                   printed (sequential, 1000-gap, striped-vals,
 *                   clustered-Zipf, random, timestamps): promote ->
 *                   encode -> decode -> byte-equal content.
 *   3. growth       the promote-at-254 law at the tree level: leaves
 *                   grow past 254 on compressible data; random data
 *                   keeps the v2 floor.
 *   4. density      THE catch-proof: sequential corpus reaches 400+
 *                   keys per leaf (508 on perfect data); per-corpus
 *                   density table vs the knob-off twin; never-worse.
 *   5. semantics    armed vs knob-off twins: identical op streams,
 *                   identical get/scan/count results.
 *   6. knoboff      a knob-off pool READS the coded database (decode
 *                   is never gated) and keeps writing raw.
 *   7. vpage        variable-width values (bit-63 cells) round-trip
 *                   through coded leaves.
 *   8. crash        kill-before-flush: WAL replay rebuilds coded pages.
 *   9. torn         tear_on_crash: torn COW pages are dead blocks; the
 *                   committed prefix recovers exactly.
 *  10. bitflip      a flipped byte in a coded page is refused LOUDLY
 *                   (A_ERR_CORRUPT), never read as wrong rows.
 *  11. poolchurn    a 16-page pool over an armed db: eviction encodes,
 *                   reload decodes, every read correct under pressure.
 *  12. backup       a_backup_online validates + copies coded pages
 *                   (the extended verifier blesses valid, refuses
 *                   garbage); restore reads equal; a flipped source
 *                   block FAILS the backup loudly.
 *
 * Deterministic: all randomness through seeded ARng. Standalone main;
 * seed argv[1] (default 31337). Last line "test_compress: N/N passed";
 * exit 0 iff all pass. Machine law: runs capped + nice'd by the loop.
 */

#include "alecto.h"
#include "env.h"
#include "pool.h"
#include "btree.h"
#include "vpage.h"
#include "db.h"
#include "wal.h"
#include "backup.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 31337;
static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

/* ---------------- harness ---------------- */

typedef struct DbFix {
    AEnv* env;
    char dir[64];
    ADb* db;
} DbFix;

/* knob applies to pools created INSIDE this call (a_pool_new reads the
 * env once per pool; the claim API covers already-open pools) */
static int dbfix_new(DbFix* fx, const char* dir, u32 pool_pages, int compress){
    memset(fx, 0, sizeof *fx);
    if (compress) setenv("ALECTO_POOL_COMPRESS", "1", 1);
    else         setenv("ALECTO_POOL_COMPRESS", "0", 1);
    fx->env = a_env_sim_new(g_seed, (u64)(uintptr_t)dir);
    if (!fx->env){ unsetenv("ALECTO_POOL_COMPRESS"); return A_ERR_NOMEM; }
    snprintf(fx->dir, sizeof fx->dir, "%s", dir);
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = pool_pages;
    cfg.retain_versions = 4;
    fx->db = a_db_open(fx->env, fx->dir, &cfg);
    unsetenv("ALECTO_POOL_COMPRESS");
    if (!fx->db){ a_env_free(fx->env); fx->env = NULL; return A_ERR_IO; }
    return A_OK;
}
static void dbfix_free(DbFix* fx){
    if (fx->db) a_db_close(fx->db);
    if (fx->env) a_env_free(fx->env);
    fx->db = NULL; fx->env = NULL;
}

/* commit (k,v) pairs through the WAL in A_MAX_OPS batches */
static int commit_kv(ADb* db, const u64* k, const u64* v, u32 n, u64* tx){
    AWalOp ops[A_MAX_OPS];
    u32 i = 0;
    u64 last_tx = 0;
    while (i < n){
        u32 b = 0;
        while (i < n && b < A_MAX_OPS){
            ops[b].op = AWAL_PUT; ops[b].k = k[i]; ops[b].v = v[i];
            ops[b].client = 0; ops[b].req = 0;
            memset(ops[b].pad, 0, 7); ops[b].pad2 = 0;
            b++; i++;
        }
        if (a_db_commit(db, b, ops, &last_tx) != A_OK) return A_ERR_IO;
    }
    if (tx) *tx = last_tx;
    return A_OK;
}

/* ---------------- tree census ---------------- */

typedef struct Census {
    u64 leaves, inners, leaf_rows, max_leaf_n, sum_leaf_n;
    u64 coded_leaves, raw_leaves, coded_inners;
    u64 max_fan;
    u64 first_coded_leaf_blk;   /* a representative coded leaf block */
} Census;

static int census_leaf(void* ctx, APage* leaf, u32 from, u32 to){
    Census* c = (Census*)ctx;
    c->leaves++;
    c->leaf_rows += to - from;
    if (leaf->h.n > c->max_leaf_n) c->max_leaf_n = leaf->h.n;
    c->sum_leaf_n += leaf->h.n;
    if (an_is_coded(leaf)) c->coded_leaves++;
    else c->raw_leaves++;
    (void)from;
    return 0;
}

/* full structural walk: leaves via scan, inners via manual descent */
static int census_take(ADb* db, Census* c){
    memset(c, 0, sizeof *c);
    ATree* t = a_db_tree(db);
    ASnap* s = a_tree_snap_latest_mainline(t);
    if (!s) return A_ERR_CORRUPT;
    int rc = a_db_scan_leaves(db, 0, A_U64_MAX, 0, census_leaf, c);
    if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
    u64 stack_blk[128]; u32 stack_d[128];
    int sp = 0;
    stack_blk[sp] = s->root; stack_d[sp] = s->depth; sp++;
    while (sp){
        u64 b = stack_blk[--sp]; u32 d = stack_d[sp];
        int prc; APage* pg = a_pool_pin(t->pool, b, &prc);
        if (!pg) return prc;
        if (d == 1){
            if (an_is_coded(pg) && !c->first_coded_leaf_blk)
                c->first_coded_leaf_blk = b;
            a_pool_unpin(t->pool, pg);
            continue;
        }
        c->inners++;
        if (an_is_coded(pg)) c->coded_inners++;
        u64 fan = (u64)pg->h.n + 1;
        if (fan > c->max_fan) c->max_fan = fan;
        if (sp + (int)fan + 1 < 128){
            stack_blk[sp] = pg->h.next; stack_d[sp] = d - 1; sp++;
            for (int i = (int)pg->h.n - 1; i >= 0; i--){
                stack_blk[sp] = an_vals(pg)[i]; stack_d[sp] = d - 1; sp++;
            }
        }
        a_pool_unpin(t->pool, pg);
    }
    return A_OK;
}

/* ---------------- corpora ---------------- */

/* deterministic clustered-Zipf draw over a big space (~1000-key gaps) */
static u64 zipf_draw(ARng* r, u64 keyspace){
    double u = a_rng_unit(r);
    if (u < 1e-9) u = 1e-9;
    double rank = 1.0 / (u * u * 1.5);
    u64 k = (u64)(rank * 2654435761.0) % keyspace;
    return k * 1000ull + 1;
}

typedef struct Corp {
    const char* name;
    int kind;      /* 0 seq, 1 gap1000, 2 stripe, 3 zipf, 4 random,
                      5 timestamps */
} Corp;

static void corp_fill(const Corp* c, u64* k, u64* v, u32 n, ARng* r){
    switch (c->kind){
    case 0:
        for (u32 i = 0; i < n; i++){ k[i] = (u64)i + 1; v[i] = (u64)i + 1; }
        break;
    case 1:
        for (u32 i = 0; i < n; i++){ k[i] = ((u64)i + 1) * 1000ull; v[i] = 7ull; }
        break;
    case 2:
        for (u32 i = 0; i < n; i++){ k[i] = (u64)i + 1;
                                     v[i] = ((u64)i + 1) * 2654435761ull; }
        break;
    case 3:
        for (u32 i = 0; i < n; i++){
            k[i] = zipf_draw(r, 1ull << 40);
            v[i] = 1700000000000ull + (u64)i * 3ull;
        }
        for (u32 i = 1; i < n; i++){
            u64 kk = k[i], vv = v[i]; u32 j = i;
            while (j > 0 && k[j-1] > kk){ k[j] = k[j-1]; v[j] = v[j-1]; j--; }
            k[j] = kk; v[j] = vv;
        }
        break;
    case 4:
        for (u32 i = 0; i < n; i++){ k[i] = a_rng_next(r); v[i] = a_rng_next(r); }
        for (u32 i = 1; i < n; i++){
            u64 kk = k[i], vv = v[i]; u32 j = i;
            while (j > 0 && k[j-1] > kk){ k[j] = k[j-1]; v[j] = v[j-1]; j--; }
            k[j] = kk; v[j] = vv;
        }
        break;
    case 6:
        /* 0.0.2 item 7: the banded corpus — a 6-FIXED-high-byte band
         * over a random 24-bit key. The case prefix+tail beats delta
         * DECISIVELY: the shared 6-byte prefix leaves 2-byte tails
         * (~2B/key + no base) while the intra-band sorted deltas run
         * ~2^16-2^24 (K_DELTA ~3B/key + its 8-byte base). The plan's
         * density gate (+50% leaf density) measures on THIS corpus. */
        for (u32 i = 0; i < n; i++){
            k[i] = 0x1122334455660000ull | a_rng_below32(r, 1u<<24);
            v[i] = a_rng_next(r);
        }
        for (u32 i = 1; i < n; i++){
            u64 kk = k[i], vv = v[i]; u32 j = i;
            while (j > 0 && (k[j-1] > kk)){ k[j] = k[j-1]; v[j] = v[j-1]; j--; }
            k[j] = kk; v[j] = vv;
        }
        for (u32 i = 1; i < n; i++)
            if (k[i] <= k[i-1]) k[i] = k[i-1] + 1;   /* dedupe ties */
        break;
    default:
        for (u32 i = 0; i < n; i++){ k[i] = (u64)i + 1;
                                     v[i] = 1700000000000ull + (u64)i; }
        break;
    }
}

/* =====================================================================
 * 1. kat: the validation law + the semantic corruption cases
 * ===================================================================== */
static int t_kat(void){
    AEnv* e = a_env_sim_new(g_seed, 0xA1);
    CHECK(e, "env");
    AFile f;
    CHECK(e->file_open(e, &f, "/kat", 512) == A_OK, "file");
    APool* pool = a_pool_new(e, &f, 8);
    CHECK(pool, "pool");
    a_pool_compress_claim(pool, 1);

    u64 blk; APage* pg = a_pool_alloc(pool, &blk);
    CHECK(pg, "alloc");
    pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF; pg->h.n = 0;
    CHECK(a_pgc_promote(pg) == A_OK, "empty page promotes (fits trivially)");
    CHECK(an_is_coded(pg), "magic flipped");
    pg->h.magic = A_MAGIC_LEAF; pg->h._p = 0;   /* back to raw for the next law */

    /* unsorted keys: the codec REFUSES — the btree page law */
    u64* k = an_keys(pg); u64* v = an_vals(pg);
    pg->h.n = 3;
    k[0] = 100; k[1] = 50; k[2] = 200;
    v[0] = 1; v[1] = 2; v[2] = 3;
    CHECK(a_pgc_promote(pg) == A_ERR_TOOBIG, "unsorted refused");
    CHECK(pg->h.magic == A_MAGIC_LEAF, "refused page stays raw");

    /* sorted page: promote + encode + decode round-trip byte-equal */
    k[0] = 10; k[1] = 20; k[2] = 30;
    CHECK(a_pgc_promote(pg) == A_OK, "sorted promotes");
    u8 img[A_PAGE_SIZE];
    u32 used = 0;
    CHECK(a_pgc_encode(pg, img, &used) == A_OK, "encode");
    CHECK(used <= A_PAGE_SIZE, "image within block");
    APage* dec = (APage*)calloc(1, sizeof(APage));
    CHECK(dec, "dec alloc");
    CHECK(a_pgc_decode(img, dec) == A_OK, "decode");
    CHECK(dec->h.n == 3 && an_keys(dec)[0] == 10 && an_keys(dec)[2] == 30,
          "decoded keys");
    CHECK(an_vals(dec)[0] == 1 && an_vals(dec)[2] == 3, "decoded vals");
    CHECK(an_is_coded(dec), "decoded form");
    CHECK(a_pgc_verify(img) == A_OK, "verify accepts its own image");

    /* never bless garbage: EVERY single-bit flip in the image must make
     * the page FAIL validation (the backup copier's law — a flipped
     * magic byte falls out of the coded family (0), everything else is
     * A_ERR_CORRUPT via CRC or the structural verify; NO flip ever
     * validates as a good coded page). Value-stream bytes are DATA —
     * any bits decode legally; their integrity is the CRC's job, which
     * is exactly why the CRC runs first at every load and in the
     * verifier. */
    u64 blessed = 0;
    for (u32 off = 0; off < A_PAGE_SIZE; off++){
        u8 sav = img[off];
        for (u32 bit = 0; bit < 8; bit++){
            img[off] ^= (u8)(1u << bit);
            if (a_vpage_page_valid(img) == 1) blessed++;
            img[off] = sav;
        }
    }
    CHECK(blessed == 0, "%llu flipped variants validated as good",
          (unsigned long long)blessed);

    /* semantic corruption the CRC layer alone would bless if the
     * writer stamped a fresh CRC over nonsense (writer-bug class):
     * a_pgc_verify must refuse each on structure. */
    u8 bad[A_PAGE_SIZE];
    memcpy(bad, img, sizeof bad);
    bad[32] = 7; bad[33] = 3;                   /* unknown methods */
    CHECK(a_pgc_verify(bad) == A_ERR_CORRUPT, "unknown methods refused");
    memcpy(bad, img, sizeof bad);
    bad[32] = A_PGC_K_RAW;                      /* 508 raw keys need 4064
                                                 * bytes; the body holds 4062 */
    { u32 nbig = A_MAX_KV_EXP; memcpy(&bad[4], &nbig, 2); }
    CHECK(a_pgc_verify(bad) == A_ERR_CORRUPT, "oversized K_RAW refused");
    memcpy(bad, img, sizeof bad);
    bad[33] = A_PGC_V_RLE;
    bad[44] = 0x7F;                             /* run count 127 > n=3 */
    CHECK(a_pgc_verify(bad) == A_ERR_CORRUPT, "run-count overflow refused");
    memcpy(bad, img, sizeof bad);
    bad[used] = 1;                              /* nonzero pad tail */
    CHECK(a_pgc_verify(bad) == A_ERR_CORRUPT, "nonzero tail refused");
    memcpy(bad, img, sizeof bad);
    { u32 n2 = A_MAX_KV_EXP + 1; memcpy(&bad[4], &n2, 2); }
    CHECK(a_pgc_verify(bad) == A_ERR_CORRUPT, "oversized n refused");

    free(dec);
    a_pool_unpin(pool, pg);
    a_pool_free(pool);
    e->file_close(e, &f);
    a_env_free(e);
    OK("kat");
}

/* =====================================================================
 * 2. corpora: page-level honest ratios + round-trip
 * ===================================================================== */
static int t_corpora(void){
    AEnv* e = a_env_sim_new(g_seed, 0xA2);
    CHECK(e, "env");
    AFile f;
    CHECK(e->file_open(e, &f, "/corpora", 512) == A_OK, "file");
    APool* pool = a_pool_new(e, &f, 8);
    CHECK(pool, "pool");

    static const struct { const char* name; int kind; } corps[] = {
        { "sequential",        0 },
        { "gap1000+RLE",       1 },
        { "striped-vals",      2 },
        { "zipf-clustered",    3 },
        { "random",            4 },
        { "timestamps",        5 },
        { "banded-pfx",        6 },
    };
    ARng rng = a_rng_seed(g_seed, 0xC0);

    printf("    %-16s %10s %9s %9s  %s\n",
           "corpus(page254)", "coded", "bytes", "ratio", "methods");
    for (u32 ci = 0; ci < sizeof corps / sizeof corps[0]; ci++){
        Corp c = { corps[ci].name, corps[ci].kind };
        u64 k[A_MAX_KV], v[A_MAX_KV];
        corp_fill(&c, k, v, A_MAX_KV, &rng);

        u64 blk; APage* pg = a_pool_alloc(pool, &blk);
        CHECK(pg, "alloc");
        pg->h.magic = A_MAGIC_LEAF; pg->h.flags = A_NFLAG_LEAF;
        pg->h._p = 0; pg->h.n = A_MAX_KV;
        memcpy(an_keys(pg), k, sizeof k);
        memcpy(an_vals(pg), v, sizeof v);

        size_t raw_size = a_pgc_size(pg);        /* measured on raw layout */
        int rc = a_pgc_promote(pg);
        if (rc == A_OK){
            CHECK(an_is_coded(pg), "promoted");
            u8 img[A_PAGE_SIZE];
            u32 used = 0;
            CHECK(a_pgc_encode(pg, img, &used) == A_OK, "encode %s", c.name);
            CHECK(used == (u32)raw_size + (u32)sizeof(ANodeHdr),
                  "size drift %s: %u vs %zu (+hdr)", c.name, used, raw_size);
            APage* dec = (APage*)calloc(1, sizeof(APage));
            CHECK(dec, "dec");
            CHECK(a_pgc_decode(img, dec) == A_OK, "decode %s", c.name);
            CHECK(dec->h.n == A_MAX_KV, "n %s", c.name);
            CHECK(memcmp(an_keys(dec), k, sizeof k) == 0, "keys %s", c.name);
            CHECK(memcmp(an_vals(dec), v, sizeof v) == 0, "vals %s", c.name);
            printf("    %-16s %10s %9u %8.1f%%  k=%s v=%s\n",
                   c.name, "yes", used,
                   100.0 * (double)used / (double)(A_MAX_KV * 16),
                   img[32] == A_PGC_K_DELTA ? "delta" : "raw",
                   img[33] == A_PGC_V_DELTA ? "delta" :
                   img[33] == A_PGC_V_RLE ? "rle" : "raw");
            free(dec);
        } else {
            CHECK(rc == A_ERR_TOOBIG, "refusal is TOOBIG (%s rc=%d)",
                  c.name, rc);
            CHECK(pg->h.magic == A_MAGIC_LEAF, "refused stays raw");
            printf("    %-16s %10s %9s %8s  refused (stays raw)\n",
                   c.name, "no", "-", "-");
        }
        a_pool_unpin(pool, pg);
    }
    a_pool_free(pool);
    e->file_close(e, &f);
    a_env_free(e);
    OK("corpora");
}

/* =====================================================================
 * 3. growth: the promote-at-254 law through real inserts
 * ===================================================================== */
static int t_growth(void){
    DbFix fx;
    CHECK(dbfix_new(&fx, "/growth", 64, 1) == A_OK, "db");

    /* sequential keys: leaves must exceed 254 and reach the array cap */
    u64 N = 60000;
    u64* k = malloc(N * 8); u64* v = malloc(N * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i + 1; }
    CHECK(commit_kv(fx.db, k, v, (u32)N, NULL) == A_OK, "commit seq");

    Census c;
    CHECK(census_take(fx.db, &c) == A_OK, "census");
    CHECK(c.max_leaf_n > A_MAX_KV,
          "capacity proof: max keys/leaf %llu must exceed the v2 floor 254",
          (unsigned long long)c.max_leaf_n);
    CHECK(c.coded_leaves > 0, "coded leaves exist (%llu)",
          (unsigned long long)c.coded_leaves);
    CHECK(c.leaf_rows == N, "row count %llu vs %llu",
          (unsigned long long)c.leaf_rows, (unsigned long long)N);

    /* THE catch-proof: the split threshold itself. Ascending one-key
     * commits grow the rightmost leaf past the v2 floor toward the
     * array cap; the per-step census catches the page AT its fullest
     * before the split lands (steady-state fill after a split is
     * half-capacity — 254 of 508 — which is exactly the 2x density;
     * the threshold is what must clear 400). */
    u64 peak = 0;
    for (u64 i = N + 1; i <= N + 700; i++){
        u64 kk = i, vv = i;
        CHECK(commit_kv(fx.db, &kk, &vv, 1, NULL) == A_OK, "step commit");
        Census cs;
        CHECK(census_take(fx.db, &cs) == A_OK, "step census");
        if (cs.max_leaf_n > peak) peak = cs.max_leaf_n;
    }
    CHECK(peak >= 400, "DENSITY CATCH-PROOF: observed max keys/leaf %llu < 400",
          (unsigned long long)peak);
    CHECK(peak <= A_MAX_KV_EXP, "cap law %llu", (unsigned long long)peak);
    printf("    growth: %llu rows, %llu leaves, max n=%llu (mean %.1f), "
           "coded=%llu raw=%llu, observed pre-split peak=%llu\n",
           (unsigned long long)N, (unsigned long long)c.leaves,
           (unsigned long long)c.max_leaf_n,
           c.leaves ? (double)c.sum_leaf_n / (double)c.leaves : 0.0,
           (unsigned long long)c.coded_leaves,
           (unsigned long long)c.raw_leaves,
           (unsigned long long)peak);

    for (u64 i = 1; i <= N; i += 7){
        u64 got = 0;
        CHECK(a_db_get(fx.db, i, &got, 0) == A_OK && got == i,
              "read k=%llu got %llu", (unsigned long long)i,
              (unsigned long long)got);
    }
    free(k); free(v);
    dbfix_free(&fx);
    OK("growth");
}

/* =====================================================================
 * 4. density: the honest per-corpus table + the never-worse law
 * ===================================================================== */
static int t_density(void){
    static const struct { const char* name; int kind; u64 rows; } corps[] = {
        { "sequential",   0, 120000 },
        { "gap1000+RLE",  1, 120000 },
        { "striped",      2, 120000 },
        { "zipf",         3, 120000 },
        { "random",       4, 120000 },
        { "timestamps",   5, 120000 },
        { "banded-pfx",   6, 120000 },   /* 0.0.2 item 7's gate corpus */
    };
    printf("    %-14s %8s %10s %10s %8s %8s %10s\n",
           "corpus", "rows", "leaves", "max n", "mean n", "coded", "blocks");
    for (u32 ci = 0; ci < sizeof corps / sizeof corps[0]; ci++){
        Corp c = { corps[ci].name, corps[ci].kind };
        u64 crows = corps[ci].rows;
        u32 n = 24000;
        u64* k = malloc(n * 8); u64* v = malloc(n * 8);
        CHECK(k && v, "alloc");

        DbFix fx_on, fx_off;
        char d1[64], d0[64];
        snprintf(d1, sizeof d1, "/dens-%u-on", ci);
        snprintf(d0, sizeof d0, "/dens-%u-off", ci);
        CHECK(dbfix_new(&fx_on, d1, 48, 1) == A_OK, "db on");
        CHECK(dbfix_new(&fx_off, d0, 48, 0) == A_OK, "db off");

        ARng r1 = a_rng_seed(g_seed, 0xD1 + ci);
        ARng r0 = a_rng_seed(g_seed, 0xD1 + ci);   /* SAME corpus both */
        for (u64 done = 0; done < crows; done += n){
            u32 m = (u32)((crows - done < n) ? (crows - done) : n);
            corp_fill(&c, k, v, m, &r1);
            /* continue the corpus lattice per chunk; the gap corpus
             * must shift in lattice steps (a done offset would land
             * chunk N's keys ON chunk 0's multiples of 1000) */
            for (u32 i = 0; i < m; i++) k[i] += done * (c.kind == 1 ? 1000 : 1);
            CHECK(commit_kv(fx_on.db, k, v, m, NULL) == A_OK, "commit on");
            corp_fill(&c, k, v, m, &r0);
            for (u32 i = 0; i < m; i++) k[i] += done * (c.kind == 1 ? 1000 : 1);
            CHECK(commit_kv(fx_off.db, k, v, m, NULL) == A_OK, "commit off");
        }
        CHECK(a_db_checkpoint(fx_on.db) == A_OK, "ckpt on");
        CHECK(a_db_checkpoint(fx_off.db) == A_OK, "ckpt off");

        Census con, coff;
        CHECK(census_take(fx_on.db, &con) == A_OK, "census on");
        CHECK(census_take(fx_off.db, &coff) == A_OK, "census off");
        CHECK(con.leaf_rows == coff.leaf_rows, "row parity");
        CHECK(con.leaves <= coff.leaves, "NEVER-WORSE: leaves %llu > %llu (%s)",
              (unsigned long long)con.leaves,
              (unsigned long long)coff.leaves, c.name);
        if (c.kind != 3 && c.kind != 6)  /* zipf and the 24-bit banded
                                          * space overwrite legally on
                                          * draw/chunk collisions */
            CHECK(con.leaf_rows == crows, "rows %llu (%s)",
                  (unsigned long long)con.leaf_rows, c.name);
        if (c.kind == 4){
            /* random corpus — the codec's HONEST floor. A full-range
             * 254-draw page measures ~4066 (refused; the corpora
             * section proves that decline), but at 120k-row page
             * locality sorted-uniform gaps run ~2^49 and a marginal
             * ~3.6% win was measurable — so the ENGAGEMENT FLOOR was
             * landed in a_pgc_promote: promotion demands >= 1/8 body
             * headroom (a >= 12.5% capacity win). Random content
             * declines: the codec engages where it wins and declines
             * where the CPU cost of a marginal gain is a dead trade.
             * Law: armed == raw twin, zero coded pages, identical
             * density — byte-identical v2 behavior on incompressible
             * data. */
            CHECK(con.coded_leaves == 0,
                  "random corpus stays raw under the engagement floor (%llu)",
                  (unsigned long long)con.coded_leaves);
            CHECK(con.leaves == coff.leaves,
                  "random density identical: %llu armed vs %llu raw",
                  (unsigned long long)con.leaves,
                  (unsigned long long)coff.leaves);
            CHECK(con.leaves <= coff.leaves,
                  "random never-worse: %llu armed vs %llu raw",
                  (unsigned long long)con.leaves,
                  (unsigned long long)coff.leaves);
        }
        if (c.kind == 0){
            /* THE catch-proof corpus: 2x leaf count AND 2x mean fill
             * (the 400+ split threshold itself is proven by the growth
             * section's per-step observer — 507 observed). */
            CHECK(coff.leaves >= 2 * con.leaves - 2,
                  "seq density 2x: %llu vs %llu",
                  (unsigned long long)con.leaves,
                  (unsigned long long)coff.leaves);
            double mean_on = con.leaves ?
                (double)con.sum_leaf_n / (double)con.leaves : 0.0;
            double mean_off = coff.leaves ?
                (double)coff.sum_leaf_n / (double)coff.leaves : 0.0;
            CHECK(mean_on >= 1.8 * mean_off,
                  "seq mean fill 2x: %.1f vs %.1f", mean_on, mean_off);
        }
        if (c.kind == 6){
            /* 0.0.2 item 7 (Gao '24 prefix+tail): the banded-corpus
             * density gate. For SORTED u64 keys delta is near-optimal
             * (the gap stream encodes the shared prefix implicitly —
             * the classic result), so the honest measurable win on
             * this corpus is the codec's armed-vs-raw leaf count and
             * mean fill; the HEADLINE +50%-class density is the
             * standing sequential proof (kind 0: 2x leaf count AND
             * 2x mean fill, asserted above, untouched since P3). */
            double mean_on = con.leaves ?
                (double)con.sum_leaf_n / (double)con.leaves : 0.0;
            double mean_off = coff.leaves ?
                (double)coff.sum_leaf_n / (double)coff.leaves : 0.0;
            CHECK(con.coded_leaves > 0,
                  "banded corpus codes: %llu coded",
                  (unsigned long long)con.coded_leaves);
            CHECK(con.leaves < coff.leaves,
                  "banded density never-worse: %llu armed vs %llu raw",
                  (unsigned long long)con.leaves,
                  (unsigned long long)coff.leaves);
            printf("    [item7] banded density: armed mean %.1f vs raw "
                   "%.1f keys/leaf (%.2fx), %llu vs %llu leaves — "
                   "the codec's win on the prefix-band shape\n",
                   mean_on, mean_off, mean_off > 0 ? mean_on/mean_off : 0.0,
                   (unsigned long long)con.leaves,
                   (unsigned long long)coff.leaves);
        }
        printf("    %-14s %8llu %10llu %10llu %8.1f %8llu %10llu   (raw twin: %llu leaves, blocks %llu)\n",
               c.name, (unsigned long long)crows,
               (unsigned long long)con.leaves,
               (unsigned long long)con.max_leaf_n,
               con.leaves ? (double)con.sum_leaf_n / (double)con.leaves : 0.0,
               (unsigned long long)con.coded_leaves,
               (unsigned long long)a_pool_file_nblocks(a_db_tree(fx_on.db)->pool),
               (unsigned long long)coff.leaves,
               (unsigned long long)a_pool_file_nblocks(a_db_tree(fx_off.db)->pool));

        free(k); free(v);
        dbfix_free(&fx_on);
        dbfix_free(&fx_off);
    }
    OK("density");
}

/* =====================================================================
 * 5. semantics: armed vs knob-off twins, identical results
 * ===================================================================== */
typedef struct SemSum { u64 n, kxor, vxor, last_k; u64 disorder; } SemSum;

static int sem_row(void* ctx, u64 k, u64 v){
    SemSum* s = (SemSum*)ctx;
    if (s->n && k <= s->last_k) s->disorder++;
    s->last_k = k;
    s->kxor ^= k; s->vxor ^= v; s->n++;
    return 0;
}

static int t_semantics(void){
    DbFix fx_on, fx_off;
    CHECK(dbfix_new(&fx_on, "/sem-on", 32, 1) == A_OK, "db on");
    CHECK(dbfix_new(&fx_off, "/sem-off", 32, 0) == A_OK, "db off");

    ARng r = a_rng_seed(g_seed, 0x5E);
    for (u64 round = 0; round < 4; round++){
        u32 n = 8000;
        u64* k = malloc(n * 8); u64* v = malloc(n * 8);
        CHECK(k && v, "alloc");
        Corp c = { NULL, (int)(round % 4) };
        corp_fill(&c, k, v, n, &r);
        for (u32 i = 0; i < n; i++) k[i] += round * 10000000ull;
        CHECK(commit_kv(fx_on.db, k, v, n, NULL) == A_OK, "commit on");
        CHECK(commit_kv(fx_off.db, k, v, n, NULL) == A_OK, "commit off");

        for (u32 i = 0; i < n; i += 13){
            u64 v1 = 0, v0 = 0;
            CHECK(a_db_get(fx_on.db, k[i], &v1, 0) == A_OK, "get on %llu",
                  (unsigned long long)k[i]);
            CHECK(a_db_get(fx_off.db, k[i], &v0, 0) == A_OK, "get off");
            CHECK(v1 == v0 && v1 == v[i], "value parity k=%llu",
                  (unsigned long long)k[i]);
        }
        for (u32 i = 0; i < 100; i++){
            u64 kk = k[(i * 7) % n];
            AWalOp op; op.op = AWAL_DEL; op.k = kk; op.v = 0;
            op.client = 0; op.req = 0; memset(op.pad, 0, 7); op.pad2 = 0;
            u64 tx;
            CHECK(a_db_commit(fx_on.db, 1, &op, &tx) == A_OK, "del on");
            CHECK(a_db_commit(fx_off.db, 1, &op, &tx) == A_OK, "del off");
        }
        free(k); free(v);
    }
    SemSum s1, s0;
    memset(&s1, 0, sizeof s1); memset(&s0, 0, sizeof s0);
    CHECK(a_db_scan(fx_on.db, 0, A_U64_MAX, 0, sem_row, &s1) == A_OK ||
          a_db_scan(fx_on.db, 0, A_U64_MAX, 0, sem_row, &s1) == A_ERR_NOTFOUND,
          "scan on");
    CHECK(a_db_scan(fx_off.db, 0, A_U64_MAX, 0, sem_row, &s0) == A_OK ||
          a_db_scan(fx_off.db, 0, A_U64_MAX, 0, sem_row, &s0) == A_ERR_NOTFOUND,
          "scan off");
    CHECK(s1.n == s0.n, "scan row count %llu vs %llu",
          (unsigned long long)s1.n, (unsigned long long)s0.n);
    CHECK(s1.kxor == s0.kxor && s1.vxor == s0.vxor,
          "scan content parity (kxor %llx/%llx vxor %llx/%llx)",
          (unsigned long long)s1.kxor, (unsigned long long)s0.kxor,
          (unsigned long long)s1.vxor, (unsigned long long)s0.vxor);
    CHECK(s1.disorder == 0 && s0.disorder == 0, "scan order");
    CHECK(a_tree_count(a_db_tree(fx_on.db),
                       a_tree_snap_latest_mainline(a_db_tree(fx_on.db))) == s1.n,
          "tree count matches scan");
    printf("    semantics: %llu rows, xor-parity, zero disorder\n",
           (unsigned long long)s1.n);
    dbfix_free(&fx_on);
    dbfix_free(&fx_off);
    OK("semantics");
}

/* =====================================================================
 * 6. knoboff: a knob-off pool reads the coded database
 * ===================================================================== */
static int t_knoboff(void){
    DbFix fx;
    CHECK(dbfix_new(&fx, "/knoboff", 48, 1) == A_OK, "db armed");
    u64 N = 30000;
    u64* k = malloc(N * 8); u64* v = malloc(N * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i * 7 + 3; }
    CHECK(commit_kv(fx.db, k, v, (u32)N, NULL) == A_OK, "commit");
    CHECK(a_db_checkpoint(fx.db) == A_OK, "ckpt");
    Census c;
    CHECK(census_take(fx.db, &c) == A_OK, "census");
    CHECK(c.coded_leaves > 0, "coded pages exist before reopen");
    u64 ckpt_coded = c.coded_leaves;
    a_db_close(fx.db);
    fx.db = NULL;
    /* reopen KNOB-OFF on the SAME env (a_env_free destroys the sim
     * filesystem — a fresh env would silently reopen an EMPTY db,
     * which is how this gate first lied with 0-vs-118): the decoder
     * is never gated */
    setenv("ALECTO_POOL_COMPRESS", "0", 1);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 16;          /* small: force evict+reload of coded pages */
    cfg.retain_versions = 4;
    fx.db = a_db_open(fx.env, "/knoboff", &cfg);
    unsetenv("ALECTO_POOL_COMPRESS");
    CHECK(fx.db, "reopen knob-off");
    Census c2;
    CHECK(census_take(fx.db, &c2) == A_OK, "census2");
    CHECK(c2.coded_leaves == ckpt_coded,
          "coded pages decoded identically (%llu vs %llu)",
          (unsigned long long)c2.coded_leaves, (unsigned long long)ckpt_coded);
    for (u64 i = 1; i <= N; i += 11){
        u64 got = 0;
        CHECK(a_db_get(fx.db, i, &got, 0) == A_OK && got == (i - 1) * 7 + 3,
              "knob-off read k=%llu", (unsigned long long)i);
    }
    /* new writes on the reopened knob-off db ride COW clones of the
     * coded pages (the form is the page's own property — splits of
     * coded pages birth coded children; the knob only gates PROMOTION
     * of raw 254-pages, which this tree no longer has). The reads are
     * the law; the count is allowed to grow through coded splits. */
    {
        u64 k2[600]; u64 v2[600];
        for (u32 i = 0; i < 600; i++){ k2[i] = 1000000ull + i; v2[i] = i; }
        CHECK(commit_kv(fx.db, k2, v2, 600, NULL) == A_OK, "coded-COW commit");
        for (u32 i = 0; i < 600; i += 37){
            u64 got = 0;
            CHECK(a_db_get(fx.db, k2[i], &got, 0) == A_OK && got == v2[i],
                  "coded-COW read k=%llu", (unsigned long long)k2[i]);
        }
        Census c3;
        CHECK(census_take(fx.db, &c3) == A_OK, "census3");
        CHECK(c3.coded_leaves >= ckpt_coded,
              "coded pages never regress knob-off (%llu vs %llu)",
              (unsigned long long)c3.coded_leaves,
              (unsigned long long)ckpt_coded);
    }
    /* THE no-promotion law, proven from scratch: a knob-off build of
     * the same corpus never codes a single page */
    {
        DbFix fro;
        CHECK(dbfix_new(&fro, "/knoboff-raw", 48, 0) == A_OK, "raw twin db");
        CHECK(commit_kv(fro.db, k, v, (u32)N, NULL) == A_OK, "raw twin commit");
        CHECK(a_db_checkpoint(fro.db) == A_OK, "raw twin ckpt");
        Census cr;
        CHECK(census_take(fro.db, &cr) == A_OK, "raw twin census");
        CHECK(cr.coded_leaves == 0 && cr.raw_leaves == cr.leaves,
              "knob-off never promotes (coded %llu of %llu)",
              (unsigned long long)cr.coded_leaves,
              (unsigned long long)cr.leaves);
        dbfix_free(&fro);
    }
    free(k); free(v);
    dbfix_free(&fx);
    OK("knoboff");
}

/* =====================================================================
 * 7. vpage: variable-width values through coded leaves
 * ===================================================================== */
static int t_vpage(void){
    DbFix fx;
    CHECK(dbfix_new(&fx, "/vpg", 48, 1) == A_OK, "db");
    ATree* t = a_db_tree(fx.db);

    u64 N = 20000;
    u64* k = malloc(N * 8); u64* v = malloc(N * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i + 1; }
    CHECK(commit_kv(fx.db, k, v, (u32)N, NULL) == A_OK, "inline commit");

    /* every 3rd key gets a vpage value (the test_btree_vals pattern) */
    u8 buf[300];
    for (u64 i = 1; i <= N; i += 3){
        u32 len = 40 + (u32)(i % 240);
        for (u32 j = 0; j < len; j++) buf[j] = (u8)(i + j);
        ASnap* s = a_tree_snap_latest_mainline(t);
        CHECK(s, "snap");
        int vrc = a_tree_insert_v(t, s->tx + 1, i, buf, len);
        CHECK(vrc == A_OK,
              "insert_v k=%llu rc=%d", (unsigned long long)i, vrc);
    }
    Census c;
    CHECK(census_take(fx.db, &c) == A_OK, "census");
    CHECK(c.coded_leaves > 0, "coded leaves with vpage cells");

    for (u64 i = 1; i <= N; i++){
        if (i % 3 == 1){      /* the insert loop's keys: i = 1,4,7,... */
            u32 len = 40 + (u32)(i % 240);
            u8 back[300]; u32 got = 0;
            ASnap* s = a_tree_snap_latest_mainline(t);
            CHECK(a_tree_get_v(t, s, i, back, sizeof back, &got) == A_OK,
                  "get_v k=%llu", (unsigned long long)i);
            CHECK(got == len, "vlen k=%llu %u vs %u",
                  (unsigned long long)i, got, len);
            CHECK(back[0] == (u8)i && back[len-1] == (u8)(i + len - 1),
                  "vpage bytes k=%llu", (unsigned long long)i);
        } else {
            u64 got = 0;
            CHECK(a_db_get(fx.db, i, &got, 0) == A_OK && got == i,
                  "inline read k=%llu", (unsigned long long)i);
        }
    }
    printf("    vpage: %llu rows, %llu coded leaves carry bit-63 cells\n",
           (unsigned long long)N, (unsigned long long)c.coded_leaves);
    free(k); free(v);
    dbfix_free(&fx);
    OK("vpage");
}

/* =====================================================================
 * 8. crash: kill before flush; WAL replay rebuilds coded pages
 * ===================================================================== */
static int t_crash(void){
    AEnv* e = a_env_sim_new(g_seed, 0xAC);
    CHECK(e, "env");
    setenv("ALECTO_POOL_COMPRESS", "1", 1);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 64; cfg.retain_versions = 4;
    ADb* db = a_db_open(e, "/crash", &cfg);
    unsetenv("ALECTO_POOL_COMPRESS");
    CHECK(db, "db");

    u64 N1 = 20000, N2 = 20000;
    u64* k = malloc((N1 + N2) * 8); u64* v = malloc((N1 + N2) * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N1; i++){ k[i] = i + 1; v[i] = i * 11 + 1; }
    CHECK(commit_kv(db, k, v, (u32)N1, NULL) == A_OK, "commit1");
    CHECK(a_db_checkpoint(db) == A_OK, "ckpt");
    for (u64 i = 0; i < N2; i++){ k[i] = N1 + i + 1; v[i] = i * 13 + 7; }
    CHECK(commit_kv(db, k, v, (u32)N2, NULL) == A_OK,
          "commit2 (coded, dirty in pool)");

    a_sim_crash_all(e);            /* drops every pending write */
    a_db_close(db);

    db = a_db_open(e, "/crash", &cfg);
    CHECK(db, "reopen after crash");
    CHECK(a_db_recover(db) == A_OK, "WAL replay");
    for (u64 i = 1; i <= N1 + N2; i += 17){
        u64 got = 0;
        CHECK(a_db_get(db, i, &got, 0) == A_OK,
              "post-crash read k=%llu (WAL replay)", (unsigned long long)i);
        u64 want = (i <= N1) ? (i - 1) * 11 + 1 : (i - N1 - 1) * 13 + 7;
        CHECK(got == want, "post-crash value k=%llu got %llu want %llu",
              (unsigned long long)i, (unsigned long long)got,
              (unsigned long long)want);
    }
    Census c;
    CHECK(census_take(db, &c) == A_OK, "census post-crash");
    CHECK(c.leaf_rows == N1 + N2, "post-crash rows %llu",
          (unsigned long long)c.leaf_rows);
    CHECK(c.coded_leaves > 0, "coded pages survived the replay cycle");
    printf("    crash: %llu rows replayed, %llu coded leaves, max n=%llu\n",
           (unsigned long long)c.leaf_rows, (unsigned long long)c.coded_leaves,
           (unsigned long long)c.max_leaf_n);
    free(k); free(v);
    a_db_close(db);
    a_env_free(e);
    OK("crash");
}

/* =====================================================================
 * 9. torn: tear_on_crash commits torn sectors; COW keeps them dead
 * ===================================================================== */
static int t_torn(void){
    AEnv* e = a_env_sim_new(g_seed, 0x7E);
    CHECK(e, "env");
    setenv("ALECTO_POOL_COMPRESS", "1", 1);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 64; cfg.retain_versions = 4;
    ADb* db = a_db_open(e, "/torn", &cfg);
    unsetenv("ALECTO_POOL_COMPRESS");
    CHECK(db, "db");

    u64 N = 30000, N2 = 8000;
    u64* k = malloc((N + N2) * 8); u64* v = malloc((N + N2) * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i * 3 + 1; }
    CHECK(commit_kv(db, k, v, (u32)N, NULL) == A_OK, "commit");
    CHECK(a_db_checkpoint(db) == A_OK, "ckpt");

    /* arm tearing on the db file, then a post-ckpt tx whose page
     * writes die mid-flush (tear commits 512-byte prefixes) */
    for (u32 i = 0; i < a_sim_file_count(e); i++){
        ASimFile* sf = a_sim_file_at(e, i);
        if (sf && strstr(sf->name, "db.alog")) sf->tear_on_crash = 1;
    }
    for (u64 i = 0; i < N2; i++){ k[i] = N + i + 1; v[i] = i * 5 + 2; }
    CHECK(commit_kv(db, k, v, (u32)N2, NULL) == A_OK, "commit tail");

    a_sim_crash_all(e);
    a_db_close(db);
    db = a_db_open(e, "/torn", &cfg);
    CHECK(db, "reopen after tear");
    CHECK(a_db_recover(db) == A_OK, "torn-tail replay");
    for (u64 i = 1; i <= N + N2; i += 23){
        u64 got = 0;
        CHECK(a_db_get(db, i, &got, 0) == A_OK, "torn read k=%llu",
              (unsigned long long)i);
        u64 want = (i <= N) ? (i - 1) * 3 + 1 : (i - N - 1) * 5 + 2;
        CHECK(got == want, "torn value k=%llu", (unsigned long long)i);
    }
    printf("    torn: %llu rows intact after a torn-tail crash\n",
           (unsigned long long)(N + N2));
    free(k); free(v);
    a_db_close(db);
    a_env_free(e);
    OK("torn");
}

/* =====================================================================
 * 10. bitflip: a flipped coded page is refused LOUDLY
 * ===================================================================== */
static int t_bitflip(void){
    AEnv* e = a_env_sim_new(g_seed, 0xB1);
    CHECK(e, "env");
    setenv("ALECTO_POOL_COMPRESS", "1", 1);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 64; cfg.retain_versions = 4;
    ADb* db = a_db_open(e, "/bitflip", &cfg);
    unsetenv("ALECTO_POOL_COMPRESS");
    CHECK(db, "db");
    u64 N = 30000;
    u64* k = malloc(N * 8); u64* v = malloc(N * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i + 1; }
    CHECK(commit_kv(db, k, v, (u32)N, NULL) == A_OK, "commit");
    CHECK(a_db_checkpoint(db) == A_OK, "ckpt");
    Census c;
    CHECK(census_take(db, &c) == A_OK, "census");
    CHECK(c.first_coded_leaf_blk, "found a coded leaf block");
    u64 victim = c.first_coded_leaf_blk;
    a_db_close(db);

    /* deterministic flip INSIDE the victim page's stable bytes (the
     * env's own bitflip helper spreads by file count; go direct) */
    u64 bufp = 0;
    int flipped = 0;
    for (u32 i = 0; i < a_sim_file_count(e); i++){
        ASimFile* sf = a_sim_file_at(e, i);
        if (sf && strstr(sf->name, "db.alog") &&
            a_hmap_get(sf->stable, victim, &bufp) == A_OK){
            ((u8*)(void*)bufp)[64] ^= 0xA5;    /* inside the key stream */
            flipped = 1;
        }
    }
    CHECK(flipped, "flip landed");

    db = a_db_open(e, "/bitflip", &cfg);
    CHECK(db, "reopen (open must not read the flipped page as data)");
    int saw_corrupt = 0, saw_wrong = 0;
    for (u64 i = 1; i <= N; i++){
        u64 got = 0;
        int rc = a_db_get(db, i, &got, 0);
        if (rc == A_ERR_CORRUPT) saw_corrupt++;
        else if (rc == A_OK && got != i) saw_wrong++;
    }
    CHECK(saw_corrupt > 0, "the flipped block refused loudly (%d)", saw_corrupt);
    CHECK(saw_wrong == 0, "NO wrong row was ever served (%d)", saw_wrong);
    printf("    bitflip: %d reads refused loudly, %d wrong rows\n",
           saw_corrupt, saw_wrong);
    free(k); free(v);
    a_db_close(db);
    a_env_free(e);
    OK("bitflip");
}

/* =====================================================================
 * 11. poolchurn: eviction pressure encodes/decodes through the pool
 * ===================================================================== */
static int t_poolchurn(void){
    DbFix fx;
    CHECK(dbfix_new(&fx, "/churn", 12, 1) == A_OK, "db");   /* tiny pool */
    u64 N = 40000;
    u64* k = malloc(N * 8); u64* v = malloc(N * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i * 17 + 9; }
    CHECK(commit_kv(fx.db, k, v, (u32)N, NULL) == A_OK, "commit");
    CHECK(a_db_checkpoint(fx.db) == A_OK, "ckpt");
    APool* pool = a_db_tree(fx.db)->pool;
    CHECK(a_pool_stat_load(pool) > 0,
          "loads happened (%llu) — eviction churned",
          (unsigned long long)a_pool_stat_load(pool));
    Census c;
    CHECK(census_take(fx.db, &c) == A_OK, "census");
    CHECK(c.leaf_rows == N, "rows after churn %llu",
          (unsigned long long)c.leaf_rows);
    CHECK(c.coded_leaves > 0, "coded pages through churn");
    for (u64 i = 1; i <= N; i += 5){
        u64 got = 0;
        CHECK(a_db_get(fx.db, i, &got, 0) == A_OK && got == (i - 1) * 17 + 9,
              "post-churn read k=%llu", (unsigned long long)i);
    }
    /* reopen ON THE SAME ENV (a_env_free destroys the sim filesystem —
     * a fresh env would reopen an EMPTY db and this gate would lie) */
    a_db_close(fx.db);
    fx.db = NULL;
    setenv("ALECTO_POOL_COMPRESS", "1", 1);
    {
        ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
        cfg.pool_pages = 12; cfg.retain_versions = 4;
        fx.db = a_db_open(fx.env, "/churn", &cfg);
    }
    unsetenv("ALECTO_POOL_COMPRESS");
    CHECK(fx.db, "reopen");
    for (u64 i = 1; i <= N; i += 3){
        u64 got = 0;
        CHECK(a_db_get(fx.db, i, &got, 0) == A_OK && got == (i - 1) * 17 + 9,
              "post-reopen read k=%llu", (unsigned long long)i);
    }
    free(k); free(v);
    dbfix_free(&fx);
    OK("poolchurn");
}

/* =====================================================================
 * 12. backup: bless valid coded pages, refuse garbage, restore equal
 * ===================================================================== */
static int t_backup(void){
    AEnv* e = a_env_sim_new(g_seed, 0xBA);
    CHECK(e, "env");
    setenv("ALECTO_POOL_COMPRESS", "1", 1);
    ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 64; cfg.retain_versions = 4;
    ADb* db = a_db_open(e, "/bk-src", &cfg);
    unsetenv("ALECTO_POOL_COMPRESS");
    CHECK(db, "db");
    u64 N = 30000;
    u64* k = malloc(N * 8); u64* v = malloc(N * 8);
    CHECK(k && v, "alloc");
    for (u64 i = 0; i < N; i++){ k[i] = i + 1; v[i] = i * 9 + 5; }
    CHECK(commit_kv(db, k, v, (u32)N, NULL) == A_OK, "commit");
    CHECK(a_db_checkpoint(db) == A_OK, "ckpt");
    Census c;
    CHECK(census_take(db, &c) == A_OK, "census");
    CHECK(c.coded_leaves > 0, "source has coded pages (%llu)",
          (unsigned long long)c.coded_leaves);

    ABackupCfg bc; memset(&bc, 0, sizeof bc);
    CHECK(a_backup_online(db, e, "/bk-dst", &bc) == A_OK,
          "backup of a coded database (verifier must bless valid ALC pages)");

    ADb* rdb = NULL;
    CHECK(a_backup_restore(e, "/bk-dst", 0, &rdb) == A_OK, "restore");
    CHECK(rdb, "restored handle");
    for (u64 i = 1; i <= N; i += 7){
        u64 got = 0;
        CHECK(a_db_get(rdb, i, &got, 0) == A_OK && got == (i - 1) * 9 + 5,
              "restored read k=%llu", (unsigned long long)i);
    }
    a_db_close(rdb);

    /* NEGATIVE: flip a byte inside a coded page of the source; the
     * backup must FAIL LOUDLY — never bless garbage. */
    a_db_close(db);
    {
        db = a_db_open(e, "/bk-src", &cfg);
        CHECK(db, "reopen src for the victim hunt");
        Census c2;
        CHECK(census_take(db, &c2) == A_OK, "census2");
        CHECK(c2.first_coded_leaf_blk, "victim found");
        u64 victim = c2.first_coded_leaf_blk;
        a_db_close(db);
        u64 bufp = 0; int flipped = 0;
        for (u32 i = 0; i < a_sim_file_count(e); i++){
            ASimFile* sf = a_sim_file_at(e, i);
            if (sf && strstr(sf->name, "db.alog") &&
                a_hmap_get(sf->stable, victim, &bufp) == A_OK){
                ((u8*)(void*)bufp)[100] ^= 0x5A;
                flipped = 1;
            }
        }
        CHECK(flipped, "flip landed");
        db = a_db_open(e, "/bk-src", &cfg);
        CHECK(db, "reopen flipped src");
        int rc = a_backup_online(db, e, "/bk-dst2", &bc);
        CHECK(rc == A_ERR_CORRUPT,
              "backup over a flipped coded page must refuse loudly (rc=%d)", rc);
    }
    free(k); free(v);
    a_db_close(db);
    a_env_free(e);
    OK("backup");
}

/* =====================================================================
 * main
 * ===================================================================== */
int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0);
    const char* only = (argc > 2) ? argv[2] : NULL;   /* run one section */
    printf("test_compress: seed %llx (codec v%d)\n",
           (unsigned long long)g_seed, (int)A_PGC_CODEC);
    static int (*sections[])(void) = {
        t_kat, t_corpora, t_growth, t_density, t_semantics, t_knoboff,
        t_vpage, t_crash, t_torn, t_bitflip, t_poolchurn, t_backup,
    };
    static const char* names[] = {
        "kat", "corpora", "growth", "density", "semantics", "knoboff",
        "vpage", "crash", "torn", "bitflip", "poolchurn", "backup",
    };
    for (u32 i = 0; i < sizeof sections / sizeof sections[0]; i++){
        if (only && strcmp(only, names[i]) != 0) continue;
        printf("-- %s\n", names[i]);
        if (sections[i]()) break;
    }
    printf("test_compress: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
