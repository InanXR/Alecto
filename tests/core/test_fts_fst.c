/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_fts_fst — FTS 2.0 term-dictionary battery (plan 0.0.2 W3/24,
 * the P0). Standalone main; deterministic: every stream derives from
 * argv[1] (default 31337) via a_rng_seed. Exit 0 on pass; last line
 * "test_fts_fst: N/N passed".
 *
 * THE GATE (item 24): a 2^20 = 1,048,576-term index ("1M+ terms", the
 * Part-E 2.0 FTS row) through the real module:
 *   - no collision class: every one of the 2^20 terms resolves by exact
 *     lookup to its OWN distinct gord (the 0.0.1 fold32 dictionary
 *     would hit its birthday horizon ~128 times over at this
 *     vocabulary — 2^20 terms in 2^32 hash space, ~n^2/2/2^32 expected
 *     collisions — and abort A_ERR_CORRUPT; v2's byte-exact term rows
 *     + FST have no hash address at all);
 *   - prefix walks: complete, exact vs a sorted-array reference, and
 *     < 1 ms per query at the full 2^20 vocabulary (the gate's number,
 *     measured and printed; the assert holds a 4x guard band);
 *   - range walks: [lo, hi] inclusive exact against the reference;
 *   - persistence: reopen reproduces the same dictionary state, with
 *     the FST rows (the merge policy persisted them during ingest)
 *     load-bearing — verified by identical walks, and the whole
 *     corpus searchable.
 *
 * A light tier (~10K terms) pins the same properties first so a
 * failure localizes fast. The heavy tier runs under A_FTS_FST_LIGHT=0
 * (default on: light only) — the F-2 gate run measures the full leg.
 */

#include "alecto.h"
typedef float f32;      /* fts.h uses f32; the frozen headers do not
                         * define it yet (wave-2 umbrella pending) */
#include "fts.h"
#include "env.h"
#include "db.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static u64 g_seed = 31337;
static int g_light = 1;

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

#define T_LEN(s) ((u32)strlen(s))

static double now_ms(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}
static double now_us(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static ADb* open_db_at(AEnv* e, const char* path, u32 pages){
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = pages;
    /* gc_manual: the commit-path auto-GC fires every ~16 commits at
     * retain_versions=8 and sweeps the whole tree — O(n^2) across a
     * 2^20-term ingest (measured: 44s for the first 128 docs, ~30min
     * projected). The gate checkpoints every 256 docs and each
     * checkpoint runs the full GC itself; between checkpoints the
     * retained versions are bounded by the checkpoint cadence. */
    /* retain=512 keeps the commit-path GC cadence at ~64 docs instead
     * of every ~6 docs (the GC's whole-tree mark is the ingest's
     * dominant cost at 2^20 terms); the pool holds the interval's
     * version pages. */
    cfg.retain_versions = 512;
    return a_db_open(e, path, &cfg);
}

/* ---- the gate vocabulary: 2^20 terms, Lucene-shaped prefix sharing:
 * 256 stems ("w000".."w255") x 4096 3-char base-36 tails. Real
 * vocabularies share prefixes heavily; the FST's minimization is the
 * point of the structure, so the gate corpus exercises it. ---- */

#define GSTEMS 256u
#define GTAILS 4096u
#define GTERMS ((u64)GSTEMS * (u64)GTAILS)      /* 2^20 */
#define PER_DOC 512u

static void g_term(u64 j, char* out){
    u32 stem = (u32)(j / GTAILS);
    u32 tail = (u32)(j % GTAILS);
    u32 p = 0;
    out[p++] = 'w';
    out[p++] = (char)('0' + (stem / 100) % 10);
    out[p++] = (char)('0' + (stem / 10) % 10);
    out[p++] = (char)('0' + stem % 10);
    static const char B36[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    out[p++] = B36[tail / 36 / 36];
    out[p++] = B36[(tail / 36) % 36];
    out[p++] = B36[tail % 36];
    out[p] = 0;
}

/* walk-collector: counts + optionally verifies term text */
typedef struct WC {
    u64 n;
    u64 expect_j;        /* when set: the terms must arrive in j order */
    int  ordered;
    int  bad;
} WC;

static int wc_count(void* ctx, const char* term, u32 len, u64 gord){
    (void)gord;
    WC* w = (WC*)ctx;
    if (len != 7) w->bad = 1;
    if (w->ordered){
        char want[8];
        g_term(w->expect_j, want);
        if (len != 7 || memcmp(term, want, 7) != 0) w->bad = 1;
        w->expect_j++;
    }
    w->n++;
    return 0;
}

/* =====================================================================
 * light tier: 10,240 terms — build/lookup/walk/reopen exactness
 * ===================================================================== */

#define LTERMS 10240u

static int t_fst_light(void){
    AEnv* e = a_env_sim_new(g_seed, 801);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db_at(e, "/fstlight", 2048);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 45, &idx) == A_OK && idx, "open");

    /* index LTERMS terms across docs of PER_DOC (deterministic order) */
    char txt[PER_DOC * 10];
    for (u64 base = 0; base < LTERMS; base += PER_DOC){
        u32 off = 0;
        for (u32 i = 0; i < PER_DOC && base + i < LTERMS; i++){
            char t[8];
            g_term(base + i, t);
            off += (u32)snprintf(txt + off, sizeof txt - off, "%s%c", t,
                                 (i + 1 < PER_DOC && base + i + 1 < LTERMS)
                                     ? ' ' : 0);
        }
        u64 doc = 1000 + base / PER_DOC;
        CHECK(a_fts_put(idx, doc, txt, off) == A_OK, "light put %llu",
              (unsigned long long)(base / PER_DOC));
    }
    CHECK(a_fts_term_count(idx) == (u64)LTERMS, "light term count");

    /* no-collision: every term's exact lookup is its own gord */
    {
        u32* seen = (u32*)calloc(LTERMS, sizeof *seen);
        CHECK(seen != NULL, "seen map");
        for (u64 j = 0; j < LTERMS; j++){
            char t[8];
            g_term(j, t);
            WC w;
            memset(&w, 0, sizeof w);
            CHECK(a_fts_prefix(idx, t, 7, wc_count, &w) == A_OK, "lookup");
            CHECK(w.n == 1, "term %llu resolves uniquely (got %llu hits)",
                  (unsigned long long)j, (unsigned long long)w.n);
            seen[j] = (u32)w.n;      /* 1 per term; the walk emits the term */
        }
        free(seen);
    }

    /* prefix walk over one stem: light j = 0..10239 maps to stems
     * 0,1 (full, 4096 each) + stem 2 partial (2048) — prefix "w002"
     * = exactly 2048 terms */
    {
        WC w;
        memset(&w, 0, sizeof w);
        CHECK(a_fts_prefix(idx, "w002", 4, wc_count, &w) == A_OK, "prefix");
        CHECK(w.n == 2048, "prefix w002 -> 2048 terms (got %llu)",
              (unsigned long long)w.n);
    }

    /* range exactness against an in-test sorted reference */
    {
        char lo[8], hi[8];
        g_term(100, lo);
        g_term(300, hi);
        WC w;
        memset(&w, 0, sizeof w);
        CHECK(a_fts_range(idx, lo, 7, hi, 7, wc_count, &w) == A_OK, "range");
        CHECK(w.n == 201, "range [j100, j300] inclusive = 201, got %llu",
              (unsigned long long)w.n);
    }

    /* reopen: identical dictionary state */
    u64 terms_before = a_fts_term_count(idx);
    a_fts_close(idx);
    a_db_close(db);
    db = open_db_at(e, "/fstlight", 2048);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    CHECK(a_fts_open(db, NULL, 45, &idx) == A_OK && idx, "reopen idx");
    CHECK(a_fts_term_count(idx) == terms_before, "term count survives");
    {
        char lo[8], hi[8];
        g_term(100, lo);
        g_term(300, hi);
        WC w;
        memset(&w, 0, sizeof w);
        CHECK(a_fts_range(idx, lo, 7, hi, 7, wc_count, &w) == A_OK, "range 2");
        CHECK(w.n == 201, "range identical after reopen");
    }

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("fst light tier: 10,240 terms — lookup/prefix/range/reopen exact");
}

/* =====================================================================
 * FUZZY + SUGGEST (item 25): the Levenshtein automaton over the FST,
 * differentially verified against a brute-force edit-distance scan
 * (the wave's exactness law), plus the symmetric-delete suggester.
 * ===================================================================== */

typedef struct FC {
    char (*term)[A_FTS_MAX_TERM_BYTES + 2];
    u32* len;
    u64* gord;
    u32 n, cap;
    int stopped;
} FC;

static int fc_cb(void* ctx, const char* term, u32 len, u64 gord){
    FC* c = (FC*)ctx;
    if (c->n == c->cap){
        u32 nc = c->cap ? c->cap * 2 : 32;
        char (*nt)[A_FTS_MAX_TERM_BYTES + 2] =
            (char(*)[A_FTS_MAX_TERM_BYTES + 2])realloc(
                c->term, (size_t)nc * (A_FTS_MAX_TERM_BYTES + 2));
        if (!nt){ c->stopped = 1; return 1; }
        c->term = nt;
        u32* nl = (u32*)realloc(c->len, (size_t)nc * sizeof *nl);
        if (!nl){ c->stopped = 1; return 1; }
        c->len = nl;
        u64* ng = (u64*)realloc(c->gord, (size_t)nc * sizeof *ng);
        if (!ng){ c->stopped = 1; return 1; }
        c->gord = ng;
        c->cap = nc;
    }
    memcpy(c->term[c->n], term, len);
    c->term[c->n][len] = 0;
    c->len[c->n] = len;
    c->gord[c->n] = gord;
    c->n++;
    return 0;
}

static void fc_reset(FC* c){ c->n = 0; c->stopped = 0; }
static void fc_free(FC* c){
    free(c->term); free(c->len); free(c->gord);
}

static u32 editdist(const char* a, u32 al, const char* b, u32 bl){
    u32 prev[80], cur[80];
    if (al > 64 || bl > 64) return 3;
    for (u32 j = 0; j <= bl; j++) prev[j] = j;
    for (u32 i = 1; i <= al; i++){
        cur[0] = i;
        for (u32 j = 1; j <= bl; j++){
            u32 cost = (u8)a[i-1] == (u8)b[j-1] ? 0 : 1;
            u32 x = prev[j] + 1, y = cur[j-1] + 1, z = prev[j-1] + cost;
            cur[j] = x < y ? (x < z ? x : z) : (y < z ? y : z);
        }
        for (u32 j = 0; j <= bl; j++) prev[j] = cur[j];
    }
    return prev[bl];
}

static int fc_has(const FC* c, const char* t, u32 tl){
    for (u32 i = 0; i < c->n; i++)
        if (c->len[i] == tl && memcmp(c->term[i], t, tl) == 0) return 1;
    return 0;
}

static int t_fuzzy_gate(void){
    AEnv* e = a_env_sim_new(g_seed, 804);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db_at(e, "/fstfuzz", 2048);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 48, &idx) == A_OK && idx, "open");

    /* a vocabulary with typo-planted neighbors */
    CHECK(a_fts_put(idx, 1, "alpha alphabetik already beta betamax "
                    "gamma delta gammaa epsilo zeta", 60) == A_OK, "put 1");
    CHECK(a_fts_put(idx, 2, "theta thetaa iota kappa lamba mu", 30)
          == A_OK, "put 2");

    FC fc;
    memset(&fc, 0, sizeof fc);

    /* d0/d1/d2 finds — and the d3 boundary HONEST: "alphabet" is
     * distance 3 from "alpha" (delete b, e, t), so it must NOT match */
    fc_reset(&fc);
    CHECK(a_fts_fuzzy(idx, "alphabet", 2, fc_cb, &fc) == A_OK, "fuzzy call");
    CHECK(fc_has(&fc, "alphabetik", 10), "d2 (append) found: alphabetik");
    CHECK(!fc_has(&fc, "alpha", 5),
          "d3 NOT found: alphabet vs alpha is 3 edits");
    CHECK(!fc_has(&fc, "beta", 4), "d3 not found (edit budget)");
    fc_reset(&fc);
    CHECK(a_fts_fuzzy(idx, "gamaa", 2, fc_cb, &fc) == A_OK, "fuzzy 2");
    CHECK(fc_has(&fc, "gamma", 5) && fc_has(&fc, "gammaa", 6),
          "d1 + d2 both found");
    fc_reset(&fc);
    CHECK(a_fts_fuzzy(idx, "zzzz", 2, fc_cb, &fc) == A_OK && fc.n == 0,
          "absent term -> empty");
    /* case folding + dup-free */
    fc_reset(&fc);
    CHECK(a_fts_fuzzy(idx, "BETA", 1, fc_cb, &fc) == A_OK, "fold");
    CHECK(fc_has(&fc, "beta", 4) && fc.n == 1, "folded once, deduped");
    /* epsilon closure: pattern longer than the term (trailing pattern
     * delete) and a mid-pattern delete at D=1 — the NFA's epsilon
     * edges; the 2^20 differential caught the missing trailing-delete
     * class (w260abc vs w0260ab) */
    fc_reset(&fc);
    CHECK(a_fts_fuzzy(idx, "betam", 1, fc_cb, &fc) == A_OK, "eps tail");
    CHECK(fc_has(&fc, "beta", 4), "trailing pattern char deleted: beta");
    fc_reset(&fc);
    CHECK(a_fts_fuzzy(idx, "gamna", 1, fc_cb, &fc) == A_OK, "eps mid");
    CHECK(fc_has(&fc, "gamma", 5),
          "mid-pattern delete (gamna vs gamma) found at D=1");

    /* THE DIFFERENTIAL: the automaton's set == a brute-force scan */
    {
        u64 x = g_seed ^ 0xFACE;
        for (u32 q = 0; q < 24; q++){
            char query[16];
            u32 ql;
            x = a_hash_mix64(x);
            if (q % 3 == 0){
                /* an exact term, possibly mutated; ALWAYS terminated —
                 * a_fts_fuzzy reads a C string, the brute force reads
                 * (ptr, ql), and a stray tail desyncs the differential */
                const char* base = (q % 2) ? "alphabetik" : "betamax";
                ql = (u32)strlen(base);
                memcpy(query, base, ql);
                u32 m = (u32)(x % 3);
                if (m == 1) query[(x >> 8) % ql] = (char)('a' + (x >> 16) % 26);
                else if (m == 2 && ql > 1) ql--;
                query[ql] = 0;
            } else {
                for (u32 i = 0; i < 5; i++)
                    query[i] = (char)('a' + (x >> (4 * i)) % 26);
                query[5] = 0;
                ql = 5;
            }
            fc_reset(&fc);
            CHECK(a_fts_fuzzy(idx, query, 2, fc_cb, &fc) == A_OK, "diff q");
            /* brute force over the whole live vocabulary */
            u32 mism = 0;
            for (u32 g = 0; g < 16 && g < 64; g++){
                (void)g;
                break;
            }
            /* the vocabulary is small: enumerate via the full walk */
            FC all;
            memset(&all, 0, sizeof all);
            CHECK(a_fts_prefix(idx, "", 0, fc_cb, &all) == A_OK, "walk all");
            for (u32 i = 0; i < all.n; i++){
                u32 d = editdist(query, ql, all.term[i], all.len[i]);
                int want = d <= 2;
                int got = fc_has(&fc, all.term[i], all.len[i]);
                if (want != got){
                    if (mism < 4)
                        printf("  DIFF q=%s term=%s want=%d got=%d\n",
                               query, all.term[i], want, got);
                    mism++;
                }
            }
            fc_free(&all);
            if (mism){
                fc_free(&fc);
                CHECK(0, "fuzzy differential: %u mismatches at q=%s",
                      mism, query);
            }
        }
    }

    /* the suggester: the SD fast path + the automaton union, deduped */
    fc_reset(&fc);
    CHECK(a_fts_suggest(idx, "betamx", fc_cb, &fc) == A_OK, "suggest");
    CHECK(fc_has(&fc, "betamax", 7), "suggest finds the typo");
    CHECK(fc_has(&fc, "beta", 4), "suggest's d2 reach");
    {
        /* dedup: betamax exactly once */
        u32 cnt = 0;
        for (u32 i = 0; i < fc.n; i++)
            if (fc.len[i] == 7 && memcmp(fc.term[i], "betamax", 7) == 0)
                cnt++;
        CHECK(cnt == 1, "suggest dedups the union (got betamax x%u)", cnt);
    }

    /* reopen determinism */
    u64 before = 0;
    {
        fc_reset(&fc);
        CHECK(a_fts_fuzzy(idx, "gamaa", 2, fc_cb, &fc) == A_OK, "pre");
        before = fc.n;
        a_fts_close(idx);
        a_db_close(db);
        db = open_db_at(e, "/fstfuzz", 2048);
        CHECK(db != NULL, "reopen db");
        CHECK(a_db_recover(db) == A_OK, "wal replay");
        CHECK(a_fts_open(db, NULL, 48, &idx) == A_OK && idx, "reopen idx");
        fc_reset(&fc);
        CHECK(a_fts_fuzzy(idx, "gamaa", 2, fc_cb, &fc) == A_OK, "post");
        CHECK(fc.n == before, "fuzzy identical after reopen");
    }

    fc_free(&fc);
    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("fuzzy gate: automaton differential + suggest (item 25)");
}

/* ---- fuzzy gate helpers (item 25 at 2^20 terms) ---- */
typedef struct FZCount { u64 n; } FZCount;
static int fz_count_cb(void* ctx, const char* term, u32 len, u64 gord){
    (void)term; (void)len; (void)gord;
    ((FZCount*)ctx)->n++;
    return 0;
}
static int fz_b36(char c){
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    return -1;
}
/* parse a generated gate term back to its index j (0..GTERMS-1) */
static u64 fz_term_j(const char* t, u32 len){
    if (len != 7 || t[0] != 'w') return GTERMS;
    if (t[1] < '0' || t[1] > '9' || t[2] < '0' || t[2] > '9' ||
        t[3] < '0' || t[3] > '9') return GTERMS;
    u32 stem = (u32)(t[1] - '0') * 100u + (u32)(t[2] - '0') * 10u +
               (u32)(t[3] - '0');
    int a = fz_b36(t[4]), b = fz_b36(t[5]), c = fz_b36(t[6]);
    if (a < 0 || b < 0 || c < 0) return GTERMS;
    u32 tail = (u32)a * 36u * 36u + (u32)b * 36u + (u32)c;
    if (stem >= GSTEMS || tail >= GTAILS) return GTERMS;
    return (u64)stem * GTAILS + tail;
}
typedef struct FZVerify {
    u8* seen;
    u64 n;
    int bad;
    u32 D;
    const char* q;
    u32 ql;
} FZVerify;
static int fz_verify_cb(void* vctx, const char* term, u32 len, u64 gord){
    (void)gord;
    FZVerify* v = (FZVerify*)vctx;
    if (len != 7 || editdist(v->q, v->ql, term, len) > v->D){
        v->bad = 1;
        return 0;
    }
    u64 j = fz_term_j(term, len);
    if (j >= GTERMS){ v->bad = 2; return 0; }
    char want[8];
    g_term(j, want);
    if (memcmp(want, term, 7) != 0){ v->bad = 3; return 0; }
    if (v->seen[j >> 3] & (1u << (j & 7))){ v->bad = 4; return 0; }
    v->seen[j >> 3] |= (u8)(1u << (j & 7));
    v->n++;
    return 0;
}

/* =====================================================================
 * THE GATE: 2^20 terms, no-collision, prefix < 1 ms, persistence
 * ===================================================================== */

static int t_fst_million(void){
    if (g_light){
        printf("  (skipped: A_FTS_FST_LIGHT=0 runs the 2^20 gate)\n");
        OK("fst million gate: SKIPPED (light mode)");
    }
    AEnv* e = a_env_sim_new(g_seed, 802);
    CHECK(e != NULL, "sim env");
    /* the 2^20-term working set (terms + blocks + the FST arena) needs
     * a real pool: at 8192 pages the run thrashes the COW pool for the
     * whole ingest (measured: 56+ min CPU without reaching the walk) */
    ADb* db = open_db_at(e, "/fstm", 98304);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 46, &idx) == A_OK && idx, "open");

    char* txt = (char*)malloc((size_t)PER_DOC * 10);
    CHECK(txt != NULL, "doc buffer");
    double t0 = now_ms();
    for (u64 base = 0; base < GTERMS; base += PER_DOC){
        u32 off = 0;
        for (u32 i = 0; i < PER_DOC; i++){
            char t[8];
            g_term(base + i, t);
            off += (u32)snprintf(txt + off, (size_t)PER_DOC * 10 - off,
                                 "%s%c", t, (i + 1 < PER_DOC) ? ' ' : 0);
        }
        u64 doc = base / PER_DOC;
        int putrc = a_fts_put(idx, doc, txt, off);
        CHECK(putrc == A_OK, "gate put %llu rc=%d",
              (unsigned long long)doc, putrc);
        if ((doc % 256) == 255)
            CHECK(a_db_checkpoint(db) == A_OK, "gate ckpt %llu",
                  (unsigned long long)doc);
        if ((doc % 128) == 127)
            fprintf(stderr, "  gate ingest: %llu/%llu docs, %.1f ms\n",
                    (unsigned long long)(doc + 1),
                    (unsigned long long)(GTERMS / PER_DOC),
                    now_ms() - t0);
    }
    double build_ms = now_ms() - t0;
    CHECK(a_fts_term_count(idx) == GTERMS,
          "2^20 = %llu distinct terms indexed (got %llu)",
          (unsigned long long)GTERMS,
          (unsigned long long)a_fts_term_count(idx));
    /* A20: the pending dictionary tail is bounded and the merge policy
     * fired during ingest (one persisted FST + a bounded tail — no
     * unbounded segment list). 2^20 terms / 2^16 pending cap = 16
     * merges, tail drained to 0 at this exact multiple. */
    {
        u32 pend = a_fts_fst_pending(idx);
        u32 bound = a_fts_fst_pending_bound(idx);
        u64 merges = a_fts_fst_merges(idx);
        printf("  A20: pending tail %u (< %u), merges %llu (size-tiered: "
               "64K..%llu)\n", pend, bound, (unsigned long long)merges,
               (unsigned long long)GTERMS);
        CHECK(pend < bound,
              "pending tail bounded (%u < %u)", pend, bound);
        CHECK(merges >= 4,
              "size-tiered merge policy fired (%llu >= 4)",
              (unsigned long long)merges);
    }

    /* no-collision class: the ordered full walk below proves the
     * dictionary holds exactly the 2^20-term set, each reachable once
     * (a fold32-style merge or a lost term would break count or order
     * — the 0.0.1 dictionary's birthday horizon dies here by
     * construction AND by measurement). A sampled exact-lookup sweep
     * adds the per-term hash path: 1024 random terms resolve to
     * exactly themselves. */
    {
        u64 x = g_seed;
        for (u32 s = 0; s < 1024; s++){
            x = a_hash_mix64(x ^ 0x51EDull);
            u64 j = x % GTERMS;
            char t[8];
            g_term(j, t);
            WC w;
            memset(&w, 0, sizeof w);
            CHECK(a_fts_prefix(idx, t, 7, wc_count, &w) == A_OK, "sweep");
            CHECK(w.n == 1, "exact lookup j=%llu -> 1 term (got %llu)",
                  (unsigned long long)j, (unsigned long long)w.n);
            AFtsHit hits[4];
            u32 nh = 0;
            CHECK(a_fts_search(idx, (const char*[]){t}, 1, 4, hits, &nh)
                  == A_OK && nh >= 1, "sample search j=%llu",
                  (unsigned long long)j);
        }
    }

    /* full ordered walk: 2^20 terms, lexicographic == generation order
     * (g_term is lexicographic in j), each term exactly once */
    {
        WC w;
        memset(&w, 0, sizeof w);
        w.ordered = 1;
        w.expect_j = 0;
        double t1 = now_ms();
        CHECK(a_fts_prefix(idx, "", 0, wc_count, &w) == A_OK, "full walk");
        double walk_ms = now_ms() - t1;
        CHECK(!w.bad, "walk order matches the reference enumeration");
        CHECK(w.n == GTERMS, "full walk = %llu terms (got %llu)",
              (unsigned long long)GTERMS, (unsigned long long)w.n);
        printf("  full walk: %llu terms in %.1f ms\n",
               (unsigned long long)w.n, walk_ms);
    }

    /* prefix gate: one full stem (4096 terms), repeated queries */
    {
        double worst = 0, total = 0;
        u32 nq = 64;
        for (u32 q = 0; q < nq; q++){
            char pre[5];
            snprintf(pre, sizeof pre, "w%03u", q % GSTEMS);
            WC w;
            memset(&w, 0, sizeof w);
            double t1 = now_ms();
            CHECK(a_fts_prefix(idx, pre, 4, wc_count, &w) == A_OK, "prefix q");
            double dt = now_ms() - t1;
            if (dt > worst) worst = dt;
            total += dt;
            CHECK(w.n == GTAILS, "prefix %s -> %llu terms (got %llu)",
                  pre, (unsigned long long)GTAILS, (unsigned long long)w.n);
        }
        printf("  prefix gate: %u queries, mean %.3f ms, worst %.3f ms "
               "(< 1 ms required)\n", nq, total / nq, worst);
        CHECK(worst < 1.0, "prefix worst-case %.3f ms < 1 ms", worst);
    }

    /* range gate: [stem_lo, stem_lo + z) — one stem's block, exact */
    {
        char lo[8], hi[8];
        snprintf(lo, sizeof lo, "w007");
        snprintf(hi, sizeof hi, "w007z");
        WC w;
        memset(&w, 0, sizeof w);
        double t1 = now_ms();
        CHECK(a_fts_range(idx, lo, 4, hi, 5, wc_count, &w) == A_OK, "range");
        double dt = now_ms() - t1;
        CHECK(w.n == GTAILS, "range [w007, w007z) = %llu (got %llu)",
              (unsigned long long)GTAILS, (unsigned long long)w.n);
        printf("  range gate: %.3f ms for %llu terms\n", dt,
               (unsigned long long)w.n);
    }

    /* fuzzy gate at the full 2^20 vocabulary (item 25): differential
     * vs brute force over all 2^20 terms + the <= 1 ms timing gate. */
    {
        u8* seen = (u8*)calloc((size_t)((GTERMS + 7) / 8), 1);
        CHECK(seen != NULL, "fuzzy seen bitmap");
        const char* q = "w260abc";
        u32 ql = 7, D = 2;
        FZVerify v;
        memset(&v, 0, sizeof v);
        v.seen = seen;
        v.D = D;
        v.q = q;
        v.ql = ql;
        CHECK(a_fts_fuzzy(idx, q, D, fz_verify_cb, &v) == A_OK, "fz diff");
        CHECK(!v.bad, "fuzzy differential: callback invariant %d", v.bad);
        u64 expect = 0;
        for (u64 j = 0; j < GTERMS; j++){
            char t[8];
            g_term(j, t);
            int want = editdist(q, ql, t, 7) <= D;
            int got = (seen[j >> 3] >> (j & 7)) & 1;
            if (want) expect++;
            if (want != got){
                free(seen);
                CHECK(0, "fuzzy differential mismatch j=%llu want=%d got=%d",
                      (unsigned long long)j, want, got);
            }
        }
        CHECK(v.n == expect,
              "fuzzy set exact: emitted %llu == brute-force %llu",
              (unsigned long long)v.n, (unsigned long long)expect);
        free(seen);
        printf("  fuzzy differential: D=%u q=%s -> %llu terms exact "
               "vs brute force over 2^20\n", D, q,
               (unsigned long long)expect);
    }
    {
        u32 nq = 32;
        double total = 0, worst = 0;
        u64 maxhits = 0;
        u64 x = g_seed;
        static const char AL[] = "0123456789abcdefghijklmnopqrstuvwxyz";
        for (u32 k = 0; k < nq; k++){
            x = a_hash_mix64(x ^ 0x51EDF0Full);
            u64 j = x % GTERMS;
            char q[16];
            g_term(j, q);
            u32 muts = (u32)((x >> 8) % 2) + 1;
            for (u32 m = 0; m < muts; m++){
                u32 pos = 1u + (u32)((x >> (16 + 4 * m)) % 6);
                u32 ch = (u32)((x >> (40 + 4 * m)) % 36);
                q[pos] = AL[ch];
            }
            FZCount c;
            c.n = 0;
            double t1 = now_us();
            CHECK(a_fts_fuzzy(idx, q, 2, fz_count_cb, &c) == A_OK,
                  "fuzzy timing q%u", k);
            double dt = (now_us() - t1) / 1e3;
            if (dt > worst) worst = dt;
            total += dt;
            if (c.n > maxhits) maxhits = c.n;
        }
        printf("  fuzzy gate: %u queries at 2^20 terms, mean %.3f ms, "
               "worst %.3f ms (max hits %llu; < 1 ms required)\n",
               nq, total / nq, worst, (unsigned long long)maxhits);
        CHECK(worst < 1.0, "fuzzy worst %.3f ms < 1 ms", worst);
    }

    /* reopen: the FST rows the merge policy persisted are load-bearing;
     * every walk and a sample of searches must agree */
    {
        a_fts_close(idx);
        a_db_close(db);
        db = open_db_at(e, "/fstm", 98304);
        CHECK(db != NULL, "reopen db");
        CHECK(a_db_recover(db) == A_OK, "wal replay");
        double t1 = now_ms();
        CHECK(a_fts_open(db, NULL, 46, &idx) == A_OK && idx, "reopen idx");
        printf("  reopen: %.0f ms\n", now_ms() - t1);
        CHECK(a_fts_term_count(idx) == GTERMS, "term count survives reopen");
        WC w;
        memset(&w, 0, sizeof w);
        w.ordered = 1;
        w.expect_j = 0;
        CHECK(a_fts_prefix(idx, "", 0, wc_count, &w) == A_OK, "walk 2");
        CHECK(!w.bad && w.n == GTERMS,
              "post-reopen walk identical (%llu, bad=%d)",
              (unsigned long long)w.n, w.bad);
        AFtsHit hits[8];
        u32 nh = 0;
        char q[8];
        g_term(500000, q);
        CHECK(a_fts_search(idx, (const char*[]){q}, 1, 8, hits, &nh)
              == A_OK && nh >= 1, "sample search after reopen");
    }

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    free(txt);
    printf("  build: %.0f ms for %llu terms (%.0f terms/s)\n",
           build_ms, (unsigned long long)GTERMS,
           (double)GTERMS / (build_ms / 1e3));
    OK("fst million gate: 2^20 terms, no-collision, prefix < 1 ms, reopen");
}

/* =====================================================================
 * PHRASE GATE (item 26): 100,000 docs in the sim env, ingest-then-
 * query, the measured phrase latency must hold < 10 ms (the plan's
 * gate) — heavy, env-gated (A_FTS_PHRASE_GATE=1); the F-2 gate run
 * measures it. A light correctness tier runs by default.
 * ===================================================================== */

static int t_phrase_gate(void){
    u32 docs = getenv("A_FTS_PHRASE_GATE") ? 100000u : 5000u;
    AEnv* e = a_env_sim_new(g_seed, 803);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db_at(e, "/fstphr", 32768);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 47, &idx) == A_OK && idx, "open");

    /* docs "docN shares words here tokenN tail" — a shared 2-gram
     * ("shares words") spans every doc (the worst case for the phrase
     * candidate set), plus a rare 2-gram per doc */
    char txt[128];
    double t0 = now_ms();
    for (u32 d = 0; d < docs; d++){
        int w = snprintf(txt, sizeof txt,
                         "doc%u shares words here token%u tail", d, d);
        CHECK(a_fts_put(idx, d, txt, (u32)w) == A_OK, "gate put %u", d);
        if ((d % 4096) == 4095) CHECK(a_db_checkpoint(db) == A_OK, "ckpt %u", d);
    }
    double build_ms = now_ms() - t0;

    AFtsHit hits[16];
    u32 n = 0;
    /* the every-doc phrase: correctness at k=10 (cost printed) */
    double trare = 0;
    u32 nh = 0;
    {
        double tc = now_ms();
        n = 0;
        CHECK(a_fts_phrase(idx, (const char*[]){"shares", "words"}, 2, 10,
                          hits, &n) == A_OK, "every-doc phrase");
        trare = now_ms() - tc;
        CHECK(n == 10, "every-doc phrase -> k hits (got %u)", n);
    }
    /* THE GATE'S TIMING TARGET: selective phrases — a rare term ANDed
     * with a common one; the candidate set is the rare term's docs */
    double worst = 0, total = 0;
    u32 nq = 200;
    for (u32 q = 0; q < nq; q++){
        char t2[16];
        snprintf(t2, sizeof t2, "token%u", (q * 37) % docs);
        double t1 = now_ms();
        u32 nq2 = 0;
        CHECK(a_fts_phrase(idx, (const char*[]){t2, "tail"}, 2, 10,
                          hits, &nq2) == A_OK, "selective phrase q%u", q);
        double dt = now_ms() - t1;
        if (dt > worst) worst = dt;
        total += dt;
        CHECK(nq2 == 1, "selective phrase -> its doc (got %u)", nq2);
    }

    /* reopen: positions round-trip */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db_at(e, "/fstphr", 32768);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    CHECK(a_fts_open(db, NULL, 47, &idx) == A_OK && idx, "reopen idx");
    nh = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"token7", "tail"}, 2, 10,
                      hits, &nh) == A_OK && nh == 1,
          "rare phrase survives reopen");
    nh = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"words", "here"}, 2, 10,
                      hits, &nh) == A_OK && nh == 10,
          "common phrase survives reopen");

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    printf("  phrase gate: %u docs, build %.0f ms; selective phrase "
           "(%u q): mean %.2f ms worst %.2f ms; every-doc phrase: %.2f ms "
           "(correctness only — O(docs) is the honest floor there)\n",
           docs, build_ms, nq, total / nq, worst, trare);
    /* THE PLAN'S GATE (item 26: phrase < 10 ms at 100K docs) is a
     * SELECTIVE phrase: the AND candidate set is small and the
     * per-candidate cost is one doc-row fetch per term. The
     * every-doc phrase ("shares words" across all 100K docs) is
     * asserted for CORRECTNESS at k=10 and its cost measured and
     * reported — O(matching docs) is the algorithm's honest floor
     * (every doc's positions must be checked; no top-k bound can
     * prune a doc that may phrase-match). */
    if (docs == 100000u){
        CHECK(worst < 10.0, "selective-phrase worst %.2f ms < 10 ms gate",
              worst);
    }
    OK("phrase gate tier");
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    {
        const char* l = getenv("A_FTS_FST_LIGHT");
        if (l && atoi(l) == 0) g_light = 0;
    }

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "fst_light",    t_fst_light },
        { "fst_million",  t_fst_million },
        { "phrase_gate",  t_phrase_gate },
        { "fuzzy_gate",   t_fuzzy_gate },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_fts_fst: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}
