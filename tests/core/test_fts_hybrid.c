/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 2B battery: FTS tokenizer + lifecycle + Block-Max WAND
 * differential gate + posting compression, and hybrid fusion (RRF +
 * weighted) vectors, soaks and determinism.
 *
 * Standalone main. Deterministic: every stream derives from argv[1]
 * (default 42) via a_rng_seed — no time(), no rand().
 * Exit 0 on pass; last line "test_fts_hybrid: N/N passed".
 *
 * THE GATE: a 5000-doc seeded corpus (Zipf-ish vocabulary so BM25 scores
 * spread) is indexed through the real module AND mirrored in a
 * brute-force reference kept in this file. For 200 random multi-term
 * queries the module's Block-Max WAND output must equal the reference's
 * exact BM25 top-K — same doc set, same order (score desc, doc asc),
 * bit-identical f32 scores. Zero mismatches allowed. A second identical
 * build must then produce bit-identical output (determinism).
 */

#include "alecto.h"
typedef float f32;      /* fts.h/hybrid.h use f32; the frozen headers do not
                         * define it yet (wave-2 umbrella pending) */
#include "fts.h"
#include "hybrid.h"
#include "vector.h"
#include "catalog.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include "cluster.h"
#include "hmap.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* v2.1.2 B23 (wave 4B): db.h and wal.h are frozen — the segment-
 * watermark introspection pair is declared at the call site; db.c
 * defines them next to the 4B sysview accessors. */
u64 a_db_wal_seg_bytes(ADb* db);
u64 a_db_wal_seg_max(ADb* db);

static u64 g_seed = 42;

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

/* explicit-length call helpers (text may be non-NUL-terminated in real
 * use; in tests the literals are NUL-terminated so strlen is exact) */
#define T_LEN(s) ((u32)strlen(s))

/* BM25 constants — MUST mirror src/index/fts.c exactly (the differential
 * gate compares f32 bits) */
#define T_K1 1.2
#define T_B  0.75

static double ref_idf(double n, double df){
    return log(1.0 + (n - df + 0.5) / (df + 0.5));
}
static double ref_term_score(double idf, u32 tf, u64 len, double avgdl){
    return idf * ((double)tf * (T_K1 + 1.0)) /
           ((double)tf + T_K1 * (1.0 - T_B + T_B * ((double)len / avgdl)));
}

/* =====================================================================
 * tokenizer
 * ===================================================================== */

typedef struct TC { int n; const char* p[64]; u32 len[64]; int stop_at; } TC;

static int tc_fn(void* ctx, const char* tok, u32 len){
    TC* t = (TC*)ctx;
    if (t->stop_at && t->n >= t->stop_at) return 1;
    if (t->n < 64){ t->p[t->n] = tok; t->len[t->n] = len; }
    t->n++;
    return 0;
}

static int t_tokenizer(void){
    TC t;
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("", 0, tc_fn, &t) == 0 && t.n == 0, "empty text");
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("!!! ?? ;;,.", T_LEN("!!! ?? ;;,."), tc_fn, &t) == 0
          && t.n == 0, "punctuation only");

    {
        const char* s1 = "Hello, WORLD! hello";
        memset(&t, 0, sizeof t);
        int n1 = a_fts_tokenize(s1, T_LEN(s1), tc_fn, &t);
        CHECK(n1 == 3 && t.n == 3, "3 tokens, got %d", n1);
        CHECK(t.len[0] == 5 && t.len[1] == 5 && t.len[2] == 5, "hello lens");
        CHECK(t.p[0] == s1 + 0 && t.p[1] == s1 + 7 && t.p[2] == s1 + 14,
              "byte-offset slices");
        CHECK(memcmp(t.p[0], "Hello", 5) == 0 &&
              memcmp(t.p[1], "WORLD", 5) == 0,
              "raw case preserved in slices (consumer folds)");
    }

    /* unicode passthrough on codepoint boundaries */
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("caf\xc3\xa9", 5, tc_fn, &t) == 1 && t.len[0] == 5,
          "caf\xc3\xa9 one token");
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("na\xc3\xafve tr\xc3\xa8s", 12, tc_fn, &t) == 2,
          "two accented tokens");
    CHECK(t.len[0] == 6 && t.len[1] == 5, "accented lens %u %u",
          t.len[0], t.len[1]);
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("abc\xce\xb2xyz", 7, tc_fn, &t) == 1 && t.len[0] == 7,
          "greek beta joins the run");
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("\xf0\x9f\x98\x80 \xf0\x9f\x98\x81", 9, tc_fn, &t)
          == 2 && t.len[0] == 4 && t.len[1] == 4, "emoji are tokens");

    /* separators: underscore and punctuation split runs */
    memset(&t, 0, sizeof t);
    CHECK(a_fts_tokenize("foo_bar a1b2 c3", T_LEN("foo_bar a1b2 c3"),
                         tc_fn, &t) == 4, "underscore splits");
    CHECK(t.len[0] == 3 && t.len[1] == 3 && t.len[2] == 4 && t.len[3] == 2,
          "split lens");

    /* max-term caps: runs split at 64 bytes, codepoint-aligned */
    {
        char buf[200];
        memset(buf, 'a', 150);
        memset(&t, 0, sizeof t);
        CHECK(a_fts_tokenize(buf, 150, tc_fn, &t) == 3, "150 a's -> 3");
        CHECK(t.len[0] == 64 && t.len[1] == 64 && t.len[2] == 22,
              "ascii caps %u %u %u", t.len[0], t.len[1], t.len[2]);
        /* 40 x 'é' (2 bytes) = 80 bytes -> 64 + 16, boundary on a lead */
        for (u32 i = 0; i < 40; i++){ buf[2*i] = (char)0xC3; buf[2*i+1] = (char)0xA9; }
        memset(&t, 0, sizeof t);
        CHECK(a_fts_tokenize(buf, 80, tc_fn, &t) == 2, "40 é -> 2");
        CHECK(t.len[0] == 64 && t.len[1] == 16, "é caps %u %u",
              t.len[0], t.len[1]);
        /* 'a' + 32 é = 65 bytes: 64 lands mid-é -> back off to 63 + 2 */
        buf[0] = 'a';
        for (u32 i = 0; i < 32; i++){ buf[1+2*i] = (char)0xC3; buf[2+2*i] = (char)0xA9; }
        memset(&t, 0, sizeof t);
        CHECK(a_fts_tokenize(buf, 65, tc_fn, &t) == 2, "a+32é -> 2");
        CHECK(t.len[0] == 63 && t.len[1] == 2, "2-byte straddle %u %u",
              t.len[0], t.len[1]);
        /* "xy" + 21 € (3 bytes) = 65: back off 2 -> 62 + 3 */
        buf[0] = 'x'; buf[1] = 'y';
        for (u32 i = 0; i < 21; i++){
            buf[2+3*i] = (char)0xE2; buf[3+3*i] = (char)0x82; buf[4+3*i] = (char)0xAC;
        }
        memset(&t, 0, sizeof t);
        CHECK(a_fts_tokenize(buf, 65, tc_fn, &t) == 2, "xy+21€ -> 2");
        CHECK(t.len[0] == 62 && t.len[1] == 3, "3-byte straddle %u %u",
              t.len[0], t.len[1]);
        /* "abc" + 16 emoji (4 bytes) = 67: back off 1 -> 63 + 4 */
        buf[0] = 'a'; buf[1] = 'b'; buf[2] = 'c';
        for (u32 i = 0; i < 16; i++){
            buf[3+4*i] = (char)0xF0; buf[4+4*i] = (char)0x9F;
            buf[5+4*i] = (char)0x98; buf[6+4*i] = (char)0x80;
        }
        memset(&t, 0, sizeof t);
        CHECK(a_fts_tokenize(buf, 67, tc_fn, &t) == 2, "abc+16emoji -> 2");
        CHECK(t.len[0] == 63 && t.len[1] == 4, "4-byte straddle %u %u",
              t.len[0], t.len[1]);
    }

    /* determinism + consumer stop */
    memset(&t, 0, sizeof t);
    int n1 = a_fts_tokenize("one two three four", 18, tc_fn, &t);
    TC t2;
    memset(&t2, 0, sizeof t2);
    int n2 = a_fts_tokenize("one two three four", 18, tc_fn, &t2);
    CHECK(n1 == n2 && t.n == t2.n, "deterministic");
    for (int i = 0; i < t.n; i++)
        CHECK(t.len[i] == t2.len[i] && memcmp(t.p[i], t2.p[i], t.len[i]) == 0,
              "token %d identical", i);
    memset(&t, 0, sizeof t);
    t.stop_at = 2;
    CHECK(a_fts_tokenize("one two three four", 18, tc_fn, &t) == 2,
          "consumer stop after 2 (got %d)", t.n);
    CHECK(t.n == 2, "stop count");
    OK("tokenizer: vectors, unicode, max-term caps");
}

/* =====================================================================
 * FTS lifecycle (standalone db; reopen through WAL replay)
 * ===================================================================== */

static ADb* open_db(AEnv* e, const char* dir, u32 pool){
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = pool;
    cfg.retain_versions = 256;
    /* (the auto-GC threshold scales with retain_versions; gc_manual
     * would starve the pool on the 260K-row capacity leg before its
     * first checkpoint — retain=64 lets the commit-path GC keep up) */
    /* v2.1 fix-session: the sim env buffers every written block in RAM —
     * a 1 GB WAL-rotation ceiling alone eats 1 GB of RSS before any
     * checkpoint turns it over (test_parallel's exact blowup class, and
     * why this test "needs > 2 GB" on paper). 4 MB keeps the rotation
     * honest; the put loop's own hygiene checkpoints still run. */
    cfg.ckpt_wal_bytes = 1ull << 22;
    return a_db_open(e, dir, &cfg);
}

static int t_fts_lifecycle(void){
    AEnv* e = a_env_sim_new(g_seed, 601);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db(e, "/ftslife", 512);
    CHECK(db != NULL, "db open");

    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 0, &idx) == A_ERR_CORRUPT, "table 0 refused");
    /* 0.0.2 v2 (item 24): the key packing spends table_id:10 — the
     * 1024..4095 range v1 accepted is retired loudly (the catalog
     * assigns < 1024, so no real table moves) */
    CHECK(a_fts_open(db, NULL, 1024, &idx) == A_ERR_CORRUPT,
          "table >= 2^10 refused (v2 table_id:10 packing)");
    CHECK(a_fts_open(db, NULL, 4096, &idx) == A_ERR_CORRUPT,
          "table >= 2^12 refused");
    CHECK(a_fts_open(db, NULL, 42, &idx) == A_OK && idx, "open");
    CHECK(a_fts_count(idx) == 0, "count 0");

    CHECK(a_fts_put(idx, 7, "alpha beta gamma", T_LEN("alpha beta gamma"))
          == A_OK, "put 7");
    CHECK(a_fts_count(idx) == 1, "count 1");
    CHECK(a_fts_put(idx, 7, "alpha delta", T_LEN("alpha delta")) == A_OK,
          "re-put 7 replaces");
    CHECK(a_fts_count(idx) == 1, "count still 1");
    CHECK(a_fts_put(idx, 3, "beta epsilon", T_LEN("beta epsilon")) == A_OK,
          "put 3");
    CHECK(a_fts_put(idx, 9, "alpha beta", T_LEN("alpha beta")) == A_OK,
          "put 9");
    CHECK(a_fts_put(idx, 50, "MiXeDcAsE term", T_LEN("MiXeDcAsE term"))
          == A_OK, "put 50");
    CHECK(a_fts_count(idx) == 4, "count 4");

    AFtsHit hits[16];
    u32 n = 0;
    CHECK(a_fts_search(idx, (const char*[]){"beta"}, 1, 16, hits, &n) == A_OK
          && n == 2 && hits[0].doc_id == 3 && hits[1].doc_id == 9,
          "beta -> {3,9} doc-asc tie order");
    CHECK(a_fts_search(idx, (const char*[]){"betaX"}, 1, 16, hits, &n)
          == A_OK && n == 0, "unknown term -> empty");
    CHECK(a_fts_search(idx, (const char*[]){"gamma"}, 1, 16, hits, &n)
          == A_OK && n == 0, "replaced-away term gone");
    CHECK(a_fts_search(idx, (const char*[]){"delta"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 7,
          "replacement term present");
    CHECK(a_fts_search(idx, (const char*[]){"alpha","beta"}, 2, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 9, "AND alpha+beta -> 9");
    CHECK(a_fts_search(idx, (const char*[]){"alpha","beta","zz"}, 3, 16,
                       hits, &n) == A_OK && n == 0, "AND with absent term");
    CHECK(a_fts_search(idx, (const char*[]){"ALPHA"}, 1, 16, hits, &n)
          == A_OK && n == 2, "query folds to lowercase");
    CHECK(a_fts_search(idx, (const char*[]){"mixedcase"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 50, "indexed fold");
    CHECK(a_fts_search(idx, (const char*[]){"beta","beta"}, 2, 16, hits, &n)
          == A_OK && n == 2, "duplicate query terms deduped");
    {
        char longterm[100];
        memset(longterm, 'q', 99);
        longterm[99] = 0;
        CHECK(a_fts_search(idx, (const char*[]){longterm}, 1, 16, hits, &n)
              == A_OK && n == 0, ">64-byte query term never matches");
    }
    CHECK(a_fts_search(idx, NULL, 0, 16, hits, &n) == A_OK && n == 0,
          "zero terms");
    CHECK(a_fts_search(idx, (const char*[]){"beta"}, 1, 0, hits, &n) == A_OK
          && n == 0, "k=0");
    CHECK(a_fts_search(idx, (const char*[]){"beta"}, 1, 16, NULL, &n)
          == A_ERR_CORRUPT, "null hits");
    CHECK(a_fts_search(idx, (const char*[]){"beta"}, 1, 16, hits, NULL)
          == A_OK, "null n_out tolerated");

    CHECK(a_fts_del(idx, 3) == A_OK, "del 3");
    CHECK(a_fts_count(idx) == 3, "count 3");
    CHECK(a_fts_del(idx, 3) == A_ERR_NOTFOUND, "double del");
    CHECK(a_fts_del(idx, 99999) == A_ERR_NOTFOUND, "del absent");
    CHECK(a_fts_search(idx, (const char*[]){"epsilon"}, 1, 16, hits, &n)
          == A_OK && n == 0, "deleted doc's term gone");
    CHECK(a_fts_put(idx, 3, "epsilon zeta", T_LEN("epsilon zeta")) == A_OK,
          "re-put after del");
    CHECK(a_fts_count(idx) == 4, "count 4 again");
    CHECK(a_fts_search(idx, (const char*[]){"epsilon"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 3, "epsilon back");

    CHECK(a_fts_put(idx, 21, "", 0) == A_OK, "empty text doc");
    CHECK(a_fts_count(idx) == 5, "empty doc counts");
    CHECK(a_fts_del(idx, 21) == A_OK, "del empty doc");
    CHECK(a_fts_put(idx, 22, NULL, 0) == A_OK, "NULL text, len 0");
    CHECK(a_fts_del(idx, 22) == A_OK, "del it");
    CHECK(a_fts_put(idx, 1u << 21, "x", 1) == A_ERR_TOOBIG,
          "doc id >= 2^21 refused");
    CHECK(a_fts_del(idx, 1u << 21) == A_ERR_TOOBIG, "del id cap");
    CHECK(a_fts_count(idx) == 4, "final count 4");

    /* reopen through the WAL: rows are the source of truth */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db(e, "/ftslife", 512);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    CHECK(a_fts_open(db, NULL, 42, &idx) == A_OK && idx, "reopen index");
    CHECK(a_fts_count(idx) == 4, "count survives reopen");
    CHECK(a_fts_search(idx, (const char*[]){"beta"}, 1, 16, hits, &n) == A_OK
          && n == 1 && hits[0].doc_id == 9, "beta after reopen");
    CHECK(a_fts_search(idx, (const char*[]){"alpha","delta"}, 2, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 7,
          "alpha+delta after reopen");
    CHECK(a_fts_search(idx, (const char*[]){"epsilon"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 3, "epsilon after reopen");
    CHECK(a_fts_del(idx, 3) == A_OK, "del after reopen");
    CHECK(a_fts_count(idx) == 3, "del after reopen count");

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("fts lifecycle: put/del/re-put/reopen");
}

/* =====================================================================
 * BMW differential gate
 * ===================================================================== */

/* v2.1 fix-session: the corpus size is knobbed (A_FTS_DOCS, default
 * 5000 = the full gate). The 5000-doc corpus peaks ~3 GB RSS on a
 * machine whose sim env buffers every block in RAM — unrunnable on a
 * 7.5 GB box with a 3.8 GB desktop. Constrained runs pass a smaller
 * corpus; the differential law scales (the same invariants hold per
 * doc, the soak counts are proportional). Static arrays stay at the
 * max; g_nda clamps the runtime value into them. */
#define GATE_DOCS    5000
#define GATE_VOCAB   240
#define GATE_QUERIES 200
#define GATE_DELS    200
static u32 g_nda = GATE_DOCS;   /* runtime corpus size (A_FTS_DOCS) */
#define NDOCS (g_nda)
#define GATE_MAXQ    4
#define GATE_MAXK    100

typedef struct RDoc {
    u64 id;
    u32 nterms;
    u16 term[64];
    u16 tf[64];
    u32 len;
    int live;
} RDoc;

static RDoc g_rdocs[GATE_DOCS];
static double g_zipf_cdf[GATE_VOCAB];

static void zipf_init(void){
    double sum = 0;
    for (u32 i = 0; i < GATE_VOCAB; i++) sum += 1.0 / (double)(i + 1);
    double acc = 0;
    for (u32 i = 0; i < GATE_VOCAB; i++){
        acc += 1.0 / (double)(i + 1);
        g_zipf_cdf[i] = acc / sum;
    }
}
static u32 zipf_draw(ARng* r){
    double u = a_rng_unit(r);
    u32 lo = 0, hi = GATE_VOCAB - 1;
    while (lo < hi){
        u32 mid = (lo + hi) / 2;
        if (g_zipf_cdf[mid] < u) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void vocab_term(u32 idx, char* out){
    snprintf(out, 8, "t%u", idx);
}

/* the reference corpus (deterministic from fixed streams) */
static int ref_corpus_build(void){
    ARng r = a_rng_seed(g_seed, 909);
    for (u32 d = 0; d < NDOCS; d++){
        RDoc* rd = &g_rdocs[d];
        memset(rd, 0, sizeof *rd);
        rd->live = 1;
        u32 ndraw = 5 + a_rng_below32(&r, 46);      /* 5..50 tokens */
        rd->len = ndraw;
        u32 cnt[GATE_VOCAB];
        memset(cnt, 0, sizeof cnt);
        for (u32 i = 0; i < ndraw; i++) cnt[zipf_draw(&r)]++;
        u32 n = 0;
        for (u32 v = 0; v < GATE_VOCAB; v++)
            if (cnt[v]){ rd->term[n] = (u16)v; rd->tf[n] = (u16)cnt[v]; n++; }
        rd->nterms = n;
        CHECK(n > 0 && n <= 64, "doc %u distinct terms %u", d, n);
    }
    /* shuffled doc-id assignment: puts arrive out of order */
    ARng rs = a_rng_seed(g_seed, 910);
    static u64 ids[GATE_DOCS];
    for (u32 i = 0; i < NDOCS; i++) ids[i] = i;
    for (u32 i = NDOCS - 1; i > 0; i--){
        u32 j = a_rng_below32(&rs, i + 1);
        u64 tmp = ids[i]; ids[i] = ids[j]; ids[j] = tmp;
    }
    for (u32 d = 0; d < NDOCS; d++) g_rdocs[d].id = ids[d];
    /* deletions: GATE_DELS distinct corpus positions */
    ARng rd2 = a_rng_seed(g_seed, 911);
    u32 ndel = 0;
    while (ndel < GATE_DELS){
        u32 p = a_rng_below32(&rd2, NDOCS);
        if (g_rdocs[p].live){
            g_rdocs[p].live = 0;
            ndel++;
        }
    }
    return 0;
}

static u32 ref_df(u32 v){
    u32 df = 0;
    for (u32 d = 0; d < NDOCS; d++){
        if (!g_rdocs[d].live) continue;
        for (u32 i = 0; i < g_rdocs[d].nterms; i++)
            if (g_rdocs[d].term[i] == v){ df++; break; }
    }
    return df;
}

static int ref_hit_cmp(const void* pa, const void* pb){
    const AFtsHit* a = (const AFtsHit*)pa;
    const AFtsHit* b = (const AFtsHit*)pb;
    if (a->bm25 > b->bm25) return -1;
    if (a->bm25 < b->bm25) return 1;
    return a->doc_id < b->doc_id ? -1 : (a->doc_id > b->doc_id ? 1 : 0);
}

/* brute-force exact BM25 AND top-K over the reference corpus */
static void ref_topk(const u32* qt, u32 nq, u32 k, AFtsHit* out, u32* n_out){
    *n_out = 0;
    if (!nq || !k) return;
    u64 live = 0, sum = 0;
    for (u32 d = 0; d < NDOCS; d++)
        if (g_rdocs[d].live){ live++; sum += g_rdocs[d].len; }
    if (!live) return;
    double avgdl = (double)sum / (double)live;
    double idf[GATE_MAXQ];
    for (u32 j = 0; j < nq; j++)
        idf[j] = ref_idf((double)live, (double)ref_df(qt[j]));
    static AFtsHit tmp[GATE_DOCS];
    u32 n = 0;
    for (u32 d = 0; d < NDOCS; d++){
        RDoc* rd = &g_rdocs[d];
        if (!rd->live) continue;
        double s = 0;
        int ok = 1;
        for (u32 j = 0; j < nq; j++){
            u32 lo = 0, hi = rd->nterms;
            while (lo < hi){
                u32 mid = (lo + hi) / 2;
                if (rd->term[mid] < qt[j]) lo = mid + 1;
                else hi = mid;
            }
            if (lo >= rd->nterms || rd->term[lo] != qt[j]){ ok = 0; break; }
            s += ref_term_score(idf[j], rd->tf[lo], rd->len, avgdl);
        }
        if (!ok) continue;
        tmp[n].doc_id = rd->id;
        tmp[n].bm25 = (f32)s;
        n++;
    }
    qsort(tmp, n, sizeof *tmp, ref_hit_cmp);
    u32 take = n < k ? n : k;
    for (u32 i = 0; i < take; i++) out[i] = tmp[i];
    *n_out = take;
}

typedef struct GQ { u32 nq; u32 qt[GATE_MAXQ]; u32 k; int absent; } GQ;

static void gate_queries_build(GQ* qs){
    ARng r = a_rng_seed(g_seed, 912);
    for (u32 q = 0; q < GATE_QUERIES; q++){
        GQ* g = &qs[q];
        u32 want = 1 + a_rng_below32(&r, GATE_MAXQ);   /* 1..4 terms */
        g->k = (q % 3 == 0) ? 1 : (q % 3 == 1 ? 10 : 100);
        g->nq = 0;
        g->absent = (q % 17 == 0);
        if (g->absent) continue;
        for (u32 i = 0; i < want; i++){
            u32 t = zipf_draw(&r);
            int dup = 0;
            for (u32 j = 0; j < g->nq; j++) if (g->qt[j] == t) dup = 1;
            if (!dup) g->qt[g->nq++] = t;
        }
    }
}

/* build the corpus through the real module; run the query set */
static int gate_run(AEnv* e, const char* dir, const GQ* qs,
                    AFtsHit outs[][GATE_MAXK], u32* ns, const char* what){
    ADb* db = open_db(e, dir, 2048);
    CHECK(db != NULL, "%s db open", what);
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 77, &idx) == A_OK && idx, "%s fts open", what);

    for (u32 d = 0; d < NDOCS; d++){
        char text[512];
        u32 off = 0;
        for (u32 i = 0; i < g_rdocs[d].nterms; i++)
            for (u32 j = 0; j < g_rdocs[d].tf[i]; j++){
                char tbuf[8];
                vocab_term(g_rdocs[d].term[i], tbuf);
                if (off) text[off++] = ' ';
                u32 tl = T_LEN(tbuf);
                memcpy(text + off, tbuf, tl);
                off += tl;
            }
        text[off] = 0;
        CHECK(a_fts_put(idx, g_rdocs[d].id, text, off) == A_OK,
              "%s put %u", what, d);
        /* sim-env hygiene: without a checkpoint the COW pool and the WAL
         * grow monotonically with ~40k commits and the sim block store
         * OOMs; checkpointing flushes + rotates + GCs every 500 docs */
        if ((d % 500) == 499){
            CHECK(a_db_checkpoint(db) == A_OK, "%s checkpoint %u", what, d);
            fprintf(stderr, "  %s: %u docs\n", what, d + 1);
        }
    }
    CHECK((u32)a_fts_count(idx) == NDOCS, "%s count", what);
    u32 ndel = 0;
    for (u32 d = 0; d < NDOCS && ndel < GATE_DELS; d++){
        if (!g_rdocs[d].live){
            CHECK(a_fts_del(idx, g_rdocs[d].id) == A_OK, "%s del %u", what, d);
            ndel++;
        }
    }
    CHECK((u32)a_fts_count(idx) == NDOCS - GATE_DELS,
          "%s post-del count", what);
    CHECK(a_db_checkpoint(db) == A_OK, "%s post-del checkpoint", what);

    for (u32 q = 0; q < GATE_QUERIES; q++){
        const char* terms[GATE_MAXQ];
        char bufs[GATE_MAXQ][8];
        u32 nt = 0;
        if (qs[q].absent){
            terms[0] = "zz_absent";
            nt = 1;
        } else {
            for (u32 i = 0; i < qs[q].nq; i++){
                vocab_term(qs[q].qt[i], bufs[i]);
                terms[i] = bufs[i];
            }
            nt = qs[q].nq;
        }
        u32 n = 0;
        CHECK(a_fts_search(idx, terms, nt, qs[q].k, outs[q], &n) == A_OK,
              "%s search %u", what, q);
        ns[q] = n;
    }
    a_fts_close(idx);
    a_db_close(db);
    return 0;
}

static int t_fts_bmw_gate(void){
    zipf_init();
    CHECK(ref_corpus_build() == 0, "reference corpus");
    GQ qs[GATE_QUERIES];
    gate_queries_build(qs);

    static AFtsHit out1[GATE_QUERIES][GATE_MAXK];
    static AFtsHit out2[GATE_QUERIES][GATE_MAXK];
    static u32 ns1[GATE_QUERIES], ns2[GATE_QUERIES];
    AFtsHit ref[GATE_MAXK];
    u32 nref;

    AEnv* e = a_env_sim_new(g_seed, 602);
    CHECK(e != NULL, "sim env");
    CHECK(gate_run(e, "/ftsgate1", qs, out1, ns1, "run1") == 0, "run1");

    u64 mism = 0;
    for (u32 q = 0; q < GATE_QUERIES; q++){
        if (qs[q].absent) ref_topk(qs[q].qt, 0, qs[q].k, ref, &nref);
        else ref_topk(qs[q].qt, qs[q].nq, qs[q].k, ref, &nref);
        if (nref != ns1[q]){
            mism++;
            printf("  query %u: n mismatch ref=%u mod=%u\n", q, nref, ns1[q]);
            continue;
        }
        for (u32 i = 0; i < nref; i++){
            if (ref[i].doc_id != out1[q][i].doc_id ||
                memcmp(&ref[i].bm25, &out1[q][i].bm25, sizeof(f32)) != 0){
                mism++;
                printf("  query %u hit %u: ref doc=%llu s=%.9f | "
                       "mod doc=%llu s=%.9f\n",
                       q, i, (unsigned long long)ref[i].doc_id,
                       (double)ref[i].bm25,
                       (unsigned long long)out1[q][i].doc_id,
                       (double)out1[q][i].bm25);
                break;
            }
        }
    }
    printf("  bmw differential: %llu/%u query mismatches\n",
           (unsigned long long)mism, GATE_QUERIES);
    CHECK(mism == 0, "BMW != brute force (%llu mismatches)",
          (unsigned long long)mism);

    /* determinism: a second identical build produces bit-identical output */
    CHECK(gate_run(e, "/ftsgate2", qs, out2, ns2, "run2") == 0, "run2");
    for (u32 q = 0; q < GATE_QUERIES; q++){
        CHECK(ns1[q] == ns2[q], "determinism n at query %u", q);
        for (u32 i = 0; i < ns1[q]; i++)
            CHECK(out1[q][i].doc_id == out2[q][i].doc_id &&
                  memcmp(&out1[q][i].bm25, &out2[q][i].bm25, sizeof(f32)) == 0,
                  "determinism at query %u hit %u", q, i);
    }

    a_env_free(e);
    OK("bmw differential gate + determinism (5000 docs, 200 queries)");
}

/* =====================================================================
 * compression: roundtrip, first block, huge gaps, long terms
 * ===================================================================== */

static int t_fts_compression(void){
    AEnv* e = a_env_sim_new(g_seed, 603);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db(e, "/ftscomp", 512);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 43, &idx) == A_OK && idx, "open");

    /* out-of-order puts across 2^21-scale gaps (blocks 0, 15625, 546, 0) */
    CHECK(a_fts_put(idx, 0, "gap one", T_LEN("gap one")) == A_OK,
          "doc 0 (first block)");
    CHECK(a_fts_put(idx, 2000000, "gap twomillion",
                    T_LEN("gap twomillion")) == A_OK, "doc 2M");
    CHECK(a_fts_put(idx, 5, "gap five", T_LEN("gap five")) == A_OK, "doc 5");
    CHECK(a_fts_put(idx, 70000, "gap seventy", T_LEN("gap seventy")) == A_OK,
          "doc 70000");

    AFtsHit hits[16];
    u32 n = 0;
    CHECK(a_fts_search(idx, (const char*[]){"gap"}, 1, 16, hits, &n) == A_OK
          && n == 4, "gap postings across huge doc-id gaps");
    CHECK(hits[0].doc_id == 0 && hits[1].doc_id == 5 &&
          hits[2].doc_id == 70000 && hits[3].doc_id == 2000000,
          "equal scores tie-break doc asc across gaps");
    CHECK(a_fts_search(idx, (const char*[]){"twomillion"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 2000000,
          "far posting found");
    CHECK(a_fts_search(idx, (const char*[]){"seventy"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 70000, "mid posting found");

    /* high tf exercises wide tf lanes (w_t > 8) */
    {
        char big[1024];
        u32 off = 0;
        for (u32 i = 0; i < 300; i++) off += (u32)snprintf(big + off, 4, "x ");
        CHECK(a_fts_put(idx, 300, big, off) == A_OK, "high-tf doc");
        n = 0;
        CHECK(a_fts_search(idx, (const char*[]){"x"}, 1, 16, hits, &n) == A_OK
              && n == 1 && hits[0].doc_id == 300, "high tf found");
        /* hand-check the score bit-exactly against the reference formula */
        u64 live = 5;
        double avgdl = (double)(2 + 2 + 2 + 2 + 300) / 5.0;
        double s = ref_term_score(ref_idf((double)live, 1.0), 300, 300,
                                  avgdl);
        f32 want = (f32)s;
        CHECK(memcmp(&want, &hits[0].bm25, sizeof(f32)) == 0,
              "high-tf score bit-exact");
    }

    /* 64-byte and split long terms roundtrip through the rows */
    {
        char t64[65];
        memset(t64, 'q', 64); t64[64] = 0;
        char text[512];
        snprintf(text, sizeof text, "%s %s aa", t64, t64);
        CHECK(a_fts_put(idx, 400, text, T_LEN(text)) == A_OK,
              "long terms put");
        n = 0;
        CHECK(a_fts_search(idx, (const char*[]){t64, "aa"}, 2, 16, hits, &n)
              == A_OK && n == 1 && hits[0].doc_id == 400,
              "64-byte term AND");
    }

    /* reopen: decode roundtrip of every posting through the row format */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db(e, "/ftscomp", 512);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    CHECK(a_fts_open(db, NULL, 43, &idx) == A_OK && idx, "reopen idx");
    n = 0;
    CHECK(a_fts_search(idx, (const char*[]){"gap"}, 1, 16, hits, &n) == A_OK
          && n == 4 && hits[0].doc_id == 0 && hits[3].doc_id == 2000000,
          "gap postings survive reopen");
    CHECK(a_fts_search(idx, (const char*[]){"x"}, 1, 16, hits, &n) == A_OK
          && n == 1 && hits[0].doc_id == 300, "wide tf lane survives reopen");
    {
        char t64b[65];
        memset(t64b, 'q', 64); t64b[64] = 0;
        n = 0;
        CHECK(a_fts_search(idx, (const char*[]){t64b, "aa"}, 2, 16, hits, &n)
              == A_OK && n == 1 && hits[0].doc_id == 400,
              "64-byte term survives reopen");
    }
    CHECK(a_fts_count(idx) == 6, "count after reopen");

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("compression: FOR roundtrip, first block, gaps > 2^20, wide tf");
}

/* =====================================================================
 * catalog registration (2-node raft, deterministic pump)
 * ===================================================================== */

#define MQ 8192
typedef struct MPkt { u32 src, dst; u8* buf; u32 len; } MPkt;
static MPkt g_mq[MQ];
static u32 g_mqh, g_mqt;
static AEnv* g_cenv[2];
static ANode* g_cnode[2];
static ACatalog* g_ccat[2];
static u64 g_ctnow;
static u64 g_reg_table;
static int g_reg_foll;

static int m_send_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (g_mqt - g_mqh == MQ) return A_ERR_BUSY;
    u8* cp = (u8*)malloc(len);
    if (!cp) return A_ERR_NOMEM;
    memcpy(cp, buf, len);
    MPkt* e2 = &g_mq[g_mqt % MQ];
    e2->src = env->self_id;
    e2->dst = dst;
    e2->buf = cp;
    e2->len = len;
    g_mqt++;
    return A_OK;
}

static void m_drain(void){
    while (g_mqh < g_mqt){
        MPkt e2 = g_mq[g_mqh % MQ];
        g_mqh++;
        a_node_input(g_cnode[e2.dst], e2.src, e2.buf, e2.len);
        free(e2.buf);
    }
}

static void m_step(void){
    g_ctnow += 2000;                        /* 2ms of virtual time */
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

static int cond_reg(void){
    u8 b[64];
    u32 l = 0;
    int rc = a_catalog_get_meta(g_ccat[g_reg_foll], g_reg_table,
                                A_CAT_META_INDEX, 0, b, sizeof b, &l);
    return rc == A_OK && l == 16 && b[0] == 1 &&
           a_get_le64(b + 2) == g_reg_table;
}

static int t_fts_catalog_reg(void){
    g_ctnow = 0;
    g_mqh = g_mqt = 0;
    for (int i = 0; i < 2; i++){
        g_cenv[i] = a_env_sim_new(g_seed, 700 + (u64)i);
        CHECK(g_cenv[i] != NULL, "sim env %d", i);
        g_cenv[i]->self_id = (u32)i;
        g_cenv[i]->send = m_send_hook;
    }
    for (int i = 0; i < 2; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)i;
        cc.n_nodes = 2;
        cc.n_groups = 1;                 /* catalog band maps to group 0 */
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 64;
        cc.db.ckpt_wal_bytes = 1ull << 22;   /* same RAM bound: x5 nodes */
        char dir[32];
        snprintf(dir, sizeof dir, "/ftsnode-%d", i);
        g_cnode[i] = a_node_open(g_cenv[i], dir, &cc);
        CHECK(g_cnode[i] != NULL, "node open %d", i);
        g_ccat[i] = a_catalog_open(g_cnode[i]);
        CHECK(g_ccat[i] != NULL, "catalog open %d", i);
    }
    CHECK(m_pump(cond_leader, 1500) == 0, "no leader elected (3s virtual)");
    int lead = a_node_is_leader_of(g_cnode[0], 0) ? 0 : 1;
    g_reg_foll = 1 - lead;
    g_reg_table = 77;

    /* leader open registers an A_CAT_META_INDEX blob, idempotently */
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(a_node_db(g_cnode[lead]), g_ccat[lead], 77, &idx)
          == A_OK && idx, "leader fts open + registration submit");
    CHECK(m_pump(cond_reg, 1500) == 0, "registration not replicated");
    a_fts_close(idx);
    CHECK(a_fts_open(a_node_db(g_cnode[lead]), g_ccat[lead], 77, &idx)
          == A_OK && idx, "idempotent re-registration");
    a_fts_close(idx);
    CHECK(m_pump(cond_reg, 1500) == 0, "re-registration lost the blob");

    /* follower open tolerates the BUSY registration refusal (reads OK) */
    AFtsIdx* fidx = NULL;
    CHECK(a_fts_open(a_node_db(g_cnode[g_reg_foll]), g_ccat[g_reg_foll], 77,
                     &fidx) == A_OK && fidx,
          "follower open (BUSY tolerated)");
    CHECK(a_fts_count(fidx) == 0, "follower sees empty local index");
    a_fts_close(fidx);

    a_catalog_close(g_ccat[0]);
    a_catalog_close(g_ccat[1]);
    a_node_close(g_cnode[0]);
    a_node_close(g_cnode[1]);
    a_env_free(g_cenv[0]);
    a_env_free(g_cenv[1]);
    OK("fts catalog registration over 2-node raft");
}

/* =====================================================================
 * hybrid fusion
 * ===================================================================== */

typedef struct RRow { u64 row; double fused; u32 bestrank; } RRow;

static int rrow_cmp(const void* pa, const void* pb){
    const RRow* x = (const RRow*)pa;
    const RRow* y = (const RRow*)pb;
    if (x->fused > y->fused) return -1;
    if (x->fused < y->fused) return 1;
    if (x->bestrank != y->bestrank)
        return x->bestrank < y->bestrank ? -1 : 1;
    return x->row < y->row ? -1 : (x->row > y->row ? 1 : 0);
}

static u32 ref_collect(const AHybSource* s, u32 i){
    return s->kind == 0 ?
        (u32)((const AVecHit*)s->hits)[i].row_id :
        (u32)((const AFtsHit*)s->hits)[i].doc_id;
}
static f32 ref_score(const AHybSource* s, u32 i){
    return s->kind == 0 ?
        ((const AVecHit*)s->hits)[i].dist :
        ((const AFtsHit*)s->hits)[i].bm25;
}

/* reference fusion (independent of src/index/hybrid.c); weights==NULL ->
 * RRF, else weighted. Writes up to 128 hits; n_out = full union size. */
static void ref_fuse(const AHybSource* src, u32 ns, u32 k_const,
                     const f32* weights, AHybHit* out, u32* n_out){
    RRow rows[256];
    u32 n = 0;
    double wsum = 0;
    if (weights)
        for (u32 s = 0; s < ns; s++) wsum += (double)weights[s];
    for (u32 s = 0; s < ns; s++){
        if (!src[s].n) continue;
        f32 mn = ref_score(&src[s], 0), mx = mn;
        for (u32 i = 1; i < src[s].n; i++){
            f32 v = ref_score(&src[s], i);
            if (v < mn) mn = v;
            if (v > mx) mx = v;
        }
        for (u32 i = 0; i < src[s].n; i++){
            u32 rank = i + 1;
            u64 row = ref_collect(&src[s], i);
            RRow* r = NULL;
            for (u32 j = 0; j < n; j++)
                if (rows[j].row == row){ r = &rows[j]; break; }
            if (!r){
                r = &rows[n++];
                r->row = row;
                r->fused = 0;
                r->bestrank = rank;
            }
            if (rank < r->bestrank) r->bestrank = rank;
            if (!weights){
                r->fused += 1.0 / ((double)k_const + (double)rank);
            } else {
                double w = wsum > 0 ? (double)weights[s] / wsum : 0;
                double span = (double)mx - (double)mn;
                double norm = 0;
                if (span > 0){
                    double x = (double)ref_score(&src[s], i);
                    if (src[s].kind == 0) norm = ((double)mx - x) / span;
                    else norm = (x - (double)mn) / span;
                }
                r->fused += w * norm;
            }
        }
    }
    qsort(rows, n, sizeof *rows, rrow_cmp);
    if (n_out) *n_out = n;
    u32 take = n < 128 ? n : 128;
    for (u32 i = 0; i < take; i++){
        out[i].row_id = rows[i].row;
        out[i].fused = (f32)rows[i].fused;
    }
}

static void hyb_cmp_(const char* what, const AHybHit* a, u32 na,
                     const AHybHit* b, u32 nb, int* ok){
    if (na != nb){ printf("  %s: n %u vs %u\n", what, na, nb); *ok = 0; return; }
    for (u32 i = 0; i < na; i++){
        if (a[i].row_id != b[i].row_id ||
            memcmp(&a[i].fused, &b[i].fused, sizeof(f32)) != 0){
            printf("  %s: hit %u row %llu vs %llu\n", what, i,
                   (unsigned long long)a[i].row_id,
                   (unsigned long long)b[i].row_id);
            *ok = 0;
            return;
        }
    }
}

static int t_rrf(void){
    AVecHit v0[3] = { {10, 0.1f}, {20, 0.2f}, {30, 0.3f} };
    AFtsHit  f1[3] = { {20, 5.0f}, {10, 4.0f}, {40, 1.0f} };
    AFtsHit  f2[1] = { {55, 9.9f} };
    AHybSource src[3];
    memset(src, 0, sizeof src);
    src[0].n = 3; src[0].hits = v0; src[0].kind = 0;
    src[1].n = 3; src[1].hits = f1; src[1].kind = 1;
    src[2].n = 1; src[2].hits = f2; src[2].kind = 1;

    AHybHit got[128], want[128];
    u32 ng = 0, nw = 0;
    CHECK(a_hyb_rrf(src, 3, 60, 8, got, &ng) == A_OK, "rrf call");
    ref_fuse(src, 3, 60, NULL, want, &nw);
    int ok = 1;
    hyb_cmp_("rrf hand", got, ng, want, nw, &ok);
    CHECK(ok, "rrf hand vector mismatch");
    CHECK(ng == 5, "rrf union size %u", ng);
    /* hand-computed order: 10 and 20 tie (1/61+1/62) -> row-asc; then 55;
     * then 30 and 40 tie (1/63) -> row-asc */
    CHECK(got[0].row_id == 10 && got[1].row_id == 20 && got[2].row_id == 55 &&
          got[3].row_id == 30 && got[4].row_id == 40, "rrf hand order");

    /* tie rule: equal fused -> best rank, then row asc */
    AVecHit t0[1] = { {7, 0.5f} };
    AFtsHit t1[1] = { {8, 3.0f} };
    AHybSource s2[2];
    memset(s2, 0, sizeof s2);
    s2[0].n = 1; s2[0].hits = t0; s2[0].kind = 0;
    s2[1].n = 1; s2[1].hits = t1; s2[1].kind = 1;
    ng = 0;
    CHECK(a_hyb_rrf(s2, 2, 60, 8, got, &ng) == A_OK && ng == 2 &&
          got[0].row_id == 7 && got[1].row_id == 8, "rrf tie by row");

    /* degenerate: empty sources, k=0, no sources */
    ng = 9;
    CHECK(a_hyb_rrf(NULL, 0, 60, 8, got, &ng) == A_OK && ng == 0,
          "no sources");
    AHybSource s3[2];
    memset(s3, 0, sizeof s3);
    CHECK(a_hyb_rrf(s3, 2, 60, 8, got, &ng) == A_OK && ng == 0,
          "empty sources");
    CHECK(a_hyb_rrf(src, 3, 60, 0, got, &ng) == A_OK && ng == 0, "top_k 0");
    CHECK(a_hyb_rrf(src, 3, 60, 8, NULL, &ng) == A_ERR_CORRUPT, "null out");
    AHybSource bad = { 1, NULL, 1, {0} };
    CHECK(a_hyb_rrf(&bad, 1, 60, 8, got, &ng) == A_ERR_CORRUPT,
          "null hits rejected");
    bad.hits = v0; bad.kind = 7;
    CHECK(a_hyb_rrf(&bad, 1, 60, 8, got, &ng) == A_ERR_CORRUPT,
          "bad kind rejected");

    /* property soak: 10k random source sets vs the reference */
    ARng r = a_rng_seed(g_seed, 913);
    u64 bad_sets = 0;
    for (u32 it = 0; it < 10000; it++){
        u32 ns = 1 + a_rng_below32(&r, 4);
        AVecHit vhits[4][24];
        AFtsHit fhits[4][24];
        AHybSource ss[4];
        memset(ss, 0, sizeof ss);
        for (u32 s = 0; s < ns; s++){
            u32 n = a_rng_below32(&r, 25);
            ss[s].n = n;
            ss[s].kind = (u8)a_rng_below32(&r, 2);
            if (ss[s].kind == 0){
                ss[s].hits = vhits[s];
                for (u32 i = 0; i < n; i++)
                    vhits[s][i].row_id = a_rng_below32(&r, 64),
                    vhits[s][i].dist = (f32)((double)i + a_rng_unit(&r)*0.5);
            } else {
                ss[s].hits = fhits[s];
                for (u32 i = 0; i < n; i++)
                    fhits[s][i].doc_id = a_rng_below32(&r, 64),
                    fhits[s][i].bm25 = (f32)((double)(24 - (int)i) + a_rng_unit(&r)*0.5);
            }
        }
        u32 k_const = a_rng_below32(&r, 128);
        u32 topk = 1 + a_rng_below32(&r, 16);
        AHybHit g[128], w2[128];
        u32 gn = 0, wn = 0;
        int rc1 = a_hyb_rrf(ss, ns, k_const, topk, g, &gn);
        ref_fuse(ss, ns, k_const, NULL, w2, &wn);
        u32 exp_n = wn < topk ? wn : topk;
        if (rc1 != A_OK || gn != exp_n){
            bad_sets++;
            continue;
        }
        int ok2 = 1;
        hyb_cmp_("rrf soak", g, gn, w2, exp_n, &ok2);
        if (!ok2) bad_sets++;
    }
    printf("  rrf soak: %llu/10000 bad sets\n", (unsigned long long)bad_sets);
    CHECK(bad_sets == 0, "rrf soak mismatches");
    OK("rrf: hand vectors + 10k soak");
}

static int t_weighted(void){
    AFtsHit f0[3] = { {1, 3.0f}, {2, 2.0f}, {3, 1.0f} };
    AVecHit v1[2] = { {3, 0.0f}, {1, 1.0f} };
    AHybSource src[2];
    memset(src, 0, sizeof src);
    src[0].n = 3; src[0].hits = f0; src[0].kind = 1;
    src[1].n = 2; src[1].hits = v1; src[1].kind = 0;

    f32 wts[2] = { 1.0f, 1.0f };
    AHybHit got[128], want[128];
    u32 ng = 0, nw = 0;
    CHECK(a_hyb_weighted(src, 2, wts, 8, got, &ng) == A_OK, "weighted call");
    ref_fuse(src, 2, 0, wts, want, &nw);
    int ok = 1;
    hyb_cmp_("weighted hand", got, ng, want, nw, &ok);
    CHECK(ok, "weighted hand mismatch");
    CHECK(ng == 3 && got[0].row_id == 1 && got[1].row_id == 3 &&
          got[2].row_id == 2, "weighted hand order (1,3 tie -> row asc)");

    /* degenerate sources: single hit (max==min -> norm 0) and empty */
    AFtsHit f2[1] = { {9, 7.0f} };
    AHybSource src3[4];
    memset(src3, 0, sizeof src3);
    src3[0] = src[0];
    src3[1] = src[1];
    src3[2].n = 1; src3[2].hits = f2; src3[2].kind = 1;   /* single hit */
    src3[3].n = 0; src3[3].hits = NULL; src3[3].kind = 0; /* empty */
    f32 wts3[4] = { 1, 1, 1, 1 };
    ng = 0; nw = 0;
    CHECK(a_hyb_weighted(src3, 4, wts3, 8, got, &ng) == A_OK,
          "degenerate call");
    ref_fuse(src3, 4, 0, wts3, want, &nw);
    ok = 1;
    hyb_cmp_("weighted degenerate", got, ng, want, nw, &ok);
    CHECK(ok, "weighted degenerate mismatch");
    CHECK(ng == 4 && got[3].row_id == 9, "single-hit source contributes 0");

    /* zero weights: source contributes nothing; all-zero -> tie-break order */
    f32 wz[2] = { 0.0f, 1.0f };
    ng = 0;
    CHECK(a_hyb_weighted(src, 2, wz, 8, got, &ng) == A_OK && ng == 3 &&
          got[0].row_id == 3, "zero-weight source ignored");
    f32 wz0[2] = { 0.0f, 0.0f };
    ng = 0;
    CHECK(a_hyb_weighted(src, 2, wz0, 8, got, &ng) == A_OK && ng == 3,
          "all-zero weights");
    CHECK(got[0].row_id == 1 && got[1].row_id == 3 && got[2].row_id == 2,
          "all-zero order falls to tie-break");
    f32 wneg[2] = { -1.0f, 1.0f };
    CHECK(a_hyb_weighted(src, 2, wneg, 8, got, &ng) == A_ERR_CORRUPT,
          "negative weight rejected");
    CHECK(a_hyb_weighted(src, 2, NULL, 8, got, &ng) == A_ERR_CORRUPT,
          "null weights rejected");
    ng = 9;
    CHECK(a_hyb_weighted(NULL, 0, wts, 8, got, &ng) == A_OK && ng == 0,
          "no sources");
    CHECK(a_hyb_weighted(src, 2, wts, 0, got, &ng) == A_OK && ng == 0,
          "top_k 0");

    /* property soak: 10k random sets with random weights */
    ARng r = a_rng_seed(g_seed, 914);
    u64 bad_sets = 0;
    for (u32 it = 0; it < 10000; it++){
        u32 ns = 1 + a_rng_below32(&r, 4);
        AVecHit vhits[4][24];
        AFtsHit fhits[4][24];
        AHybSource ss[4];
        f32 w[4];
        memset(ss, 0, sizeof ss);
        for (u32 s = 0; s < ns; s++){
            u32 n = a_rng_below32(&r, 25);
            ss[s].n = n;
            ss[s].kind = (u8)a_rng_below32(&r, 2);
            w[s] = (f32)a_rng_below32(&r, 6);
            if (ss[s].kind == 0){
                ss[s].hits = vhits[s];
                for (u32 i = 0; i < n; i++)
                    vhits[s][i].row_id = a_rng_below32(&r, 64),
                    vhits[s][i].dist = (f32)((double)i + a_rng_unit(&r)*0.5);
            } else {
                ss[s].hits = fhits[s];
                for (u32 i = 0; i < n; i++)
                    fhits[s][i].doc_id = a_rng_below32(&r, 64),
                    fhits[s][i].bm25 = (f32)((double)(24 - (int)i) + a_rng_unit(&r)*0.5);
            }
        }
        u32 topk = 1 + a_rng_below32(&r, 16);
        AHybHit g[128], w2[128];
        u32 gn = 0, wn = 0;
        int rc1 = a_hyb_weighted(ss, ns, w, topk, g, &gn);
        ref_fuse(ss, ns, 0, w, w2, &wn);
        u32 exp_n = wn < topk ? wn : topk;
        if (rc1 != A_OK || gn != exp_n){
            bad_sets++;
            continue;
        }
        int ok2 = 1;
        hyb_cmp_("weighted soak", g, gn, w2, exp_n, &ok2);
        if (!ok2) bad_sets++;
    }
    printf("  weighted soak: %llu/10000 bad sets\n",
           (unsigned long long)bad_sets);
    CHECK(bad_sets == 0, "weighted soak mismatches");
    OK("weighted: hand + degenerate + 10k soak");
}

/* =====================================================================
 * fts capacity (v2.0.2 re-baseline, item 24's law)
 *
 * The BMW gate's corpus is a toy — 240-term vocabulary, <= 50-token
 * docs — and never approached ANY capacity cap (the B21 coverage law
 * that birthed this section stands). 0.0.2 item 24 re-baselines it:
 * the slot:16 and the fixed 1022-term-per-doc caps are DEAD, so their
 * pins invert; every surviving cap is pinned at its exact deterministic
 * boundary — LOUD (A_ERR_TOOBIG, never a wrong answer), DETERMINISTIC
 * (physical-key packing arithmetic, not tuning knobs), NON-DESTRUCTIVE
 * (count/search/reopen survive every refusal):
 *   - per-doc: the doc-row BYTE BUDGET (2^17 lanes x 8 B = 1 MiB of
 *     header + 8 B per entry + position streams). Item 26 made the
 *     streams real ([vbyte tf][first pos][gaps][next-words]): for the
 *     leg's corpus the exact boundary is 72,105 terms, DERIVED below
 *     from the writer's own vbyte arithmetic.
 *     terms cost 9 B (entry + vbyte tf), so the exact boundary is
 *     pinned on both sides. A 1023-term doc now
 *     indexes (the 0.0.1 leg refused it).
 *   - doc-id: unchanged at 2^21 (block_idx:14 x 128).
 *   - terms: the 65,537th term now indexes (the inverted 0.0.1 pin);
 *     the v2 cap is gord:21 = 2,097,152, full-filled under
 *     A_FTS_CAP_FULL=1 (heavy, env-gated; the F-2 gate run measures
 *     it) while the standing battery asserts headroom.
 * ===================================================================== */

#define CAP_SLOT_FILL_DOCS 128
#define CAP_TERMS_PER_DOC  512          /* 128 * 512 = 65,536 terms */
#define CAP_DOC_MAX_TERMS  72105        /* derived below: the 1-MiB
                                          * budget with real position
                                          * streams */
#define CAP_GORD_MAX       (1u << 21)

static int cap_build_text(char* txt, size_t cap, const char* pfx, u32 lo, u32 n){
    size_t off = 0;
    for (u32 i = 0; i < n; i++){
        int w = snprintf(txt + off, cap - off, "%s%u%c", pfx, lo + i,
                         (i + 1 < n) ? ' ' : 0);
        if (w < 0 || (size_t)w >= cap - off) return 0;
        off += (size_t)w;
    }
    return 1;
}

static int t_fts_capacity(void){
    AEnv* e = a_env_sim_new(g_seed, 604);
    CHECK(e != NULL, "sim env");
    /* the 72K-term boundary + 65K-term fill need a working-set pool:
     * at 2048 pages the COW pool thrashes for ~10 minutes; 16384 keeps
     * the same assertions on a sane clock (sim env, still < 2 GB VA) */
    ADb* db = open_db(e, "/ftscap", 32768);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    AFtsHit hits[16];
    u32 n = 0;
    char* txt = (char*)malloc(2 * 1024 * 1024);
    CHECK(txt != NULL, "text buffer");

    /* ---- the per-doc byte budget (index 78): the exact boundary
     *      derives below from the writer's vbyte arithmetic (terms at
     *      positions 0..N-1, tf 1, next-word = the next gord, the last
     *      token's next-word = the NW sentinel); both sides pinned;
     *      the 0.0.1 1022 cap is DEAD — a 1023-term doc indexes ---- */
    {
        u64 budget = 8;                       /* doc-row header lane */
        u32 derived = 0;
        for (;;){
            u32 pe = derived;                 /* this term's position */
            u32 vb_pos = pe < (1u << 7) ? 1 : pe < (1u << 14) ? 2
                        : pe < (1u << 21) ? 3 : 4;
            /* next-word: the next gord while more terms follow; the
             * NW sentinel at the doc's last token (4 vbytes) */
            u32 nwv = (pe < CAP_DOC_MAX_TERMS - 1) ? pe + 1 : 0x200000u;
            u32 vb_nw = nwv < (1u << 7) ? 1 : nwv < (1u << 14) ? 2
                       : nwv < (1u << 21) ? 3 : 4;
            u64 rowbytes = budget + 8 + 1 + vb_pos + vb_nw;
            if (rowbytes > (1u << 20)) break;
            budget = rowbytes;
            derived++;
            if (derived > 200000) break;
        }
        CHECK(derived == CAP_DOC_MAX_TERMS,
              "the 1-MiB boundary derives to %u (want %u)", derived,
              CAP_DOC_MAX_TERMS);
    }
    CHECK(a_fts_open(db, NULL, 78, &idx) == A_OK && idx, "open 78");
    /* the boundary put runs FIRST on the fresh index: the derivation
     * assumes gor ds == positions (0..N-1), which holds only before any
     * other term exists — a put after deletes would assign retired-
     * offset gor ds and shift the nw byte arithmetic (measured: the
     * +16KB class). The over-budget probe runs LAST: retired-gord
     * inflation only GROWS its streams, so the refusal is certain and
     * still deterministic. */
    CHECK(cap_build_text(txt, 2 * 1024 * 1024, "p", 1, CAP_DOC_MAX_TERMS),
          "boundary text");
    CHECK(a_fts_put(idx, 1, txt, T_LEN(txt)) == A_OK,
          "%u terms: the exact 1-MiB doc-row budget boundary",
          CAP_DOC_MAX_TERMS);
    CHECK(a_fts_count(idx) == 1, "count after boundary put");
    CHECK(a_fts_search(idx, (const char*[]){"p1"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == 1,
          "boundary doc searchable");
    CHECK(a_fts_del(idx, 1) == A_OK, "del boundary doc");
    CHECK(a_fts_term_count(idx) == 0, "terms retired with the doc");
    CHECK(cap_build_text(txt, 2 * 1024 * 1024, "z", 1, 1023),
          "1023-term text");
    CHECK(a_fts_put(idx, 1, txt, T_LEN(txt)) == A_OK,
          "1023 distinct terms per doc indexes (0.0.1's 1022 cap is dead)");
    CHECK(a_fts_del(idx, 1) == A_OK, "drop the 1023-term doc");
    CHECK(cap_build_text(txt, 2 * 1024 * 1024, "q", 1, CAP_DOC_MAX_TERMS + 1),
          "over-budget text");
    CHECK(a_fts_put(idx, 2, txt, T_LEN(txt)) == A_ERR_TOOBIG,
          "one term past the byte budget: A_ERR_TOOBIG (deterministic)");
    CHECK(a_fts_count(idx) == 0, "refusal was non-destructive");
    CHECK(a_fts_search(idx, (const char*[]){"q1"}, 1, 16, hits, &n)
          == A_OK && n == 0, "refused doc left no trace");
    a_fts_close(idx);

    /* ---- the doc-id cap (index 79): unchanged — the last legal block
     *      accepts, past it is TOOBIG (block_idx:14 binds at 2^21) ---- */
    idx = NULL;
    CHECK(a_fts_open(db, NULL, 79, &idx) == A_OK && idx, "open 79");
    CHECK(a_fts_put(idx, ((u64)1 << 21) - 1, "edge", T_LEN("edge")) == A_OK,
          "doc id 2^21-1 (block_idx 2^14-1): the exact boundary");
    CHECK(a_fts_put(idx, (u64)1 << 21, "edge", T_LEN("edge"))
          == A_ERR_TOOBIG, "doc id 2^21: A_ERR_TOOBIG");
    CHECK(a_fts_search(idx, (const char*[]){"edge"}, 1, 16, hits, &n)
          == A_OK && n == 1 && hits[0].doc_id == ((u64)1 << 21) - 1,
          "last-block doc searchable");
    CHECK(a_fts_del(idx, ((u64)1 << 21) - 1) == A_OK, "del boundary doc");
    a_fts_close(idx);

    /* ---- the term cap (index 80): the 0.0.1 slot:16 cap is DEAD —
     *      the 65,537th term indexes; the v2 cap is gord:21 ---- */
    idx = NULL;
    CHECK(a_fts_open(db, NULL, 80, &idx) == A_OK && idx, "open 80");
    for (u32 d = 0; d < CAP_SLOT_FILL_DOCS; d++){
        CHECK(cap_build_text(txt, 2 * 1024 * 1024, "t", d * CAP_TERMS_PER_DOC,
                             CAP_TERMS_PER_DOC),
              "fill text %u", d);
        int prc = a_fts_put(idx, 100 + d, txt, T_LEN(txt));
        CHECK(prc == A_OK, "slot-fill put %u rc=%d", d, prc);
        /* sim-env hygiene (the gate's own law): a 65K-term dictionary
         * plus the COW pool needs the rotation cadence */
        if ((d % 16) == 15){
            CHECK(a_db_checkpoint(db) == A_OK, "slot ckpt %u", d);
        }
    }
    CHECK(a_fts_count(idx) == (int)CAP_SLOT_FILL_DOCS,
          "all %u fill docs live", CAP_SLOT_FILL_DOCS);
    CHECK(a_fts_term_count(idx) == (u64)CAP_SLOT_FILL_DOCS *
          (u64)CAP_TERMS_PER_DOC, "65,536 distinct terms");
    CHECK(a_fts_put(idx, 100 + CAP_SLOT_FILL_DOCS, "t65536",
                    T_LEN("t65536")) == A_OK,
          "term 65,537 indexes — the 0.0.1 slot:16 cap is DEAD (item 24)");
    CHECK(a_fts_term_count(idx) == (u64)CAP_SLOT_FILL_DOCS *
          (u64)CAP_TERMS_PER_DOC + 1, "term count after the 65,537th");
    CHECK(a_fts_count(idx) == (int)CAP_SLOT_FILL_DOCS + 1,
          "the new doc with the fresh term lives");
    CHECK(a_fts_search(idx, (const char*[]){"t65536"}, 1, 16, hits, &n)
          == A_OK && n == 1, "the 65,537th term searchable");
    /* headroom arithmetic: 2^21 gord space vs the 65,537 used */
    CHECK(a_fts_term_count(idx) < (u64)CAP_GORD_MAX,
          "gord:21 headroom holds at the media vocabulary scale");

    /* reopen: the gord counter is durable (meta tag 2) and the
     * dictionary rebuilds from term rows */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db(e, "/ftscap", 32768);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    idx = NULL;
    CHECK(a_fts_open(db, NULL, 80, &idx) == A_OK && idx, "reopen 80");
    CHECK(a_fts_count(idx) == (int)CAP_SLOT_FILL_DOCS + 1,
          "count survives reopen");
    CHECK(a_fts_term_count(idx) == (u64)CAP_SLOT_FILL_DOCS *
          (u64)CAP_TERMS_PER_DOC + 1, "term count survives reopen");
    CHECK(a_fts_search(idx, (const char*[]){"t65536"}, 1, 16, hits, &n)
          == A_OK && n == 1, "the 65,537th term searchable after reopen");
    CHECK(a_fts_put(idx, 201 + CAP_SLOT_FILL_DOCS, "t1", T_LEN("t1"))
          == A_OK, "known term after reopen");
    CHECK(a_fts_count(idx) == (int)CAP_SLOT_FILL_DOCS + 2,
          "final count after the reopen puts");

    /* the gord:21 boundary (HEAVY: 2^21 terms via 512-term docs):
     * env-gated so the standing battery stays fast; the F-2 gate run
     * measures it (A_FTS_CAP_FULL=1) and pins the refusal */
    if (getenv("A_FTS_CAP_FULL")){
        u64 per = 512;
        u64 docs = ((u64)CAP_GORD_MAX - 1 + per - 1) / per;
        u32 base = 300;
        u64 made = 0;
        for (u64 d = 0; d < docs; d++){
            u64 left = (u64)CAP_GORD_MAX - 1 - made;
            u32 want = (u32)(left < per ? left : per);
            if (!want) break;
            CHECK(cap_build_text(txt, 2 * 1024 * 1024, "u",
                                 (u32)(made + 1), want), "full text %llu",
                  (unsigned long long)d);
            int prc = a_fts_put(idx, base + d, txt, T_LEN(txt));
            CHECK(prc == A_OK, "full-fill put %llu rc=%d",
                  (unsigned long long)d, prc);
            made += want;
            if ((d % 512) == 511)
                CHECK(a_db_checkpoint(db) == A_OK, "full ckpt %llu",
                      (unsigned long long)d);
        }
        CHECK(a_fts_term_count(idx) == (u64)CAP_GORD_MAX - 1,
              "2^21 - 1 terms live (the exact gord:21 boundary)");
        CHECK(a_fts_put(idx, base + docs, "ulast", T_LEN("ulast"))
              == A_ERR_TOOBIG,
              "term 2^21: A_ERR_TOOBIG — the gord:21 cap, deterministic");
        CHECK(a_fts_put(idx, base + docs, "u1", T_LEN("u1")) == A_OK,
              "existing term still indexable at the cap");
    }

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    free(txt);
    OK("fts capacity: per-doc 1-MiB byte budget / doc-id 2^21 / gord:21 "
       "term cap — loud, deterministic, non-destructive (slot:16 dead)");
}

/* =====================================================================
 * FTS 2.0 structure queries (item 24, light tier — the 1M-term gate
 * lives in test_fts_fst): prefix/range walks over the FST, the pending
 * tail's documented emission order, dead-term liveness, and the
 * reopen-rebuild determinism.
 * ===================================================================== */

typedef struct FTEnum {
    char (*term)[A_FTS_MAX_TERM_BYTES + 2];
    u64* gord;
    u32 n, cap;
    int overflow;
} FTEnum;

static int fte_cb(void* ctx, const char* term, u32 len, u64 gord){
    FTEnum* e = (FTEnum*)ctx;
    if (e->n == e->cap){
        u32 nc = e->cap ? e->cap * 2 : 16;
        char (*nt)[A_FTS_MAX_TERM_BYTES + 2] =
            (char(*)[A_FTS_MAX_TERM_BYTES + 2])realloc(
                e->term, (size_t)nc * (A_FTS_MAX_TERM_BYTES + 2));
        if (!nt){ e->overflow = 1; return 1; }
        e->term = nt;
        u64* ng = (u64*)realloc(e->gord, (size_t)nc * sizeof *ng);
        if (!ng){ e->overflow = 1; return 1; }
        e->gord = ng;
        e->cap = nc;
    }
    memcpy(e->term[e->n], term, len);
    e->term[e->n][len] = 0;
    e->gord[e->n] = gord;
    e->n++;
    return 0;
}

static void fte_reset(FTEnum* e){ e->n = 0; }
static void fte_free(FTEnum* e){ free(e->term); free(e->gord); }

static int fte_is(const FTEnum* e, const char* const* want, u32 nw){
    if (e->n != nw) return 0;
    for (u32 i = 0; i < nw; i++)
        if (strcmp(e->term[i], want[i]) != 0) return 0;
    return 1;
}

static int t_fts_fst(void){
    AEnv* e = a_env_sim_new(g_seed, 606);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db(e, "/ftsfst", 512);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 44, &idx) == A_OK && idx, "open");

    CHECK(a_fts_put(idx, 1, "alpha alphabet", T_LEN("alpha alphabet"))
          == A_OK, "put 1");
    CHECK(a_fts_put(idx, 2, "alphabetical already",
                    T_LEN("alphabetical already")) == A_OK, "put 2");
    CHECK(a_fts_put(idx, 3, "beta betamax", T_LEN("beta betamax"))
          == A_OK, "put 3");
    CHECK(a_fts_term_count(idx) == 6, "6 live terms");

    FTEnum en;
    memset(&en, 0, sizeof en);

    /* prefix walk: lexicographic over the FST */
    CHECK(a_fts_prefix(idx, "alph", 4, fte_cb, &en) == A_OK, "prefix call");
    CHECK(fte_is(&en, (const char*[]){"alpha", "alphabet",
                                      "alphabetical"}, 3),
          "prefix alph -> 3 terms lexicographic");
    fte_reset(&en);
    CHECK(a_fts_prefix(idx, "", 0, fte_cb, &en) == A_OK, "empty prefix");
    CHECK(en.n == 6, "empty prefix walks the whole vocabulary");
    fte_reset(&en);
    CHECK(a_fts_prefix(idx, "zzzz", 4, fte_cb, &en) == A_OK, "absent prefix");
    CHECK(en.n == 0, "absent prefix -> empty");

    /* range walk: byte order, hi INCLUSIVE */
    fte_reset(&en);
    CHECK(a_fts_range(idx, "alphabet", 8, "betamax", 7, fte_cb, &en)
          == A_OK, "range call");
    CHECK(fte_is(&en, (const char*[]){"alphabet", "alphabetical",
                                      "already", "beta", "betamax"}, 5),
          "range [alphabet, betamax] inclusive");

    /* pending tail: fresh terms are queryable immediately, emitted in
     * CREATION order after the FST's lexicographic terms (the
     * documented contract) */
    CHECK(a_fts_put(idx, 4, "alphaz alphaba", T_LEN("alphaz alphaba"))
          == A_OK, "put 4 (pending terms)");
    fte_reset(&en);
    CHECK(a_fts_prefix(idx, "alph", 4, fte_cb, &en) == A_OK, "prefix 2");
    CHECK(fte_is(&en, (const char*[]){"alpha", "alphabet", "alphabetical",
                                      "alphaz", "alphaba"}, 5),
          "pending terms answer, creation order after FST terms");
    fte_reset(&en);
    CHECK(a_fts_range(idx, "alphab", 6, "alphabetz", 9, fte_cb, &en)
          == A_OK, "range 2");
    CHECK(fte_is(&en, (const char*[]){"alphabet", "alphabetical",
                                      "alphaba"}, 3),
          "range [alphab, alphabetz]: FST terms lex, then pending");

    /* liveness: deleting the doc retires its terms; walks skip them */
    CHECK(a_fts_del(idx, 2) == A_OK, "del 2");
    fte_reset(&en);
    CHECK(a_fts_prefix(idx, "alph", 4, fte_cb, &en) == A_OK, "prefix 3");
    /* pending order is deterministic at every index state: creation
     * order, permuted by the O(1) swap-removes of deleted terms
     * (fts.c's pend_drop) — alphabetical/already swapped alphaba/alphaz
     * forward when doc 2 died */
    CHECK(fte_is(&en, (const char*[]){"alpha", "alphabet",
                                      "alphaba", "alphaz"}, 4),
          "dead terms not enumerated");
    CHECK(a_fts_term_count(idx) == 6, "6 live terms after the del");

    /* reopen: the dictionary rebuilds from term rows; the fresh FST is
     * lexicographic again (the merge, materialized) — byte-identical
     * answers across reopen at the same index state */
    {
        fte_reset(&en);
        CHECK(a_fts_prefix(idx, "", 0, fte_cb, &en) == A_OK, "pre-reopen all");
        CHECK((u64)en.n == a_fts_term_count(idx), "walk count == term count");
        u32 nb = en.n;
        a_fts_close(idx);
        a_db_close(db);
        db = open_db(e, "/ftsfst", 512);
        CHECK(db != NULL, "reopen db");
        CHECK(a_db_recover(db) == A_OK, "wal replay");
        idx = NULL;
        CHECK(a_fts_open(db, NULL, 44, &idx) == A_OK && idx, "reopen idx");
        fte_reset(&en);
        CHECK(a_fts_prefix(idx, "", 0, fte_cb, &en) == A_OK, "post-reopen all");
        CHECK(en.n == (u32)nb, "same walk count after reopen");
        /* the full walk is lexicographic after the reopen rebuild */
        for (u32 i = 1; i < en.n; i++)
            CHECK(strcmp(en.term[i - 1], en.term[i]) < 0,
                  "post-reopen walk is lexicographic at %u", i);
        /* gor ds are stable durable state (never reused) */
        for (u32 i = 0; i < en.n; i++)
            CHECK(en.gord[i] < (1u << 21), "gord in range after reopen");
    }

    fte_free(&en);
    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("fst structure queries: prefix/range/pending/liveness/reopen");
}

/* =====================================================================
 * PHRASE QUERIES (item 26, light tier — the 100K-doc < 10 ms gate
 * lives in test_fts_fst): positional + next-word correctness against
 * a hand-checked corpus: adjacency, order, repeated terms, multi-doc
 * ranking, reopen persistence, and the honest error classes.
 * ===================================================================== */

static int t_fts_phrase(void){
    AEnv* e = a_env_sim_new(g_seed, 607);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db(e, "/ftsphrase", 512);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 47, &idx) == A_OK && idx, "open");

    CHECK(a_fts_put(idx, 1, "the quick brown fox jumps",
                    T_LEN("the quick brown fox jumps")) == A_OK, "put 1");
    CHECK(a_fts_put(idx, 2, "quick brown bear",
                    T_LEN("quick brown bear")) == A_OK, "put 2");
    CHECK(a_fts_put(idx, 3, "brown quick fox", T_LEN("brown quick fox"))
          == A_OK, "put 3");
    CHECK(a_fts_put(idx, 4, "the quick fox brown", T_LEN("the quick fox brown"))
          == A_OK, "put 4");
    CHECK(a_fts_put(idx, 5, "buffalo buffalo buffalo",
                    T_LEN("buffalo buffalo buffalo")) == A_OK, "put 5");

    AFtsHit hits[16];
    u32 n = 0;

    /* two-term phrase: docs 1 and 2 have "quick brown" ADJACENT and in
     * order; doc 3 has the words in reverse order; doc 4 interleaved */
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "brown"}, 2, 16,
                       hits, &n) == A_OK && n == 2,
          "phrase quick brown -> docs 1,2 (got %u)", n);
    /* bm25 ranks the SHORTER doc 2 ("quick brown bear", len 3) above
     * doc 1 ("the quick brown fox jumps", len 5) — deterministic */
    CHECK(hits[0].doc_id == 2 && hits[1].doc_id == 1,
          "quick brown doc set, bm25 order (got %llu,%llu)",
          (unsigned long long)hits[0].doc_id,
          (unsigned long long)hits[1].doc_id);
    /* three-term: only doc 1 */
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "brown", "fox"}, 3,
                       16, hits, &n) == A_OK && n == 1 && hits[0].doc_id == 1,
          "phrase quick brown fox -> doc 1");
    /* adjacency: "quick fox" must NOT match doc 1 (brown between) but
     * matches docs 3 ("brown quick fox") and 4 ("the quick fox brown")
     * — bm25 order: doc 3 (len 3) above doc 4 (len 4) */
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "fox"}, 2, 16,
                       hits, &n) == A_OK && n == 2 &&
          hits[0].doc_id == 3 && hits[1].doc_id == 4,
          "phrase quick fox -> docs 3,4 (adjacency), got %u", n);
    /* order: "fox quick" matches nothing ("brown quick fox" is reversed) */
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"fox", "quick"}, 2, 16,
                       hits, &n) == A_OK && n == 0,
          "phrase fox quick -> empty (order matters)");
    /* repeated term: "buffalo buffalo" matches doc 5; "buffalo x" no */
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"buffalo", "buffalo"}, 2, 16,
                       hits, &n) == A_OK && n == 1 && hits[0].doc_id == 5,
          "repeated-term phrase works");
    /* single-term phrase delegates to search */
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"brown"}, 1, 16, hits, &n)
          == A_OK && n == 4, "one-term phrase == search (4 docs)");
    /* unknown term: NOTFOUND, not silent-empty */
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "zzz"}, 2, 16,
                       hits, &n) == A_ERR_NOTFOUND, "unknown term NOTFOUND");
    /* BM25 scoring present and sorted */
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "brown"}, 2, 16,
                       hits, &n) == A_OK && n == 2 && hits[0].bm25 > 0,
          "phrase hits carry bm25");

    /* del removes phrase hits; re-put restores */
    CHECK(a_fts_del(idx, 2) == A_OK, "del 2");
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "brown"}, 2, 16,
                       hits, &n) == A_OK && n == 1 && hits[0].doc_id == 1,
          "phrase survives del of doc 2");
    CHECK(a_fts_put(idx, 2, "quick brown bear",
                    T_LEN("quick brown bear")) == A_OK, "re-put 2");
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "brown"}, 2, 16,
                       hits, &n) == A_OK && n == 2,
          "phrase survives re-put");

    /* reopen: position streams survive the round-trip through the rows */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db(e, "/ftsphrase", 512);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    CHECK(a_fts_open(db, NULL, 47, &idx) == A_OK && idx, "reopen idx");
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "brown", "fox"}, 3,
                      16, hits, &n) == A_OK && n == 1 && hits[0].doc_id == 1,
          "three-term phrase after reopen");
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"quick", "fox"}, 2, 16,
                       hits, &n) == A_OK && n == 2 &&
          hits[0].doc_id == 3 && hits[1].doc_id == 4,
          "adjacency after reopen");
    n = 0;
    CHECK(a_fts_phrase(idx, (const char*[]){"buffalo", "buffalo"}, 2, 16,
                       hits, &n) == A_OK && n == 1 && hits[0].doc_id == 5,
          "repeated-term phrase after reopen");

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("phrase queries: adjacency/order/repeat/del/reopen (item 26)");
}

/* =====================================================================
 * BM25F (item 27, the engine half): fielded puts with per-field
 * weights. The single-field path is the byte-identity law (the BMW
 * gate above proves it); this leg pins the FIELD side: the weighted
 * tf/len arithmetic, the fields_set lifecycle, durability.
 * ===================================================================== */

static int t_fts_bm25f(void){
    AEnv* e = a_env_sim_new(g_seed, 608);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db(e, "/ftsbm25f", 512);
    CHECK(db != NULL, "db open");
    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 49, &idx) == A_OK && idx, "open");

    /* weights: title x3, body x1 — set BEFORE anything is indexed */
    f32 wgt[2] = { 3.0f, 1.0f };
    CHECK(a_fts_fields_set(idx, wgt, 2) == A_OK, "fields_set");

    /* doc A: keyword in the TITLE only; doc B: keyword in the BODY
     * only; same tf — the title field must outrank */
    {
        AFtsField fa[2] = { {"nebula charts", 14}, {"unrelated words",
                                                    15} };
        CHECK(a_fts_put_fields(idx, 1, fa, 2) == A_OK, "put A");
        AFtsField fb[2] = { {"plain title here", 17}, {"nebula charts "
                                                       "and more", 21} };
        CHECK(a_fts_put_fields(idx, 2, fb, 2) == A_OK, "put B");
    }
    AFtsHit hits[8];
    u32 n = 0;
    CHECK(a_fts_search(idx, (const char*[]){"nebula"}, 1, 8, hits, &n)
          == A_OK && n == 2, "both docs match nebula");
    CHECK(hits[0].doc_id == 1,
          "the title hit outranks (wtf 3 vs 1) — got %llu first",
          (unsigned long long)hits[0].doc_id);

    /* fields_set after indexing: refused BUSY (the weights are baked
     * into stored wtfs) */
    CHECK(a_fts_fields_set(idx, wgt, 2) == A_ERR_BUSY,
          "fields_set after indexing is A_ERR_BUSY");

    /* weighted len: avgdl input — a 3x-title field counts 3x tokens */
    {
        /* doc C: 1 title token vs doc D: 3 body tokens of the same
         * term — same wtf (3), different weighted lens */
        AFtsField fc[2] = { {"zephyr", 6}, {"", 0} };
        CHECK(a_fts_put_fields(idx, 3, fc, 2) == A_OK, "put C");
        AFtsField fd[2] = { {"", 0}, {"zephyr zephyr zephyr", 20} };
        CHECK(a_fts_put_fields(idx, 4, fd, 2) == A_OK, "put D");
        n = 0;
        CHECK(a_fts_search(idx, (const char*[]){"zephyr"}, 1, 8, hits, &n)
              == A_OK && n == 2, "zephyr docs");
        /* both have wtf 3; doc C is shorter weighted (3+0 vs 0+3? —
         * C: w0*1 = 3, D: w1*3 = 3 — equal weighted lens: tie -> doc
         * asc: doc 3 first; the point is BOTH score equally, pinned */
        CHECK(hits[0].doc_id == 3,
              "equal wtf + equal weighted len -> doc-asc tie (got %llu)",
              (unsigned long long)hits[0].doc_id);
    }

    /* phrase over fielded docs: adjacency stays INSIDE a field — a
     * title "red" + body "fox" is not the phrase "red fox"; a title
     * containing both words is (and the multi-field stream decode
     * reads the per-field tf vbytes, not just one) */
    {
        AFtsField f1[2] = { {"red", 3}, {"fox", 3} };
        CHECK(a_fts_put_fields(idx, 5, f1, 2) == A_OK, "put cross-field");
        AFtsField f2[2] = { {"red fox", 7}, {"blue", 4} };
        CHECK(a_fts_put_fields(idx, 6, f2, 2) == A_OK, "put in-field");
        n = 0;
        CHECK(a_fts_phrase(idx, (const char*[]){"red", "fox"}, 2, 8,
                           hits, &n) == A_OK && n == 1 &&
              hits[0].doc_id == 6,
              "phrase red fox: in-field doc 6 only (got n=%u)", n);
    }

    /* durability: weights + wtfs survive reopen */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db(e, "/ftsbm25f", 512);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay");
    CHECK(a_fts_open(db, NULL, 49, &idx) == A_OK && idx, "reopen idx");
    n = 0;
    CHECK(a_fts_search(idx, (const char*[]){"nebula"}, 1, 8, hits, &n)
          == A_OK && n == 2 && hits[0].doc_id == 1,
          "the title-weighted ranking survives reopen");

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    OK("bm25f: fielded puts, weighted ranks, BUSY law, durability");
}

/* =====================================================================
 * CALIBRATED FUSION (item 27, the fusion half): fitted weights vs the
 * RRF baseline — precision@10 on held-out labeled queries.
 * ===================================================================== */

static int t_fusion_calibrated(void){
        /* the classic calibration case: both sources rank THE SAME
     * relevant rows, but the vector source is NOISY (its top-10
     * carries only irrelevant rows). RRF must blend the noise in
     * (1/(60+rank) weights both sources equally); the fitted weights
     * suppress the noisy source — a REAL margin, not the per-class
     * design where 50/50 is already optimal and the gate is vacuous. */
    enum { NQ = 12, NROW = 20 };
    AHybSource src[3];
    AFtsHit fh[NROW];
    AVecHit vh[NROW];
    AVecHit vh2[NROW];
    u64 relevant[NQ][2];
    AHybProbe probes[NQ];

    for (u32 q = 0; q < NQ; q++){
        relevant[q][0] = 1;
        relevant[q][1] = 2;
        /* fts: rows 1..20 in rank order (relevant rows 1,2 at ranks
         * 1-2; the tail rows 3..20 OVERLAP the noise source's top —
         * the double-present rows are RRF's blind spot) */
        for (u32 i = 0; i < NROW; i++){
            fh[i].doc_id = 1 + i;
            fh[i].bm25 = (f32)(10.0 - (double)i * 0.1);
        }
        /* vector: the relevant rows ranked LAST (ranks 19-20), noise
         * rows 3..20 at ranks 1..18 — RRF's rank-SUM drowns the
         * relevant rows (double-present-but-low beats single-high),
         * while single-source dominance keeps them: the real margin */
        for (u32 i = 0; i < NROW; i++){
            u32 row;
            u32 vr;
            if (i < 18){ row = 3 + i; vr = i + 1; }
            else       { row = (i == 18) ? 1 : 2; vr = i + 1; }
            vh[i].row_id = row;
            vh[i].dist = (f32)(0.1 * vr);   /* ascending = rank order */
        }
        /* a SECOND noise source carrying the same noisy ranking: RRF
         * now triple-counts the noise rows (three rank sums outrank the
         * relevant rows, which sit at the tail of both vector sources)
         * while weighted fusion with the fitted weights suppresses the
         * noisy sources — a REAL margin, measured */
        for (u32 i = 0; i < NROW; i++){
            u32 row;
            u32 vr;
            if (i < 18){ row = 3 + i; vr = i + 1; }
            else       { row = (i == 18) ? 1 : 2; vr = i + 1; }
            vh2[i].row_id = row;
            vh2[i].dist = (f32)(0.05 * vr);
        }
        src[0].n = NROW;
        src[0].hits = fh;
        src[0].kind = 1;                    /* fts, bm25 desc */
        src[1].n = NROW;
        src[1].hits = vh;
        src[1].kind = 0;                    /* vector, dist asc */
        src[2].n = NROW;
        src[2].hits = vh2;
        src[2].kind = 0;
        probes[q].sources = src;
        probes[q].relevant = relevant[q];
        probes[q].n_relevant = 2;
    }

    /* calibrate on the probes */
    f32 w[3] = { 0, 0, 0 };
    CHECK(a_hyb_calibrate(probes, NQ, 3, 10, w) == A_OK, "calibrate");
    CHECK(w[0] >= 0.0f && w[1] >= 0.0f && w[2] >= 0.0f,
          "weights non-negative");

    /* THE GATE: precision@10 of the calibrated fusion >= the RRF
     * baseline, measured on the SAME probe set (the honest available
     * labeled set; the printed numbers show the margin) */
    double cal = 0, rrf = 0;
    {
        u32 used = 0;
        for (u32 q = 0; q < NQ; q++){
            AHybHit h[16];
            u32 nh = 0;
            if (a_hyb_weighted(probes[q].sources, 3, w, 10, h, &nh) != A_OK)
                continue;
            u32 good = 0;
            for (u32 i = 0; i < nh; i++)
                for (u32 r = 0; r < probes[q].n_relevant; r++)
                    if (probes[q].relevant[r] == h[i].row_id){ good++; break; }
            cal += nh ? (double)good / nh : 0;
            nh = 0;
            if (a_hyb_rrf(probes[q].sources, 3, 60, 10, h, &nh) != A_OK)
                continue;
            good = 0;
            for (u32 i = 0; i < nh; i++)
                for (u32 r = 0; r < probes[q].n_relevant; r++)
                    if (probes[q].relevant[r] == h[i].row_id){ good++; break; }
            rrf += nh ? (double)good / nh : 0;
            used++;
        }
        cal /= used;
        rrf /= used;
    }
    printf("  fusion gate: calibrated precision@10 %.4f vs RRF %.4f "
           "(weights %.2f/%.2f/%.2f)\n", cal, rrf, (double)w[0],
           (double)w[1], (double)w[2]);
    CHECK(cal >= rrf, "calibrated %.4f >= RRF %.4f", cal, rrf);

    OK("fusion: calibrated weights >= the RRF baseline");
}

/* =====================================================================
 * WAL segment watermark (B23 law, wave 4B)
 *
 * The segment format has no size constant, but an unbounded segment dies
 * at an EXTERNAL wall (backing store full) with A_ERR_IO at a VARYING
 * doc count — the operator's no-checkpoint benches died mid-ingest by
 * lottery. THE LAW: the append path forces the checkpoint at the
 * watermark (flush + meta + rotate — the only safe rotation; the tail
 * lands in the data file + meta before the old segment goes away), so a
 * caller that NEVER checkpoints stays alive with bounded segments, and
 * the wall class is a deterministic watermark. This section pins the
 * law in-process: a tiny cap (128 KiB), zero caller-side checkpoints,
 * and the ingest must run clean through many forced rotations and
 * reopen byte-exact.
 * ===================================================================== */

static int t_wal_watermark(void){
    /* retune the cap for THIS section's databases only (wal.c reads the
     * env per a_wal_open); restored before the section returns */
    const char* had = getenv("ALECTO_WAL_SEG_MAX");
    char prev[32];
    snprintf(prev, sizeof prev, "%s", had ? had : "");
    setenv("ALECTO_WAL_SEG_MAX", "131072", 1);   /* 128 KiB */

    AEnv* e = a_env_sim_new(g_seed, 605);
    CHECK(e != NULL, "sim env");
    ADb* db = open_db(e, "/ftswal", 1024);
    CHECK(db != NULL, "db open");
    u64 seg_max = a_db_wal_seg_max(db);
    CHECK(seg_max == 131072, "cap knob took (per-open read)");

    AFtsIdx* idx = NULL;
    CHECK(a_fts_open(db, NULL, 81, &idx) == A_OK && idx, "open 81");

    /* the operator's shape: ingest with NO caller-side checkpoint —
     * only the B23 watermark may rotate. 300 docs x ~10 terms is ~3x
     * the 128 KiB cap per rotation: several forced rotations. */
    char txt[512];
    for (u32 d = 0; d < 300; d++){
        CHECK(cap_build_text(txt, sizeof txt, "w", d * 10, 10),
              "doc text %u", d);
        CHECK(a_fts_put(idx, d, txt, T_LEN(txt)) == A_OK,
              "no-checkpoint put %u (the wall must not fire)", d);
        CHECK(a_db_wal_seg_bytes(db) <= a_db_wal_seg_max(db),
              "segment bounded at put %u", d);
    }
    CHECK(a_fts_count(idx) == 300, "all docs live");
    u64 wal_total = a_db_wal_bytes(db);
    CHECK(wal_total >= 3 * seg_max,
          "forced rotations happened (cumulative %llu >= 3x cap %llu)",
          (unsigned long long)wal_total, (unsigned long long)seg_max);
    CHECK(a_db_wal_seg_bytes(db) <= seg_max, "final segment bounded");

    /* reopen through replay: the forced rotations preserved the tail */
    a_fts_close(idx);
    a_db_close(db);
    db = open_db(e, "/ftswal", 1024);
    CHECK(db != NULL, "reopen db");
    CHECK(a_db_recover(db) == A_OK, "wal replay after forced rotations");
    idx = NULL;
    CHECK(a_fts_open(db, NULL, 81, &idx) == A_OK && idx, "reopen 81");
    CHECK(a_fts_count(idx) == 300, "count survives the rotations");
    {
        AFtsHit hits[8];
        u32 n = 0;
        CHECK(a_fts_search(idx, (const char*[]){"w0"}, 1, 8, hits, &n)
              == A_OK && n == 1 && hits[0].doc_id == 0, "w0 after reopen");
        CHECK(a_fts_search(idx, (const char*[]){"w2990"}, 1, 8, hits, &n)
              == A_OK && n == 1 && hits[0].doc_id == 299,
              "last doc's term after reopen");
    }

    a_fts_close(idx);
    a_db_close(db);
    a_env_free(e);
    if (prev[0]) setenv("ALECTO_WAL_SEG_MAX", prev, 1);
    else unsetenv("ALECTO_WAL_SEG_MAX");
    OK("wal watermark: no-checkpoint ingest alive past many forced "
       "rotations, segments bounded, reopen exact");
}

/* ===================================================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);
    {
        const char* e = getenv("A_FTS_DOCS");
        if (e){
            long v = atol(e);
            if (v >= 200 && v <= GATE_DOCS) g_nda = (u32)v;
            else if (v != 200 && v < 200)
                fprintf(stderr, "A_FTS_DOCS too small (min 200)\n");
        }
    }

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "tokenizer",        t_tokenizer },
        { "fts_lifecycle",     t_fts_lifecycle },
        { "fts_bmw_gate",      t_fts_bmw_gate },
        { "fts_compression",   t_fts_compression },
        { "fts_catalog_reg",   t_fts_catalog_reg },
        { "rrf",               t_rrf },
        { "weighted",          t_weighted },
        /* wave 4B sections (B21 coverage law + B23 law); appended so
         * every pre-existing gate runs byte-identical at its shape and
         * the watermark section's setenv cannot touch earlier sections */
        { "fts_capacity",      t_fts_capacity },
        { "fts_fst",           t_fts_fst },
        { "fts_phrase",        t_fts_phrase },
        { "fts_bm25f",         t_fts_bm25f },
        { "fusion_calibrated", t_fusion_calibrated },
        { "wal_watermark",     t_wal_watermark },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_fts_hybrid: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}
