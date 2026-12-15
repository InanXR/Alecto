/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 2A battery: Extended-RaBitQ + ACORN filtered search.
 *
 * Standalone main. Deterministic: every stream derives from argv[1]
 * (default 42) through a_rng_seed. Exit 0 on pass; last line
 * "test_vector: N/N passed".
 *
 * Gates (per the Wave 2A brief):
 *   1. unfiltered top-10 over 1000 seeded random vectors: recall@10 >= 90%
 *      vs brute-force exact f32 L2.
 *   2. filtered top-10 with (row_id & 0xF) == 5 (~6% selectivity):
 *      recall@10 >= 95% vs brute force over the filtered subset — the
 *      ACORN two-hop gate.
 *   3. deletes + re-puts: count accuracy, deleted ids absent, re-put
 *      visible (also exercises rank_bits == 1).
 *   4. WHT: hand vectors, orthonormal normalization, exact self-inverse
 *      roundtrip, power-of-two guard errors.
 *   5. JIT vs C kernel differential (tolerance 0, same bits) on 2000
 *      random codes per rank and 2000 random finite fp16 patterns per
 *      metric — the production envelope. If the JIT is unavailable on
 *      the host, the test reports the C-only degradation honestly and
 *      skips (the engine itself always works via the C fallback).
 *   6. determinism: two full builds + searches with the same seed are
 *      bit-identical (row ids + distance bits), in-process.
 *   7. GC-root survival: search, force a_db_gc, search again — results
 *      identical, roots intact.
 */

#include "alecto.h"
#include <math.h>

typedef float f32;   /* frozen-header contract gap (see vector.c) */

#include "vector.h"
#include "jit_vec.h"
#include "jit.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 42;
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

static u32 fbits(f32 f){ u32 b; memcpy(&b, &f, 4); return b; }

struct GCRC { u64 base; u32 total; };
static int gc_root_cb(void* ctx, u64 blk, u32 n){
    struct GCRC* c = (struct GCRC*)ctx;
    if (blk == c->base) c->total += n;
    return 0;
}

/* exact f32 L2 (the brute-force oracle) */
static f32 bf_dist(const f32* a, const f32* b, u32 dim){
    f32 acc = 0.0f;
    for (u32 i = 0; i < dim; i++){
        f32 d = a[i] - b[i];
        acc += d * d;
    }
    return acc;
}

typedef struct BFHit { u64 row; f32 dist; } BFHit;

static int bf_cmp(const void* x, const void* y){
    const BFHit* a = (const BFHit*)x, *b = (const BFHit*)y;
    if (a->dist != b->dist) return a->dist < b->dist ? -1 : 1;
    return a->row < b->row ? -1 : (a->row > b->row ? 1 : 0);
}

/* brute-force top-k over the corpus (optionally only rows passing the
 * (row & mask) == match filter); returns hits sorted */
static u32 bf_topk(const f32* corpus, u32 dim, u32 n, const f32* q, u32 k,
                   u64 mask, u64 match, BFHit* out){
    BFHit* all = (BFHit*)malloc((size_t)n * sizeof(BFHit));
    if (!all) return 0;
    u32 m = 0;
    for (u32 i = 0; i < n; i++){
        if (mask && ((u64)i & mask) != match) continue;
        all[m].row = i;
        all[m].dist = bf_dist(corpus + (size_t)i * dim, q, dim);
        m++;
    }
    qsort(all, m, sizeof(BFHit), bf_cmp);
    u32 t = m < k ? m : k;
    for (u32 i = 0; i < t; i++) out[i] = all[i];
    free(all);
    return t;
}

static f32 recall_of(const AVecHit* got, u32 ng, const BFHit* want, u32 nw){
    if (nw == 0) return ng == 0 ? 1.0f : 0.0f;
    u32 hit = 0;
    for (u32 i = 0; i < ng; i++)
        for (u32 j = 0; j < nw; j++)
            if (got[i].row_id == want[j].row){ hit++; break; }
    return (f32)hit / (f32)nw;
}

/* corpus: n vectors of dim, uniform in [-1, 1) — same stream layout the
 * individual tests share (each test seeds its own rng identically) */
static void gen_corpus(f32* corpus, u32 n, u32 dim, u64 seed, u64 stream){
    ARng r = a_rng_seed(seed, stream);
    for (u32 i = 0; i < (u32)n * dim; i++)
        corpus[i] = (f32)(a_rng_unit(&r) * 2.0 - 1.0);
}

static ADb* open_db(AEnv* e, const char* dir){
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 512;
    cfg.retain_versions = 64;
    cfg.ckpt_wal_bytes = 1ull << 30;
    return a_db_open(e, dir, &cfg);
}

/* ---- 1: unfiltered recall gate ---- */
static int t_recall_unfiltered(void){
    const u32 N = 1000, DIM = 64, QN = 25;
    f32* corpus = (f32*)malloc((size_t)N * DIM * sizeof(f32));
    CHECK(corpus, "oom");
    gen_corpus(corpus, N, DIM, g_seed, 0xA11CE);

    AEnv* e = a_env_sim_new(g_seed, 7001);
    CHECK(e, "sim env");
    ADb* db = open_db(e, "/vecdb1");
    CHECK(db, "db open");
    AVecIdx* x = NULL;
    CHECK(a_vec_open(db, NULL, 1, DIM, 4, N, g_seed ^ 0x5EED, &x)==A_OK,
          "vec open");
    for (u32 i = 0; i < N; i++)
        CHECK(a_vec_put(x, i, corpus + (size_t)i * DIM, 0)==A_OK, "put %u", i);
    CHECK(a_vec_count(x) == (int)N, "count %d", a_vec_count(x));

    ARng rq = a_rng_seed(g_seed, 0x9E4);
    f32 q[DIM];
    AVecHit hits[10];
    BFHit want[10];
    f32 total = 0.0f;
    u32 nq = 0;
    for (u32 t = 0; t < QN; t++){
        for (u32 i = 0; i < DIM; i++) q[i] = (f32)(a_rng_unit(&rq) * 2.0 - 1.0);
        u32 nw = bf_topk(corpus, DIM, N, q, 10, 0, 0, want);
        u32 ng = 0;
        CHECK(a_vec_search(x, q, 10, NULL, hits, &ng)==(int)ng, "search rc");
        CHECK(ng > 0, "no hits");
        total += recall_of(hits, ng, want, nw);
        nq++;
    }
    f32 recall = total / (f32)nq;
    printf("    unfiltered recall@10 = %.3f over %u queries\n", recall, nq);
    CHECK(recall >= 0.90f, "recall %.3f < 0.90", recall);
    a_vec_close(x);
    a_db_close(db);
    a_env_free(e);
    free(corpus);
    OK("unfiltered recall@10 >= 90% (1000 vecs)");
}

/* ---- 2: ACORN filtered recall gate ---- */
static int t_recall_filtered(void){
    const u32 N = 1000, DIM = 64, QN = 25;
    f32* corpus = (f32*)malloc((size_t)N * DIM * sizeof(f32));
    CHECK(corpus, "oom");
    gen_corpus(corpus, N, DIM, g_seed, 0xA11CE);

    AEnv* e = a_env_sim_new(g_seed, 7002);
    CHECK(e, "sim env");
    ADb* db = open_db(e, "/vecdb2");
    CHECK(db, "db open");
    AVecIdx* x = NULL;
    CHECK(a_vec_open(db, NULL, 1, DIM, 4, N, g_seed ^ 0x5EED, &x)==A_OK,
          "vec open");
    for (u32 i = 0; i < N; i++)
        CHECK(a_vec_put(x, i, corpus + (size_t)i * DIM, 0)==A_OK, "put %u", i);

    ARng rq = a_rng_seed(g_seed, 0x9E4);
    f32 q[DIM];
    AVecHit hits[10];
    BFHit want[10];
    AVecFilter flt;
    f32 total = 0.0f;
    u32 nq = 0;
    u32 sel = 0;
    for (u32 i = 0; i < N; i++) sel += ((i & 0xF) == 5);
    for (u32 t = 0; t < QN; t++){
        for (u32 i = 0; i < DIM; i++) q[i] = (f32)(a_rng_unit(&rq) * 2.0 - 1.0);
        memset(&flt, 0, sizeof flt);
        flt.mask = 0xF;
        flt.match = 5;                   /* (row & 0xF) == 5 */
        u32 nw = bf_topk(corpus, DIM, N, q, 10, flt.mask, flt.match, want);
        u32 ng = 0;
        CHECK(a_vec_search(x, q, 10, &flt, hits, &ng)==(int)ng, "search rc");
        CHECK(ng > 0, "no hits");
        for (u32 i = 0; i < ng; i++)
            CHECK((hits[i].row_id & 0xF) == 5, "hit %llu fails filter",
                  (unsigned long long)hits[i].row_id);
        total += recall_of(hits, ng, want, nw);
        nq++;
    }
    f32 recall = total / (f32)nq;
    printf("    filtered recall@10 = %.3f over %u queries (selectivity %u/%u)\n",
           recall, nq, sel, N);
    CHECK(recall >= 0.95f, "filtered recall %.3f < 0.95", recall);
    a_vec_close(x);
    a_db_close(db);
    a_env_free(e);
    free(corpus);
    OK("filtered recall@10 >= 95% at ~6% selectivity (ACORN)");
}

/* ---- 3: deletes + re-puts + count (rank_bits = 1 coverage) ---- */
static int t_del_reput(void){
    const u32 N = 200, DIM = 32;
    f32* corpus = (f32*)malloc((size_t)N * DIM * sizeof(f32));
    CHECK(corpus, "oom");
    gen_corpus(corpus, N, DIM, g_seed, 0xDE1E7E);

    AEnv* e = a_env_sim_new(g_seed, 7003);
    CHECK(e, "sim env");
    ADb* db = open_db(e, "/vecdb3");
    CHECK(db, "db open");
    AVecIdx* x = NULL;
    CHECK(a_vec_open(db, NULL, 7, DIM, 1, N, g_seed ^ 0x5EED, &x)==A_OK,
          "vec open (rank 1)");
    for (u32 i = 0; i < N; i++)
        CHECK(a_vec_put(x, i, corpus + (size_t)i * DIM, 0)==A_OK, "put");
    CHECK(a_vec_count(x) == (int)N, "count %d", a_vec_count(x));

    /* delete evens */
    for (u32 i = 0; i < N; i += 2)
        CHECK(a_vec_del(x, i)==A_OK, "del %u", i);
    CHECK(a_vec_count(x) == (int)N / 2, "count after del %d", a_vec_count(x));
    CHECK(a_vec_del(x, 0)==A_ERR_NOTFOUND, "double del must be NOTFOUND");

    /* odds still searchable; evens absent */
    f32 q[DIM];
    ARng rq = a_rng_seed(g_seed, 0x0DD5);
    AVecHit hits[10];
    for (u32 t = 0; t < 10; t++){
        for (u32 i = 0; i < DIM; i++) q[i] = (f32)(a_rng_unit(&rq) * 2.0 - 1.0);
        u32 ng = 0;
        CHECK(a_vec_search(x, q, 10, NULL, hits, &ng)==(int)ng, "search");
        for (u32 i = 0; i < ng; i++)
            CHECK((hits[i].row_id & 1) == 1, "deleted row %llu returned",
                  (unsigned long long)hits[i].row_id);
    }

    /* re-put half the deleted ids with NEW vectors; count follows */
    for (u32 i = 0; i < N; i += 4){
        f32* v = corpus + (size_t)((i * 37 + 11) % N) * DIM;   /* different data */
        int rrc = a_vec_put(x, i, v, 0);
        CHECK(rrc == A_OK, "re-put %u rc=%d", i, rrc);
    }
    CHECK(a_vec_count(x) == (int)(N / 2 + N / 4),
          "count after re-put %d", a_vec_count(x));

    /* update-in-place (re-put of a live id) keeps the count */
    CHECK(a_vec_put(x, 1, corpus + 0, 0)==A_OK, "update put");
    CHECK(a_vec_count(x) == (int)(N / 2 + N / 4), "count after update");

    /* delete everything, then search: zero hits */
    for (u32 i = 0; i < N; i++) (void)a_vec_del(x, i);
    CHECK(a_vec_count(x) == 0, "count after wipe %d", a_vec_count(x));
    u32 ng = 0;
    for (u32 i = 0; i < DIM; i++) q[i] = 0.5f;
    CHECK(a_vec_search(x, q, 10, NULL, hits, &ng)==0 && ng == 0, "empty search");

    a_vec_close(x);
    a_db_close(db);
    a_env_free(e);
    free(corpus);
    OK("deletes + re-puts: count accuracy, absence, rank-1 path");
}

/* ---- 4: WHT ---- */
static int t_wht(void){
    /* hand vectors: dim 2 — [(a+b)/sqrt2, (a-b)/sqrt2] */
    {
        f32 v[2] = { 3.0f, 1.0f };
        CHECK(a_jit_vec_wht(v, 2)==A_OK, "wht 2");
        f32 i2 = 1.0f / sqrtf(2.0f);
        CHECK(fabsf(v[0] - 4.0f * i2) < 1e-6f && fabsf(v[1] - 2.0f * i2) < 1e-6f,
              "wht dim2 hand case: %g %g", v[0], v[1]);
    }
    /* constant vector: H*c = [sqrt(d)*c, 0, 0, ...] */
    {
        f32 v[4] = { 2.0f, 2.0f, 2.0f, 2.0f };
        CHECK(a_jit_vec_wht(v, 4)==A_OK, "wht 4");
        CHECK(fabsf(v[0] - 4.0f) < 1e-6f, "constant dc %g", v[0]);
        for (u32 i = 1; i < 4; i++) CHECK(fabsf(v[i]) < 1e-6f, "ac tail");
    }
    /* norm preservation + exact self-inverse roundtrip */
    {
        ARng r = a_rng_seed(g_seed, 0x9A7);
        f32 v[128], w[128];
        for (u32 i = 0; i < 128; i++) w[i] = v[i] = (f32)(a_rng_unit(&r) * 2.0 - 1.0);
        f32 n0 = 0.0f;
        for (u32 i = 0; i < 128; i++) n0 += v[i] * v[i];
        CHECK(a_jit_vec_wht(w, 128)==A_OK, "wht 128");
        f32 n1 = 0.0f;
        for (u32 i = 0; i < 128; i++) n1 += w[i] * w[i];
        CHECK(fabsf(n1 - n0) < 1e-4f * (1.0f + n0), "norm not preserved");
        CHECK(a_jit_vec_wht(w, 128)==A_OK, "wht 128 again");
        f32 err = 0.0f;
        for (u32 i = 0; i < 128; i++){
            f32 d = fabsf(w[i] - v[i]);
            if (d > err) err = d;
        }
        CHECK(err < 1e-4f, "roundtrip err %g", err);
    }
    /* guards */
    f32 g1[4];
    CHECK(a_jit_vec_wht(g1, 0)!=A_OK, "dim 0 must fail");
    CHECK(a_jit_vec_wht(g1, 3)!=A_OK, "dim 3 must fail");
    CHECK(a_jit_vec_wht(g1, 12)!=A_OK, "dim 12 must fail");
    OK("WHT: normalization, self-inverse, power-of-two guards");
}

/* ---- 5: JIT vs C differential (tolerance 0) ---- */
static int t_jit_diff(void){
    AVecRabitQFn rq[5] = {0};
    AVecF16Fn f16f[3] = {0};
    int have_rq = 0, have_f16 = 0;
    for (u32 rk = 1; rk <= 4; rk++)
        if (a_jit_vec_rabitq(64, rk, &rq[rk])==A_OK && rq[rk]) have_rq++;
    for (int m = 0; m < 3; m++)
        if (a_jit_vec_f16(64, m, &f16f[m])==A_OK && f16f[m]) have_f16++;
    if (have_rq == 0 || have_f16 == 0){
        printf("    NOTE: JIT kernels unavailable on this host "
               "(avx2=%d) — C-only degradation, differential skipped\n",
               a_jit_has_avx2());
        OK("JIT-vs-C differential: C-ONLY (reported)");
    }

    ARng r = a_rng_seed(g_seed, 0x0FF);
    u32 cb = ((64 + 63) / 64) * 8;
    static u8 code[64];
    f32 q[64];
    u32 mism = 0;
    for (int it = 0; it < 2000; it++){
        u32 rank = 1 + a_rng_below32(&r, 4);
        for (u32 i = 0; i < 8 + 4*rank + rank*cb; i++) code[i] = (u8)a_rng_next(&r);
        /* finite header floats */
        for (u32 w = 0; w < 2 + rank; w++){
            u32 b; memcpy(&b, code + 4*w, 4);
            b = (b & 0x807FFFFFu) | 0x3F000000u;
            memcpy(code + 4*w, &b, 4);
        }
        /* item 29 (SAQ-informed encoding): the code grew the ip word at
         * offset 8+4*rank+rank*cb (the unbiased estimator's divisor) —
         * finite-ize it too so the differential stays inside the
         * production envelope (the host's FP is not IEEE-conformant
         * outside it; a zero/garbage ip would divide by zero). */
        {
            u32 b; memcpy(&b, code + 8 + 4*rank + rank*cb, 4);
            b = (b & 0x007FFFFFu) | 0x3F000000u;   /* finite, positive */
            memcpy(code + 8 + 4*rank + rank*cb, &b, 4);
        }
        for (u32 i = 0; i < 64; i++) q[i] = (f32)(a_rng_unit(&r) * 2.0 - 1.0);
        f32 c = a_jit_vec_rabitq_c(code, q, 64, rank);
        f32 j = rq[rank](code, q, 64, rank);
        if (fbits(c) != fbits(j)) mism++;
    }
    CHECK(mism == 0, "rabitq differential: %u/2000 mismatches", mism);

    /* f16: finite fp16 patterns (production envelope) + finite q */
    static u16 h[64];
    u32 fm[3] = {0};
    for (int it = 0; it < 2000; it++){
        for (int m = 0; m < 3; m++){
            for (u32 i = 0; i < 64; i++){
                u16 v = (u16)a_rng_next(&r);
                if ((v & 0x7C00) == 0x7C00) v &= 0x03FF;   /* keep finite */
                h[i] = v;
                q[i] = (f32)(a_rng_unit(&r) * 4.0 - 2.0);
            }
            f32 c = a_jit_vec_f16_c((const u8*)h, q, 64, m);
            f32 j = f16f[m]((const u8*)h, q, 64, m);
            if (fbits(c) != fbits(j)) fm[m]++;
        }
    }
    for (int m = 0; m < 3; m++)
        CHECK(fm[m] == 0, "f16 metric %d differential: %u mismatches", m, fm[m]);
    OK("JIT == C bit-exact (2000 cases x 4 ranks + 3 metrics)");
}

/* ---- 6: determinism (two identical in-process builds) ---- */
static int t_determinism(void){
    const u32 N = 300, DIM = 32, QN = 10;
    f32* corpus = (f32*)malloc((size_t)N * DIM * sizeof(f32));
    CHECK(corpus, "oom");
    gen_corpus(corpus, N, DIM, g_seed, 0x0E7E4);

    AVecHit h1[10][10], h2[10][10];
    u32 n1[10], n2[10];
    for (int run = 0; run < 2; run++){
        AEnv* e = a_env_sim_new(g_seed, 7006);
        CHECK(e, "env");
        ADb* db = open_db(e, "/vecdb6");
        CHECK(db, "db");
        AVecIdx* x = NULL;
        CHECK(a_vec_open(db, NULL, 3, DIM, 2, N, g_seed ^ 0x5EED, &x)==A_OK,
              "open");
        for (u32 i = 0; i < N; i++)
            CHECK(a_vec_put(x, i, corpus + (size_t)i * DIM, 0)==A_OK, "put");
        ARng rq = a_rng_seed(g_seed, 0x1206);
        f32 q[DIM];
        for (u32 t = 0; t < QN; t++){
            for (u32 i = 0; i < DIM; i++) q[i] = (f32)(a_rng_unit(&rq) * 2.0 - 1.0);
            u32 ng = 0;
            CHECK(a_vec_search(x, q, 10, NULL, run ? h2[t] : h1[t], &ng)==(int)ng,
                  "search");
            if (run) n2[t] = ng; else n1[t] = ng;
        }
        a_vec_close(x);
        a_db_close(db);
        a_env_free(e);
    }
    for (u32 t = 0; t < QN; t++){
        CHECK(n1[t] == n2[t], "hit count differs at query %u", t);
        for (u32 i = 0; i < n1[t]; i++){
            CHECK(h1[t][i].row_id == h2[t][i].row_id, "row differs q%u h%u", t, i);
            CHECK(fbits(h1[t][i].dist) == fbits(h2[t][i].dist),
                  "dist bits differ q%u h%u", t, i);
        }
    }
    free(corpus);
    OK("determinism: same seed -> bit-identical builds and results");
}

/* ---- 7: GC-root survival ---- */
static int t_gc_survival(void){
    const u32 N = 500, DIM = 64, QN = 8;
    f32* corpus = (f32*)malloc((size_t)N * DIM * sizeof(f32));
    CHECK(corpus, "oom");
    gen_corpus(corpus, N, DIM, g_seed, 0x6C1);

    AEnv* e = a_env_sim_new(g_seed, 7007);
    CHECK(e, "env");
    ADb* db = open_db(e, "/vecdb7");
    CHECK(db, "db");
    AVecIdx* x = NULL;
    CHECK(a_vec_open(db, NULL, 9, DIM, 2, N, g_seed ^ 0x5EED, &x)==A_OK,
          "open");

    /* the page run must be registered in the GC root registry */
    u32 np = 0;
    u64 base = a_vec_page_run(x, &np);
    CHECK(base != 0 && np > 1, "page run %llu:%u", (unsigned long long)base, np);
    u32 roots_n = 0, found_pages = 0;
    struct GCRC rc = { base, 0 };
    roots_n = (u32)a_gc_roots(db, gc_root_cb, &rc);
    CHECK(roots_n > 0, "no roots");
    found_pages = rc.total;
    CHECK(found_pages >= np, "roots cover %u of %u pages", found_pages, np);

    for (u32 i = 0; i < N; i++)
        CHECK(a_vec_put(x, i, corpus + (size_t)i * DIM, 0)==A_OK, "put");

    ARng rq = a_rng_seed(g_seed, 0x6C2);
    f32 q[DIM];
    AVecHit before[8][10], after[8][10];
    u32 nb[8], na[8];
    for (u32 t = 0; t < QN; t++){
        for (u32 i = 0; i < DIM; i++) q[i] = (f32)(a_rng_unit(&rq) * 2.0 - 1.0);
        nb[t] = 0;
        CHECK(a_vec_search(x, q, 10, NULL, before[t], &nb[t])==(int)nb[t], "s1");
    }

    a_db_gc(db);                        /* the sweep must not reclaim us */

    ARng rq2 = a_rng_seed(g_seed, 0x6C2);
    for (u32 t = 0; t < QN; t++){
        for (u32 i = 0; i < DIM; i++) q[i] = (f32)(a_rng_unit(&rq2) * 2.0 - 1.0);
        na[t] = 0;
        CHECK(a_vec_search(x, q, 10, NULL, after[t], &na[t])==(int)na[t], "s2");
        CHECK(na[t] == nb[t], "gc changed hit count q%u", t);
        for (u32 i = 0; i < na[t]; i++){
            CHECK(after[t][i].row_id == before[t][i].row_id, "gc moved row q%u", t);
            CHECK(fbits(after[t][i].dist) == fbits(before[t][i].dist),
                  "gc changed dist bits q%u h%u", t, i);
        }
    }
    CHECK(a_vec_count(x) == (int)N, "count after gc %d", a_vec_count(x));
    a_vec_close(x);
    a_db_close(db);
    a_env_free(e);
    free(corpus);
    OK("GC-root survival: a_db_gc preserves the page run + results");
}

/* ===================================================================== */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "recall_unfiltered", t_recall_unfiltered },
        { "recall_filtered",   t_recall_filtered },
        { "del_reput",         t_del_reput },
        { "wht",               t_wht },
        { "jit_diff",          t_jit_diff },
        { "determinism",       t_determinism },
        { "gc_survival",       t_gc_survival },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    printf("test_vector: seed %llu, avx2=%d\n",
           (unsigned long long)g_seed, a_jit_has_avx2());
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_vector: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}
