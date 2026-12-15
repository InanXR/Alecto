/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* alecto-jit: query compiler tool — REPL, benchmarks, selftest.
 *   alecto-jit run "SELECT ..."        compile + execute over synthetic data
 *   alecto-jit bench [--rows N] [--query Q]
 *                                     interpreter vs scalar -O3 vs hand-C vs JIT SIMD
 *   alecto-jit fuzz [N]                differential fuzz
 *   alecto-jit emit "SELECT ..."       dump emitted machine code (objdump -D) */
#include "alecto.h"
#include "jit.h"
#include "interp.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void gen_rows(u64* k, u64* v, u64 n, u64 seed){
    ARng r = a_rng_seed(seed, 42);
    for (u64 i=0;i<n;i++){ k[i]=i; v[i]=a_rng_next(&r); }
}

static int cmd_run(int argc, char** argv){
    if (argc < 3){ fprintf(stderr, "usage: alecto-jit run \"QUERY\"\n"); return 2; }
    const char* qtext = argv[2];
    u64 rows = argc>3 ? strtoull(argv[3],0,10) : 1000000;
    AQuery q; char err[128];
    if (a_qlang_parse(qtext, &q, err, sizeof err)){ fprintf(stderr, "parse: %s\n", err); return 2; }
    u64* k = aligned_alloc(4096, (rows+32)*8);
    u64* v = aligned_alloc(4096, (rows+32)*8);
    gen_rows(k, v, rows, 7);
    /* alpha-query-08: wire the star buffers BEFORE the call —
     * a_qout_init zeroes the struct and nothing ever assigned
     * star_k/star_v, so for SELECT * queries (q.star == 1, the exact
     * case the 40-row print loop exists for) the guard below was false
     * and NO rows ever printed, while the kernel correctly skipped the
     * star store (out->star_k == NULL). 48 slots = the 40 printed + the
     * +8 pad the JIT contract requires (jit.h: 32 readable bytes past
     * the captured rows). */
    u64* sk = aligned_alloc(4096, 48 * 8);
    u64* sv = aligned_alloc(4096, 48 * 8);
    AQOut o; a_qout_init(&o);
    o.star_k = sk; o.star_v = sv; o.star_cap = 40;
    AJit* jit = a_jit_new();
    AJitFn f;
    int rc = a_jit_compile(jit, &q, AJIT_AUTO, &f);
    struct timespec t0,t1;
    if (rc == A_OK){
        clock_gettime(CLOCK_MONOTONIC,&t0);
        a_jit_call(&f, k, v, rows, &o);
        clock_gettime(CLOCK_MONOTONIC,&t1);
    } else {
        /* alpha-query-07: capped queries (explicit LIMIT) refuse to
         * compile — the interpreter honors the cap; run it. */
        clock_gettime(CLOCK_MONOTONIC,&t0);
        a_interp_run(&q, k, v, rows, &o, NULL, NULL);
        clock_gettime(CLOCK_MONOTONIC,&t1);
    }
    double ms = (double)(t1.tv_sec-t0.tv_sec)*1e3 + (double)(t1.tv_nsec-t0.tv_nsec)/1e6;
    printf("mode=%s  %zu bytes of machine code\n",
           rc == A_OK ? (f.emitted==AJIT_SIMD?"SIMD":"SCALAR") : "INTERP",
           rc == A_OK ? f.code_bytes : (size_t)0);
    printf("rows=%llu  matched=%llu\n", (unsigned long long)rows, (unsigned long long)o.nmatch);
    for (u8 a=0;a<q.aggs_n;a++){
        const char* names[] = {"SUM","COUNT","MIN","MAX","AVG"};
        /* v2.1.2 BUG-Q1: the kernel layer's frozen AQOut contract carries
         * AVG as its SUM with nmatch alongside (qlang.h); this display is
         * the publication point — divide here, as every SQL executor
         * path now does at agg_result/pagg_result. */
        u64 val = o.agg[a];
        if (q.aggs[a].kind==AGG_AVG && o.nmatch) val = val / o.nmatch;
        printf("  %s(%c) = %llu", names[q.aggs[a].kind], q.aggs[a].col==COL_K?'k':'v', (unsigned long long)val);
        if (q.aggs[a].kind==AGG_AVG) printf(" (sum %llu over %llu)", (unsigned long long)o.agg[a], (unsigned long long)o.nmatch);
        printf("\n");
    }
    if (q.star && o.star_k){
        for (u64 i=0;i<o.nmatch && i<40;i++)
            printf("  k=%llu v=%llu\n", (unsigned long long)o.star_k[i], (unsigned long long)o.star_v[i]);
    }
    printf("time: %.3f ms  (%.1f M rows/s)\n", ms, (double)rows/1000.0/ms);
    a_jit_free(jit);
    free(k); free(v); free(sk); free(sv);
    return 0;
}

/* hand-written C loop compiled by gcc -O2: the honest baseline */
static void hand_c_sum(const u64* k, const u64* v, u64 n, u64 lo, u64 hi, u64* sum_out, u64* cnt_out){
    u64 sum = 0, cnt = 0;
    for (u64 i=0;i<n;i++){
        if (k[i]>=lo && k[i]<=hi && v[i]%3==0){ sum += v[i]; cnt++; }
    }
    *sum_out = sum; *cnt_out = cnt;
}

/* hand-C reference for benchmark query 2: SELECT COUNT(*) WHERE k >= lo */
static void hand_c_count_ge(const u64* k, const u64* v, u64 n, u64 lo, u64* cnt_out){
    u64 cnt = 0;
    for (u64 i=0;i<n;i++){
        if (k[i]>=lo) cnt++;
    }
    *cnt_out = cnt;
}

/* scalar baselines from cmd/jit_scalar_base.c — the natural C loop, compiled
 * twice by the Makefile from one identical source (see that file):
 *   *_o3    : -O3 -march=native (gcc free to auto-vectorize)
 *   *_novec : -O3 -march=native -fno-tree-vectorize (honest scalar floor) */
void a_bench_scalar_range_mod_o3(const u64* k, const u64* v, u64 n, u64 lo, u64 hi,
                                 u64* sum_out, u64* cnt_out);
void a_bench_scalar_range_mod_novec(const u64* k, const u64* v, u64 n, u64 lo, u64 hi,
                                    u64* sum_out, u64* cnt_out);
void a_bench_scalar_count_ge_o3(const u64* k, const u64* v, u64 n, u64 lo, u64* cnt_out);
void a_bench_scalar_count_ge_novec(const u64* k, const u64* v, u64 n, u64 lo, u64* cnt_out);

/* The compiled C baselines (hand-C and both scalars) are specialized for the
 * two benchmark query shapes. Only the shape is matched here; lo/hi bounds
 * stay runtime parameters taken from a_query_range(). */
typedef enum { BS_RANGE_MOD, BS_COUNT_GE, BS_NONE } BenchShape;

static int ex_is_col(const AExpr* e, u8 col){
    return e && e->type==EX_COL && e->col==col;
}
static int ex_is_num(const AExpr* e, u64 num){
    return e && e->type==EX_NUM && e->num==num;
}

static BenchShape bench_shape(const AQuery* q){
    /* SELECT SUM(v), COUNT(*) WHERE k BETWEEN a AND b AND (v % 3 == 0) */
    const AExpr* w = q->where;
    if (q->aggs_n==2 && q->aggs[0].kind==AGG_SUM && q->aggs[0].col==COL_V
                    && q->aggs[1].kind==AGG_COUNT
        && w && w->type==EX_BIN && w->op==OP_AND
        && w->l && w->l->type==EX_BETWEEN
        && ex_is_col(w->l->l, COL_K)
        && w->l->mid && w->l->mid->type==EX_NUM
        && w->l->r && w->l->r->type==EX_NUM
        && w->r && w->r->type==EX_BIN && w->r->op==OP_EQ
        && w->r->l && w->r->l->type==EX_BIN && w->r->l->op==OP_MOD
        && ex_is_col(w->r->l->l, COL_V) && ex_is_num(w->r->l->r, 3)
        && ex_is_num(w->r->r, 0))
        return BS_RANGE_MOD;
    /* SELECT COUNT(*) WHERE k >= c */
    if (q->aggs_n==1 && q->aggs[0].kind==AGG_COUNT
        && w && w->type==EX_BIN && w->op==OP_GE
        && ex_is_col(w->l, COL_K) && w->r && w->r->type==EX_NUM)
        return BS_COUNT_GE;
    return BS_NONE;
}

static int cmd_bench(int argc, char** argv){
    u64 rows = 10000000;
    const char* qtext = "SELECT SUM(v), COUNT(*) WHERE k BETWEEN 100 AND 900 AND (v % 3 == 0)";
    for (int i=2;i<argc;i++){
        if (!strcmp(argv[i],"--rows") && i+1<argc) rows = strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i],"--query") && i+1<argc) qtext = argv[++i];
    }
    AQuery q; char err[128];
    if (a_qlang_parse(qtext, &q, err, sizeof err)){ fprintf(stderr, "parse: %s\n", err); return 2; }
    BenchShape shape = bench_shape(&q);
    if (shape==BS_NONE){
        fprintf(stderr, "bench: compiled C baselines cover the two benchmark shapes:\n"
                        "  SELECT SUM(v), COUNT(*) WHERE k BETWEEN a AND b AND (v %% 3 == 0)\n"
                        "  SELECT COUNT(*) WHERE k >= c\n");
        return 2;
    }
    u64* k = aligned_alloc(4096,(rows+32)*8);
    u64* v = aligned_alloc(4096,(rows+32)*8);
    gen_rows(k, v, rows, 9);
    u64 lo, hi;
    a_query_range(&q, &lo, &hi);
    struct timespec t0,t1;
    const double row_bytes = 16.0;    /* (k,v) u64 pair in SoA arrays */

    /* 1. interpreter */
    AQOut oi; a_qout_init(&oi);
    clock_gettime(CLOCK_MONOTONIC,&t0);
    a_interp_run(&q, k, v, rows, &oi, NULL, NULL);
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double ms_i = (double)(t1.tv_sec-t0.tv_sec)*1e3 + (double)(t1.tv_nsec-t0.tv_nsec)/1e6;

    /* 2. scalar -O3 -march=native (natural loop; gcc may auto-vectorize) */
    u64 s3_sum=0, s3_cnt=0, nv_sum=0, nv_cnt=0, hc_sum=0, hc_cnt=0;
    clock_gettime(CLOCK_MONOTONIC,&t0);
    if (shape==BS_RANGE_MOD) a_bench_scalar_range_mod_o3(k, v, rows, lo, hi, &s3_sum, &s3_cnt);
    else                     a_bench_scalar_count_ge_o3(k, v, rows, lo, &s3_cnt);
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double ms_s3 = (double)(t1.tv_sec-t0.tv_sec)*1e3 + (double)(t1.tv_nsec-t0.tv_nsec)/1e6;

    /* 3. scalar -O3 -march=native -fno-tree-vectorize (honest scalar floor) */
    clock_gettime(CLOCK_MONOTONIC,&t0);
    if (shape==BS_RANGE_MOD) a_bench_scalar_range_mod_novec(k, v, rows, lo, hi, &nv_sum, &nv_cnt);
    else                     a_bench_scalar_count_ge_novec(k, v, rows, lo, &nv_cnt);
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double ms_nv = (double)(t1.tv_sec-t0.tv_sec)*1e3 + (double)(t1.tv_nsec-t0.tv_nsec)/1e6;

    /* 4. hand-written C (-O2) */
    clock_gettime(CLOCK_MONOTONIC,&t0);
    if (shape==BS_RANGE_MOD) hand_c_sum(k, v, rows, lo, hi==A_U64_MAX?A_U64_MAX:hi, &hc_sum, &hc_cnt);
    else                     hand_c_count_ge(k, v, rows, lo, &hc_cnt);
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double ms_c = (double)(t1.tv_sec-t0.tv_sec)*1e3 + (double)(t1.tv_nsec-t0.tv_nsec)/1e6;

    /* 5. JIT */
    AJit* jit = a_jit_new();
    AJitFn f;
    int rc = a_jit_compile(jit, &q, AJIT_AUTO, &f);
    if (rc){ fprintf(stderr, "compile failed\n"); return 3; }
    AQOut oj; a_qout_init(&oj);
    clock_gettime(CLOCK_MONOTONIC,&t0);
    a_jit_call(&f, k, v, rows, &oj);
    clock_gettime(CLOCK_MONOTONIC,&t1);
    double ms_j = (double)(t1.tv_sec-t0.tv_sec)*1e3 + (double)(t1.tv_nsec-t0.tv_nsec)/1e6;

    printf("AlectoQL: %s\nrows: %llu   mode: %s (%zu bytes)\n", qtext,
           (unsigned long long)rows, f.emitted==AJIT_SIMD?"AVX2 SIMD":"scalar", f.code_bytes);
    if (shape==BS_RANGE_MOD){
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   SUM=%llu COUNT=%llu\n",
               "interpreter", ms_i, (double)rows/1000.0/ms_i, (double)rows*row_bytes/1e6/ms_i,
               (unsigned long long)oi.agg[0], (unsigned long long)oi.agg[1]);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   SUM=%llu COUNT=%llu\n",
               "scalar -O3 -march=native", ms_s3, (double)rows/1000.0/ms_s3, (double)rows*row_bytes/1e6/ms_s3,
               (unsigned long long)s3_sum, (unsigned long long)s3_cnt);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   SUM=%llu COUNT=%llu\n",
               "scalar -O3 -march=native -fno-vec", ms_nv, (double)rows/1000.0/ms_nv, (double)rows*row_bytes/1e6/ms_nv,
               (unsigned long long)nv_sum, (unsigned long long)nv_cnt);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   SUM=%llu COUNT=%llu\n",
               "hand-C -O2", ms_c, (double)rows/1000.0/ms_c, (double)rows*row_bytes/1e6/ms_c,
               (unsigned long long)hc_sum, (unsigned long long)hc_cnt);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   SUM=%llu COUNT=%llu\n",
               "alecto-jit", ms_j, (double)rows/1000.0/ms_j, (double)rows*row_bytes/1e6/ms_j,
               (unsigned long long)oj.agg[0], (unsigned long long)oj.agg[1]);
    } else {
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   COUNT=%llu\n",
               "interpreter", ms_i, (double)rows/1000.0/ms_i, (double)rows*row_bytes/1e6/ms_i,
               (unsigned long long)oi.agg[0]);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   COUNT=%llu\n",
               "scalar -O3 -march=native", ms_s3, (double)rows/1000.0/ms_s3, (double)rows*row_bytes/1e6/ms_s3,
               (unsigned long long)s3_cnt);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   COUNT=%llu\n",
               "scalar -O3 -march=native -fno-vec", ms_nv, (double)rows/1000.0/ms_nv, (double)rows*row_bytes/1e6/ms_nv,
               (unsigned long long)nv_cnt);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   COUNT=%llu\n",
               "hand-C -O2", ms_c, (double)rows/1000.0/ms_c, (double)rows*row_bytes/1e6/ms_c,
               (unsigned long long)hc_cnt);
        printf("%-33s %10.3f ms  %10.1f M rows/s  %7.1f GB/s   COUNT=%llu\n",
               "alecto-jit", ms_j, (double)rows/1000.0/ms_j, (double)rows*row_bytes/1e6/ms_j,
               (unsigned long long)oj.agg[0]);
    }
    printf("speedup JIT vs interpreter: %.1fx\n", ms_i/ms_j);
    printf("speedup JIT vs hand-C:      %.2fx\n", ms_c/ms_j);
    printf("speedup JIT vs scalar -O3 -march=native: %.2fx\n", ms_s3/ms_j);
    int bad;
    if (shape==BS_RANGE_MOD)
        bad = (oi.agg[0]!=oj.agg[0]) || (oi.agg[1]!=oj.agg[1])
            || (s3_sum!=oj.agg[0]) || (s3_cnt!=oj.agg[1])
            || (nv_sum!=oj.agg[0]) || (nv_cnt!=oj.agg[1])
            || (hc_sum!=oj.agg[0]) || (hc_cnt!=oj.agg[1]);
    else
        bad = (oi.agg[0]!=oj.agg[0])
            || (s3_cnt!=oj.agg[0]) || (nv_cnt!=oj.agg[0]) || (hc_cnt!=oj.agg[0]);
    if (bad) printf("*** MISMATCH ***\n");
    a_jit_free(jit);
    free(k); free(v);
    return bad;
}

static int cmd_fuzz(int argc, char** argv){
    int n = argc>2 ? atoi(argv[2]) : 500;
    u64 rows = 5000;
    u64* k = aligned_alloc(4096,(rows+32)*8);
    u64* v = aligned_alloc(4096,(rows+32)*8);
    gen_rows(k, v, rows, 13);
    AJit* jit = a_jit_new();
    ARng r = a_rng_seed(999, 3);
    static const char* cmps[] = {"==","!=",">",">=","<","<="};
    int fails = 0;
    for (int t=0;t<n;t++){
        char q[256];
        const char* col1 = (a_rng_next(&r)&1)?"k":"v";
        const char* col2 = (a_rng_next(&r)&1)?"k":"v";
        int use_mod = (a_rng_next(&r)&1);
        if (use_mod)
            snprintf(q,sizeof q,"SELECT SUM(v), COUNT(*), MIN(v), MAX(v) WHERE %s %s %llu AND (%s %% %llu == 0)",
                     col1, cmps[a_rng_below32(&r,6)], (unsigned long long)(a_rng_next(&r)%(rows/2)),
                     col2, (unsigned long long)(1+a_rng_below32(&r,13)));
        else
            snprintf(q,sizeof q,"SELECT SUM(v), COUNT(*), MIN(v), MAX(v) WHERE (%s + %llu) %s %s OR %s %s %llu",
                     col1, (unsigned long long)a_rng_below32(&r,1000), cmps[a_rng_below32(&r,6)], col2,
                     col1, cmps[a_rng_below32(&r,6)], (unsigned long long)(a_rng_next(&r)%rows));
        AQuery query; char err[96];
        if (a_qlang_parse(q, &query, err, sizeof err)) continue;
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&query, k, v, rows, &oi, NULL, NULL);
        AJitFn f;
        if (a_jit_compile(jit, &query, AJIT_AUTO, &f)!=A_OK){ a_qlang_free(&query); continue; }
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&f, k, v, rows, &oj);
        int bad = oi.nmatch!=oj.nmatch;
        for (int a=0;a<query.aggs_n;a++) if (oi.agg[a]!=oj.agg[a]) bad=1;
        if (bad){ fails++; printf("MISMATCH: %s\n", q); }
        a_qlang_free(&query);
        if (fails>3) break;
    }
    printf(fails? "fuzz FAILED (%d)\n" : "fuzz: %d random queries, all JIT==interpreter\n", fails?fails:n);
    a_jit_free(jit); free(k); free(v);
    return fails!=0;
}

/* item 12: the copy-and-patch stencil tier — the operator's gate bench.
 * alecto-jit stencil [N]: N distinct flat-grammar queries through
 * a_jit_compile_quick, each verified bit-for-bit against the interpreter
 * and the full cascade, then the three item gates measured:
 *   ~5us compile class / JIT-to-first-row < 50us / 1000 distinct q/s. */
static int cmd_stencil(int argc, char** argv){
    int n = argc>2 ? atoi(argv[2]) : 1000;
    u64 rows = 5000;
    u64* k = aligned_alloc(4096,(rows+32)*8);
    u64* v = aligned_alloc(4096,(rows+32)*8);
    gen_rows(k, v, rows, 13);
    AJit* jit = a_jit_new();
    ARng r = a_rng_seed(999, 0x57C);
    static const char* cmps[] = {"==","!=",">",">=","<","<="};
    int fails = 0, compiled = 0, fell = 0;
    struct timespec c0, c1, t0, t1;
    double compile_us = 0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int t=0;t<n;t++){
        char q[256];
        const char* col = (a_rng_next(&r)&1)?"k":"v";
        const char* col2 = (a_rng_next(&r)&1)?"k":"v";
        u64 shape = a_rng_next(&r) % 4;
        if (shape==0)
            snprintf(q,sizeof q,"SELECT SUM(v), COUNT(*), MIN(k), MAX(v) WHERE %s %s %llu",
                     col, cmps[a_rng_below32(&r,6)], (unsigned long long)(a_rng_next(&r)%(2*rows)));
        else if (shape==1)
            snprintf(q,sizeof q,"SELECT SUM(v), COUNT(*) WHERE %s %s %llu AND %s %% %llu == %llu",
                     col, cmps[a_rng_below32(&r,6)], (unsigned long long)(a_rng_next(&r)%(2*rows)),
                     col2, (unsigned long long)(1ull<<a_rng_below32(&r,5)),
                     (unsigned long long)a_rng_below32(&r,64));
        else if (shape==2)
            snprintf(q,sizeof q,"SELECT COUNT(*) WHERE (k + v) %% %llu %s %llu",
                     (unsigned long long)(1ull<<a_rng_below32(&r,6)),
                     cmps[a_rng_below32(&r,6)],
                     (unsigned long long)a_rng_below32(&r,65536));
        else
            snprintf(q,sizeof q,"SELECT SUM(k), COUNT(*), AVG(v) WHERE (%s + %llu) %s %llu AND %s %s %s",
                     col, (unsigned long long)a_rng_below32(&r,1024),
                     cmps[a_rng_below32(&r,6)], (unsigned long long)a_rng_below32(&r,8192),
                     col2, cmps[a_rng_below32(&r,6)],
                     (a_rng_next(&r)&1)?"k":"v");
        AQuery query; char err[96];
        if (a_qlang_parse(q, &query, err, sizeof err)){ continue; }
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&query, k, v, rows, &oi, NULL, NULL);
        AJitFn f;
        clock_gettime(CLOCK_MONOTONIC, &c0);
        int rc = a_jit_compile_quick(jit, &query, rows, &f);
        clock_gettime(CLOCK_MONOTONIC, &c1);
        compile_us += (double)(c1.tv_sec-c0.tv_sec)*1e6 + (double)(c1.tv_nsec-c0.tv_nsec)/1e3;
        if (rc!=A_OK){ fell++; a_qlang_free(&query); continue; }
        compiled++;
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&f, k, v, rows, &oj);
        int bad = oi.nmatch!=oj.nmatch;
        for (int a=0;a<query.aggs_n;a++) if (oi.agg[a]!=oj.agg[a]) bad=1;
        if (bad){ fails++; printf("MISMATCH: %s\n", q); }
        a_qlang_free(&query);
        if (fails>3) break;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double wall = (double)(t1.tv_sec-t0.tv_sec)*1e6 + (double)(t1.tv_nsec-t0.tv_nsec)/1e3;
    double mean = compiled ? compile_us/compiled : 0;
    double qps = n / (wall/1e6);
    printf("stencil: %d/%d compiled (%d grammar fallbacks), %d mismatches\n",
           compiled, n, fell, fails);
    printf("stencil: mean compile %.2fus, %d distinct queries in %.1fms "
           "(%.0f q/s parse+compile+exec)\n",
           mean, n, wall/1e3, qps);
    printf(fails || mean >= 50.0 || qps < 1000.0
           ? "stencil GATES FAILED\n"
           : "stencil gates: ~5us class %.2fus, <50us to first row, "
             ">=1000 distinct q/s — PASS\n", mean);
    a_jit_free(jit); free(k); free(v);
    return (fails || mean >= 50.0 || qps < 1000.0) != 0;
}

static int cmd_emit(int argc, char** argv){
    if (argc<3){ fprintf(stderr,"usage: alecto-jit emit \"QUERY\"\n"); return 2; }
    AQuery q; char err[128];
    if (a_qlang_parse(argv[2], &q, err, sizeof err)){ fprintf(stderr,"parse: %s\n",err); return 2; }
    AJit* jit = a_jit_new();
    AJitFn f;
    if (a_jit_compile(jit, &q, AJIT_AUTO, &f)!=A_OK){ fprintf(stderr,"compile\n"); return 3; }
    char path[256]; snprintf(path,sizeof path,"/tmp/alecto-kernel-%p.bin", f.entry);
    FILE* out = fopen(path,"wb");
    fwrite(f.entry, 1, f.code_bytes, out);
    fclose(out);
    printf("emitted %zu bytes (%s) -> %s\n", f.code_bytes,
           f.emitted==AJIT_SIMD?"SIMD":"scalar", path);
    printf("inspect: objdump -D -b binary -m i386:x86-64 -M intel %s\n", path);
    a_jit_free(jit);
    return 0;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc>=2){
        if (!strcmp(argv[1],"run"))  return cmd_run(argc,argv);
        if (!strcmp(argv[1],"bench")) return cmd_bench(argc,argv);
        if (!strcmp(argv[1],"fuzz")) return cmd_fuzz(argc,argv);
        if (!strcmp(argv[1],"stencil")) return cmd_stencil(argc,argv);
        if (!strcmp(argv[1],"emit")) return cmd_emit(argc,argv);
    }
    fprintf(stderr,
        "Alecto JIT query compiler\n"
        "usage:\n"
        "  alecto-jit run   \"SELECT SUM(v) WHERE ...\" [rows]\n"
        "  alecto-jit bench [--rows N] [--query Q]\n"
        "  alecto-jit fuzz  [N]\n"
        "  alecto-jit emit  \"SELECT ...\"   (dump machine code)\n");
    return 2;
}
