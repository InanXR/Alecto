/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* jit_scalar_base.c — natural scalar C baselines for the JIT benchmark.
 *
 * The loop a competent C programmer writes: no SIMD intrinsics, no unroll
 * pragmas, no restructuring. Same row-consumption pattern (SoA k/v u64
 * arrays) and same query semantics as the hand-C reference in alecto_jit.c;
 * lo/hi bounds arrive as runtime parameters from a_query_range().
 *
 * The Makefile compiles this one source twice with different flags:
 *   build/cmd/jit_scalar_base.o       -O3 -march=native
 *                                     -fopt-info-vec-optimized=vec-report.txt
 *   build/cmd/jit_scalar_base_novec.o -O3 -march=native -fno-tree-vectorize
 * SCALAR_SUF renames the exported symbols so both objects link into one
 * binary; the function bodies are identical. */

#include "alecto.h"

#ifndef SCALAR_SUF
#define SCALAR_SUF _o3
#endif

#define A_CAT_(a,b) a##b
#define A_CAT(a,b)  A_CAT_(a,b)
#define SCALAR_FN(name) A_CAT(name, SCALAR_SUF)

/* benchmark query 1:
 * SELECT SUM(v), COUNT(*) WHERE k BETWEEN lo AND hi AND (v % 3 == 0) */
void SCALAR_FN(a_bench_scalar_range_mod)(const u64* k, const u64* v, u64 n,
                                         u64 lo, u64 hi, u64* sum_out, u64* cnt_out){
    u64 sum = 0, cnt = 0;
    for (u64 i=0;i<n;i++){
        if (k[i]>=lo && k[i]<=hi && v[i]%3==0){ sum += v[i]; cnt++; }
    }
    *sum_out = sum; *cnt_out = cnt;
}

/* benchmark query 2:
 * SELECT COUNT(*) WHERE k >= lo */
void SCALAR_FN(a_bench_scalar_count_ge)(const u64* k, const u64* v, u64 n,
                                        u64 lo, u64* cnt_out){
    u64 cnt = 0;
    for (u64 i=0;i<n;i++){
        if (k[i]>=lo) cnt++;
    }
    *cnt_out = cnt;
}
