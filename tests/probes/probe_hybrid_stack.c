/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* probe E: jit.c emit_hybrid2 hardcodes the vector expression stack limit
 * at ymm11 (.limit=11) while the prologue's pooled constants occupy
 * ymm12, ymm11, ymm10... downward (vconst_reserve from next=12). With
 * >=2 pooled constants and an expression stack that reaches slot 10/11,
 * the expression clobbers live const registers -> silent wrong results
 * vs the interpreter. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "qlang.h"
#include "jit.h"
#include "interp.h"
#include "rng.h"

int main(void){
    /* right-deep additive chain, 2 distinct constants (1 and 2),
     * depth > 11; the trailing `%` conjunct is scalar-only (expr_vec_ok
     * rejects MOD) -> the kernel takes emit_hybrid2 with nvec>=1, nsc>=1 */
    const char* q =
        "SELECT COUNT(*) WHERE k+1+(k+2+(k+1+(k+2+(k+1+(k+2+(k+1+(k+2+(k+1+(k+2+(k+1+(k+2+(k+1+(k))))))))))))) > 100 AND v % 3 == 0";
    AQuery qi; char err[128];
    if (a_qlang_parse(q, &qi, err, sizeof err)){ printf("parse: %s\n", err); return 1; }

    u64 rows = 5000;
    u64* k = aligned_alloc(4096, (rows + 32) * 8);
    u64* v = aligned_alloc(4096, (rows + 32) * 8);
    ARng r = a_rng_seed(31415, 9);
    for (u64 i = 0; i < rows; i++){ k[i] = i; v[i] = a_rng_next(&r) % 1000; }

    AQOut oi; a_qout_init(&oi);
    a_interp_run(&qi, k, v, rows, &oi, NULL, NULL);

    AJit* jit = a_jit_new();
    AJitFn f;
    int rc = a_jit_compile(jit, &qi, AJIT_AUTO, &f);
    if (rc != A_OK){ printf("compile failed rc=%d\n", rc); return 1; }
    AQOut oj; a_qout_init(&oj);
    a_jit_call(&f, k, v, rows, &oj);

    printf("query: %s\nmode=%s code=%zu bytes\n", q,
           f.emitted == AJIT_SIMD ? "SIMD" : "SCALAR", f.code_bytes);
    printf("interpreter COUNT = %llu\n", (unsigned long long)oi.agg[0]);
    printf("jit         COUNT = %llu\n", (unsigned long long)oj.agg[0]);
    if (oi.agg[0] != oj.agg[0])
        printf("VERDICT: BUG CONFIRMED — hybrid2's stack slots alias the "
               "pooled-const registers (limit=11 hardcoded vs consts from "
               "ymm12 down)\n");
    else printf("no divergence on this input\n");
    return 0;
}
