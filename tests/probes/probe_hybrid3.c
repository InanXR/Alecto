/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "qlang.h"
#include "jit.h"
#include "interp.h"
#include "rng.h"

static void sweep(int nconst){
    u64 rows = 8000;
    u64* k = aligned_alloc(4096, (rows + 32) * 8);
    u64* v = aligned_alloc(4096, (rows + 32) * 8);
    ARng r = a_rng_seed(31415, 9);
    for (u64 i = 0; i < rows; i++){ k[i] = i; v[i] = a_rng_next(&r) % 1000; }
    printf("-- %d distinct constant(s) --\n", nconst);
    for (int depth = 6; depth <= 12; depth++){
        char q[2048]; size_t off = 0;
        off += (size_t)snprintf(q + off, sizeof q - off, "SELECT COUNT(*) WHERE k");
        for (int i = 0; i < depth; i++){
            int c = nconst == 1 ? 1 : 1 + (i % 2);
            off += (size_t)snprintf(q + off, sizeof q - off, "+%d+(k", c);
        }
        for (int i = 0; i < depth; i++)
            off += (size_t)snprintf(q + off, sizeof q - off, ")");
        off += (size_t)snprintf(q + off, sizeof q - off, " > 100 AND v %% 3 == 0");
        AQuery qi; char err[128];
        if (a_qlang_parse(q, &qi, err, sizeof err)){ printf("d=%2d parse\n", depth); continue; }
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&qi, k, v, rows, &oi, NULL, NULL);
        AJit* jit = a_jit_new();
        AJitFn f;
        int rc = a_jit_compile(jit, &qi, AJIT_AUTO, &f);
        if (rc != A_OK){ printf("d=%2d compile rc=%d\n", depth, rc); a_jit_free(jit); a_qlang_free(&qi); continue; }
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&f, k, v, rows, &oj);
        printf("d=%2d mode=%-6s interp=%llu jit=%llu %s\n", depth,
               f.emitted == AJIT_SIMD ? "SIMD" : "SCALAR",
               (unsigned long long)oi.agg[0], (unsigned long long)oj.agg[0],
               oi.agg[0] != oj.agg[0] ? "<-- DIVERGENCE" : "");
        a_jit_free(jit); a_qlang_free(&qi);
    }
    free(k); free(v);
}

int main(void){ sweep(1); sweep(2); return 0; }
