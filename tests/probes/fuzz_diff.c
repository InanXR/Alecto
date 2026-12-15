/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* broad JIT-vs-interpreter differential over random qlang shapes */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "alecto.h"
#include "qlang.h"
#include "jit.h"
#include "interp.h"
#include "rng.h"

static u64 ik[4096], iv[4096];

static void gen(ARng* r, int variant){
    for (int i = 0; i < 4096; i++){
        ik[i] = (u64)i;
        switch (variant){
            case 0: iv[i] = a_rng_next(r) % 1000; break;
            case 1: iv[i] = a_rng_next(r); break;                    /* full u64 */
            case 2: iv[i] = (i & 1) ? 0xFFFFFFFFFFFFFFFFull : a_rng_next(r) % 7;
                    break;
            case 3: ik[i] = a_rng_next(r) % 100; iv[i] = a_rng_next(r) % 100; break;
        }
    }
}

int main(void){
    ARng r = a_rng_seed(991, 7);
    static const char* cmps[] = {"==","!=",">",">=","<","<="};
    AJit* jit = a_jit_new();
    int fails = 0, compiles = 0;
    for (int t = 0; t < 40000; t++){
        char q[512];
        int shape = (int)(a_rng_next(&r) % 12);
        const char* c1 = cmps[a_rng_below32(&r,6)];
        const char* c2 = cmps[a_rng_below32(&r,6)];
        u64 n1 = a_rng_next(&r) % 5000;
        u64 n2 = a_rng_next(&r) % 5000;
        u64 d  = 1 + a_rng_below32(&r, 17);
        switch (shape){
        case 0: snprintf(q,sizeof q,"SELECT SUM(v),COUNT(*),MIN(v),MAX(v) WHERE k %s %llu",c1,(unsigned long long)n1); break;
        case 1: snprintf(q,sizeof q,"SELECT SUM(v),COUNT(*) WHERE k %s %llu AND v %s %llu",c1,(unsigned long long)n1,c2,(unsigned long long)n2); break;
        case 2: snprintf(q,sizeof q,"SELECT SUM(v),COUNT(*) WHERE (k+%llu) %s v OR v %s %llu",(unsigned long long)n1,c1,c2,(unsigned long long)n2); break;
        case 3: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE k BETWEEN %llu AND %llu",(unsigned long long)n1,(unsigned long long)n2); break;
        case 4: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE NOT (k BETWEEN %llu AND %llu)",(unsigned long long)n1,(unsigned long long)n2); break;
        case 5: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE v %% %llu == 0 AND k %s %llu",(unsigned long long)d,c1,(unsigned long long)n1); break;
        case 6: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE (v %% %llu) %s %llu",(unsigned long long)d,c1,(unsigned long long)n2); break;
        case 7: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE k %s %llu OR k %s %llu OR v == 0",c1,(unsigned long long)n1,c2,(unsigned long long)n2); break;
        case 8: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE -(k %% %llu) %s %llu",(unsigned long long)d,c1,(unsigned long long)n2); break;
        case 9: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE (k*v) %% %llu == 1",(unsigned long long)d); break;
        case 10: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE k+%llu-%llu+%llu %s v",(unsigned long long)n1,(unsigned long long)n2,(unsigned long long)n1,c1); break;
        default: snprintf(q,sizeof q,"SELECT COUNT(*) WHERE (k %% %llu) BETWEEN %llu AND %llu",(unsigned long long)d,(unsigned long long)n1,(unsigned long long)n2); break;
        }
        AQuery qi; char err[96];
        if (a_qlang_parse(q, &qi, err, sizeof err)) continue;
        int variant = (int)(a_rng_next(&r) % 4);
        gen(&r, variant);
        AQOut oi; a_qout_init(&oi);
        a_interp_run(&qi, ik, iv, 4096, &oi, NULL, NULL);
        AJitFn f;
        if (a_jit_compile(jit, &qi, AJIT_AUTO, &f) != A_OK){ a_qlang_free(&qi); continue; }
        compiles++;
        AQOut oj; a_qout_init(&oj);
        a_jit_call(&f, ik, iv, 4096, &oj);
        int bad = 0;
        if (oi.nmatch != oj.nmatch) bad = 1;
        for (u8 a = 0; a < qi.aggs_n; a++) if (oi.agg[a] != oj.agg[a]) bad = 1;
        if (bad){
            fails++;
            printf("MISMATCH [%s]: nmatch %llu/%llu aggs:", q,
                   (unsigned long long)oi.nmatch, (unsigned long long)oj.nmatch);
            for (u8 a = 0; a < qi.aggs_n; a++)
                printf(" %llu/%llu", (unsigned long long)oi.agg[a], (unsigned long long)oj.agg[a]);
            printf("\n");
            if (fails >= 8) { a_qlang_free(&qi); break; }
        }
        a_qlang_free(&qi);
    }
    printf("fuzz: %d compiled, %d mismatches\n", compiles, fails);
    a_jit_free(jit);
    return fails != 0;
}
