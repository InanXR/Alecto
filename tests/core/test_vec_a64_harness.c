/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_vec_a64_harness — V-2's item-29 mini differential: the REAL
 * A64 emitters (src/query/jit_vec_a64.c) vs the frozen C reference
 * kernels, cross-built for qemu-aarch64 WITHOUT the full lib link
 * (the `make aarch64` target is currently blocked at HEAD by a
 * pre-existing -Werror fortify break in src/util/error.c — brokered;
 * this harness compiles only jit_vec.c + jit_vec_a64.c + a main).
 *
 * The item-29 estimator change must be bit-identical across the C
 * reference, the x86 AVX2 emitter and the A64 emitter; the x86 leg is
 * gated by test_vector's jit_diff, this covers the A64 leg: the ip
 * word (the unbiased division) read from the code tail + the FDIV.
 *
 * usage: test_vec_a64_harness [seed] — exit 0, last line
 * "a64vec: N/N cases bit-identical".
 */
#include "alecto.h"
#include "jit_vec.h"
#include "rng.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char** argv){
    u64 seed = argc > 1 ? strtoull(argv[1], 0, 10) : 42;
    (void)seed;   /* reserved for corpus-shaped follow-ups; the case
                    * matrix is fixed today (the differential's axis) */
    static const u32 dims[] = { 8, 64, 96, 128, 256, 512 };
    u32 pass = 0, total = 0;
    for (size_t di = 0; di < sizeof dims/sizeof dims[0]; di++){
        u32 dim = dims[di];
        u32 deff = (dim + 7) & ~7u;
        u32 cb = ((dim + 63) / 64) * 8;
        for (u32 rank = 1; rank <= 4; rank++){
            u8 code[8 + 16 + 4*cb + 256];
            ARng r2 = a_rng_seed(dim*77u + rank, 5);
            for (size_t b = 0; b < sizeof code; b++)
                code[b] = (u8)a_rng_next(&r2);
            /* the finite envelope: r, nrm, mbar[] finite; ip (item 29)
             * finite-positive — the same rule as test_jit_a64 */
            for (u32 w = 0; w < 3 + rank; w++){
                u32 b; memcpy(&b, code + 4*w, 4);
                b = (b & 0x807FFFFFu) | 0x3F000000u;
                memcpy(code + 4*w, &b, 4);
            }
            {
                u32 b; memcpy(&b, code + 8 + 4*rank + rank*cb, 4);
                f32 ipf; memcpy(&ipf, &b, 4);
                if (!(ipf > 1e-30f)){ b = 0x3F000000u;
                    memcpy(code + 8 + 4*rank + rank*cb, &b, 4); }
            }
            static f32 q_rot[2048];
            for (u32 j = 0; j < deff; j++){
                u32 b = (u32)a_rng_next(&r2);
                q_rot[j] = (f32)((b % 2001) - 1000) / 64.0f;
            }
            AVecRabitQFn fn;
            total++;
            if (a_jit_vec_rabitq(dim, rank, &fn)!=A_OK || !fn){
                printf("a64vec dim=%u rank=%u: NO EMISSION (reported)\n",
                       dim, rank);
                continue;
            }
            f32 c = a_jit_vec_rabitq_c(code, q_rot, dim, rank);
            f32 j = fn(code, q_rot, dim, rank);
            u32 cb2, jb2;
            memcpy(&cb2, &c, 4); memcpy(&jb2, &j, 4);
            if (cb2 == jb2) pass++;
            else printf("a64vec MISMATCH dim=%u rank=%u c=%08x j=%08x\n",
                        dim, rank, cb2, jb2);
        }
    }
    printf("a64vec: %u/%u cases bit-identical\n", pass, total);
    return pass == total ? 0 : 1;
}
