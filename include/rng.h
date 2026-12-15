/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_RNG_H
#define A_RNG_H
#include "alecto.h"

/* xoshiro256++ seeded via splitmix64. All nondeterminism in Alecto flows
 * through these — one 64-bit seed reproduces an entire cluster run. */
typedef struct ARng { u64 s[4]; } ARng;

ARng  a_rng_seed(u64 seed, u64 stream);
u64   a_rng_next(ARng* r);
u64   a_rng_range(ARng* r, u64 n);      /* unbiased [0,n) */
double a_rng_unit(ARng* r);             /* [0,1) */
u32   a_rng_below32(ARng* r, u32 n);
#endif
