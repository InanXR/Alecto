/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "rng.h"

static u64 splitmix64(u64* x){
    u64 z = (*x += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

ARng a_rng_seed(u64 seed, u64 stream){
    ARng r; u64 x = seed ^ (stream*0xda942042e4dd58b5ull + 0x1d2b2b3a7c5d1f6bull);
    for (int i=0;i<4;i++) r.s[i] = splitmix64(&x);
    if (!(r.s[0]|r.s[1]|r.s[2]|r.s[3])) r.s[0]=1;
    return r;
}

static inline u64 rotl(u64 x,int k){ return (x<<k)|(x>>(64-k)); }

u64 a_rng_next(ARng* r){
    u64* s=r->s;
    const u64 result = rotl(s[0]+s[3],23)+s[0];
    const u64 t = s[1]<<17;
    s[2]^=s[0]; s[3]^=s[1]; s[1]^=s[2]; s[0]^=s[3]; s[2]^=t;
    s[3]=rotl(s[3],45);
    return result;
}

u64 a_rng_range(ARng* r, u64 n){
    if (n==0) return 0;
    u64 x = a_rng_next(r), m = n-1, mask=m;    /* reject to stay unbiased */
    mask|=mask>>1; mask|=mask>>2; mask|=mask>>4; mask|=mask>>8; mask|=mask>>16; mask|=mask>>32;
    for(;;){ u64 z = x & mask; if (z<=m) return z; x = a_rng_next(r); }
}

double a_rng_unit(ARng* r){ return (double)(a_rng_next(r)>>11) * 0x1.0p-53; }
u32 a_rng_below32(ARng* r, u32 n){ return (u32)a_rng_range(r, n); }
