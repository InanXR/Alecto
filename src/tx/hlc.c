/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "hlc.h"

/* Hybrid Logical Clock (Kulkarni et al., 2014) over the env clock.
 *
 * Layout (frozen in include/hlc.h): bits [63:16] = physical milliseconds
 * sourced exclusively from env->now_us, bits [15:0] = logical counter.
 * A tick is O(1) branch-light; recv dominates both inputs so a message
 * carrying the result is strictly causally after everything the receiver
 * and sender had seen — the property strict-serializable timestamps and
 * the Wave 4 DST lean on.
 *
 * Two deliberate corner calls (both documented in the header contract):
 *
 *   Overflow burn: the 16-bit counter saturating inside one physical
 *   millisecond (65537 local events/ms — unreachable at the sim's event
 *   cadence) bumps the physical part by one instead of breaking the
 *   strict-increase law. Monotonicity is load-bearing for correctness;
 *   the "never ahead of physical" bound degrades by exactly one
 *   millisecond per pathological burst instead.
 *
 *   Skew inheritance: recv follows a remote physical part that is ahead
 *   of local time (bounded transitively by every upstream node's max
 *   skew — the HLC paper's bound). Clamping recv to LOCAL time would
 *   break "strictly greater than the remote input" whenever the remote
 *   clock runs ahead, which is precisely the skew case the clock exists
 *   to absorb: the sim injects per-node env skew and the clock must
 *   inherit it, deterministically.
 */

static u64 now_ms(AEnv* env){ return env->now_us / 1000; }

u64 a_hlc_phys_ms(AHlc h){ return h >> 16; }
u16 a_hlc_count(AHlc h){ return (u16)(h & 0xFFFFu); }

/* encode/decode: identity today. The functions exist so the wire layout
 * can evolve (e.g. bit-stealing for a flag byte) without touching any
 * caller — every persisted/stamped field flows through them. */
u64  a_hlc_encode(AHlc h){ return h; }
AHlc a_hlc_decode(u64 raw){ return raw; }

void a_hlc_init(AHlc* h, AEnv* env){
    /* start at the local physical time with a zero counter: the first
     * tick can then always win by counter, even if the wall clock is
     * frozen (a zero-physical init would make the first tick's value
     * ambiguous against a previous epoch of the same clock). */
    *h = now_ms(env) << 16;
}

AHlc a_hlc_tick(AHlc* h, AEnv* env){
    u64 now = now_ms(env);
    u64 p   = a_hlc_phys_ms(*h);
    u16 c   = a_hlc_count(*h);

    if (now > p){
        /* wall clock advanced: physical part follows, counter resets.
         * Strictly greater because the physical part grew. */
        *h = now << 16;
    } else if (c != 0xFFFFu){
        /* same millisecond, or the wall went backwards (sim skew):
         * hold the physical part at the local maximum and win by
         * counter — never ahead of physical, never equal. */
        *h = (p << 16) | (u64)(u16)(c + 1);
    } else {
        /* counter saturated within one ms: burn 1 ms of physical
         * budget (see the file comment). */
        *h = (p + 1) << 16;
    }
    return *h;
}

AHlc a_hlc_recv(AHlc* h, AEnv* env, AHlc remote){
    u64 now = now_ms(env);
    u64 pl  = a_hlc_phys_ms(*h);  u16 cl = a_hlc_count(*h);
    u64 pr  = a_hlc_phys_ms(remote); u16 cr = a_hlc_count(remote);

    /* physical part = max(local wall, local clock, remote clock):
     * never behind any input, never ahead of what some node believed. */
    u64 p = pl > now ? pl : now;
    if (pr > p) p = pr;

    /* counter: the minimum increment that makes the result strictly
     * greater than BOTH inputs for the chosen physical part. */
    u64 c;
    if (p > pl && p > pr)      c = 0;                       /* beats both by physics */
    else if (p == pl && p > pr) c = (u64)cl + 1;            /* must beat local */
    else if (p > pl && p == pr) c = (u64)cr + 1;            /* must beat remote */
    else                       c = (u64)(cl > cr ? cl : cr) + 1;  /* all equal */

    if (c > 0xFFFFu){ p += 1; c = 0; }   /* overflow burn, same law as tick */

    *h = (p << 16) | c;
    return *h;
}
