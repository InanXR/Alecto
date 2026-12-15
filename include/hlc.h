/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_HLC_H
#define A_HLC_H
#include "alecto.h"
#include "env.h"

/* Hybrid Logical Clock (Kulkarni et al.): 48-bit physical (ms, sourced
 * exclusively from env->now_us) + 16-bit logical counter, packed into one
 * comparable u64:  (physical_ms << 16) | counter.
 *
 * Properties: comparable as plain integers (total order); bounded within
 * max clock skew of physical time while preserving happens-before (a
 * tick never goes backwards; a receive-merge never exceeds remote+1).
 * Deterministic under the simulator: the sim's per-node env clocks carry
 * the injected skew, so HLC inherits the fault model exactly.
 *
 * Layout contract (do not change): bits [63:16] = ms since unix epoch,
 * bits [15:0] = logical counter. */
typedef u64 AHlc;

/* initialize a clock from the env's physical time */
void a_hlc_init(AHlc* h, AEnv* env);

/* local event: strictly greater than the previous value; physical part
 * bounded to env time (never ahead of the wall clock) */
AHlc a_hlc_tick(AHlc* h, AEnv* env);

/* receive/merge of a remote timestamp (message or stored value): the
 * result is strictly greater than BOTH local and remote. */
AHlc a_hlc_recv(AHlc* h, AEnv* env, AHlc remote);

/* pure accessors */
u64  a_hlc_phys_ms(AHlc h);
u16  a_hlc_count(AHlc h);

/* encode/decode for the wire (identity today; kept for layout evolution) */
u64  a_hlc_encode(AHlc h);
AHlc a_hlc_decode(u64 raw);

#endif
