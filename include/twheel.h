/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_TWHEEL_H
#define A_TWHEEL_H
#include "alecto.h"

/* Deterministic timer heap: (when, seq) ordering — ties broken by insertion
 * seq, so identical event streams replay identically. */
typedef struct ATimers ATimers;
typedef void (*ATimerFn)(void* self, u64 now);

ATimers* a_timers_new(void);
void a_timers_free(ATimers*);
/* v2.1.2 (bug-hunt U2/engine-27): int return — a silent OOM drop of the
 * re-arm killed the raft tick chain permanently; callers fail-stop. */
int  a_timers_add(ATimers*, u64 when, void* self, ATimerFn fn);
u64  a_timers_next(ATimers*);          /* 0 if empty */
void a_timers_run_due(ATimers*, u64 now);
int  a_timers_pending(ATimers*);
void a_timers_clear(ATimers*);
#endif
