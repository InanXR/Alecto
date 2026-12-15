/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_PROFILE_H
#define A_PROFILE_H
#include "alecto.h"

/* 0.0.2 item 59: the built-in sampling profiler (SIGPROF + ITIMER_PROF,
 * folded-stack output — see src/util/profile.c's header for the law).
 * a_profile_start arms at hz samples/second; a_profile_stop disarms;
 * a_profile_dump renders the folded histogram (count-descending, frames
 * as PCs — addr2line is the operator's symbolization step) and CONSUMES
 * it (a second dump is empty). a_profile_samples reads the count. */
int  a_profile_start(u32 hz);
void a_profile_stop(void);
u64  a_profile_samples(void);
u32  a_profile_dump(char* buf, u32 cap);

#endif
