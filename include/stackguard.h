/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_STACKGUARD_H
#define A_STACKGUARD_H
#include "alecto.h"

/* 0.0.2 β-3 (amendment A25) — the stack-depth law's last line of
 * defense.
 *
 * The engine's own recursion caps (the parser's PS_MAX_DEPTH, the
 * recursive-CTE depth cap, the flat expression evaluator) bound every
 * designed recursion. This guard catches what a cap missed: a stack
 * that exhausts ANYWAY (an unaccounted recursion, a hostile nesting
 * shape, a future code path) dies as the CATALOGED 54001 class
 * (ALECTO-E0032, statement too complex) instead of a raw SIGSEGV —
 * Sentry's sigaltstack practice, adapted: an alternate signal stack,
 * a SIGSEGV/SIGBUS handler that classifies the fault, and a
 * deliberately UNSAVING exit.
 *
 * THE CONTRACT (deliberately narrow):
 *   - a stackguard hit EXITS the process with A_STACKGUARD_EXIT after
 *     writing the cataloged error line to stderr. It never longjmps
 *     (a database mid-write cannot safely resume after an overflowed
 *     frame chain) and never masks other faults.
 *   - faults whose address is NOT inside the guard's recorded stack
 *     window are re-raised with default disposition — a wild pointer
 *     through the heap must keep crashing the way ASan sees it.
 *   - install is EXPLICIT (a_stackguard_install): harnesses, the
 *     stack-law battery, and (wired separately) long-running servers
 *     opt in. Default-OFF preserves every existing byte-identity law.
 *
 * Single-thread law: installs on the calling (main) thread; the sim
 * and the batteries are single-threaded by the codebase's serving law.
 */

#define A_STACKGUARD_EXIT 86      /* distinct from every A_ERR_* and
                                   * common signal exits (128+sig) */

int  a_stackguard_install(void);  /* 0 = armed; -1 = failed (caller
                                   * proceeds unguarded, loudly) */
int  a_stackguard_armed(void);    /* 1 after a successful install */

#endif
