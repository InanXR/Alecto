/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* probe.h — Alecto internal diagnostics interface.
 *
 * Alecto is a deterministic simulator-first system: the same binary that
 * runs in production also runs the chaos simulator and the
 * linearizability checker. Diagnostics are compiled in and gated at
 * runtime by environment variables so a single build can be inspected
 * in the field without rebuilds. All knobs are documented in
 * docs/design/DEBUGGING.md.
 *
 * a_debug is the master switch: 0 in normal operation, set once at
 * simulator start when diagnostics are requested. Probe code MUST be
 * side-effect free when it is 0.
 */
#ifndef ALECTO_PROBE_H
#define ALECTO_PROBE_H

/* Master diagnostics switch. Defined in sim.c; set from the SIMPROG
 * environment variable at simulator startup. */
extern int a_debug;

/* Optional per-subsystem switches (also env-driven, see docs/design/DEBUGGING.md).
 * Declared here so probe code never reaches for getenv() on hot paths. */

#endif /* ALECTO_PROBE_H */
