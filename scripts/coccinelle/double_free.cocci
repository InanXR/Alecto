/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* double_free.cocci — plan 0.0.2 W5 item 50.
 *
 * CLASS: the same expression freed twice on adjacent statements (the
 * glibc "double free or corruption" abort class) — the far-apart
 * shape is free_use.cocci's shared rationale: `...` matches control-
 * flow back-edges, so a free inside a loop matches itself across
 * iterations (the wal.c false positive); the runtime EBR/poison
 * layer owns the distance cases. Every hit is dispositioned.
 */
@rule@
expression E;
position p1, p2;
@@
 free(E)@p1
* free(E)@p2

@script:python depends on rule@
p1 << rule.p1;
p2 << rule.p2;
@@
print("DOUBLE-FREE-ADJACENT: %s:%s then %s" % (p1[0].file, p1[0].line, p2[0].line))
