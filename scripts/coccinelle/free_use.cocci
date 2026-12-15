/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* free_use.cocci — plan 0.0.2 W5 item 50.
 *
 * CLASS: the freed expression used or freed on the IMMEDIATELY
 * FOLLOWING statement — the classic adjacent use-after-free /
 * double-free shapes. Deliberately ADJACENT-only: Coccinelle's `...`
 * follows control-flow back-edges, so a free inside a loop body
 * matches itself one iteration later (wal.c's per-entry free matched
 * free_use+double_free exactly this way — the false positive that
 * set the rule's shape). The far-apart use-after-free class is NOT
 * this rule's job: the runtime layer owns it (item 49's EBR
 * graveyard + the pool's poisoned recycle make it a hard ASan abort
 * at any distance). Every hit is dispositioned in the report.
 */
@use@
expression E;
position p1, p2;
@@
 free(E)@p1
* E@p2

@doublefree@
expression E;
position p1, p2;
@@
 free(E)@p1
* free(E)@p2

@script:python depends on use@
p1 << use.p1;
p2 << use.p2;
@@
print("FREE-USE-ADJACENT: freed at %s:%s, use at line %s" % (p1[0].file, p1[0].line, p2[0].line))

@script:python depends on doublefree@
p1 << doublefree.p1;
p2 << doublefree.p2;
@@
print("DOUBLE-FREE-ADJACENT: %s:%s then %s" % (p1[0].file, p1[0].line, p2[0].line))
