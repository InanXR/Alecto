/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* unchecked_alloc.cocci — plan 0.0.2 W5 item 50.
 *
 * CLASS: the allocation result dereferenced with no NULL check between
 * the assignment and the first use. ALECTO-E0010's law is every
 * allocation failure -> cataloged error, zero crashes; this rule names
 * any site where the check is provably absent at the FIRST use after
 * the assignment.
 *
 * THE HONEST BOUND (stated in every run's report): the rule does not
 * follow dataflow past the first use — an allocation checked two or
 * more statements later is not flagged, and every hit is manually
 * dispositioned. On this tree the rule's job is to hold the class at
 * zero as new allocation sites land, not to re-derive the E0010
 * campaign's whole proof.
 */
@rule@
type T;
identifier fld;
expression n, sz;
T *p;
position p1, p2;
@@
(
 p = calloc@p1(n, sz);
|
 p = malloc@p1(n);
)
(
 p@p2->fld
|
 p@p2[...]
)

@script:python depends on rule@
p1 << rule.p1;
p2 << rule.p2;
@@
print("ALLOC-UNCHECKED: alloc at %s:%s, first use at line %s with no NULL check" % (p1[0].file, p1[0].line, p2[0].line))
