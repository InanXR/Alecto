/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* memcpy_sizeof_ptr.cocci — plan 0.0.2 W5 item 50.
 *
 * CLASS: memcpy/memmove/memset with a POINTER operand inside sizeof —
 * sizeof(p) where p is T* is sizeof(T*)==8, never the buffer length.
 * The classic silent-smash class: the copy runs 8 bytes (or clears 8
 * bytes) while the caller meant the whole object. Every hit on this
 * rule is a real defect or a deliberately weird sizeof that must
 * carry a comment; zero exceptions are expected on a DB engine.
 */
@rule@
type T;
T *d;
expression s;
@@
(
* memcpy(d, s, sizeof(d))
|
* memmove(d, s, sizeof(d))
|
* memset(d, s, sizeof(d))
|
* memcpy(s, d, sizeof(d))
|
* memmove(s, d, sizeof(d))
)
