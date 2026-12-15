/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* snprintf_fit.cocci — plan 0.0.2 W5 item 50.
 *
 * CLASS: snprintf into a fixed-size buffer with a size argument other
 * than `sizeof buf` — the size lying about the buffer, which no
 * compiler warning covers (gcc's format-truncation analyzer names true
 * TRUNCATION cases; it TRUSTS the size argument). Protocol buffers
 * here are A_NAME_MAX-family fields: a mismatched literal is a defect
 * or carries a disposition comment.
 *
 * The match is broad (every snprintf into a char[]); the python
 * callback does the disposition: any size expression whose text is
 * `sizeof buf` / `sizeof(buf)` (same buffer) is silent, everything
 * else is reported. This keeps the semantic patch honest on a rule
 * class Coccinelle cannot negate natively.
 */
@rule@
identifier buf;
expression sz;
position p1, p2;
@@
 char buf[...];
 ...
 * snprintf@p1(buf, sz, ...)@p2

@script:python depends on rule@
p1 << rule.p1;
p2 << rule.p2;
buf << rule.buf;
sz << rule.sz;
@@
import re
szt = str(sz)
buft = str(buf)
if re.match(r"sizeof(\s|\()*"+re.escape(buft)+r"\)?$", szt):
    cocci.include_match(False)
else:
    print("SNPRINTF-FIT: %s:%s snprintf(%s, %s, ...) — size is not sizeof(%s)" % (p1[0].file, p1[0].line, buft, szt, buft))
