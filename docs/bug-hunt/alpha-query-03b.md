# BUG-alpha-query-03b: the sx emitter mis-compiles a bare-column LIKE as the LEFT operand of OR — the class routes around pending the emitter forensic
**Area:** query | **File:** src/query/jit.c:2021-2046 (the SOP_AND/SOP_OR emission) | **Severity:** high (silent wrong results — filed from the alpha-query-03 chase) | **Status: OPEN — the class is REJECTED at the emitter (the routing fix landed with alpha-query-03); pev/ev answers these shapes correctly. The emitter forensic is the remaining work.**

## The minimization (deterministic; probe at /tmp/alecto-min_or.c, data = the t_fuzz fixture: 300 rows, pk=i*3%900, pv=rng(31337,0xF00D)%3000)

| # | query | jit | correct | verdict |
|---|-------|-----|---------|---------|
| q0 | `v LIKE '%bbaa'` alone | 0 | 0 | correct |
| q1 | `v LIKE 'bbaa'` alone | 0 | 0 | correct |
| q2 | `v BETWEEN 245 AND 3633` alone | 278 | 278 | correct |
| q3 | `v LIKE '%bbaa' OR v BETWEEN 245 AND 3633` | **300** | 278 | **WRONG — everything matched** |
| q4 | `v BETWEEN 245 AND 3633 OR v LIKE '%bbaa'` | 278 | 278 | correct (LIKE on the RIGHT) |
| q5 | `v LIKE '%bbaa' OR v >= 2000` | 103 | 103 | correct (simple cmp right side) |
| q6 | `v LIKE 'bbaa' OR v BETWEEN 245 AND 3633` | **300** | 278 | **WRONG** |

## Why this is its own finding
The defect is NOT the computed-subject class (alpha-query-03's five
recorded trees — non-column subjects, vf-mode cell resolution — that
class rejects on subject-kind now). These shapes have a BARE-column
subject in RAW mode and still invert: the trigger is the LIKE's
POSITION — the LEFT operand of an OR whose right side lowers to an
AND tree (BETWEEN). The isolated parts are each correct (q0/q2), the
OR with a simple comparison right side is correct (q5), and the
mirrored OR (LIKE on the right, q4) is correct.

## The suspect
The generic AND/OR emission (jit.c:2030-2046) materializes both sides
into scratch rax/rcx via `sx_mov_r_loc(em, 0, a); sx_mov_r_loc(em, 1, b);`
then `sx_free(b); sx_free(a)` and re-reserves `d` — the register-flow
interacts with sx_like's internal frees/re-reserves (the subject slot
freed, p/len/t/dst re-reserved over it) exactly where the bug file for
alpha-query-03 pointed ("p/len/t/dst are re-reserved over it"). The
mov-into-scratch can clobber a source register when b lives in rax
(the classic moved-into-src), and the LIKE's patch-site jumps (up to
48 fail sites) interleave with the OR's emission window. The exact
mechanism needs a full register-lifetime trace — the same class of
forensic as the v2.1.2 engine-54 chase.

## The landed containment (with alpha-query-03)
`sx_emit`'s SOP_OR branch REJECTS a LIKE as the LEFT operand
(g_xstat[AJS_REJ_LIKE]++): the class routes to pev/ev — correct
results by construction, the serial/parallel differential contract
preserved by routing. The fuzz generator (test_jit_expand §9) now
EMITS computed-subject LIKEs and the shapes stay in the space — they
count as rejected; the mismatch gate stays at zero honestly.

## The regression that guards the containment
test_jit_expand §9's extended generator + the computed-LIKE fixed
vectors (8 shapes, the routing gate: every vector must REJECT). If
anyone "fixes" the rejection without the emitter fix, the fuzz
mismatch counter speaks immediately (pre-fix it printed the exact
inversions: jit=300 ref=0 / jit=300 ref=278).

## The follow-up (owner: the next query-emitter wave)
Trace the register lifetimes in the OR emission against sx_like's
pool pattern; fix; then relax the two rejections (the subject-kind
rejection needs the vf cell-flow fixed first — the raw-path routing
was tried in this chase and the fuzz found this OR defect instead,
so BOTH rejections stay until the emitter is proven).
