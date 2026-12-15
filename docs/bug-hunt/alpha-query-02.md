# BUG-2: emit_hybrid2 hardcodes the vector stack limit at ymm11 — deep vectorizable expressions alias the pooled-const registers and silently mis-evaluate
**Area:** query | **File:** src/query/jit.c:1027-1035, 1056-1057 | **Severity:** high (silent wrong results on AVX2)

## Code
The const pool is reserved from ymm12 **downward**:
```c
1027:     {
1028:         int next = 12;   /* below lanes(13); consts 12.. — expression stack uses 1..~6 */
1029:         for (int i=0;i<plan->nvec;i++){
1030:             int nn = vconst_reserve(vp2, next, plan->vec[i]);
1031:             if (nn < 0){ memset(&vdecl2, 0, sizeof vdecl2); break; }
1032:             next = nn;
1033:         }
1034:         if (next < 4){ memset(&vdecl2, 0, sizeof vdecl2); }
1035:     }
```
but the in-loop expression stack limit is a hardcoded 11:
```c
1056:         VCtx vc = { e, .rowbase_k=3, .rowbase_v=12, .rowidx=15, .sp=1,
1057:                     .limit=11, .ysign=ysign, .yones=yones };
```
`vconst_reserve` (jit.c:502-512) assigns `creg[0]=12, creg[1]=11, creg[2]=10, ...`
and `v_alloc` (jit.c:549-552) hands out slots `sp..limit` — i.e. **slots 1..11,
including the const registers 10/11**. The fullvec kernel computes its limit
correctly from the final `next` (`int vsp_max = next - 1;` at jit.c:876 — the
net-query-38 fix); hybrid2 never received that fix and the comment
"net-query-38: peak bound enforced in v_alloc (limit=11)" (jit.c:1066) is
wrong about what the fix requires.

## Why this is a bug
When ≥2 constants are pooled (any comparison constant plus one literal is
enough), `creg[1]` lives in ymm11 and `creg[2]` in ymm10. A right-deep
vectorizable expression whose compile-time stack reaches ymm10/11 (the
in-place sign-bias `vpxor(e, a, a, v->ysign)` in vec_cmp, jit.c:564-575,
and the segment writes mutate operand registers) then **overwrites the
pooled constants mid-loop**; every later `vmovdqa(em, d, v->creg[i])`
const reference (jit.c:591) copies row data instead of the constant, so
the filter computes on garbage — silently, because the compile succeeds.

## Reproduction / trigger (executed; interp = reference, JIT = hybrid2)
`SELECT COUNT(*) WHERE k+1+(k+2+(...nested...)) > 100 AND v % 3 == 0`
(the `%` conjunct is scalar-only → expr_vec_ok rejects it → hybrid2 with
nvec≥1, nsc≥1; `>100` plus the chain literals pool ≥2 consts):
```
-- 2 distinct chain constants --
d= 8: interp=2624 jit=2624
d= 9: interp=2625 jit=2630   <-- DIVERGENCE (5 spurious rows)
d=10: interp=2625 jit=2630   <-- DIVERGENCE
-- no scalar conjunct: fullvec rejects on vsp_max, falls to the SAME hybrid2 --
d= 9: interp=7991 jit=8000   <-- DIVERGENCE (kernel matches EVERYTHING)
d=10: interp=7992 jit=8000   <-- DIVERGENCE
```
The two-constant sweep diverges one level earlier than the one-constant
sweep (2625→2630 at d=9 vs d=10) exactly matching the extra pooled const
occupying ymm11/ymm10. Depth ≥11 finally trips `v_alloc` → A_ERR_BUSY →
scalar regalloc also fails → the caller falls back (correct), so the
mis-evaluation window is precisely depth ~9-10.

Reachable from SQL via exec.c's scan_jit v1 door (sx_to_v1 happily builds
deep additive residual conds), from the cluster's CL_OP_SCAN qtext
(130-char budget fits a 9-deep chain), and from alecto-jit directly.

## Suggested fix
Compute the hybrid2 stack limit from the const pool exactly like fullvec:
```c
int vsp_max = next - 1;   /* after the vconst_reserve loop, before emission */
...
VCtx vc = { e, .rowbase_k=3, .rowbase_v=12, .rowidx=15, .sp=1,
            .limit=vsp_max, .ysign=ysign, .yones=yones };
```
(and keep the `if (next < 4)` const-drop, but reset `next` when dropping
so vsp_max reflects the freed registers).
