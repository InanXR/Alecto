# BUG-34: plan.c — resolved plan-owned expressions leak on every error path between resolve and attach
**Area:** query | **File:** src/query/plan.c:1042-1058 (attach_single_where), 1138-1167 (range path), 273-283 (negate_key) | **Severity:** medium

## Code
```c
1047:     for (u32 i = 0; i < nc; i++){
1048:         ASqlExpr* c = NULL;
1049:         int rc = sx_resolve(conj[i], res, &c);
1050:         if (rc != A_OK) return rc;                    /* leak: prior c's */
1051:         if (has_esc_like(c)){
1052:             if (nesc >= 8){ sx_free(c); return A_ERR_TOOBIG; }   /* leak: esc[0..], residual[0..] */
1053:             esc[nesc++] = c;
1054:         } else {
1055:             if (nres >= 32){ sx_free(c); return A_ERR_TOOBIG; }  /* leak: same */
1056:             residual[nres++] = c;
1057:         }
1058:     }
```
```c
1161:                 if (nesc >= 8){ sx_free(c); return A_ERR_TOOBIG; }   /* leak: residual[] + esc[] */
...
1164:                 if (nres >= 32){ sx_free(c); return A_ERR_TOOBIG; }
```
```c
273: static ASqlExpr* negate_key(ASqlExpr* ke){
274:     ASqlExpr* one = sx_num_new(1);
...
277:     ASqlExpr* neg = add ? sx_bin(SOP_SUB, zero, add) : NULL;
278:     if (!one || !zero || !add || !neg){
279:         sx_free(one); sx_free(zero); sx_free(add); sx_free(neg);
```

## Why this is a bug
`build_from_joins`'s WHERE paths resolve each conjunct into a **plan-owned deep copy** (`sx_resolve` allocates) parked in stack arrays (`residual[32]`, `esc[8]`) until they are chained into the plan (`and_chain` → `root->cond`). Every early `return` between those two points — a resolve error on conjunct i+1 (line 1050/1144), or the `nesc >= 8` / `nres >= 32` cap trips (1052/1055/1161/1164), or a later `scan_build`/`and_chain` failure (1169/1180/1185) — abandons the already-resolved copies. `a_plan_build`'s cleanup frees only the plan tree (`a_plan_free(p)`), which does not own the unattached copies: they leak on every malformed-but-almost-valid query, e.g. a WHERE with 33 residual conjuncts, or one whose 9th conjunct references an unknown column. Also `negate_key`: when `sx_bin(SOP_ADD, ke, one)` itself fails (line 276-277), `ke` and `one` were consumed into a NULL result and `one` is leaked (`sx_bin` doesn't take ownership on failure); when it succeeds but `sx_num_new(0)` failed, `ke` is freed inside `sx_free(add)` while callers (1700-1726) also keep referencing/owning it per contract — the OOM paths of negate_key are inconsistent about ownership.

## Reproduction / trigger
Under LSan, run `a_plan_build` on `SELECT * FROM t WHERE unknown_col = 1 AND c2 = 2` — conjunct 1 resolves, conjunct 2 fails at 1050, conjunct 1's copy leaks. Repeat with `nesc` overflow (9 ESCAPE'd LIKEs) for the array variant.

## Suggested fix
Add a local cleanup label freeing `residual[0..nres)` and `esc[0..nesc)` (and `c`) on every early return in both paths; make `negate_key` document/enforce "on failure the caller retains ownership of `ke`" and implement it (build add/zero before consuming, free only what it allocated).
