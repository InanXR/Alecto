# BUG-21: gauntlet backup boundary gates accept ANY error other than TOOBIG/NOTFOUND when the handle is NULL — silent pass on wrong failures
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:1073-1093 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
1072:         /* boundaries: past the frontier is TOOBIG loudly */
1073:         {
1074:             ADb* r = NULL;
1075:             if (a_backup_restore(g_env[0], dst, fr + (1ull << 20), &r)
1076:                     == A_ERR_TOOBIG){
1077:                 c_bk_toobig++;
1078:             } else if (r){
1079:                 a_db_close(r);
1080:                 die("bk TOOBIG boundary violated");
1081:             }
1082:         }
1083:         /* below the checkpoint is NOTFOUND (the base IS the floor) */
1084:         if (ckpt > 1){
1085:             ADb* r = NULL;
1086:             if (a_backup_restore(g_env[0], dst, ckpt - 1, &r)
1087:                     == A_ERR_NOTFOUND){
1088:                 c_bk_below++;
1089:             } else if (r){
1090:                 a_db_close(r);
1091:                 die("bk NOTFOUND boundary violated");
1092:             }
1093:         }
```

## Why this is a bug
The gates intend: past-frontier ⇒ TOOBIG, below-base ⇒ NOTFOUND, anything
else ⇒ death. The `else if (r)` only kills the case where a *handle came back*.
When `a_backup_restore` returns a **different error** (A_ERR_IO from a corrupt
manifest read, A_ERR_CORRUPT from a CRC fail, A_ERR_NOMEM) with `r == NULL` —
which is exactly what a torn/corrupted boundary bug would produce — neither
branch fires: no counter, no die, no message. The boundary probe silently
passes. This is the "error paths that silently pass" pattern: a
`restore(frontier+1MB)` that fails with CORRUPT instead of TOOBIG (say, an
integer overflow in the target check that lands the restore in the torn-tail
parser) is indistinguishable from the correct behavior. Note the driver's own
policy elsewhere is fail-stop (`die("bk online failed")`, `die("bk frontier
law")`), so the boundary probes are the only places where an unexpected error
is tolerated.

## Reproduction / trigger
Change `a_backup_restore`'s beyond-frontier rejection from `A_ERR_TOOBIG` to
`A_ERR_CORRUPT` (or make it return A_ERR_IO on target>frontier): the gauntlet's
`bk_toobig` counter stays 0 (invisible — it's not gated either, see BUG-16) and
the boundary check passes green.

## Suggested fix
Make the else-branch loud regardless of the handle:
```c
} else if (r){ a_db_close(r); die("TOOBIG boundary returned a db"); }
  else { die("bk TOOBIG boundary wrong error rc=%d", rc); }
```
i.e. capture the rc, require exactly `== A_ERR_TOOBIG` (and exactly
`A_ERR_NOTFOUND` below the base), and die on every other outcome. Gate
`c_bk_toobig > 0` and `c_bk_below > 0` at the end as well.
