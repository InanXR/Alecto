# BUG-31: SQL parser — mixed IN-list lowers to only the LAST equality (`x IN ('a','b','c')` ⇒ `x='c'`)
**Area:** query | **File:** src/query/sql.c:894-910 | **Severity:** high

## Code
```c
 894:         } else {
 895:             /* mixed list: OR-chain of equality comparisons */
 896:             ASqlExpr* cur = NULL;
 897:             for (u32 i = 0; i < n; i++){
 898:                 ASqlExpr* eq = ex_new(ps);
 899:                 if (!eq) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
 900:                 eq->kind = SX_BINOP; eq->op = SOP_EQ; eq->l = l; eq->r = elems[i];
 901:                 cur = eq;
 902:                 if (i + 1 < n){
 903:                     ASqlExpr* or = ex_new(ps);
 904:                     if (!or) return ps_fail(ps, ps->lx.tpos+1, "out of memory");
 905:                     or->kind = SX_BINOP; or->op = SOP_OR; or->l = cur; or->r = eq;
 906:                     cur = or;
 907:                 }
 908:             }
 909:             e = cur;
 910:         }
```

## Why this is a bug
The chain construction is broken twice:
- `cur = eq;` (line 901) overwrites the accumulated chain with the freshly built `eq` *before* the OR node is formed, so each iteration destroys all previous work;
- `or->l = cur; or->r = eq;` (line 905) uses the *same* `eq` on both sides (since `cur` was just assigned `eq`), building `OR(eq, eq)`.

Trace for `x IN ('a','b','c')`: i=0 builds eq0 and or0=(eq0∨eq0); i=1 sets `cur = eq1` (or0 discarded), builds or1=(eq1∨eq1); i=2 sets `cur = eq2` and stops (i+1==n). Final `e = cur = eq2` — **`x = 'c'` alone**. All other elements are silently dropped, and the allocated eq0/eq1/or0/or1 nodes are dead registry entries. `NOT IN` then wraps just the last equality.

This only triggers for mixed lists (any non-`SX_NUM` element — i.e. strings), because all-numeric lists take the `SOP_IN` fast path at 883-893. So every `WHERE name IN ('alice','bob','carol')` — the canonical string-filter predicate — matches only 'carol'.

## Reproduction / trigger
```sql
CREATE TABLE t (k U64 PRIMARY KEY, name STR);
-- rows (1,'alice'), (2,'bob'), (3,'carol')
SELECT * FROM t WHERE name IN ('alice','bob');   -- 0 rows; must match k=1,2
```
(The wave-2 stack parses this to `name='bob'`.)

## Suggested fix
Build left-associatively without clobbering:
```c
for (u32 i = 0; i < n; i++){
    ASqlExpr* eq = ...;                 /* eq->l = l; eq->r = elems[i]; */
    cur = cur ? mk_or(ps, cur, eq) : eq;
}
```
i.e. keep `cur` across iterations and only assign `or->l = cur_prev` *before* overwriting.
