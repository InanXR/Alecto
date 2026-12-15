# BUG-11: The window-lowering path leaks the second spec copies (and the DESC key) on NOMEM error paths
**Area:** query | **File:** src/query/plan.c:1494-1524, 273-283 | **Severity:** low (OOM-path leak)

## Code
The window spec is resolved TWICE (the P_SORT and P_WINDOW conds each own
a private copy — plan.c:1456-1458). `pe2`/`oe2` are owned by NO node
until the P_WINDOW cond is attached. On the failure paths between
resolution and attach they are only sometimes freed:

```c
1504:             APlan* so = pl_new(P_SORT);
1505:             if (!so){ sx_free(oc); return A_ERR_NOMEM; }   /* pe2/oe2 LEAK */
...
1517:         APlan* wp = pl_new(P_WINDOW);
1518:         if (!wp){ sx_free(pe2); sx_free(oe2); return A_ERR_NOMEM; }
1519:         ASqlExpr* wc = (ASqlExpr*)calloc(1, sizeof(ASqlExpr));
1520:         if (!wc){ free(wp); sx_free(pe2); sx_free(oe2); return A_ERR_NOMEM; }
1521:         wc->kind = SX_FUNC;
1522:         wc->col = sdup(we->col);
1523:         if (!wc->col){ free(wc); free(wp); sx_free(pe2); sx_free(oe2);
1524:                        return A_ERR_NOMEM; }
```
And negate_key leaks the caller's key expression when the ADD node's
allocation fails (ke is consumed only on success):
```c
273: static ASqlExpr* negate_key(ASqlExpr* ke){
274:     ASqlExpr* one = sx_num_new(1);
275:     ASqlExpr* zero = one ? sx_num_new(0) : NULL;
276:     ASqlExpr* add = one ? sx_bin(SOP_ADD, ke, one) : NULL;
277:     ASqlExpr* neg = add ? sx_bin(SOP_SUB, zero, add) : NULL;
278:     if (!one || !zero || !add || !neg){
279:         sx_free(one); sx_free(zero); sx_free(add); sx_free(neg);
280:         return NULL;                    /* ke LEAKED when add == NULL */
281:     }
```
(the caller at 1725-1727 cannot free ke either — ownership was meant to
transfer into `add`.)

## Why this is a bug
net-query-34 fixed the resolve-to-attach leak class for the
build_from_joins window ("resolved plan-owned expressions leak on every
error path between resolve and attach"); the window-spec copies resolved
at 1462-1472 were added in the same v2.1 change and the fix was not
carried to their error paths (line 1505 frees `oc` — which owns pe and
the negated oe — but not pe2/oe2). negate_key's ke-leak is the same
pattern one level down. OOM-only, but this is precisely the class the
wave-2 sweep closed.

## Reproduction / trigger
Fault-inject calloc/malloc failure at pl_new(P_SORT) (1504) during the
planning of `SELECT row_number() OVER (PARTITION BY k ORDER BY v) FROM
t` → pe2/oe2 (two full resolved expression trees) leak per failed
attempt; at sx_bin (276) during ORDER BY ... DESC → the resolved `ke`
leaks.

## Suggested fix
```c
1505:  if (!so){ sx_free(oc); sx_free(pe2); sx_free(oe2); return A_ERR_NOMEM; }
...
278:  if (!add){ sx_free(ke); }        /* consume the caller's key on the
                                       * failed-transfer path */
```
(one-line additions; every other path already frees correctly).
