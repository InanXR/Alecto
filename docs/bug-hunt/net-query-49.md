# BUG-49: session.c `a_sess_scan` — buffered in-range PUTs are dropped when the pinned snapshot has no rows (a_db_scan answers NOTFOUND)
**Area:** query | **File:** src/query/session.c:264-297 (tail at 286-294) | **Severity:** high

## Code
```c
286:     MCtx m = { s, fn, ctx, em, cap, 0, 0 };
287:     int rc = a_db_scan(s->db, lo, hi, s->pin, mc_row, &m);
288:     if (rc == A_OK && !m.aborted){
289:         /* buffered inserts past the snapshot's last row (all > it, all
290:          * <= hi by the filter) */
291:         while (m.i_em < m.n_em){
292:             OvEnt* e = &m.em[m.i_em++];
293:             if (fn(ctx, e->k, e->v) != 0) break;
294:         }
295:     }
296:     free(em);
297:     return rc;
```
The engine's empty-range convention (exec.c:743, 1309): `a_db_scan` returns `A_ERR_NOTFOUND` when the range holds no rows — the serial executor explicitly folds it to "no rows" (`rc == A_OK || rc == A_ERR_NOTFOUND`).

## Why this is a bug
`a_sess_scan` promises read-your-writes: "buffered inserts in range are delivered" (session.h:50-53) — the tail loop at 291 exists exactly to emit overlay PUT keys that fall beyond the snapshot's last row. But it is gated on `rc == A_OK` (line 288). When the pinned snapshot has **zero** rows in the range — the canonical case being a transaction begun before any data existed, or a scan over a fresh key range — `a_db_scan` returns `A_ERR_NOTFOUND`, the tail loop never runs, and **every buffered PUT in the range is silently dropped** from the scan result even though `a_sess_get` returns them. The session's own writes are invisible to its own scan precisely in the empty-table case, the first thing any session test does.

## Reproduction / trigger
```c
a_sess_begin(s);            /* empty db: snapshot has no rows */
a_sess_put(s, 5, 50);
a_sess_scan(s, 0, 100, cb, ctx);   /* cb never sees (5,50) */
/* a_sess_get(s, 5) == A_OK, v == 50 — the same key the scan just missed */
```

## Suggested fix
Treat NOTFOUND as empty-and-continue:
```c
int rc = a_db_scan(s->db, lo, hi, s->pin, mc_row, &m);
if ((rc == A_OK || rc == A_ERR_NOTFOUND) && !m.aborted){
    rc = A_OK;                       /* NOTFOUND == "no snapshot rows" */
    while (m.i_em < m.n_em){ ... }
}
```
