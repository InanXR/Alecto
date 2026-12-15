# BUG-16: Gauntlet's claimed surface set is un-gated: ws/vector/pgwire/COPY/portal/edge/tenant counters can all be zero and the run still PASSes
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:2065-2072 (driver) + 2184-2204 (script) | **Severity:** critical

**STATUS: FIXED — wave B4+B5 (dde9529): the gauntlet rebuilt — seed-first readiness, the ledger stride + monotone req ring, the void-on-abort, the all-ten-surface demand gates, the ws_drain carried-state machine.**

## Code
```sh
2065:     if (cons != 0) die("ledger conservation violated");
2066:     if (c_tenant_leaks) die("cross-tenant leak in the RLS gauntlet");
2067:     if (c_acked == 0) die("no writes acked");
2068:     if (c_bk_online == 0 || c_bk_cmp == 0)
2069:         die("backup phase produced no law checks");
2070:     if (c_bk_targets == 0) die("backup phase ran no PITR targets");
2071:     if (c_sess_commits == 0 || c_sess_rr == 0)
2072:         die("session phase produced no law checks");
```
Script-side gates (2184-2204) check only: acked>0, marker non-regression,
bk_cmp>0, bk_targets>0, sess_rr>0, sess_commits>0.

## Why this is a bug
The gauntlet's header (sh lines 5-65) claims to drive ten surfaces: OLTP
pgwire, ledger, vector, DBSP ws deltas, COPY in/out, portals, 16-tenant RLS,
edge functions, backup/PITR, sessions. Of these, only OLTP-acks, backup and
sessions have nonzero gates. All of the following can be identically zero for
the entire run while both the driver and the script print PASS:
- `c_ws_deltas` — the ws subscriber silently failed to upgrade
  (`g_ws_fd = -1`, ws_drain returns 0 forever), or `a_cdc_apply_batch` failed
  every call (`obs_flush` discards the rc with `(void)`), or the deltas were
  delivered but the client's frame counting desynced (BUG-18): **the "DBSP
  WebSocket subscribers ... counted on the client frame by frame" surface
  never verifies 100% delta delivery anywhere.**
- `c_vec_puts` / `c_vec_hits` — `a_vec_search` can return an error or 0 hits
  every round (and hits are never validated for correctness — see BUG-20).
- `c_pg_reads` / `c_pg_rows` — every `pg_query` may fail (pg_connect gives up
  silently, returns -1, counted nowhere).
- `c_copy_in` / `c_copy_out` / `c_portal_rows` / `c_portal_susp` — COPY and
  portal rounds are invoked with `(void)` at 1960/1975; failures are invisible.
- `c_edge_calls` / `c_edge_rows` — the edge registration is gated (`die` on
  register failure) but the per-round calls are not; zero calls passes.
- `c_tenant_q` — plan_build failures `continue` silently; zero tenant queries
  pass (and `c_tenant_leaks == 0` is vacuous then — "the gate must measure the
  engine, not setup lag", per the driver's own comment at 1687).
- `c_ledger_ok` — zero transfers pass conservation trivially (BUG-15).
The GAUNTLET-DRIVER-DONE line prints all these counters, but printing is not
gating: a regression that kills, e.g., the ws/CDC wiring or the vector index
produces "gauntlet_v2: PASS" with visibly-zero counters nobody is required to
read.

## Reproduction / trigger
Break `a_cdc_register_view` to return an error: the driver dies at 1501 — bad
example. Instead break only the *delta push* (make `a_cdc_apply_batch` return
A_ERR_IO): `obs_flush` swallows it, ws frames never arrive, `c_ws_deltas == 0`,
run PASSes. Same for making `a_vec_search` always return 0 hits, or
`pg_connect`'s accept fail (pg_query returns -1 forever, `c_pg_reads == 0`).

## Suggested fix
Add to the driver's final gate (and echo to the script's):
`c_ws_deltas > 0, c_vec_hits > 0, c_pg_reads > 0, c_copy_in > 0,
c_portal_susp > 0, c_edge_calls > 0, c_tenant_q > 0, c_ledger_ok > 0` —
each is trivially achievable on any healthy round and each is exactly the
signal that its surface silently stopped working.
