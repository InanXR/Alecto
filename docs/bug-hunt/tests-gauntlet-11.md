# BUG-11: a_sim_work_check treats a_txn_get read errors as "key passes" — error paths silently skip the law
**Area:** tests/gauntlet/contracts | **File:** src/sim/sim_tx.c:1226-1231, 1295-1301, 1327-1344, 1361-1368 | **Severity:** high

**STATUS: CLOSED — DUPLICATE — of sim-index-22 (identical lines, one defect); its disposition follows that row.**

## Code
```c
1226:         for (u32 g = 0; g < W_KV_KEYS && !bad; g++){
1227:             if (dirty[g]) continue;
1228:             u64 v = 0; int present = 0;
1229:             if (a_txn_get(probe, w_kv_key(g), &v, &present) != A_OK)
1230:                 continue;
1231:             if (ncaught_v >= 2){
```
Ledger field reads (rc discarded entirely):
```c
1295:         for (u32 a = 0; a < w->n_acct && !bad; a++){
1296:             u64 field[6];
1297:             for (u32 fl = 0; fl < 6; fl++){
1298:                 u64 v = 0; int present = 0;
1299:                 a_txn_get(probe, w_acct_key(a, fl), &v, &present);
1300:                 field[fl] = present ? v : 0;
1301:             }
```
Transfer rows and ghost probes likewise (1331, 1344, 1368): return codes ignored.

## Why this is a bug
This function is the settle gate for the whole 4A soak: the harness's FINAL
checks are `CHECK(a_sim_work_check(...) == 0)`. The KV law's error path
(line 1229-1230) skips the key on ANY read error:
- The shadow-compare is skipped (a lost write reads as "pass").
- The cross-node content-compare is skipped for that key (an equal-index content
  fork is invisible on it).
- If `a_txn_get` fails for *all* keys on a node (poisoned-but-caught node,
  rotten page served with an error, allocation failure inside the resolve path),
  that node's entire verdict set is vacuous while `ncaught` still counts it.
The corruption-counter guard (line 1383: `if (bad && cor1 != cor0)`) only
discards *positive* verdicts when corruption moved — a node where everything
ERRORS (no verdicts at all) is never flagged, because `bad` is never set by an
error-only scan. The ledger/transfer/ghost reads (1299, 1331, 1344, 1368) do
not even have the `continue` — the rc is discarded and a failed read counts as
`present == 0`, i.e. "row absent", which for the transfer-row check
(`if (!p0 || f0 != tr->row.id)` at 1332) then reports "tfr lost" — but for the
account-field check (1300) it silently fabricates an all-zero account that
compares against the shadow and can pass or fail arbitrarily.

## Reproduction / trigger
Make `a_txn_get` return A_ERR_IO for one key class (e.g. anchor resolve on a
poisoned node). The settle and FINAL gates pass for that key on every node;
the shadow's committed value may be missing from the durable state with no
detection. Alternatively, `W4A_FORENSIC` runs show zero verdicts for a node
whose probe txn begin failed (`if (!probe) continue;` at 1218 also silently
excludes the node).

## Suggested fix
Count read errors per node and fail the check when any occur:
`if (rc != A_OK && rc != A_ERR_NOTFOUND){ read_err++; continue; }` then
`if (read_err) bad = 1` with message "read error on N keys". For ledger/tfr
reads, check the rc of every `a_txn_get` (they document present/absent
semantics only for A_OK). Also treat `!probe` (begin failure) as a hard
failure for that round rather than `continue`.
