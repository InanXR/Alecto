# WASM triggers: react to inserts in-database

Directions for row-level triggers that call a WebAssembly function
when a table takes a write.

## Declare it

```sql
CREATE TRIGGER audit_insert AFTER INSERT ON accounts
    FOR EACH ROW EXECUTE edge_function 'audit_fn';
DROP TRIGGER audit_insert;
```

The function is a WASM module registered in the edge-function registry
(the same sandbox the `edge` surface uses). The trigger fires after
the insert commits its row into the write pipeline.

## The semantics you can rely on

- **Same-transaction atomicity:** writes the trigger makes ride the
  SAME transaction as the insert that fired it — all or nothing, the
  crash-atomicity law extended to trigger writes. On a Raft cluster
  the trigger runs on the leader at submit and its writes ride the
  same log entry as the base write: one entry, one apply.
- **The veto:** a trigger may refuse the write (return busy). Nothing
  stages — the insert and the trigger's effects are discarded
  together.
- **Recursion cap:** trigger depth is capped (8); a chain that
  overruns is refused loudly, never left half-applied.
- **No hidden state:** the registry is a catalog record — `DROP
  TRIGGER` is durable and replicated like any DDL.

## Verify

The trigger gate (`bin/test_triggers`, 152 checks) fires triggers
under commit, veto, recursion cap, crash, and replication — including
the crash-atomicity proof that a killed node's replay applies the
base row and the trigger's writes together.
