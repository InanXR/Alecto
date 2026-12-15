# SQL reference

Austere reference for the SQL dialect the `v0.0.1-prealpha` parser
accepts. The authoritative surface is the parser itself
(`src/query/parser/sql.c`, gated by `bin/test_sql`, 3,268 checks) and
the error catalog (`ERRORS.md`, same directory) — every failure
carries a stable id, a byte position, and a did-you-mean when you
misspell a keyword.

## Statements

| statement | notes |
| --- | --- |
| `SELECT ...` | the aggregate/predicate form: `SELECT SUM(v), COUNT(*) WHERE k BETWEEN a AND b AND (v % 3 == 0)`; FROM joins (INNER/LEFT/RIGHT/FULL/CROSS), CTEs (`WITH`, recursive with depth cap + cycle guard), views, `EXISTS`/`IN` subqueries, window shapes |
| `INSERT INTO t VALUES (...)` | one statement, one durable commit |
| `UPDATE t SET ... WHERE ...` | |
| `DELETE FROM t WHERE ...` | |
| `CREATE TABLE t (col type, ...) [TTL s]` | column types: u64/i64/f64/str/vector and the catalog's typed columns; TTL per the [TTL guide](../how-to/ttl.md) |
| `DROP TABLE t` / `ALTER TABLE` / `TRUNCATE [TABLE] t` | |
| `CREATE INDEX` / `DROP INDEX` | compound-key secondary index; probes recheck the row (hash filters are lossy) |
| `CREATE TRIGGER n AFTER INSERT ON t FOR EACH ROW EXECUTE edge_function 'f'` / `DROP TRIGGER n` | per the [triggers guide](../how-to/triggers.md) |
| `CREATE VIEW v AS SELECT ...` | |
| `BRANCH ...` / `TRANSFER ...` | the branching and ledger-transfer statements (the sim's workload shapes) |
| `EXPLAIN` / `EXPLAIN ANALYZE` | cost output with the `[est=N]` byte-law; 2.0 adds per-operator rows/time and plan JSON |
| `COPY t FROM STDIN` / `COPY ... TO STDOUT` | text and binary (PGCOPY) forms over pgwire |
| `BEGIN` / `COMMIT` / `ROLLBACK` | the pgwire wire transaction bracket over replicated `a_txn` |

## Expression surface

Arithmetic, comparisons, `AND`/`OR`/`NOT`, `BETWEEN`, `IN`, `LIKE`,
`MATCH ... AGAINST` (FTS — see [fts.md](fts.md)), vector distance
operators `<=>` / `<->` / `<#>` (see [vector.md](vector.md)),
aggregates `SUM`, `COUNT`, `AVG`, `MIN`, `MAX`, and grouping by
`GROUP BY`/`HAVING`. Set operations: `UNION`, `INTERSECT`, `EXCEPT`.
Modulo and division drop to scalar sub-blocks where the vectorized
paths cannot carry them — the JIT's fallback law. `SUM` overflow is
checked (`A_ERR_RANGE`/22003), never silent.

### Full-text search

`WHERE MATCH(col) AGAINST('terms') LIMIT k` lowers to `P_SCAN_FTS`.
Terms are AND-combined (max 8). A **double-quoted** AGAINST argument is
a phrase query:

```sql
SELECT * FROM docs WHERE MATCH(body) AGAINST('hello world') LIMIT 5
SELECT * FROM docs WHERE MATCH(body) AGAINST('"shares words"') LIMIT 5
```

### Vector top-k

`ORDER BY <vector-col> <op> <$n|[...]> LIMIT k` lowers to
`P_SCAN_VECTOR`; `<=>` cosine, `<->` L2, `<#>` dot; literal vectors are
`[e1, e2, ...]`; `DESC` is rejected `A_ERR_TOOBIG`:

```sql
SELECT * FROM docs ORDER BY embedding <=> $1 LIMIT 3
SELECT * FROM docs ORDER BY embedding <-> [1, 2, 3] LIMIT 3
```

### Geo / time-series / columnar

These stores register plan-node kinds (`P_SCAN_GEO`, `P_SCAN_TS`,
`P_SCAN_COL`) through the item-21 plan-node registry and expose C API
surfaces; there is no dedicated SQL grammar for them at this tree.
See [geo.md](geo.md), [ts.md](ts.md), [columnar.md](columnar.md).

## Conventions the parser enforces

- Keywords are case-insensitive; unquoted identifiers are folded.
- Integer literals are 64-bit; values above 2^53 round-trip as
  decimal strings on the JSON surface (the wire note in the HTTP
  reference).
- Every syntax error reports a 1-based byte position into the
  statement and, for a near-miss keyword, a did-you-mean
  (edit-distance ≤ 2).
- Nesting depth is capped (statement_too_complex, E0032) with a
  sigaltstack guard behind it.

## NULL semantics (the alpha boundary; amendment A17's verified state)

Alecto's storage row is a `(key, value)` pair of u64s: **every stored
value exists** — there is no NULL in a row, so three-valued logic has
no NULL literal to propagate. The surface states this as law:

- `x IS NULL` parses everywhere a predicate parses and evaluates to
  the constant `0`; `x IS NOT NULL` to `1`. (In `CREATE TABLE`
  column lists, `NOT NULL` is accepted and implicit — all columns
  are NOT NULL by construction.)
- A NULL bind parameter over the wire substitutes `0` (the extended
  protocol's documented `-1` length slot) — the `(k,v)` model has no
  NULL channel to carry it.
- `COALESCE(a, ...)` folds to `a`.
- Aggregate folds skip nothing: every matched row folds.

The NULL conformance channel in `bin/test_qcorrect` pins each of these
as tested law (comparisons, aggregate interaction, DISTINCT). Real
three-valued logic arrives with the tuple row model in a later wave;
until then the boundary above is the contract.

## SUM overflow policy (amendment A18: never silent)

Aggregate accumulation in the SQL executor is **checked**, never
wrapped: a `SUM`/`AVG` whose u64 accumulation would cross the 64-bit
boundary fails the whole query with `A_ERR_RANGE` before any value is
published — over the wire that is SQLSTATE `22003` (`bigint out of
range`), PostgreSQL's own answer. Both directions are gated by tests.
`MIN`, `MAX` and `COUNT` cannot overflow.

Two documented refinements:

- A **GROUP BY** query whose *sum-of-all-input* wraps while every
  published per-group sum fits still succeeds (the unrequested grand
  total rides the run's internal counter with its wrap; only values a
  query actually publishes are gated).
- The kernel layer (`alecto-jit`, the qlang interpreter) keeps its
  frozen *wrapping* u64 contract — the checked policy is the SQL
  executor's publication law.

## Security surfaces

- **Row-level security**: per-table policies over session claims and
  row columns, evaluated fail-closed when claims are NULL; the six
  leak channels (four closed, two documented residuals) are mapped in
  [threat-model.md](../security/threat-model.md) and the census lives
  in `src/query/exec/rls.c`'s header.
- **Agent guardrails**: every statement is classified on the AST —
  `read` (SELECT), `write` (INSERT/UPDATE/DELETE/TRUNCATE/COPY-in/
  NOTIFY), `ddl` (CREATE/DROP/ALTER/BRANCH/TRANSFER and unknown
  kinds, fail closed). Per-API-key profiles add forbidden tables, row
  and byte budgets, and a statements-per-second cap; denials raise
  E0029 / E0030 / E0010 ([ERRORS.md](ERRORS.md)).
- The full control-to-gate map is
  [threat-model.md](../security/threat-model.md); knob reference is
  [hardening.md](../security/hardening.md).

## Error contract

Every failure carries a stable `ALECTO-EXXXX` id, SQLSTATE, retry
class, and optional fix action; see [errors-contract.md](errors-contract.md)
and [ERRORS.md](ERRORS.md).

## Where SQL runs

The engine-side interpreter and the JIT (identical results, gated);
the wire protocol's extended-protocol path; the query tools. The
daemon's client surface is HTTP CRUD — SQL reaches the engine through
the query tools and the wire protocol; a daemon SQL TCP port is not
wired at this tree.
