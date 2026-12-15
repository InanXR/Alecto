# System views reference

Austere reference for the catalog's built-in system views — the
introspection surface (`include/catalog.h`'s sysview block is the
frozen contract).

| view | id | columns |
| --- | --- | --- |
| `sys.stats` | vid+0 | `pool_hit_rate_pct`, `evictions`, `loads`, `reads`, the read-ahead hit/loads counters, pool size, kin fraction, the auto-tune step counter and EWMA, commit-side GC state |
| `sys.txns` | vid+1 | `last_tx`, `ver_seq`, `nsnaps`, `ckpt_tx` |
| `sys.gc` | vid+2 | `alloc_top`, `freelist_n`, `gc_next`, `corruptions` |
| `sys.last_error` | vid+3 | the structured error slot: `err_id`, `err_position`, `err_severity`, `err_context`, `err_total`, `err_tx` — the error system's public read side (`ERRORS.md` is the id decoder) |
| `sys.audit_digest` | vid+4 | the hash-chained audit store's live counters: `entries`, `head_lo`, `head_hi` (the head digest's first 16 bytes as two u64 rows), `anchors`, `verify_ok` (1 = chain verifies, 0 = failed; 1 when no default store is installed) |

## The live views (0.0.2 W6: served at the pgwire boundary, not the catalog)

Two views with DYNAMIC rows answer at the wire boundary (the
pg_catalog interception law — never planned, never a catalog table).
Over SQL use the dialect aliases (`sys_submits`, `sys_error_stats`;
the lexer has no dotted identifiers); equality predicates
(`WHERE col = const`, AND chains) are honored, other predicates are
ignored (documented — stricter than the pg_catalog family's total
ignore, because Δ1's probe must run verbatim).

| view | columns | rows |
| --- | --- | --- |
| `sys.submits` / `sys_submits` | `client`, `group`, `last_req` | one per (known client, group): the replicated session-row watermark — each client's highest applied request id. **Δ1's probe surface**: `SELECT last_req FROM sys_submits WHERE client = <yours>`, then skip if `last_req >= your req`, re-issue if not. |
| `sys.error_stats` / `sys_error_stats` | `alecto_id`, `fingerprint`, `count`, `first_seen_us`, `last_seen_us` | one per distinct (error id × query fingerprint) — count-descending (the natural order is `ORDER BY count DESC`). The fingerprint is the normalized-SQL shape hash (`a_err_query_fingerprint`: case-fold + whitespace collapse + FNV-1a). |
| `information_schema.tables` / `information_schema_tables` | `table_schema`, `table_name`, `table_type` | the SQL-standard introspection set (0.0.2 item 60): one row per catalog table; `table_schema` reads `public`, `table_type` reads `BASE TABLE` |
| `information_schema.columns` / `information_schema_columns` | `table_schema`, `table_name`, `column_name`, `ordinal_position`, `data_type` | one row per (table, column); `data_type` reads `bigint`/`double precision` per the column's storage class |
| `information_schema.schemata` / `information_schema_schemata` | `catalog_name`, `schema_name`, `schema_owner` | the single-schema answer: `alecto` / `public` / `alecto` |

The submit-watermark honesty note: the watermark row commits in the
SAME raft entry as the write it vouches for (cluster.c's idempotence
law), so post-settle it is authoritative. Rows exist for the process's
known client ids (the catalog, HTTP and COPY clients pre-seed; a
surface registers its own at first submit through
`a_pgwire_client_note`). **The local fixed-width submit path
(`a_node_client_submit`) does not stamp `op.client`/`op.req` into the
proposed op** — the network ingress and the variable-width path both
do — so wire-local writers (COPY FROM, HTTP auto-CRUD) currently
carry no durable watermark; that stamp is amendment A5's seam, filed
to C-2 as a broker item. The in-memory dedup table still spans both
doors (a retry through either replays the recorded answer per leader).

## The agent discovery endpoint (0.0.2 item 60)

`GET /agent/discovery` answers the machine-readable map an agent
boots from: the routes, the reserved names, the served tables (the
auto-CRUD surface), the error registry's location (`errors.json`)
with the five-class retry taxonomy, and the live views. One round
trip replaces the docs crawl; the item-60 gate proves an agent can
enumerate via `information_schema` and issue a correct query built
purely from what it read.

Laws:

- Every metric is a u64 grid row — the views are readable through the
  same scan/point paths as any table (including the HTTP auto-CRUD
  surface when routed).
- The counter resets are documented per-field in the catalog header;
  nothing here is a running average — the values are what the engine
  holds, read-consistent with the view's scan.
- `corruptions` is a tripwire: zero on a healthy node; any nonzero
  value means the CRC/gc sweep refused a block and the log names it.

## Audit view

`sys.audit_digest` is the fifth sysview (w-sec item 70): it reads the
process-global default audit store (`a_audit_default`), which the
daemon opens at boot (`<dir>/audit/`; see the boot law in
[config.md](config.md)). With no store installed the accessors read
honest zeros (`verify_ok` reads 1). The chain law and retention
contract are in [hardening.md](../security/hardening.md).

## Module stores

The geo / ts / columnar stores expose their counters through their
module stats APIs (`a_geo_stats`, `a_ts_stats`, `a_col_stats`) and
register plan-node kinds with the item-21 registry; no dedicated
`sys.*` rows for those modules exist at this tree (the live-view
family is the documented seam they plug into).
