# Error contract reference (0.0.2 changelist Δ1-Δ15)

Austere reference for the error-system surfaces. The stable catalog and
per-ID prose live in [ERRORS.md](ERRORS.md); the machine-readable
registry is [`errors.json`](../../errors.json); the single source is
`tools/errors.src` and `make gen-check` proves the three artifacts
agree. Contract source: `include/error.h`.

## Catalog generation (Δ5)

`tools/errors.src` generates:

1. `src/util/error_catalog.inc` (the C catalog table),
2. `errors.json` (client-embeddable registry),
3. the catalog block in `docs/reference/ERRORS.md`.

`make gen` regenerates; `make gen-check` regenerates to scratch and
diffs. Ids are stable and never renumbered; primary messages are never
renamed.

## Retry taxonomy (Δ2)

Every row carries one class: `never`, `retry_same`, `wait` (with
nonzero `retry_after_ms`; HTTP `Retry-After`), `correct_state`, or
`probe`. The wire JSON renders `"retry":{"class":...,"after_ms":...}`.

## The `probe` class (Δ1, E0031)

`ALECTO-E0031` — SQLSTATE 40001, message `commit outcome unknown`,
retry class `probe` — is raised when the leader was lost after submit
and the commit may or may not be in the log. Its `fix_action` is a
typed `probe` payload:

```json
{"action":"probe",
 "probe":"SELECT last_req FROM sys_submits WHERE client = 49363",
 "if_applied":"skip",
 "if_not_applied":"re-issue",
 "rationale":"the leader was lost after submit; the commit may or may not be in the log"}
```

The agent reads it, probes the replicated watermark row
(`sys.submits` / `sys_submits`; see [sys-tables.md](sys-tables.md)),
and skips or re-issues with the same client id/request id. The
quantified self-correction gate (`test_selfcorrect`) executes the
probe end-to-end and asserts zero double-applies.

Honesty boundary: the durable watermark row commits in the same raft
entry as the write it vouches for (network ingress and variable-width
path stamp it); the local fixed-width submit path does not stamp
`op.client`/`op.req` at this tree (amendment A5's seam, filed in the
census). The in-memory dedup table spans both doors per leader.

## Surfaces (Δ3-Δ14)

| delta | surface |
| --- | --- |
| Δ3 | no generic internal-error id: every internal failure classifies to an enumerated catalog row (E0033-E0036); `XX000` maps to E0033 `query handler failed`; raise-site sweep in `test_errors` |
| Δ4 | CWE-209 sanitization: prod renders carry no absolute paths, IP literals, drive letters, versions, other-tenant ids; `ALECTO_ERR_DEBUG` arms the debug form (F/L/R wire fields + `[aerr]` stderr) |
| Δ6 | query fingerprint (normalized-SQL FNV-1a shape hash) on statement-boundary errors; `sys.error_stats` / `sys_error_stats` per (id × fingerprint): count, first/last seen |
| Δ7 | fault class `client\|server\|mixed` per id; `/metrics` exposes `alecto_errors_total{id="ALECTO-EXXXX",fault_class="..."}` |
| Δ8 | correlation ids: pgwire `{"session","seq"}`, HTTP echoes `X-Request-Id` into `correlation` |
| Δ9 | error-storm suppression: daemon log dedupes `(id, fingerprint, session-class)` within a window, bounded logs under cascade |
| Δ10 | degraded-mode banner: success responses carry `degraded: [...]`; `/health` mirrors it |
| Δ11 | `auto_apply: true\|false` on suggestions (true only for mechanical fixes) |
| Δ12 | HTTP batch `errors[]` with per-item index + partial-success flag; pgwire stays one-at-a-time |
| Δ13 | verbosity contract honors `pgerrorverbosity` / `ALECTO_ERR_VERBOSITY`: terse / default / verbose; wire always carries every field |
| Δ14 | OTel `error.type = "ALECTO-EXXXX"` on `/events` (JSON lines, ring-bounded) |

## Per-ID reference

See [ERRORS.md](ERRORS.md) for the table and per-ID entries. The
style law is mechanically enforced on every call site by
`bin/test_errors`.
