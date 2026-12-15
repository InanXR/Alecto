# HTTP API reference

Austere reference for the HTTP surface `alectod --http-port P` serves
(from `src/net/http.c`, gated by `bin/test_operability` and the
ingress battery).

## Built-in routes

| route | response |
| --- | --- |
| `GET /health` | liveness JSON: `{"status":"ok","leader":true,"commit_lag_ms":0,"pool_hit_rate":0}` |
| `GET /metrics` | With `ALECTO_EXEMPLARS=1` (0.0.2 item 57) the `alecto_errors_total` lines carry OpenMetrics exemplars: `# {trace_id="<correlation>",seq="N"} <count>` (pgwire sessions) or `# {trace_id="<request-id>"} <count>` (http). Prometheus text format: `alecto_up`, `alecto_uptime_seconds`, `alecto_http_requests_total`, commit/apply counters, pool statistics, and (0.0.2 item-58 Δ7) `alecto_errors_total{id="ALECTO-EXXXX",fault_class="client"\|"server"\|"mixed"}` — one line per error id that has fired; the fault tag separates server-fault rate (an honest SLI) from client noise |
| `GET /events` | 0.0.2 item 57 + Δ14: the OTel-semantic event lines (JSON, newest first, ring-bounded at 64): `{"name":"alecto.error","time_unix_nano":N,"attributes":{"error.type":"ALECTO-EXXXX","session.id":N (pgwire) or "http.request_id" (the echoed X-Request-Id),"query.fingerprint":N}}` — Δ14's law: error.type carries the stable id per the OTel convention |

## Auto-CRUD

Every catalog table id becomes a route pair:

| route | behavior |
| --- | --- |
| `GET /<table>` | full scan, key order |
| `GET /<table>/<id>` | point read |
| `POST /<table>/<id>` | JSON body `{"id":"..","val":".."}` → Raft submit; answers `201` on submit — visibility follows the apply |
| `DELETE /<table>/<id>` | tombstone write |

Laws:

- **u64 as decimal strings.** Row keys and values serialize as
  decimal strings (`"id":"7"`) because JSON numbers lose integer
  exactness above 2^53. Parsers accept quoted strings and bare
  numbers on input.
- **List shape.** `{"<table>":[{"id":"..","val":".."},...]}` in key
  order.
- **Follower writes.** `POST` to a follower answers `503` — the
  not-the-leader retryable class.
- **Error contract.** Failures carry the error system's JSON form:
  the stable `ALECTO-EXXXX` id, the message, the position when a
  statement is at fault, and the `fix`/`retry` fields an agent can
  act on (`reference/ERRORS.md` is the id catalog).
- **Correlation (0.0.2 item-58 Δ8).** A request carrying
  `X-Request-Id: <token>` gets it echoed into the error record's
  `correlation` object (`{"request_id":..}`), so client logs join
  server logs. pgwire errors carry
  `{"session":<backend id>,"seq":<raise seq>}` the same way; both
  render only when set.
- **Fingerprint (0.0.2 item-58 Δ6).** Errors raised at a statement
  boundary carry `fingerprint` — the normalized-SQL shape hash —
  and fold into `sys.error_stats` (per id × shape: count,
  first/last seen) so failure shapes become queryable.

## Security

- The shipped real env binds the HTTP listener to loopback
  (`env_tcp_listen`); there is no TLS in tree — terminate TLS at a
  proxy (stunnel / nginx) for any off-box exposure.
- Auto-CRUD is not RLS-gated in this tree (`src/net/http.c` header
  note); the surface is the loopback/dev boundary.
- The DoS perimeter knobs (head/body/idle timeouts, per-IP cap) and
  the frozen parser caps are documented in
  [hardening.md](../security/hardening.md); the threat map is
  [threat-model.md](../security/threat-model.md).

## Errors

Wrong routes answer `404`; the JSON error contract applies to every
failure the surface can produce. The id catalog is
[ERRORS.md](ERRORS.md).
