# Monitor a running Alecto

Directions for observing a node: health, metrics, logs, and the
diagnostics dump.

## Health

```sh
curl -s http://localhost:7480/health
```

Liveness JSON: `{"status":"ok","leader":true,"commit_lag_ms":0,
"pool_hit_rate":0}`. Load balancers should treat `"status":"ok"`
plus `"leader":true` as ready to serve.

## Metrics (Prometheus text)

```sh
curl -s http://localhost:7480/metrics
```

Series include `alecto_up`, `alecto_uptime_seconds`,
`alecto_http_requests_total`, per-group commit/apply counters, and the
pool's hit/eviction counters. The exposition is plain Prometheus text
format — scrape it with anything that speaks that dialect.

## Logs

Structured logging ships levelled and timestamped; JSON-lines mode is
for aggregation:

```sh
bin/alectod --config alecto.conf --log-json on
```

`--log-path` owns a file sink instead of stderr, and `SIGHUP` reopens
it — rotate by rename, then `kill -HUP <pid>`.

## The diagnostics dump

```sh
kill -USR1 <pid>
```

One INFO-level dump to the log: leadership state, commit/applied
progress, pool and WAL statistics. The same content as the metrics
endpoint, in one log burst — for postmortems after the fact.

## What the logs are NOT

The `ALECTO_*` environment variables the test suites use are test
instruments, not product telemetry — the audited knob table
(`scripts/gates/audit-knobs.sh`, the `make audit-knobs` gate) classifies
every one. Product observability is the log plus the two HTTP
endpoints.
