# First query: boot, query, watch

A lesson: boot a single-node Alecto, watch it elect itself, run a
query through the JIT tool, and read its health and metrics endpoints.
Every command runs as-is against the `v0.0.1-prealpha` tag.

## 1. Boot the daemon

```sh
mkdir -p /tmp/alecto-first && bin/alectod --dir /tmp/alecto-first \
    --http-port 7480 --id 0 --peers 1 --groups 2
```

Data directory, the HTTP server's port, and a single-node cluster
shape. The log prints to stderr; within a few election heartbeats the
node is leader of both groups.

## 2. Check health

In a second terminal:

```sh
curl -s http://localhost:7480/health
```

The liveness JSON: `{"status":"ok","leader":true,"commit_lag_ms":0,
"pool_hit_rate":0}`.

## 3. Run a query

The query engine you can drive in one command is the JIT tool, over
its synthetic million-row world (the same shape the benchmark gates
use):

```sh
bin/alecto-jit run "SELECT SUM(v), COUNT(*) WHERE k BETWEEN 100 AND 900 AND (v % 3 == 0)"
```

Output: the aggregate answers and — because `run` prints the plan —
the interpreter-vs-JIT verification that both produce identical
results. The predicate is compiled to raw x86-64 and executed
directly over the row pages; `alecto-jit emit "SELECT ..."` dumps the
machine code for objdump if you want to see it.

What the daemon serves over HTTP is CRUD replication for applications
— tables created through the catalog API become REST routes ([the HTTP
reference](../reference/api-http.md) documents the route law). SQL
reaches the engine through the query tools and the wire protocol, not
through a daemon SQL endpoint: that is the documented boundary at this
tree, stated plainly rather than papered over.

## 4. Watch the metrics

```sh
curl -s http://localhost:7480/metrics
```

Prometheus text: `alecto_up`, per-group commit and apply counters,
pool statistics. Those counters move on writes through the CRUD
surface or a client API submit — the reference pages document each
series.

## What you learned

- The daemon boots, elects, and serves `/health` and `/metrics`.
- The JIT tool compiles and runs a query, proving both engines agree.
- The daemon's client surface is HTTP CRUD over catalog tables; SQL
  lives in the query tools and the wire protocol.

Next: [deploy a 3-node cluster](../how-to/deploy-3node.md).
