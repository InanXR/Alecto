# Deploy a 3-node cluster

Directions for a three-node Alecto cluster on one host (loopback UDP;
the shipped real env binds loopback — a three-host deployment awaits
a non-loopback env option). Assumes you have [built the binaries](../getting-started/install.md).

## The shape

Each node is one `alecto` process with its own data directory and a
node id. Nodes find each other by `--port-base` plus their ids: node
`i` listens on `port-base + i`. All nodes in the cluster share the
same `--peers` and `--groups` values.

## Launch

One host, three terminals (or a process supervisor):

```sh
bin/alectod --dir /tmp/alpha-n0 --id 0 --peers 3 --groups 2 --port-base 7300 --http-port 7480
bin/alectod --dir /tmp/alpha-n1 --id 1 --peers 3 --groups 2 --port-base 7300 --http-port 7481
bin/alectod --dir /tmp/alpha-n2 --id 2 --peers 3 --groups 2 --port-base 7300 --http-port 7482
```

Within a few election heartbeats each group elects a leader. The logs
state leadership per group; `/health` on each node reports it as JSON.

## Verify quorum

```sh
curl -s http://localhost:7480/health
```

Write through the leader of a group; followers answer `503` on writes
("not the leader", a retryable class — stock retry loops handle it).
Reads serve from each node's applied state.

## Kill a node

Kill any one process (`kill <pid>`). The remaining two keep quorum:
writes commit, reads serve. Restart the node with the same `--dir` and
it replays its write-ahead log, catches up over the Raft log, and
rejoins.

Kill two and the cluster is down for writes — that is the correctness
contract: a lost quorum refuses writes rather than forking. The
chaos-simulated version of this exercise is the 12-seed battery in
`bin/alecto-sim`, which kills nodes mid-fsync under partitions,
duplicate packets, and lying drive caches with a linearizability
checker watching every client history.

## Notes

- Production nodes belong under a supervisor — [the systemd
  integration](shutdown.md) prints a ready-made unit.
- Clock skew tolerance: leader leases fail safe to ReadIndex, so
  skewed clocks degrade read throughput, never correctness.
