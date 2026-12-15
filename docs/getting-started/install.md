# Build and verify Alecto

A lesson, not a manual: fifteen minutes from clone to a green
self-test. Everything you type below is copy-paste-correct against the
`v0.0.1-prealpha` tag.

## Requirements

- Linux, x86-64 (an ARM64 JIT exists with the encoding gate green; the
  native differential run needs ARM hardware)
- A C17 compiler and libc. Nothing else — no cmake, no autotools, no
  third-party libraries, ever.

## Build

```sh
git clone <your-repo-url> alecto && cd alecto
make
```

`make` builds four binaries into `bin/`:

| binary | what it is |
| --- | --- |
| `alectod` | the single-node / cluster daemon |
| `alecto-sim` | the deterministic chaos simulator + linearizability gate |
| `alecto-jit` | the JIT query compiler tool (run, bench, fuzz, emit) |
| `alecto-bench` | real-hardware performance gates |

## Watch it prove itself

```sh
bin/alecto-sim selftest
```

You should see the 15 component tests pass — CRC vectors, WAL crash
cases, a 20k-op B+Tree fuzz against a reference model, crash recovery,
`AS OF` time-travel reads, JIT-vs-interpreter equivalence, Raft
elections, and the checker's own proof-of-teeth vectors (five
made-to-fail cases that prove the linearizability checker can actually
fail). The last line:

```
selftest: 15/15 passed
```

Repeat it. Same output, every time — the simulator is deterministic:
one seed, one world, one verdict.

## Where to go next

- [First query](first-query.md) — boot the daemon and read/write
  through its HTTP surface.
- [Deploy a 3-node cluster](../how-to/deploy-3node.md) when you want
  replication and failover.
