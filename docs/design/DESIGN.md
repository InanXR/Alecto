# Alecto design notes

Why things are the way they are, in the order the data flows.

## 0. The environment wall

Every OS contact and every source of nondeterminism hides behind `AEnv`
(`include/env.h`): clocks (`now_us`), randomness (seeded xoshiro256++), files
(open/read/write/flush), and the network send hook. Two implementations
exist:

* **Sim** — files are sparse block maps with a *write-back cache* and
  explicit `flush()` barrier; a "power cut" (`a_sim_crash_all`) drops
  un-flushed writes or tears them at sector granularity. This is where
  lying drive caches live: a flush can *report success and drop data*
  (`lie_pct`), which is exactly the fault a single node cannot survive —
  only a quorum can (see §3).
* **Real** — `O_DIRECT` (with a buffered fallback if the filesystem
  refuses), `fdatasync` as the barrier, real UDP sockets.

Everything above the wall (WAL, pool, B+Tree, raft, cluster, clients) is
compiled once and runs identically in both worlds. The simulator is not a
model of the system; it *is* the system.

## 1. Storage engine

### Pages and the pool

4 KB pages everywhere. The data file is block 0/1 = double-buffered meta
slots, blocks 2.. = B+Tree nodes, allocated append-only. The buffer pool
(`pool.c`) embeds each page in its slot (so `slot_of()` is pointer
arithmetic — no reverse map), and implements 2Q (Johnson & Shasha): A1in
for fresh pages, A1out ghost entries, Am for twice-touched pages. COW
clones enter A1in like loads.

**The one rule that makes crash-safety tractable: dirty pages are only
ever written to *fresh* blocks.** A torn write hits a block nobody
references yet. Live committed pages are never overwritten in place, so a
power cut at *any byte offset* cannot damage committed state — it can only
leave garbage in an unreferenced block or a truncated WAL tail.

### WAL

Segmented (`wal-NNNN.alog`), CRC32C per record, records never span
blocks. Recovery replays records with `tx > checkpoint_tx` across segments
in ascending order and stops at the first CRC/length failure — a torn
tail truncates. Checkpoint protocol (single-threaded, no interleaving):

1. flush dirty pages (WAL rule: their records are already durable),
2. write + flush the meta slot `{gen+1, ckpt_tx, root}` (torn slot →
   the other slot still decodes),
3. `a_wal_rotate()`: delete all segments, open a fresh one.

Every interleaving of crash and checkpoint replays to a correct prefix.

### COW B+Tree + MVCC

Each committed tx walks the path root→leaf, cloning nodes bottom-up
(splits propagate separators; deletes allow underflow and collapse only
empty roots). The new root is published as an immutable snapshot.
Readers load a snapshot pointer and never block writers; `AS OF tx` picks
the newest snapshot ≤ tx. Internal-node descent uses an *upper bound*
(`an_upper`) — child *i* covers `[keys[i-1], keys[i])`, so a key equal to a
separator lives in child *i+1*. This was the single subtlest bug the
reference-model fuzz caught.

Garbage collection is mark-sweep: mark everything reachable from retained
snapshots, sweep the block range. Between checkpoints only blocks ≥ the
checkpoint watermark are reclaimable (older blocks may still be referenced
by the durable checkpoint's tree).

## 2. JIT compiler

Pipeline: lexer → recursive-descent parser → AST → SSA-style IR
(operands are virtual registers; BETWEEN and NOT expand) → linear-scan
register allocation over live intervals → raw opcode emission into an
`mmap` arena → `mprotect(PROT_READ|PROT_EXEC)`.

x86-64 System V ABI. Inside kernels: `rbx`=keys `r12`=vals `r13`=n
`r14`=out `r15`=row-index `rbp`=match-count `r10`=block row-index;
scratch `rax/rcx/rdx`; the allocator gets the rest. AVX2 kernels use
ymm0 as the broadcast scratch, ymm1..13 as an expression stack,
ymm14/15 for constants (sign-bias mask, all-ones), accumulators from
ymm12 downward.

Unsigned 64-bit SIMD compares don't exist on AVX2, so predicates use the
sign-bit bias trick: `a < b ⟺ (a^S) <s (b^S)` with `vpcmpgtq`.
`MIN/MAX` accumulators are sign-unbiased before the compare and
re-biased for the blend — a bug class the differential fuzz exists to
catch. Modulo/division conjuncts are demoted to a scalar sub-block that
only runs for lanes passing the vectorized conjuncts.

All encodings were byte-diffed against `as`/`objdump` output on this host
(VEX prefix construction, `vblendvpd` selector nibble, `vextracti128`
operand order, byte-register REX requirements, …).

## 3. Raft over the custom transport

One raft instance per shard group; all instances share the node's timer
heap. Elections use deadline semantics: valid leader contact pushes the
election deadline (this is what actually stops preemption storms);
learners (nodes not in any config set) never campaign. Entries persist
through the same WAL framing as the database (raw payload records), and
`term/vote/membership/commit-hint` live in double-buffered meta slots.

Membership changes are joint consensus: a phase-1 `ENT_CONFIG` carries
`C_old ++ C_new` (with `|C_old|` marked) and activates the joint state —
elections and commits then need majorities in *both* sets; the leader
then appends a phase-2 entry carrying `C_new` alone, collapsing to a
single config.

The transport (`xport.c`) is a per-peer reliable ordered stream: sequence
numbers, cumulative ACKs, hold-back reordering, duplicate suppression,
RTO-driven selective retransmission, AIMD congestion windows. Each
instance carries a random **epoch**; a peer that sees a new epoch plus an
out-of-window sequence resynchronizes instead of treating everything as
duplicates — without this, a restarted node can never catch up because
its fresh sequence space collides with the survivor's counters.

Reads go through the leader's log (as no-op entries), so every client
result reflects committed, replicated state: linearizable by
construction. GET/SCAN/PUT/DEL all serialize through the log; the leader
applies and replies on commit.

**Why lying drives need a quorum:** a flush that reports success and
drops data can cost a single node an *acknowledged* write — no single-node
protocol survives that. Raft survives it because an ack requires a
majority to have persisted the entry, and the chaos policy never marks
more than a minority of nodes as liars at once. The storage layer still
detects the loss loudly (CRC) and the node recovers from its peers.

## 4. Simulation kernel and checking

The kernel (`sim.c`) is a discrete-event heap: packet deliveries, ticks
(1 ms), chaos steps, client actions, timeouts, restarts. One master
sequence number breaks ties deterministically. Faults:

* **kills** — `a_node_close` + crash the disk (drop or tear pending
  writes at sector granularity), restart after a delay,
* **partitions** — asymmetric directed-link cuts, healed later,
* **drop/dup/reorder** — probabilistic, plus extra delay on duplicates,
* **bit-flips** — flip bits in stable storage; every read later hits a
  CRC check,
* **lying flushes** — minority-of-nodes, for the quorum argument above,
* **clock skew** — per-node virtual-time offsets,
* **membership churn** — the spare node joins and leaves via joint
  consensus.

Clients are closed-loop with retries; a timed-out write resolves as
*maybe-happened* (it constrains linearizability but is not asserted
durable), and an acked write must be visible on a quorum at the end.

The checker (`check.c`) is the Wing-Gong DFS: per key, events are calls
and returns in virtual time; the DFS picks any in-flight operation whose
recorded result matches the register state, memoizes `(position, mask,
value)`, and splits large histories at quiescent points. Point ops are
checked strictly; scan results (row counts, aggregates) are recorded but
don't constrain the register history — they are covered by the quorum
final-state and divergence checks instead.

## Performance notes

* Point reads never touch the WAL or the disk: latest-snapshot tree walk
  in pool memory.
* Writes append one WAL record + one flush per group commit; the
  checkpoint amortizes page writes.
* The JIT exists for filtered scans over packed leaves — the interpreter
  and a hand-written C loop are the two baselines it must beat
  (`alecto-jit bench`).
