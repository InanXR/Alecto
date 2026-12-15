/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_DB_H
#define A_DB_H
#include "alecto.h"
#include "env.h"
#include "wal.h"
#include "pool.h"
#include "btree.h"

/* Alecto storage engine: pool + COW B+Tree + WAL + checkpoint meta.
 *
 * Standalone mode (single node): own WAL provides durability; commit =
 * WAL append + flush barrier, then publish.
 *
 * Raft mode (cluster): the raft log IS the WAL (cluster layer calls
 * a_db_apply for committed entries); the data file still checkpoints.
 *
 * Crash consistency: COW pages flush to fresh blocks (no live page is ever
 * overwritten -> torn pages hit only dead blocks); meta is double-buffered
 * with CRC; WAL records are CRC'd per record so any torn tail truncates. */

typedef struct ADbCfg {
    u32 pool_pages;        /* buffer pool size in pages (4KB each) */
    u32 retain_versions;   /* keep at least this many snapshots (AS OF window) */
    u64 ckpt_wal_bytes;     /* checkpoint when WAL grows past this (standalone) */
    int  raft_mode;         /* 1: no own WAL; raft drives applies */
    int  gc_manual;        /* v2.1: 0 (the zeroed-config default) —
                            * a_db_commit enforces retain_versions with a
                            * mid-run GC when nsnaps passes 2x the window;
                            * without it standalone COW retention grew
                            * unbounded (the "2Q desync"). 1: the caller
                            * owns GC timing (DST harnesses that drive
                            * a_db_gc by their own deterministic schedule). */
    int  recover_ckpt;     /* 0.0.2 β-1 (item 2): 1 = a_db_recover ends
                            * with a CHECKPOINT (flush + meta + WAL
                            * rotate) so the recovered state is durable
                            * and the NEXT crash replays an empty tail
                            * (recovery becomes idempotent-cheap — the
                            * plan's "snapshot checkpoints"). The
                            * backup/restore path MUST pass 0 (a
                            * restore never mutates the image). */
} ADbCfg;

typedef struct ADb ADb;
/* MVCC version ids are the node's LOCAL apply sequence, monotonic across
 * all groups sharing the db. Raft (group<<56|index) tags are NOT totally
 * ordered across groups — using them for versioning let one group's snaps
 * dominate the head while its chain forked from a stale cross-group state. */

ADb* a_db_open(AEnv* env, const char* dir, const ADbCfg* cfg);
void a_db_close(ADb*);

/* durable commit (standalone mode). Returns tx id. */
int  a_db_commit(ADb*, u32 n_ops, const AWalOp* ops, u64* tx_out);
void a_db_prof(u64* append_us, u64* flush_us, u64* apply_us);     /* BENCHPROF phase totals */
/* raft mode: apply an entry whose durability the raft log already covers */
int  a_db_apply(ADb*, u64 commit_id, u32 n_ops, const AWalOp* ops);

/* reads (lock-free: immutable snapshots; asof_tx==0 -> latest) */
int  a_db_get(ADb*, u64 k, u64* v, u64 asof_tx);
ATree* a_db_tree(ADb*);                                          /* v2 branch module: per-branch COW writes */

/* ---- GC extra-root registry (v2) ----
 * Modules owning pool-allocated pages outside the btree (vector index,
 * inverted index, graph overlays) register contiguous page runs so the
 * mark phase keeps them reachable; unregister before freeing. */
int  a_gc_root_add(ADb*, u64 block, u32 n_pages);
int  a_gc_root_del(ADb*, u64 block);
int  a_gc_roots(ADb*, int (*cb)(void*, u64 block, u32 n_pages), void* ctx);
int  a_debug_locate(ADb*, u64 k, u64* blk, u32* slot, u64* lsn);   /* forensic */
typedef void (*ADebugSnapFn)(void* ctx, u64 snap_tx, u64 root, int present, u64 v);
int  a_debug_snap_walk(ADb*, u64 k, ADebugSnapFn fn, void* ctx);   /* forensic */
u64* a_debug_slot_addr(ADb*, u64 k);                              /* forensic: value-cell address */
u64  a_debug_head_tx(ADb*);                                       /* forensic: head snap tx */
u32  a_debug_snap_top(ADb*, u64* out, u32 n);                     /* forensic: front-of-list txs */
u32  a_debug_nsnaps(ADb*);                                        /* forensic: snap count */
u64  a_debug_ver_seq(ADb*);                                       /* forensic: ver_seq */
typedef int (*ARowFn)(void* ctx, u64 k, u64 v);
int  a_db_scan(ADb*, u64 lo, u64 hi, u64 asof_tx, ARowFn fn, void* ctx); /* range INCLUSIVE [lo,hi] */
/* leaf-level scan for the JIT query engine */
int  a_db_scan_leaves(ADb*, u64 lo, u64 hi, u64 asof_tx, ALeafFn fn, void* ctx); /* INCLUSIVE [lo,hi] */

u64  a_db_latest_tx(ADb*);
int  a_db_checkpoint(ADb*);          /* flush + meta + rotate + GC */
void a_db_maybe_checkpoint(ADb*);
void a_db_gc(ADb*);
int  a_db_recover(ADb*);
/* v2.1.1 PITR: clean-prefix WAL replay through target_tx (backup.h's
 * restore surface builds on this). */
int  a_db_replay_prefix(ADb*, u64 target_tx);             /* standalone mode: replay own WAL */

/* recovery of raft mode is driven externally:
 * open -> load checkpoint; then replay committed entries via a_db_apply */
int  a_db_load_checkpoint(ADb*, u64* ckpt_tx_out);

/* corruption detection counter (CRC failures on page/meta reads) */
u64  a_db_corruptions(ADb*);
u64  a_db_nsnaps(ADb*);
u64  a_db_freelist_n(ADb*);

/* v2.1.1 wave 4B: sysview counter accessors — one-line readers for state
 * no frozen header exposed (each named in the 4B report). Pure readers;
 * zero behavior change for every existing caller. */
AEnv*       a_db_env(ADb*);        /* the node's env (io.reads / io.writes) */
const char* a_db_dir(ADb*);       /* the node's data dir (sysview store) */
u64  a_db_wal_bytes(ADb*);         /* own-WAL bytes; 0 in raft mode (the
                                    * raft log is the WAL there — its bytes
                                    * belong to consensus, not this db) */
int  a_db_has_wal(ADb*);           /* v2.1.2 wave 5B (engine-17): 1 = standalone
                                    * (own WAL — durability failures are fatal),
                                    * 0 = raft mode (a_db_apply is the path) */
AWal* a_db_wal(ADb*);             /* ALPHA-PLAN B1: the db's own WAL (NULL in
                                    * raft mode) — the metrics surface and the
                                    * group-commit gates read a_wal_flushes()
                                    * through this handle (wal.h declares the
                                    * counter) */
u64  a_db_gc_next(ADb*);          /* next auto-GC nsnaps threshold */

/* 0.0.2 β-1 (item 11): the group-commit autopilot's surface — the
 * adaptive batch size callers may submit (the daemon's pump consults
 * this per pass; the autopilot moves it within [A_MAX_OPS,
 * A_WAL_GROUP_MAX] from the measured fsync cost vs arrival gap). */
u32  a_db_group_ops(ADb*);        /* the current group ceiling */
/* ALPHA-PLAN A2: the background maintenance tick — the version-fanout
 * GC cadence for daemons (the commit-side threshold only fires on
 * commits; a paused writer accumulates snapshots with nothing to sweep).
 * The daemon's main loop calls this on its own schedule (every pass or
 * every N passes — the caller owns the wall-clock policy; the call is
 * cheap and self-limiting). Runs the incremental mid-run GC when
 * tree->nsnaps >= gc_next (the SAME threshold the commit path shares:
 * whichever fires first re-arms it — the tick never runs a GC the
 * commit path would not, never skips one the law demands, and backs
 * off exponentially while snapshots are pinned so it cannot storm).
 * gc_manual=1 hosts are skipped (the host owns GC timing). Raft-mode
 * node dbs are NOT skipped — this tick is their only mid-run retention
 * driver. Reports through sys.gc's existing rows (nsnaps/freelist_n/
 * gc_next re-arm); the tick/run counters are exported for /metrics. */
void a_db_maintenance_tick(ADb*);
u64  a_db_gc_ticks(ADb*);        /* ticks received */
u64  a_db_gc_runs(ADb*);         /* ticks that ran the incremental GC */

/* ===================== alpha TTL mission (P1) ============================
 * Rows that expire themselves. A table opts in at CREATE TABLE with
 * "TTL <seconds>" (catalog.h's ATableDef.ttl); every written row then
 * carries an absolute-expiry SIDE ROW (A_TTL_BAND, db.h's band law
 * below) and disappears from CURRENT reads the moment the TTL clock
 * passes it. The physical reclaim (batch DELETEs through the normal
 * commit path — durable, and replicated through the node's client
 * submit path in raft mode) rides the A2 maintenance tick below; the
 * MVCC LAW is that correctness NEVER depends on the sweeper's timing:
 * readers exclude expired rows on their own (a_db_get / a_db_scan /
 * a_db_scan_leaves at asof_tx==0 consult the side rows), the sweep is
 * space reclamation only. AS OF <tx> time travel is UNFILTERED — a
 * snapshot read replays history, and the expired row was real history
 * (the same reason the sweeper's DELETEs are ordinary MVCC versions).
 *
 * THE CLOCK: per-db seconds counter. Default source CLOCK_REALTIME
 * (production); a_db_ttl_clock_set pins a VIRTUAL clock (tests drive
 * expiry deterministically; the daemon never sets it). Expiry values
 * are absolute on this clock, so clock skew between nodes shifts only
 * each node's sweep timing and read-window edge — never correctness
 * (the sweep is idempotent; deletes ride raft).
 *
 * READS: the filter consults the side row with ONE extra btree get per
 * row, only for dbs with registered TTL tables, only at asof_tx==0.
 * Unregistered dbs (every existing battery) execute the exact pre-
 * feature read path — byte-identity by construction.
 *
 * THE SIDE-ROW BAND (0x7F00000000000000): rows of TTL-enabled tables
 * carry their expiry at
 *   A_TTL_BAND | ((table_id & 0xFFFF) << 40) | logical_key
 * (the plan.c 40-bit key law — the physical row is band|key40, the
 * side row re-addresses the same key40 under the TTL band). Value =
 * the absolute expiry, seconds on the clock above.
 *
 * BAND RESERVATION (alpha-storage-14's guard law): 0x7F… is the last
 * free top-byte band (0x7C blob, 0x7D catalog, 0x7E branch are taken;
 * 0x80+ is the branch-tx band). It is reserved HERE for the TTL side
 * rows; the guard's owner (branch.c's b_key_ok + the band-aware
 * sweeps) must bless it — BROKERED to the orchestrator (the guard
 * already blocks all writes >= 0x7C from branch merges, so the
 * reservation is currently enforced by that same bound).
 * [alpha wave-3 propagation, LANDED: branch.c's b_key_ok now names the
 * band explicitly and carries the compile-time proof that the guard's
 * bound covers it — the blessing is in the guard, not merely implied
 * by the 0x7C floor.]
 *
 * INJECTIVITY: the side key is unique per (table_id mod 2^16, key40).
 * Today's id space is dense [1,1024] plus 16-bit reserved constants
 * (catalog.h: 0x5359 sysviews, 0xA7E6 edge, 0x7252 triggers) — unique
 * mod 2^16. a_ttl_register REFUSES a second table whose id aliases a
 * registered one mod 2^16, so the collision class is impossible by
 * construction, not improbable.
 *
 * SHARDING: in cluster mode side rows hash to whatever group owns
 * 0x7F… keys — possibly a DIFFERENT group than the row itself (the
 * catalog accepts the same for its own band; each op is its own raft
 * entry either way). Torn write states converge fail-safe: a row
 * without its side row NEVER expires; a side row without its row
 * sweeps as a no-op delete. */
#define A_TTL_BAND 0x7F00000000000000ull

int  a_ttl_register(ADb*, u64 table_id, u32 default_ttl_sec);
     /* idempotent; refuses (A_ERR_TOOBIG) an id aliasing a registered
      * one mod 2^16 (the side-key injectivity law, catalog.h) */
int  a_ttl_put(ADb*, u64 table_id, u64 logical_key, u64 value, u32 ttl_sec);
     /* one atomic commit: PUT row + PUT side row. ttl_sec==0 uses the
      * registered table default; effective ttl 0 (unregistered default
      * or explicit 0 with default 0) writes the plain row AND clears
      * any previous side row — last write wins, documented. */
u64  a_ttl_side_key(u64 table_id, u64 logical_key);   /* the band law, public */
int  a_ttl_watch(ADb*, u64 table_id, void* handle,
                 int (*del_fn)(void* handle, u64 logical_key));
     /* vector/FTS prune hook: the sweeper calls del_fn(handle, key)
      * for every physically swept row (a_vec_del / a_fts_del adapters
      * live with the index owners). ONE SLOT PER INDEX KIND (a table
      * can carry vector AND fts — the hybrid law): a watch appends to
      * the table's next free slot, re-watching the same handle
      * replaces its fn, and a NULL handle UNWATCHES the table (all its
      * slots). A_TTL_WATCH_MAX=2 slots (db.c); a third index kind
      * would widen the array (documented). */
void a_db_ttl_clock_set(ADb*, u64 now_sec);   /* the virtual clock (tests) */
u64  a_db_ttl_now(ADb*);
u64  a_db_ttl_swept(ADb*);      /* cumulative physically-swept rows */
u64  a_db_ttl_sweep_fails(ADb*);/* sweep commits refused (busy/io); the next
                                 * tick retries — the sweeper is idempotent */
void a_ttl_set_sink(ADb*, void (*fn)(void* ctx, u8 wal_op, u64 k, u64 v),
                    void* ctx);
     /* raft-mode sweep routing: the catalog's client-submit adapter
      * (catalog.c's a_catalog_ttl_attach wires it). The sink receives
      * one op per call; every op rides the node's client submit path
      * so sweep DELETEs are RAFT-REPLICATED — never a local
      * a_db_apply side channel. Standalone dbs never register a sink
      * (their sweep deletes go through a_db_commit). Fire-and-forget:
      * submit failures surface in the catalog's n_refused ack
      * bookkeeping and the next tick resubmits (idempotent deletes). */

/* ===================== alpha triggers mission (P2) =======================
 * The commit-path hook: a_db_commit fires it after within-batch
 * coalescing and BEFORE the first staged record, so the hook's
 * appended ops ride the SAME tx + the SAME single barrier — trigger
 * writes are crash-atomic with the triggering batch by the batch law
 * itself (nothing is staged when the hook refuses). The engine that
 * implements triggers (src/query/sql.c's trigger section) resolves the
 * op's table band, invokes the registered edge function, collects its
 * trig_write imports and returns them as extra ops; a nonzero return
 * vetoes the whole commit (nothing staged). Raft-mode dbs never call
 * a_db_commit, so the hook never fires on the apply path — cluster
 * trigger expansion at the leader's submit path is BROKERED.
 * [alpha wave-3 propagation, LANDED: cluster.c's leader submit path
 * now expands through a_db_trigger_expand below — the trigger's writes
 * ride the same raft entry; the hook law itself is unchanged.] */
typedef int (*ADbTrigHook)(void* ctx, const AWalOp* ops, u32 n_ops,
                           AWalOp* extra, u32 cap, u32* n_extra);
int  a_db_set_trigger_hook(ADb*, ADbTrigHook fn, void* ctx);
     /* NULL fn clears (the ctx is the caller's to free) */
int  a_db_trigger_expand(ADb*, const AWalOp* ops, u32 n_ops,
                         AWalOp* extra, u32 cap, u32* n_extra);
     /* the hook's RAFT-side caller (cluster.c's leader submit path):
      * fires the installed hook on the proposed batch and returns its
      * extras, so the trigger's writes ride the SAME raft entry
      * (crash-atomic by the entry law — the 17/17 law's raft
      * extension). A nonzero return is the VETO: the caller proposes
      * nothing, the client's retry is clean. Dbs with no installed
      * hook return A_OK + n_extra=0 — the pre-feature propose shape,
      * byte-identical. Semantics are the hook's own (the ADbTrigHook
      * law above): the same engine sql.c installs, the same pre-batch
      * trig_read window, the same depth cap. */

#endif
