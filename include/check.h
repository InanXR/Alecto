/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CHECK_H
#define A_CHECK_H
#include "alecto.h"
#include "hmap.h"

/* Linearizability checker: Wing-Gong style DFS over per-key register
 * histories (the Porcupine-lineage algorithm). Every client point op is
 * checked; acked writes are additionally asserted present in the final
 * state; silent corruptions are cross-checked against ground truth. */

/* client-op history entry */
typedef enum { CHK_PUT=0, CHK_GET=1, CHK_DEL=2 } ChkOp;

typedef struct ChkOpRec {
    u64 start, end;        /* virtual times; end==0 => never completed (lost) */
    ChkOp op;
    u64 key, val;
    int ok;                /* server ack */
    u64 ret;              /* GET: returned value; ok=0 => NOT_FOUND */
    u64 client, req_id;
} ChkOpRec;

/* v2.1.2 6A: per-key fold-summary slot block (possibly-final folded
 * writes retained as synthetic records with their REAL intervals). */
struct PSynBlock;

typedef struct AChecker {
    ChkOpRec** ops;        /* pointers into stable chunked arenas */
    size_t n, cap;
    struct ChkArena* arena;
    /* ground truth: final committed state per group shard + full op stream */
    struct { u64 commit_t; u32 n_ops; struct { u8 op; u64 k, v; } ops[8]; u32 group; u64 index; } commits[1<<16];
    size_t n_commits;
    u64 violations;
    u64 lost_acked;
    u64 silent_corruptions;
    int truncated_history;
    struct AHMap* synth;   /* key -> retained baseline ChkOpRec (one per key) */
    struct AHMap* poss;    /* (key,val) of DROPPED MAYBE writes: a maybe
                            * linearizes unboundedly late, so its value
                            * stays reachable by any later read. 6A:
                            * folded ACKED writes never feed this map —
                            * they fold into psyn slots instead. */
    struct AHMap* poss_absent;  /* keys with a dropped MAYBE DEL (6A) */
    struct AHMap* final_by_key;  /* observed end-state register value per key */
    struct AHMap* psyn;    /* key -> PSynBlock* (6A fold summary) */
    struct PSynBlock* psyn_blocks;  /* ownership list for teardown */
    int final_active;      /* final constraint armed (end-of-run check) */
    int phantom_possible;  /* lying drives were active this run: acked writes
                           * can be phantom (lie-backed quorums) and their
                           * loss is the fault model's designed cost, not a
                           * linearizability failure of the history */
    /* ---- 0.0.2 β-3 (item 52): checker 2.0 — predicate-safety and the
     * WG-generalized session guarantees. All counters are NEW classes:
     * the linearizability counters above are never touched by them.
     * The session state is built INCREMENTALLY (a_check_update /
     * a_check_commit time) so the 6A fold's compaction cannot break
     * it. Lazy NULL = unbuilt; freed in a_check_free. */
    struct ChkSessMap* sess;    /* (client,key) -> last-observed commit seq
                                 * + the client's own acked-write floor */
    struct ChkSessMap* pair_seq; /* (k,v) -> commit seq; exact-compare
                                 * entries (the workload value bijection
                                 * makes later same-pair writes overwrite) */
    u64   pair_inj;             /* commits ingested into pair_seq so far */
    u64   sess_mr_violations;   /* monotonic reads broken */
    u64   sess_ryw_violations;  /* read-your-writes broken */
    u64   scan_violations;      /* rows returned outside the scan's range */
    u64   scan_dups;            /* duplicate rows inside one scan window */
    u64   scan_lo, scan_hi;     /* the open scan window (reset on change) */
    struct AHMap* scan_seen;    /* keys seen inside the open scan window */
} AChecker;

AChecker* a_check_new(void);
void a_check_free(AChecker*);
/* retire fully-resolved key histories: run the DFS on each quiet key and
 * replace its records with the time-scoped fold summary (6A: possibly-
 * final synthetic records + the baseline + retained maybes). Bounded
 * memory. */
void a_check_tick(AChecker*);
ChkOpRec* a_check_record(AChecker*, u64 start, u64 end, ChkOp op, u64 key, u64 val,
                          int ok, u64 ret, u64 client, u64 req_id);
void a_check_update(AChecker*, ChkOpRec* rec, u64 end, int ok, u64 ret);
void a_check_commit(AChecker*, u32 group, u64 index, u64 commit_t,
                     u8 op, u64 k, u64 v);
void a_check_final_state(AChecker*, u32 group, u64 k, int present, u64 v);
void a_check_final_state_quorum(AChecker*, u32 group, u64 k, int present, u64 v,
                                u32 members_with, u32 quorum);
void a_check_final_set(AChecker*, u64 k, int present, u64 v);
void a_check_scan_result(AChecker*, u64 start, u64 end, u64 k, u64 v, int present);

/* runs the per-key Wing-Gong DFS; returns violations count (the mid-run
 * fold verdicts are preserved — sim-index-01) */
u64 a_check_run(AChecker*);

/* stats */
u64 a_check_violations(AChecker*);
u64 a_check_lost_acked(AChecker*);
u64 a_check_silent(AChecker*);
size_t a_check_ops(AChecker*);
void a_check_set_phantom(AChecker*, int);
int  a_check_phantom(AChecker*);
/* 6A honest-accounting readers: the bounded-verification census must be
 * visible on every gate (sim-index-04's "no reader anywhere" law). */
u64  a_check_unverified(AChecker*);
int  a_check_truncated(AChecker*);
/* ---- 0.0.2 β-3 (item 52): the checker-2.0 counters (honest-accounting
 * readers for every new invariant — the sim-index-04 "no reader
 * anywhere" law applies to the new classes exactly). */
u64  a_check_sess_mr(AChecker*);      /* monotonic reads broken */
u64  a_check_sess_ryw(AChecker*);     /* read-your-writes broken */
u64  a_check_scan_violations(AChecker*);
u64  a_check_scan_dups(AChecker*);
#endif
