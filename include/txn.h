/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_TXN_H
#define A_TXN_H
#include "alecto.h"
#include "cluster.h"
#include "hlc.h"

/* Multi-shard strict-serializable transactions over Alecto's raft groups,
 * CockroachDB-style parallel commits, built ENTIRELY on replicated rows:
 * no core changes, every structure is an ordinary raft-replicated KV row
 * in reserved bands (so the whole protocol is crash-safe, MVCC-versioned
 * and deterministically simulated for free).
 *
 *   intent row   : key  A_TXN_KEY(k)   in the SAME group as k
 *                  value = (txn_id, hlc, v)          [STAGING write]
 *   status row   : key  A_TXN_STATUS(txn_id) in the txn's home group
 *                  value = (phase, intent list [(k...)], hlc)
 *
 * Protocol (single consensus round-trip for the happy path):
 *   1. BEGIN   : allocate txn_id, snapshot HLC.
 *   2. stage   : submit every intent write (async pipelined) AND the
 *                STAGING status record in parallel — each submit is one
 *                raft entry in its group's log.
 *   3. commit point: once the status entry AND all intent entries have
 *                REPLICATED (ack callbacks observed), the transaction is
 *                durable and observable: a reader that sees the intents
 *                can check the status row and resolve the value without
 *                waiting for the (asynchronous) explicit resolution.
 *   4. resolve : submit status=COMMITTED (or ABORTED); readers before the
 *                resolution decide via the staged intent list + status.
 *                The COMMITTED flip is arbitrated from both sides so the
 *                earlier commit entry wins every interleaving: the
 *                clobbered side re-validates its anchors at the flip's
 *                own ack (where the applied prefix provably contains
 *                every entry ordered before the commit entry), and a
 *                writer that displaced a STAGING competitor aborts when
 *                that competitor's status row ever reads COMMITTED (the
 *                competitor's commit entry ordered before the clobber).
 *                (The racing-pair double-win class, closed in v2.1.2.)
 *                The flip's phase-2 publishes are plain-key availability
 *                rows; a submit that dies not-leader on a deposed
 *                coordinator never entered the log and is COMPLETED by
 *                the coordinator's own session once it leads a
 *                fully-applied view again — under the anchor law: still
 *                ours -> fire; a successor's durable republish already
 *                carries our value -> the row retires covered; a
 *                successor already published PAST our value -> the txn
 *                un-commits (nothing of it is in the log and no A_OK was
 *                returned — the loser contract). A txn reporting BUSY
 *                never has a publish in the log, so a deadline abort
 *                can never resurrect a landed publish. (The deposed-
 *                coordinator publish-loss class, closed in v2.1.2.)
 *
 * Conflict rule (strict serializability, first-committer-wins for v1):
 * a writer that observes a competing STAGING intent for the same key
 * with an earlier-or-equal HLC aborts and retries with a fresh HLC
 * (timestamp-push hooks are exposed for Wave 4 DST). A writer whose
 * staging raced blindly (the competitor's rows still in flight) may
 * clobber the competitor's anchor; exactly one of the two then
 * resolves COMMITTED — the loser is re-validated out at its commit
 * entry's ack and resolves ABORTED. */

/* Intent-key transform: XOR with a dedicated top nibble. The marker is an
 * INVOLUTION (xor twice = identity) and occupies the reserved 0xA nibble,
 * which no other v2 band touches (plain sim keys are tiny; catalog 0x7D,
 * branch 0x7E, status 0x7F, last-group session rows 0xC0+). The old
 * k|1<<63 transform was ambiguous: under the contiguous shard split,
 * group-1 session rows share the top bit, so a shard function could not
 * fold intents back to their plain key's group — and the whole
 * parallel-commit protocol depends on intent+data colocation per shard.
 * a_cluster_shard_of performs the fold; plain keys with top nibble 0xA
 * are RESERVED.
 *
 * alpha-storage-09 (0.0.1-alpha): intent VALUE rows fold into a vrow
 * sub-band — 0xA… | (1<<47) | hash47 — and a_txn_put's band discipline
 * rejects user keys with bit 47 set, so intent anchors (bit 47 clear by
 * construction) and vrows are disjoint again; the B4/B5 48-bit mask had
 * left them sharing one space (a 48-bit birthday, order-unity at the
 * ledger/gauntlet scales, and a hit permanently aborted the aliased
 * key's writers through the limbo-anchor law). Two vrows may still
 * collide on the 47-bit hash — a benign wrong-value residual (needs
 * both txns committed on the aliased slot), never a writer poison. */
#define A_TXN_INTENT_MARK   0xA000000000000000ull
#define A_TXN_STATUS_BASE   0x7F00000000000000ull   /* status row band */
#define A_TXN_MAX_INTENTS 64

typedef enum {
    A_TXN_STAGING   = 0,
    A_TXN_COMMITTED = 1,
    A_TXN_ABORTED   = 2,
} ATxnPhase;

typedef struct ATxn ATxn;

static inline u64 a_txn_intent_key(u64 k){ return k ^ A_TXN_INTENT_MARK; }
static inline u64 a_txn_plain_key(u64 k){ return k ^ A_TXN_INTENT_MARK; }
static inline int a_txn_is_intent(u64 k){ return (k >> 60) == 0xAull; }
static inline u64 a_txn_status_key(u64 txn_id){ return A_TXN_STATUS_BASE ^ txn_id; }

/* begin a transaction on `node` (client_id must be unique per concurrent
 * client; req counter must be strictly increasing per client — reuse the
 * session-row contract). Returns NULL on allocation failure. */
ATxn* a_txn_begin(ANode* node, u32 client_id, u64 req_base, AHlc* clock);

u64  a_txn_id(const ATxn*);
u32  a_txn_client(const ATxn*);
AHlc a_txn_hlc(const ATxn*);

/* stage a write: buffered locally, replicated at commit */
int  a_txn_put(ATxn*, u64 k, u64 v);

/* snapshot read: resolves any staged/committed intent for k first (via
 * the local replica through the raft log), falling back to the plain key.
 * ok_out: 1 value found, 0 absent (A_OK), negative = error. */
int  a_txn_get(ATxn*, u64 k, u64* v, int* present);

/* commit: parallel-submit all intents + STAGING status, wait for the
 * replication of every entry, then resolve COMMITTED. Returns A_OK on
 * commit, A_ERR_BUSY on detected conflict (caller retries with a fresh
 * txn), other negatives on I/O or abort errors. */
int  a_txn_commit(ATxn*);
void a_txn_abort(ATxn*);
void a_txn_free(ATxn*);
/* rows still awaiting their pending callback (0 = a_txn_free will free
 * the object; >0 = a_txn_free would zombie-leak it by design) */
u32  a_txn_inflight(const ATxn*);

/* ---- pure resolution logic (unit-testable without a cluster; also the
 *      hook the Wave 4 simulator drives) ---- */
typedef struct ATxnStatusRec {
    u64   txn_id;
    AHlc  hlc;
    u8    phase;                       /* ATxnPhase */
    u8    n_intents;
    u16   pad;
    u64   intent_keys[A_TXN_MAX_INTENTS];
} ATxnStatusRec;

typedef struct ATxnIntentRec {
    u64  txn_id;
    AHlc hlc;
    u64  v;
} ATxnIntentRec;

/* row encode/decode (value payloads of the reserved-band rows) */
u32  a_txn_intent_encode(u8* buf, u32 cap, const ATxnIntentRec*);
int  a_txn_intent_decode(const u8* buf, u32 len, ATxnIntentRec*);
u32  a_txn_status_encode(u8* buf, u32 cap, const ATxnStatusRec*);
int  a_txn_status_decode(const u8* buf, u32 len, ATxnStatusRec*);

/* how a reader resolves key k given the intent it found and the txn's
 * status record (NULL status = coordinator unknown):
 *   out 0 = plain value visible, 1 = intent value visible, 2 = ABSENT
 * (intent not committed and not in-flight for this reader's snapshot). */
int  a_txn_resolve(const ATxnIntentRec* intent, const ATxnStatusRec* status,
                  const ATxnStatusRec* fallback_if_stale, int* out);

/* writer conflict decision: returns 1 if a new writer at `mine` must
 * yield to (abort-retry against) an existing staged intent `theirs`. */
int  a_txn_conflicts(AHlc mine, u64 my_txn, const ATxnIntentRec* theirs);

/* ---- B12 txn-band retention (v2.1.2) ------------------------------------
 * The per-txn protocol rows — status anchors (0x7F00 band), identity and
 * key spills (0x7F01 band), and intent value rows (0xA band, folded per
 * (plain key, txn id)) — accumulate one set per txn FOREVER: nothing GCs
 * them, the group snapshot serializes them all, and past ~62 snapshot
 * pages the fixed meta-file cap killed compaction (the B12 chain).
 *
 * The retention law: a txn whose status row durably reads COMMITTED or
 * ABORTED, whose staging HLC is older than a bounded window, and which
 * no live coordinator owns, is swept — its spills, vrows, and (when no
 * intent anchor still names it) its status row are deleted through the
 * ordinary replicated submit path, in the order spills -> vrows ->
 * status last.
 *
 * Swept-txn reader contract (a swept txn is indistinguishable from
 * "never existed" to every reader class, with one documented exception):
 *   - plain readers (no anchor, or an anchor naming a later writer):
 *     the anchor path never reaches the swept txn; the plain row —
 *     which carries the published value for COMMITTED txns, the
 *     pre-txn value for ABORTED ones — answers, exactly as before.
 *   - anchor-named readers (an anchor still names the swept txn): the
 *     spills are gone, so the status load fails and the resolve falls
 *     back to out=2 -> plain row — M4's documented limbo fallback, the
 *     one reader class that sees a swept txn at all. For COMMITTED the
 *     sweep only runs after the plain row was verified to hold the
 *     published value, so the fallback answer equals the intent path's
 *     answer.
 *   - writer liveness: the anchor-named check also protects new writers
 *     — an anchor whose status row is absent is a limbo anchor the
 *     conflict law refuses to overwrite, so a status row stays
 *     (one bounded row per key, overwritten by every later writer)
 *     while any anchor names its txn.
 *   - live coordinators: registered ATxn objects (begin..free) block
 *     their own txn's sweep; the window is the belt to the registry's
 *     braces.
 *
 * Intent ANCHOR rows themselves are never swept: they are per-KEY (each
 * writer overwrites the same row), so they are bounded by the key space,
 * not by txn count.
 *
 * a_txn_retention_poll drives the law: call it from the node tick with
 * the node's virtual now and the cluster's window cfg. It sweeps only
 * on a group-0 leader at an established term (the same readiness the
 * coordinator passes require), at a bounded cadence and batch. */
#define A_TXN_RETAIN_DEF_US 5000000ull   /* default window: 5 v-seconds —
                                          * 4x the harness abandon lifecycle
                                          * (TTL 1s + fixup quiesce + settle
                                          * cadence); the sweep's safety is
                                          * in its exact checks (registry,
                                          * publish-verify, anchor-named),
                                          * the window only bounds churn */
void a_txn_retention_poll(ANode* n, u64 now_us, u64 retain_us);

/* reset all cross-run retention state (HLC horizon, submit-id counter,
 * memo ring, poll schedule, live-txn registry). The retention law's
 * decision inputs are PROCESS-GLOBAL — without a reset between harness
 * parts, a rerun starts with the previous part's horizon/memo/schedule
 * and takes a different trajectory (the W4A determinism rerun caught
 * exactly this). Call at the entry of every harness part. */
void a_txn_retention_reset(void);

#endif
