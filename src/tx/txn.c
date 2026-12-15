/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "txn.h"
#include "db.h"
#include "cluster.h"     /* a_node_shard_of / a_node_leader_ready */

/* Multi-shard parallel-commit transaction coordinator, built entirely on
 * replicated KV rows in the reserved key bands (frozen contract in
 * include/txn.h). No storage-engine or raft changes: every protocol
 * structure is ordinary rows submitted through a_node_client_submit, so
 * the whole protocol inherits raft's crash safety, MVCC and deterministic
 * simulation.
 *
 * ---------------------------------------------------------------------------
 * PHYSICAL LAYOUT (v1): the logical rows of the protocol are WIDER than
 * the v1 u64-valued KV cell, so src/tx spills them across derived keys
 * inside the same reserved bands:
 *
 *   intent anchor : key  a_txn_intent_key(k)  -> txn_id
 *   intent value  : key  intent_vrow_key(k, txn_id) -> v
 *                   (hash-folded into the intent band; the intent's own
 *                   HLC is the txn's status HLC — one timestamp per txn)
 *   status anchor : key  a_txn_status_key(txn_id) -> phase word
 *                   phase | (n_intents << 8)
 *   status spill 1: key  status_spill_key(txn,1) -> txn_id     (verify)
 *   status spill 2: key  status_spill_key(txn,2) -> hlc
 *   status spill 3+i: key status_spill_key(txn,3+i) -> intent_keys[i]
 *
 * Status anchors live at 0x7F00_xxxxxxxxxxxx (txn ids are allocated
 * below 2^48 for exactly this reason); status spills live at
 * 0x7F01_xxxxxxxxxxxx — disjoint by construction. Intent value rows
 * fold into a vrow SUB-BAND of the intent space: key MARK |
 * (1<<47) | hash47 — bit 47 is the marker, and a_txn_put rejects user
 * keys with bit 47 set, so intent anchors (k ^ MARK, bit 47 clear by
 * construction) and intent value rows are DISJOINT BY CONSTRUCTION.
 * (alpha-storage-09, 0.0.1-alpha: the B4/B5 48-bit mask silently
 * revoked the original 64-bit-collision premise — anchors and vrows
 * shared one 48-bit space, an order-unity birthday at the ledger and
 * gauntlet scales, and a hit poisoned the aliased key's writers
 * forever through the limbo-anchor law. The 47-bit fold keeps B4/B5's
 * group colocation bit-for-bit.) Wave 2's wide values replace the
 * spill layer wholesale; the pure codecs below are the wire contract
 * that survives.
 *
 * WRITE ORDER (all rows fire in one commit call, each its own raft
 * entry, in this order): plain-key publishes, intent values, intent
 * anchors, status spills, status anchor LAST. Because a group applies
 * entries in log order, any reader that observes the status anchor can
 * observe every row it names — which is what makes the reader-side
 * parallel-commit proof below sound. The resolve batch that fires once
 * staging quiesces follows the same law: COMMITTED status row first,
 * then one plain-key publish per intent, each its own raft entry — so
 * a reader that falls back to the plain key (guard failure, truncated
 * anchor) reads a raft-durable committed value instead of a hole.
 * A publish submit that dies not-leader on a deposed coordinator never
 * entered the log (the reject is synchronous) and is completed by the
 * B18 loop below — never dropped on the floor.
 *
 * ---------------------------------------------------------------------------
 * RESOLUTION (a_txn_resolve) — the exact matrix this module implements
 * and the coordinator/tests rely on. E is the status row fetched at
 * a_txn_status_key(intent.txn_id), F is fallback_if_stale (the reader's
 * own status rec — a_txn_get always passes its own):
 *
 *   intent absent                          -> out 0 (plain value)
 *   F owns the intent (F.txn_id == I.txn_id) -> out 1 (read-your-own-
 *                                            writes; the reader IS the
 *                                            still-staging coordinator)
 *   E missing / names another txn          -> out 2 ABSENT: coordinator
 *                                            unknown — the write's fate
 *                                            (limbo) can never be proven
 *                                            committed or aborted for
 *                                            this reader
 *   E = COMMITTED                          -> out 1 (intent value visible)
 *   E = ABORTED                            -> out 0 (plain; write never
 *                                            happened)
 *   E = STAGING (foreign)                  -> out 0 (plain; the txn's
 *                                            commit point is provably
 *                                            after this read — the
 *                                            reader observed STAGING,
 *                                            so the pre-value stands)
 *
 * ---------------------------------------------------------------------------
 * CONFLICTS (first-committer-wins, per the header): a new writer yields
 * to a competing STAGING intent iff theirs.hlc <= mine (earlier-or-equal
 * timestamp) and it is a different txn. The timestamp-earlier writer
 * that proceeds clobbers the later writer's anchor; the later writer's
 * commit then FAILS its resolve-time anchor re-validation and resolves
 * ABORTED — exactly one of two racing writers can commit a key, and no
 * acked commit ever loses its write:
 *
 *   - commit-time: each staged key's anchor is read; a STAGING
 *     competitor triggers a_txn_conflicts; a limbo anchor (intent
 *     without status — in-flight or dead) is never overwritten.
 *   - COMMITTED predecessors are not conflicts: their value is published
 *     to the PLAIN key first (one extra row, ordered before the anchor
 *     overwrite) so readers mid-staging and after an abort still find it.
 *   - resolve-time: before flipping COMMITTED the coordinator re-reads
 *     every staged anchor; any clobber => resolve ABORTED + A_ERR_BUSY.
 *     That pre-flight is a local best-effort read and can pass while a
 *     racer's clobber is still in flight, so the decision is made
 *     ATOMICALLY at the ack of the COMMITTED status row instead (the
 *     B13 law, v2.1.2): the ack fires inside the local apply of the
 *     status entry, so the prefix read there contains every entry
 *     ordered before the commit — every racing clobber included. A
 *     clobber visible there aborts the resolve before any publish
 *     fires; a clobber invisible there is ordered after the commit,
 *     and its writer either read our COMMITTED status (it republishes
 *     our value before clobbering — the re-validation honors that
 *     fingerprint and the commit stands) or it displaced us as a
 *     STAGING competitor — in which case its own clobber-side memory
 *     aborts it at ITS resolve (raced_owners_lost: a displaced owner
 *     whose row reads COMMITTED ordered its commit entry before the
 *     clobber). Exactly one of two concurrently-staged writers of a
 *     key resolves COMMITTED; the earlier commit entry wins every
 *     interleaving.
 *
 * ---------------------------------------------------------------------------
 * LIVENESS MODEL (host-driven): acks arrive only when the host pumps the
 * node (raft applies -> AClientCb fires), so a_txn_commit is a state
 * machine advance, never a block: it submits what is not yet in flight,
 * consumes whatever acks have landed since the last call, and returns
 * A_ERR_BUSY while anything is pending. The embed loop is
 *   rc = a_txn_commit(t); while (rc == A_ERR_BUSY) { pump(); rc = a_txn_commit(t); }
 * Every submit consumes a fresh req id (session contract: strictly
 * increasing per client; failures are re-fired with fresh ids, pendings
 * are never re-submitted — a re-propose would double-apply since local
 * submits bypass the apply-time session-row zombie check).
 *
 * A submit whose entry can never commit (leadership lost before quorum)
 * stays pending forever and the txn reports A_ERR_BUSY forever; the
 * caller's timeout path is a_txn_abort(). a_txn_free() of a txn with
 * in-flight submits deliberately LEAKS its bookkeeping (counted in
 * a_txn_debug_zombie_leaks): the cluster's pending table holds raw
 * pointers into it that fire on the next pump, and a bounded leak beats
 * a use-after-free under a frozen API.
 * ---------------------------------------------------------------------------
 * READER-SIDE PARALLEL COMMIT (the proof at a_txn_get that makes a
 * fully-staged txn visible before any resolve): the status anchor
 * applies LAST in its staging batch, so a reader that observes it
 * observes every row it names (the prefix property). A STAGING status
 * row whose every listed intent anchor still names the txn therefore
 * proves the txn fully staged AND applied — the reader resolves the
 * intent value visible without waiting for the asynchronous coordinator
 * resolve. This is exactly why an abandoned-but-fully-staged txn
 * legally reads as COMMITTED (the engine-59 zombie window: the harness
 * must classify that shape, the engine is correct).
 *
 * STATUS-ROW LAWS (the physical contract every reader and the B12
 * sweeper rely on):
 *   - the phase word is phase | (n_intents << 8); decode bounds both
 *     fields — anything else is corruption, never interpreted;
 *   - identity spills 1/2 carry the txn id (self-verify) and the HLC;
 *     key spills 3+i carry the intent keys in staging order. A status
 *     anchor without readable identity spills is NOT a loadable status
 *     row: the reader takes the limbo path, never a silent ABSENT;
 *   - ordering is the proof, in both directions: the status anchor is
 *     the LAST row of the staging batch, and the COMMITTED status row is
 *     the FIRST row of the resolve batch (plain-key publishes follow).
 * ---------------------------------------------------------------------------
 */

/* max logical rows of one txn: n predecessor publishes + n values +
 * n anchors + n key spills + 2 status spills + status anchor, then at
 * resolve time the COMMITTED status row + n plain-key publish rows */
#define TXN_MAX_ROWS  (5*A_TXN_MAX_INTENTS + 4)

#define TXN_STATUS_SPILL_BASE 0x7F01000000000000ull
#define TXN_STATUS_SPILL_MASK 0x0000FFFFFFFFFFFFull

/* coordinator states */
enum { TXS_LIVE=0, TXS_STAGING=1, TXS_RESOLVING=2, TXS_COMMITTED=3, TXS_ABORTED=4 };
/* submit ack states (0 = pending is load-bearing: calloc'd txns start live).
 * SUB_DROPPED (B18): a publish row the completion loop retired without
 * firing — a successor's durable republish already carries its value to
 * the plain key, or the whole txn un-committed beside it (see the B18
 * completion law below). */
enum { SUB_PENDING=0, SUB_OK=1, SUB_FAILED=2, SUB_DROPPED=3 };

typedef struct ATxnRow { u64 k, v; } ATxnRow;

struct ATxn {
    ANode* node;
    u32    client_id;
    u64    next_req;              /* next session req id to consume */
    u64    id;                    /* txn id (allocated < 2^48) */
    AHlc   hlc;                  /* snapshot timestamp (from the caller's clock) */
    u8     state;                 /* TXS_* */
    u32    n_puts;
    u64    ks[A_TXN_MAX_INTENTS];
    u64    vs[A_TXN_MAX_INTENTS];
    ATxnStatusRec own;            /* the reader-side fallback rec */
    u32    n_rows;
    u32    resolve_at;             /* first row of the resolve batch       */
    ATxnRow rows[TXN_MAX_ROWS];
    u8     sub_state[TXN_MAX_ROWS];
    /* B18 publish completion (v2.1.2): pub_wait is set when the ack
     * transition could not complete the phase-2 publish batch — a
     * submit died (not-leader on a deposed coordinator: the reject is
     * synchronous, the entry never entered the log) or the anchor law
     * held a row (a successor consumed the key). The commit DECISION
     * stands (it was made atomically at the ack, the B13 law); the
     * completion loop in a_txn_commit re-fires the missing rows under
     * the anchor law (pub_decide) once this node leads a fully-applied
     * view again. pub_in_log records that a publish entry of this txn
     * was ever ACCEPTED into the log: while the txn still reports
     * BUSY the invariant pub_in_log == 0 holds (a completion pass fires
     * only after EVERY row decided, and a pass that fires never leaves
     * a row FAILED), which is what keeps the deadline's ABORTED
     * overwrite from ever landing beside in-log publishes — the 4A
     * resurrection window stays closed. */
    u8     pub_wait;
    u8     pub_in_log;
    /* B13 racer memory: for each staged key whose anchor named a STAGING
     * competitor that this txn displaced (the strictly-earlier-hlc clobber
     * path in stage_and_fire), the displaced owner's id. Resolve-time
     * arbitration reads the owner's status row: a displaced owner that
     * resolved COMMITTED ordered its commit entry before our clobber, so
     * IT won the key and this txn must resolve ABORTED — the after-window
     * of the racing-pair double-win (our clobber proposed after the
     * owner's commit row, so the owner's own ack-time re-validation can
     * never see it). */
    u64    raced_owner[A_TXN_MAX_INTENTS];
    u8     raced[A_TXN_MAX_INTENTS];
    /* B12 retention (v2.1.2): the live-txn registry. The sweep must
     * never delete the vrow of a txn a live coordinator can still read
     * through its own rec (the own-rec path answers out=1 straight from
     * the vrow — sweeping it would read back 0). Registration spans
     * begin..free; the frozen-API zombie path (free of a txn with
     * in-flight submits) deliberately stays registered. */
    ATxn*  reg_prev, *reg_next;
};

/* the registry head + the newest HLC ever begun (the retention window is
 * measured in the txns' own HLC domain, never wall/virtual time, so the
 * law holds under every harness clock discipline) */
static ATxn* g_live_txns;
static u64   g_hlc_horizon;

/* abandoned-txn leak counter (see the liveness comment above) */
u64 a_txn_debug_zombie_leaks = 0;

/* ---------------- pure row codecs ---------------- */

u32 a_txn_intent_encode(u8* buf, u32 cap, const ATxnIntentRec* r){
    if (cap < 24) return 0;
    a_put_le64(buf,      r->txn_id);
    a_put_le64(buf + 8,  a_hlc_encode(r->hlc));
    a_put_le64(buf + 16, r->v);
    return 24;
}

int a_txn_intent_decode(const u8* buf, u32 len, ATxnIntentRec* r){
    if (len != 24) return A_ERR_CORRUPT;
    memset(r, 0, sizeof *r);
    r->txn_id = a_get_le64(buf);
    r->hlc    = a_hlc_decode(a_get_le64(buf + 8));
    r->v      = a_get_le64(buf + 16);
    return A_OK;
}

u32 a_txn_status_encode(u8* buf, u32 cap, const ATxnStatusRec* s){
    if (s->n_intents > A_TXN_MAX_INTENTS) return 0;
    u32 need = 20u + 8u*s->n_intents;
    if (cap < need) return 0;
    a_put_le64(buf,      s->txn_id);
    a_put_le64(buf + 8,  a_hlc_encode(s->hlc));
    buf[16] = s->phase;
    buf[17] = s->n_intents;
    a_put_le16(buf + 18, s->pad);
    for (u32 i = 0; i < s->n_intents; i++)
        a_put_le64(buf + 20 + 8*i, s->intent_keys[i]);
    return need;
}

int a_txn_status_decode(const u8* buf, u32 len, ATxnStatusRec* s){
    memset(s, 0, sizeof *s);
    if (len < 20) return A_ERR_CORRUPT;
    s->txn_id   = a_get_le64(buf);
    s->hlc      = a_hlc_decode(a_get_le64(buf + 8));
    s->phase    = buf[16];
    s->n_intents = buf[17];
    s->pad      = a_get_le16(buf + 18);
    /* bounded counts, known phases, exact length: a reserved-band row is
     * born and consumed by this code, so anything else is corruption */
    if (s->n_intents > A_TXN_MAX_INTENTS) return A_ERR_CORRUPT;
    if (s->phase > A_TXN_ABORTED) return A_ERR_CORRUPT;
    if (len != 20u + 8u*s->n_intents) return A_ERR_CORRUPT;
    for (u32 i = 0; i < s->n_intents; i++)
        s->intent_keys[i] = a_get_le64(buf + 20 + 8*i);
    return A_OK;
}

/* ---------------- pure resolution / conflict logic ---------------- */

int a_txn_resolve(const ATxnIntentRec* intent, const ATxnStatusRec* status,
                  const ATxnStatusRec* fallback_if_stale, int* out){
    if (out) *out = 0;
    if (!intent) return A_OK;                 /* nothing staged: plain value */

    /* the reader's own record owns the intent: read-your-own-writes */
    if (fallback_if_stale && fallback_if_stale->txn_id == intent->txn_id){
        if (out) *out = 1;
        return A_OK;
    }
    /* a status row that belongs to the intent's txn; anything else is
     * treated as no information (limbo) */
    const ATxnStatusRec* E =
        (status && status->txn_id == intent->txn_id) ? status : NULL;

    if (!E){ if (out) *out = 2; return A_OK; }   /* coordinator unknown */
    switch (E->phase){
        case A_TXN_COMMITTED: if (out) *out = 1; return A_OK;
        case A_TXN_ABORTED:   if (out) *out = 0; return A_OK;
        default:              if (out) *out = 0; return A_OK;  /* STAGING */
    }
}

int a_txn_conflicts(AHlc mine, u64 my_txn, const ATxnIntentRec* theirs){
    /* first-committer-wins, exactly the header's rule: yield iff the
     * competitor is another txn staged at an earlier-or-equal timestamp.
     * A strictly-later competitor loses the timestamp race here and is
     * revalidated out at its own commit (anchor clobber -> ABORTED). */
    if (!theirs) return 0;
    if (theirs->txn_id == my_txn) return 0;
    return theirs->hlc <= mine;
}

/* ---------------- physical key derivation ---------------- */

static u64 status_spill_key(u64 txn_id, u32 slot){
    /* 0x7F01 band, hash-folded per slot: disjoint from the 0x7F00 status
     * anchors by construction; two (txn, slot) pairs collide only on a
     * full 48-bit mix64 match. */
    u64 h = a_hash_mix64(txn_id ^ (0x9E3779B97F4A7C15ull * (u64)(slot + 1)));
    return TXN_STATUS_SPILL_BASE ^ (h & TXN_STATUS_SPILL_MASK);
}

static u64 intent_vrow_key(u64 k, u64 txn_id){
    /* top nibble 0xA (A_TXN_INTENT_MARK): the spill row stays in the
     * reserved space and shard-folds with the intent band; the folded
     * body is a hash mix, so it never aliases a real key.
     * v2.1.2 (B4+B5's finding): the mix is masked to the spill band's
     * 48 bits — the unmasked full-width hash landed 43.76% of vrow
     * keys in GROUP 1 (200k-sample), so a group-0 coordinator's txn
     * stalled into the documented TTL-abandon unless a both-groups
     * leader existed (the sim's own law, sim_tx.c's w_leader_all).
     * Masked, any group-0 leader is a valid coordinator and the
     * gauntlet's white-box steering becomes a no-op.
     * alpha-storage-09 (0.0.1-alpha): the 48-bit mask silently revoked
     * the header's 64-bit-collision premise — anchor keys (k ^ MARK,
     * ARBITRARY user k) and vrow keys (MARK ^ hash48) came to share
     * one 48-bit space: a plain birthday event (~2^24 live keys x
     * ~2^24 vrows / 2^48 expected order-unity at exactly the ledger
     * and gauntlet scales), and the interaction is uniquely bad — a
     * vrow landing on anchor(k) makes the vrow's VALUE WORD read as
     * txn id, every writer of k takes the limbo path and terminal-
     * aborts, for as long as the phantom anchor lives. Bit 47 is now
     * the vrow marker (a 47-bit hash below it), and a_txn_put's band
     * discipline rejects user keys with bit 47 set, so intent anchors
     * keep bit 47 clear BY CONSTRUCTION — the bands are disjoint
     * again, and the header's claim is true. The group fold is
     * unchanged (a_cluster_shard_of reads only the top of the folded
     * word: any payload < 2^48 is group 0 at two groups, exactly the
     * B4/B5 property). Residual: two vrows may collide on the 47-bit
     * hash (2^-47 per pair, one bit worse than the 48-bit mask) —
     * benign relative to the anchor alias (a wrong-value read needs
     * BOTH txns committed on the aliased slot; never a writer poison). */
    return A_TXN_INTENT_MARK ^ ((1ull << 47) |
                                (a_hash_mix64(a_hash_mix64(k) ^ txn_id)
                                 & ((1ull << 47) - 1)));
}

static u64 txn_id_alloc(u32 client_id, u64 req_base, AHlc hlc){
    /* < 2^48 so status anchors stay inside the 0x7F00 band (disjoint from
     * the 0x7F01 spill band); (client, req_base) is unique per begin by
     * the session contract, the HLC breaks any residual collision. */
    return a_hash_mix64(((u64)client_id << 1) ^ a_hash_mix64(req_base)
                        ^ a_hlc_encode(hlc)) & 0xFFFFFFFFFFFFull;
}

static u64 phase_word(u8 phase, u32 n_intents){
    return (u64)phase | ((u64)(u8)n_intents << 8);
}

/* ---------------- submit plumbing ---------------- */

static void ack_cb(void* ctx, const ARMsg* rsp){
    u8* st = (u8*)ctx;
    *st = (rsp->granted == 1) ? SUB_OK : SUB_FAILED;
}

static void sink_cb(void* ctx, const ARMsg* rsp){
    /* fire-and-forget (abort rows): touches nothing, so it is safe
     * whenever the cluster's pending table eventually fires it */
    (void)ctx; (void)rsp;
}

static void fire_row(ATxn* t, u32 i){
    t->sub_state[i] = SUB_PENDING;
    u64 req = t->next_req++;
    int rc = a_node_client_submit(t->node, t->client_id, req, CL_OP_PUT,
                                 t->rows[i].k, t->rows[i].v, NULL,
                                 ack_cb, &t->sub_state[i]);
    /* not-leader rejections invoke the callback synchronously; other
     * submit failures never propose — either way the slot is FAILED and
     * will be re-fired with a fresh req id on the next commit call. */
    if (rc != A_OK) t->sub_state[i] = SUB_FAILED;
}

static void fire_aborted_status(ATxn* t){
    /* best-effort ABORTED overwrite, fire-and-forget: the entry may die
     * with a deposed coordinator or land beside a zombie's late commit
     * (engine-59) — the workload's fixup backstop (sim_tx.c) re-lands
     * the word until it durably sticks, which is why this need not retry. */
    u64 req = t->next_req++;
    (void)a_node_client_submit(t->node, t->client_id, req, CL_OP_PUT,
                               a_txn_status_key(t->id),
                               phase_word(A_TXN_ABORTED, t->n_puts),
                               NULL, sink_cb, NULL);
}

/* B18 (v2.1.2): fire one phase-2 publish row, remembering that the txn
 * now has publish entries in the log (the un-commit contract of the
 * completion loop reads it). A not-leader reject is synchronous and
 * never proposes, so the flag is set only on acceptance. */
static void pub_fire(ATxn* t, u32 i){
    fire_row(t, i);
    if (t->sub_state[i] != SUB_FAILED) t->pub_in_log = 1;
}

/* B18 (v2.1.2): classify a publish batch right after it fired:
 *   0  every row in flight / applied / dropped — the txn may report
 *      A_OK (the availability rows are accepted into the log; the
 *      commit point was the status row, unchanged).
 *   1  some row failed and NOTHING of the batch entered the log —
 *      the coordinator was deposed (or the row was held by the anchor
 *      law). Enter the completion loop (pub_wait) and report BUSY;
 *      the rows re-fire under the anchor law when leadership returns.
 *   2  some row failed while a sibling entered the log (a full
 *      pending table behind a leader-ready guard). Returning BUSY
 *      would let the deadline's ABORTED overwrite land beside in-log
 *      publishes — the 4A resurrection shape — so re-fire the failed
 *      rows once and finalize whatever remains. A still-dead row's
 *      key stays answered through the intent path (anchor + COMMITTED
 *      status + vrow; the B12 sweep's per-key verify refuses to delete
 *      the rows while the plain key misses the value) and no abandon
 *      can follow an A_OK. Documented residual, unreachable at the
 *      harness's bounded pending-table occupancy. */
static int pub_batch_classify(ATxn* t){
    u32 ri = t->resolve_at;
    int stuck = 0;
    for (u32 i = ri + 1; i < t->n_rows; i++)
        if (t->sub_state[i] == SUB_FAILED) stuck = 1;
    if (!stuck) return 0;
    if (!t->pub_in_log) return 1;
    for (u32 i = ri + 1; i < t->n_rows; i++)
        if (t->sub_state[i] == SUB_FAILED) pub_fire(t, i);
    return 2;
}

/* ---------------- lifecycle ---------------- */

ATxn* a_txn_begin(ANode* node, u32 client_id, u64 req_base, AHlc* clock){
    /* client_id 0 is the cluster's "no session" marker (local submits
     * propose ops with client==0 and skip the session-row machinery);
     * a txn must ride a real session so its submits dedup correctly. */
    if (!node || !clock || client_id == 0) return NULL;
    ATxn* t = (ATxn*)calloc(1, sizeof *t);
    if (!t) return NULL;
    t->node = node;
    t->client_id = client_id;
    t->next_req = req_base;
    t->hlc = *clock;                 /* read snapshot: caller-owned clock */
    t->id = txn_id_alloc(client_id, req_base, t->hlc);
    t->state = TXS_LIVE;
    t->own.txn_id = t->id;
    t->own.hlc = t->hlc;
    t->own.phase = A_TXN_STAGING;
    /* retention: register live + advance the HLC horizon */
    t->reg_prev = NULL;
    t->reg_next = g_live_txns;
    if (g_live_txns) g_live_txns->reg_prev = t;
    g_live_txns = t;
    if (t->hlc > g_hlc_horizon) g_hlc_horizon = t->hlc;
    return t;
}

u64  a_txn_id(const ATxn* t){ return t ? t->id : 0; }
u32  a_txn_client(const ATxn* t){ return t ? t->client_id : 0; }
AHlc a_txn_hlc(const ATxn* t){ return t ? t->hlc : 0; }

int a_txn_put(ATxn* t, u64 k, u64 v){
    if (!t) return A_ERR_IO;
    if (t->state != TXS_LIVE) return A_ERR_BUSY;
    /* band discipline: reserved-nibble keys would alias their own intent
     * row, a plain write into the status bands could clobber a status
     * row, and alpha-storage-09 adds bit 47 — the vrow-band marker: a
     * key with bit 47 set would fold its intent ANCHOR into the vrow
     * band and re-open the alias class the 47-bit fold exists to close */
    if (a_txn_is_intent(k)) return A_ERR_TOOBIG;
    if (k >= 0x7F00000000000000ull && k <= 0x7F01FFFFFFFFFFFFull)
        return A_ERR_TOOBIG;
    if (k & (1ull << 47)) return A_ERR_TOOBIG;
    for (u32 i = 0; i < t->n_puts; i++){
        if (t->ks[i] == k){ t->vs[i] = v; return A_OK; }  /* restage */
    }
    if (t->n_puts >= A_TXN_MAX_INTENTS) return A_ERR_TOOBIG;
    t->ks[t->n_puts] = k;
    t->vs[t->n_puts] = v;
    t->own.intent_keys[t->n_puts] = k;
    t->n_puts++;
    t->own.n_intents = (u8)t->n_puts;
    return A_OK;
}

/* assemble the status rec of `who` from its physical rows; returns 1
 * when the anchor and both identity spills are present and consistent,
 * 0 when absent, or the propagated read error (alpha-storage-10: a
 * transient BUSY/CORRUPT is a retry signal, never "no status"). */
static int status_row_load(ADb* db, u64 who, ATxnStatusRec* s){
    memset(s, 0, sizeof *s);
    u64 w = 0;
    int rc = a_db_get(db, a_txn_status_key(who), &w, 0);
    if (rc == A_ERR_NOTFOUND) return 0;
    if (rc != A_OK) return rc;
    s->txn_id = who;
    s->phase = (u8)(w & 0xFF);
    s->n_intents = (u8)(w >> 8);
    if (s->n_intents > A_TXN_MAX_INTENTS) return 0;
    u64 v1 = 0, v2 = 0;
    rc = a_db_get(db, status_spill_key(who, 1), &v1, 0);
    if (rc == A_ERR_NOTFOUND) return 0;
    if (rc != A_OK) return rc;
    if (v1 != who) return 0;
    rc = a_db_get(db, status_spill_key(who, 2), &v2, 0);
    if (rc == A_ERR_NOTFOUND) return 0;
    if (rc != A_OK) return rc;
    s->hlc = v2;
    return 1;
}

/* THE READER. Resolution order per key: own staged writes first (local
 * until commit), then — plain-band keys only — anchor -> intent rec ->
 * status row per the matrix at the top of the file, with the
 * parallel-commit proof short-circuiting a fully-staged STAGING owner
 * before the matrix ever runs. Every fallback lands on the durable
 * plain row (the resolve batch's publishes guarantee it answers), and
 * transient read errors propagate as retry signals, never as values
 * (alpha-storage-10/11). Intent/status-band keys skip the intent path —
 * those rows are protocol state, read raw. */
int a_txn_get(ATxn* t, u64 k, u64* v, int* present){
    if (present) *present = 0;
    if (v) *v = 0;
    if (!t) return A_ERR_IO;
    ADb* db = a_node_db(t->node);

    /* engine-60 forensic (W1D_TEARDUMP): the resolution trace for the
     * ledger bands — observation only, cached flag, no extra reads */
    static int trace60 = -1;
    if (trace60 < 0) trace60 = getenv("W1D_TEARDUMP") ? 1 : 0;
    int trace_this = trace60 &&
        k >= 0x0002000000000000ull && k < 0x0004000000000000ull;

    /* read-your-own staged writes (they are local until commit) */
    for (u32 i = 0; i < t->n_puts; i++){
        if (t->ks[i] == k){
            if (v) *v = t->vs[i];
            if (present) *present = 1;
            return A_OK;
        }
    }

    int band = a_txn_is_intent(k) ||
               (k >= 0x7F00000000000000ull && k <= 0x7F01FFFFFFFFFFFFull);
    if (!band){
        u64 who = 0;
        int arc = a_db_get(db, a_txn_intent_key(k), &who, 0);
        if (arc != A_OK && arc != A_ERR_NOTFOUND) return arc;
        /* alpha-storage-10: a transient read error on the anchor is a
         * retry signal — never a "key uncontested" fallback served as
         * A_OK. */
        if (arc == A_OK){
            ATxnIntentRec I; memset(&I, 0, sizeof I);
            I.txn_id = who;
            /* the value row may be half-applied for a mid-staging writer
             * (submitted before the anchor but the reader raced between
             * entries): v stays 0 and only matters on the visible paths,
             * which require the full staging set anyway. */
            int vrc = a_db_get(db, intent_vrow_key(k, who), &I.v, 0);
            if (vrc != A_OK && vrc != A_ERR_NOTFOUND) return vrc;
            int have_vrow = (vrc == A_OK);   /* 0 only on genuine NOTFOUND */

            ATxnStatusRec S;
            int have = status_row_load(db, who, &S);
            if (have < 0) return have;

            /* parallel-commit proof: a STAGING status row whose listed
             * intents are ALL present names a fully-staged txn — the
             * status anchor applies last, so seeing it proves every
             * listed entry is in the applied (durably committed) prefix.
             * The reader commits the value without waiting for the
             * asynchronous resolution. */
            if (have && S.phase == A_TXN_STAGING){
                int proven = 1;
                for (u32 i = 0; i < S.n_intents && proven; i++){
                    u64 kk = 0, aa = 0;
                    int r1 = a_db_get(db, status_spill_key(who, 3 + i), &kk, 0);
                    if (r1 != A_OK && r1 != A_ERR_NOTFOUND) return r1;
                    if (r1 != A_OK){ proven = 0; break; }
                    int r2 = a_db_get(db, a_txn_intent_key(kk), &aa, 0);
                    if (r2 != A_OK && r2 != A_ERR_NOTFOUND) return r2;
                    if (r2 != A_OK || aa != who) proven = 0;
                }
                if (proven){
                    if (v) *v = I.v;
                    if (present) *present = 1;
                    if (trace_this)
                        fprintf(stderr, "[res60] k=%llx proven=1 anchor=%llx "
                                "vrow=%d v=%llx\n",
                                (unsigned long long)k,
                                (unsigned long long)who, have_vrow,
                                (unsigned long long)I.v);
                    return A_OK;
                }
            }

            int out = 0;
            a_txn_resolve(&I, have > 0 ? &S : NULL, &t->own, &out);
            if (out == 1 && have > 0 && S.phase == A_TXN_COMMITTED){
                /* B1 (v2.1.2): the sibling-anchor test was the wrong phantom
                 * signature. A later COMMITTED writer of a SIBLING intent
                 * legitimately re-points that sibling's anchor (its staging
                 * batch re-publishes the predecessor's value at the sibling
                 * before taking the anchor), and the demotion then made the
                 * owner's still-owned keys fall back to a plain row whose
                 * resolve-time publish died with the coordinator — reading
                 * a genuinely committed, applied value as LOST (no plain
                 * row) or STALE (an older writer's row). The owner IS the
                 * last committed writer of THIS key: anchor(k) still names
                 * it, and any later committed writer of k must have staged
                 * k first — which moves the anchor. The true phantom
                 * signature (the 4A double-win: a COMMITTED status written
                 * from a stale local view whose staging set truncation then
                 * removed) is the owner's own value row missing from the
                 * applied prefix — the resolve order guarantees the vrow
                 * entry precedes the status entry, so a surviving status
                 * with a missing vrow means the staging set did not
                 * survive; fall back to the plain row exactly as before. */
                if (!have_vrow)
                    out = 0;   /* phantom: unbacked COMMITTED */
                else if (v) *v = I.v;
            }
            if (out == 1){
                if (v) *v = I.v;
                if (present) *present = 1;
                if (trace_this)
                    fprintf(stderr, "[res60] k=%llx out=1 anchor=%llx "
                            "vrow=%d phase=%d v=%llx\n",
                            (unsigned long long)k,
                            (unsigned long long)who, have_vrow,
                            have ? (int)S.phase : -1,
                            (unsigned long long)I.v);
                return A_OK;
            }
            if (out == 0 || out == 2){
                /* out 0 (ABORTED owner) and out 2 (limbo owner: no loadable
                 * status row — mid-staging, or the owner's identity spills
                 * died with a coordinator's pending table) both mean "the
                 * staged write never became visible for this key": serve the
                 * plain row — the last committed value. Returning absent on
                 * limbo suppressed a committed value that was sitting in
                 * this very db (B1 v2.1.2: the k=0xbc lost reads). The
                 * staged value itself stays invisible either way: it lives
                 * only in the vrow band. */
                int rc = a_db_get(db, k, v, 0);
                if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
                if (present) *present = (rc == A_OK);
                if (trace_this)
                    fprintf(stderr, "[res60] k=%llx out=%d anchor=%llx "
                            "vrow=%d phase=%d plain=%d/%llx\n",
                            (unsigned long long)k, out,
                            (unsigned long long)who, have_vrow,
                            have ? (int)S.phase : -1,
                            rc == A_OK, v ? (unsigned long long)*v : 0ull);
                return A_OK;
            }
            return A_OK;         /* unreachable: out is 0/1/2 */
        }
    }

    /* plain key: last committed value (or pre-existing base row) */
    int rc = a_db_get(db, k, v, 0);
    if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
    if (present) *present = (rc == A_OK);
    if (trace_this)
        fprintf(stderr, "[res60] k=%llx noanchor plain=%d/%llx\n",
                (unsigned long long)k, rc == A_OK,
                v ? (unsigned long long)*v : 0ull);
    return A_OK;
}

/* conflict pass + row build + parallel submit; returns A_OK when the
 * staging set is in flight, A_ERR_BUSY (txn terminal-ABORTED) on conflict */
static int t_leader_ready_all_groups(ATxn* t){
    /* every shard group this txn's rows land in must be client-ready:
     * the parallel staging/resolve passes read the coordinator's local db
     * and manufacture rows from what they see — running them below an
     * established term reads the stale durable-commit world while the
     * rows land in the fresh term (B1 v2.1.2).
     * alpha-storage-12: group 0 is one of those groups for EVERY txn —
     * the status anchor and all identity/key spills ride the 0x7F band,
     * which shards there regardless of where the user keys live — so
     * the check is unconditional, not derived from n_puts. Pre-fix, a
     * coordinator leading its key groups but not group 0 passed the
     * gate, manufactured rows through group 0's stale view (the B1
     * class via the band the loop forgot), and wedged A_ERR_BUSY
     * forever in split-leader clusters (the sim's w_leader_all
     * workaround was the smoking gun). */
    if (!a_node_leader_ready(t->node, 0))
        return 0;                       /* the txn band's home */
    for (u32 i = 0; i < t->n_puts; i++)
        if (!a_node_leader_ready(t->node, a_node_shard_of(t->node, t->ks[i])))
            return 0;
    return 1;
}

/* the staging pass: conflict-check every key's anchor against the local
 * applied view (limbo anchor => terminal ABORTED; earlier-or-equal
 * STAGING competitor => yield; strictly-later competitor => record the
 * raced owner and proceed; COMMITTED predecessor => republish its value
 * to the plain key before taking the anchor), then build the full row
 * batch in the write order and fire it in parallel. Idempotent per call:
 * nothing fires until every anchor read succeeded. */
static int stage_and_fire(ATxn* t){
    ADb* db = a_node_db(t->node);
    if (!t_leader_ready_all_groups(t)){
        return A_ERR_BUSY;
    }
    u64  pub_v[A_TXN_MAX_INTENTS];
    u8   pub[A_TXN_MAX_INTENTS];
    memset(pub, 0, sizeof pub);

    for (u32 i = 0; i < t->n_puts; i++){
        u64 who = 0;
        int arc = a_db_get(db, a_txn_intent_key(t->ks[i]), &who, 0);
        if (arc == A_ERR_NOTFOUND) continue;      /* key uncontested */
        if (arc != A_OK) return arc;
        /* alpha-storage-11: a transient read error on a CONTESTED key's
         * anchor is a retry signal — never "proceed blindly" (nothing
         * has fired yet; the caller's BUSY-pump retries the same pass). */
        u64 w = 0;
        int src_ = a_db_get(db, a_txn_status_key(who), &w, 0);
        if (src_ == A_ERR_NOTFOUND){
            /* limbo anchor (intent, no status): in flight or dead —
             * never overwrite what we cannot resolve */
            t->state = TXS_ABORTED;
            return A_ERR_BUSY;
        }
        if (src_ != A_OK) return src_;           /* same law, status read */
        u8 ph = (u8)(w & 0xFF);
        if (ph == A_TXN_STAGING){
            u64 h2 = 0;
            (void)a_db_get(db, status_spill_key(who, 2), &h2, 0);
            ATxnIntentRec th = { .txn_id = who, .hlc = h2, .v = 0 };
            if (a_txn_conflicts(t->hlc, t->id, &th)){
                t->state = TXS_ABORTED;
                return A_ERR_BUSY;
            }
            /* strictly-later competitor: proceed; its resolve-time
             * validation will abort it once we own the anchor — and if
             * it sneaks its commit in first anyway, our raced-owner
             * check at resolve aborts US (see raced_owners_lost) */
            t->raced[i] = 1;
            t->raced_owner[i] = who;
        } else if (ph == A_TXN_COMMITTED){
            /* publish the predecessor's committed value to the plain key
             * BEFORE overwriting its anchor: readers during our staging
             * and after our eventual abort must still find it */
            u64 vc = 0;
            int vrc = a_db_get(db, intent_vrow_key(t->ks[i], who), &vc, 0);
            if (vrc != A_OK && vrc != A_ERR_NOTFOUND) return vrc;
            if (vrc == A_ERR_NOTFOUND){
                /* alpha-storage-01: the B12 retention sweep deletes a
                 * named COMMITTED txn's vrow while keeping its status
                 * word — the writer path used to hard-abort A_ERR_BUSY
                 * forever (the reader fallback existed; the writer's did
                 * not). The sweep's own per-key verify proved the plain
                 * row already carries exactly the value the vrow held
                 * (txn.c: the named-gate check before the deletes), so
                 * a swept-but-named predecessor republishes from the
                 * plain row. Only a genuinely unbacked key refuses. */
                int prc = a_db_get(db, t->ks[i], &vc, 0);
                if (prc != A_OK && prc != A_ERR_NOTFOUND) return prc;
                if (prc != A_OK){
                    t->state = TXS_ABORTED;
                    return A_ERR_BUSY;   /* committed status, unreadable
                                           * value: do not touch */
                }
                /* swept-but-named predecessor: republish from plain */
            }
            pub[i] = 1;
            pub_v[i] = vc;
        }
        /* ABORTED: a dead intent — overwrite freely */
    }

    u32 n = t->n_puts, r = 0;
    for (u32 i = 0; i < n; i++)
        if (pub[i]) t->rows[r++] = (ATxnRow){ t->ks[i], pub_v[i] };
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = (ATxnRow){ intent_vrow_key(t->ks[i], t->id), t->vs[i] };
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = (ATxnRow){ a_txn_intent_key(t->ks[i]), t->id };
    t->rows[r++] = (ATxnRow){ status_spill_key(t->id, 1), t->id };
    t->rows[r++] = (ATxnRow){ status_spill_key(t->id, 2), a_hlc_encode(t->hlc) };
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = (ATxnRow){ status_spill_key(t->id, 3 + i), t->ks[i] };
    t->rows[r++] = (ATxnRow){ a_txn_status_key(t->id),
                              phase_word(A_TXN_STAGING, n) };
    t->n_rows = r;

    for (u32 i = 0; i < r; i++) fire_row(t, i);
    return A_OK;
}

/* resolve-time validation + COMMITTED row + plain-key publishes.
 * A_ERR_BUSY (terminal ABORTED) when an anchor was clobbered by a
 * racing writer.
 *
 * The resolve batch is [COMMITTED status row, then one (plain key,
 * value) publish row per staged intent] — every row through fire_row,
 * so every publish is raft-replicated, durable and totally ordered
 * with everything else the txn fired. The 4A lost-ack class was
 * exactly here: the committed value previously lived only in the
 * intent band (anchor + value row + status), so any reader whose
 * guard fell back to the plain key (anchor truncated in a leader
 * change, or a sibling intent's anchor stolen by a later writer —
 * the COMMITTED guard checks ALL listed intents) read a stale or
 * absent plain row for a write the coordinator had already acked.
 * Publishing at resolve closes the class: the last publish in raft
 * log order is the last committed writer of the plain key, and a
 * guard fallback now reads a committed value, never a hole.
 *
 * TWO-PHASE firing, and the split is load-bearing (the 4A ghost):
 * resolve_fire submits ONLY the status row; the publish rows are
 * submitted by the commit call that observes the status row durable,
 * in the same state transition that reports A_OK. An abandoned txn
 * (host timeout, coordinator death) can therefore never have a
 * publish in raft: abandonment only happens while commit reports
 * BUSY, the status row is the only row in flight during that phase,
 * and a truncated status row takes no publishes with it. Had the
 * publishes been submitted alongside the status row, a TTL-abandon
 * mid-flight would leave them to commit after the workload's forced
 * ABORTED overwrite — resurrecting the aborted txn's staged values
 * on the plain keys (observed as 6 GHOST settle failures on seed 1
 * before the split).
 *
 * THE B13 LAW (v2.1.2): the pre-flight above is a best-effort local
 * read and CAN pass on stale state — the applied prefix it reads can
 * stop short of a racing writer's in-flight anchor clobber (the
 * clobbering staging entries are proposed but not yet applied here),
 * so the loser of a racing pair used to fire its batch anyway and
 * BOTH racers resolved COMMITTED (the racing-pair double-win, 125
 * battery-seed lines when B12 let the cluster live long enough to
 * race). The serialization is the commit entry itself: the status
 * row's log position is the linearization point, and a client ack
 * fires inside the local APPLY of that entry — so the transition
 * that observes the ack reads a prefix that provably contains the
 * status row and, by the prefix property, every entry ordered before
 * it: every racing clobber proposed ahead of our status entry is
 * visible there. The ack transition therefore re-validates (below,
 * resolve_anchors_hold) before it fires a single publish or reports
 * A_OK: a clobber visible there lost the log-order race (resolve
 * ABORTED, publishes never fired, status overwritten); a clobber
 * invisible there is ordered after the status row, and any writer
 * that lands after it can only have read our COMMITTED status — a
 * successor, not a racer, whose predecessor publish (our own value,
 * ordered before its clobber in its staging set) the re-validation
 * honors. The mirror window — a racer whose clobber is ordered AFTER
 * our commit row because it read our status before that row applied —
 * is closed from the racer's side: stage_and_fire records the STAGING
 * owner every such clobber displaces, and raced_owners_lost aborts
 * the racer when that owner's row ever reads COMMITTED (its commit
 * entry precedes the clobber; first-committer-wins keeps the owner).
 * Between the two checks the earlier commit entry wins every
 * interleaving: the clobbered side either sees the clobber at its ack
 * (clobber ordered before its commit) or the clobbering side sees
 * the owner's commit at its resolve (commit ordered before the
 * clobber). One of two concurrently-staged writers of a key commits,
 * ever; the loser un-commits before anything observable escapes.
 *
 * Publishes are idempotent in effect: a FAILED slot re-fires with a
 * fresh req id and rewrites the same (k, v), and a re-proposed dup
 * is dropped at apply by the session-row check. The commit point is
 * unchanged (staging set + status durable); the publish rows are
 * availability rows for the guard-fallback read path, so A_OK does
 * not wait for their acks — but it does require them ACCEPTED into
 * the log (or retired by the B18 completion law: covered by a
 * successor's durable republish, or the txn un-committed beside a
 * successor that already published past us) — a_txn_free's
 * pending-submit rule (the counted zombie leak, per the frozen
 * liveness contract) covers an embedder that frees immediately.
 *
 * THE B18 LAW (v2.1.2, publish completion): a deposed coordinator's
 * not-leader rejects take no publishes into raft, so the ack
 * transition enters a completion loop instead of reporting A_OK over
 * dead rows — the lost-publish class (the matrix rows' lost values:
 * 31337/240 lost=90, 1/240 lost=205 at the pre-fix tree). The loop
 * re-fires the rows from the txn's own session when this node leads a
 * fully-applied view, under the anchor law (pub_decide): ours-to-fire,
 * covered-to-drop, consumed-by-a-acked-successor-to-hold,
 * published-past-to-un-commit (the B13 loser contract: nothing in
 * the log, no A_OK seen). Because a completion pass fires only after
 * every row decided in the same call, a BUSY completion txn never
 * has a publish in the log — the deadline's ABORTED overwrite can
 * never resurrect a landed publish (the 4A ghost law holds), and the
 * loop's fires are ordered above every committed successor entry its
 * guard could read, so a completed publish can never regress the
 * plain key below a committed later writer. */
/* B13 (v2.1.2): the displaced-owner half of the law. This txn clobbered
 * a STAGING competitor's anchor at stage time (recorded per key in the
 * ATxn); if that competitor resolved COMMITTED, its commit entry is
 * log-ordered before our clobber (its status row applied, hence
 * committed, hence everything before it — including our clobber —
 * committed and applied when we read) and first-committer-wins hands
 * the key to IT: this txn resolves ABORTED. When the owner's row
 * reads ABORTED it yielded to us (the normal path); when it still
 * reads STAGING the owner's own resolve will see our clobber and
 * abort — or, if its commit is merely in flight past our check, its
 * ack-time re-validation sees our clobber (log-ordered before its
 * commit row) and aborts IT. Either way exactly one of the two
 * resolves COMMITTED: the earlier commit entry wins. */
static int raced_owners_lost(ATxn* t){
    /* returns 1 when a displaced owner won the key, 0 when not, or the
     * propagated read error (alpha-storage-11: a transient status-row
     * read failure is a retry signal, never "owner did not commit"). */
    ADb* db = a_node_db(t->node);
    for (u32 i = 0; i < t->n_puts; i++){
        if (!t->raced[i]) continue;
        u64 w = 0;
        int rc = a_db_get(db, a_txn_status_key(t->raced_owner[i]), &w, 0);
        if (rc != A_OK && rc != A_ERR_NOTFOUND) return rc;
        if (rc == A_OK && (u8)(w & 0xFF) == A_TXN_COMMITTED)
            return 1;
    }
    return 0;
}

/* B13 (v2.1.2): resolve-time anchor validation, run where the decision
 * is atomic — at the ack of the COMMITTED status row, whose local apply
 * proves (prefix property) that every racing clobber ordered before
 * the commit entry is visible in this read. Returns 1 when the txn
 * still holds the commit decision for every staged key:
 *   - the anchor still names us, or
 *   - the anchor names a later writer, but the plain key already
 *     carries OUR staged value. The only staging set that republishes
 *     the previous owner's value before taking its anchor is one that
 *     read our status row as COMMITTED (the publish order inside
 *     stage_and_fire), and it applies the publish before the clobber
 *     in the same set — so seeing our value under a foreign anchor
 *     proves a successor, not a racer; the commit stands.
 * Returns 0 when a racing writer owns the anchor: racers clobber
 * without republishing (their stage pass saw us STAGING, or nothing at
 * all because our staging rows were still in flight), so the plain key
 * holds anything but our value — the resolve must abort.
 * Returns a negative read error unchanged (alpha-storage-11): the
 * arbitration must never un-commit on a failed pin — the caller's
 * BUSY-pump retries the same atomic pass. */
static int resolve_anchors_hold(ATxn* t){
    ADb* db = a_node_db(t->node);
    for (u32 i = 0; i < t->n_puts; i++){
        u64 a = 0;
        int arc = a_db_get(db, a_txn_intent_key(t->ks[i]), &a, 0);
        if (arc != A_OK && arc != A_ERR_NOTFOUND) return arc;
        if (arc == A_OK && a == t->id)
            continue;
        u64 pv = 0;
        int prc = a_db_get(db, t->ks[i], &pv, 0);
        if (prc != A_OK && prc != A_ERR_NOTFOUND) return prc;
        if (prc == A_OK && pv == t->vs[i])
            continue;         /* successor published us: committed */
        if (prc != A_OK)
            return 0;          /* genuinely absent: anchors lost */
        return 0;              /* a foreign value stands: lost */
    }
    int lost = raced_owners_lost(t);
    if (lost < 0) return lost;
    return !lost;
}

/* ---------------- B18 (v2.1.2): the publish-completion law ----------------
 * A committed txn's phase-2 publishes are availability rows for the
 * guard-fallback read path. When the coordinator is deposed between
 * the status row's ack and the publish submits, the not-leader rejects
 * are synchronous — the rows never enter the log — and the old code
 * dropped them on the floor: the plain-key row never landed, and every
 * reader that fell back to it (a displaced anchor, an ABORTED racer's
 * clobber, the sweep's plain-verify) read a hole or a stale value for
 * a write the coordinator had already acked (the matrix-level lost
 * values: 31337/240 lost=90, 1/240 lost=205 at the pre-fix tree).
 *
 * The completion loop re-fires those rows from the txn's own session
 * (fresh req ids, same idempotent (k, v) — a re-proposed duplicate
 * would be dropped at apply by the session-row check), driven by the
 * caller's existing BUSY loop; nothing is re-submitted while PENDING.
 * The commit DECISION is not re-made — it was arbitrated atomically at
 * the ack (the B13 law); what the loop decides is whether, and when,
 * each still-unfired row may enter the log, under the anchor law: */

enum { PUB_WAIT=0, PUB_FIRE=1, PUB_DROP=2, PUB_SPARE=3 };

/* Decide publish row `j` (the j-th intent; the resolve batch is
 * [status row, one (ks[j], vs[j]) publish per intent]).
 *
 *   FIRE  the anchor still names us (or is gone): we are the last
 *         committed writer of the key, the plain row is ours to take.
 *         An anchor that names a racer lands here too: a racer that
 *         displaced us read us STAGING with a strictly-later hlc, and
 *         the B13 halves guarantee it can never resolve COMMITTED —
 *         our commit entry ordered its abort; its clobber is a dead
 *         anchor and our value is the one the plain row needs.
 *   DROP  the anchor names a successor that republished us and has
 *         already died or is still mid-flight (its status reads
 *         ABORTED, or STAGING, or is absent): the plain key already
 *         carries OUR staged value through the successor's durable
 *         republish, and the successor's own phase-2 (if it ever
 *         fires) is log-ordered after anything we could submit now —
 *         so our value cannot regress it and the row is
 *         complete-by-successor. Firing ours would be redundant.
 *   SPARE the anchor names a COMMITTED successor whose phase-2
 *         publish has NOT landed on this view (the plain key still
 *         carries OUR value — the successor's republish). The commit
 *         was consumed by the successor and the successor HAS ACKED
 *         (its phase-2 was proposed at its own ack): reporting A_OK
 *         now would write the caller's shadow AFTER the successor's —
 *         the exact lost-update ordering this law exists to close (the
 *         late-acking predecessor whose consumed commit finalizes
 *         stale). HOLD: fire nothing, ack nothing; the row resolves on
 *         a later pass — the successor's phase-2 lands and the plain
 *         key flips past our value (un-commit, below), or the
 *         successor's status flips ABORTED (its own deadline: the row
 *         degrades to DROP and the ack stands, the successor's
 *         finalize never coming), or this txn's own deadline
 *         un-commits it clean.
 *   WAIT  this node's view is not leader-ready with the applied prefix
 *         caught up to the commit index. The guard reads the plain row
 *         to detect a successor's landed phase-2 publish; a
 *         committed-but-unapplied publish would evade it and the
 *         re-fire could land above the successor's entry, regressing
 *         the plain key below a committed later writer. Retry at a
 *         settled view.
 *
 * *uncommit is set when the anchor names a COMMITTED successor whose
 * own phase-2 publish already moved the plain key past our value: the
 * key has a later committed writer, our publish is dead by right, and
 * finalizing now (DROP + A_OK) would write the caller's shadow AFTER
 * the successor's — the lost-update ordering this fix exists to close.
 * The txn un-commits instead: the B13 loser contract holds verbatim
 * (no publish of ours entered the log — a pass that fires only runs
 * when no SPARE and no UNCOMMIT was decided, so a BUSY completion txn
 * never has a publish in the log — and the caller never saw A_OK), so
 * nothing observable escapes: the ABORTED overwrite makes the
 * never-acked commit read as never-happened, exactly like the
 * resolve-time aborts, while the successor's durable arc carries the
 * key. */
static int pub_decide(ATxn* t, u32 j, int* uncommit, int gate){
    ANode* n = t->node;
    u32 g = a_node_shard_of(n, t->ks[j]);
    if (gate && (!a_node_leader_ready(n, g) ||
        a_node_group_applied(n, g) < a_node_group_commit(n, g)))
        return PUB_WAIT;
    ADb* db = a_node_db(n);
    u64 a = 0;
    int arc = a_db_get(db, a_txn_intent_key(t->ks[j]), &a, 0);
    if (arc != A_OK && arc != A_ERR_NOTFOUND) return PUB_WAIT;
    /* alpha-storage-11: a transient anchor read defers the decision —
     * PUB_WAIT is the honest mapping (the completion loop re-decides at
     * the next pump; firing or dropping on a failed read would be
     * deciding from a partial view). */
    if (arc != A_OK || a == t->id)
        return PUB_FIRE;
    u64 pv = 0;
    int prc = a_db_get(db, t->ks[j], &pv, 0);
    if (prc != A_OK && prc != A_ERR_NOTFOUND) return PUB_WAIT;
    if (prc == A_OK && pv == t->vs[j]){
        /* the successor republished us; its own phase decides the row */
        u64 w = 0;
        int wrc = a_db_get(db, a_txn_status_key(a), &w, 0);
        if (wrc != A_OK && wrc != A_ERR_NOTFOUND) return PUB_WAIT;
        if (wrc == A_OK && (u8)(w & 0xFF) == A_TXN_COMMITTED)
            return PUB_SPARE;            /* consumed by an acked successor */
        return PUB_DROP;                 /* successor dead or mid-flight */
    }
    u64 w = 0;
    int wrc = a_db_get(db, a_txn_status_key(a), &w, 0);
    if (wrc != A_OK && wrc != A_ERR_NOTFOUND) return PUB_WAIT;
    if (wrc == A_OK && (u8)(w & 0xFF) == A_TXN_COMMITTED){
        if (uncommit) *uncommit = 1;  /* successor published past us */
        return PUB_DROP;
    }
    return PUB_FIRE;                  /* dead/dying racer's anchor: ours */
}

static int resolve_fire(ATxn* t){
    ADb* db = a_node_db(t->node);
    if (!t_leader_ready_all_groups(t)){
        /* resolve-time validation re-reads every staged anchor from the
         * local view: below an established term a stale view can pass a
         * racer whose anchor the cluster already clobbered (the double-win
         * guard's blind side). Retry at the established view. */
        return A_ERR_BUSY;
    }
    for (u32 i = 0; i < t->n_puts; i++){
        u64 a = 0;
        int arc = a_db_get(db, a_txn_intent_key(t->ks[i]), &a, 0);
        if (arc != A_OK && arc != A_ERR_NOTFOUND) return arc;
        /* alpha-storage-11: a transient anchor read at the pre-flight is
         * a retry signal — never an abort of a committable txn and
         * never a blind pass; nothing has fired, the pass is idempotent. */
        if (arc != A_OK || a != t->id){
            /* our write was stolen by an earlier-timestamp writer: the
             * multi-key txn must not half-commit, so resolve ABORTED and
             * hand the caller the retry signal */
            fire_aborted_status(t);
            t->state = TXS_ABORTED;
            return A_ERR_BUSY;
        }
    }
    int lost = raced_owners_lost(t);
    if (lost < 0) return lost;
    if (lost){
        /* we clobbered a STAGING competitor that committed anyway: its
         * commit entry ordered before our clobber, so it won the key */
        fire_aborted_status(t);
        t->state = TXS_ABORTED;
        return A_ERR_BUSY;
    }
    t->resolve_at = t->n_rows;
    t->rows[t->n_rows++] = (ATxnRow){ a_txn_status_key(t->id),
                                      phase_word(A_TXN_COMMITTED, t->n_puts) };
    for (u32 i = 0; i < t->n_puts; i++)
        t->rows[t->n_rows++] = (ATxnRow){ t->ks[i], t->vs[i] };
    fire_row(t, t->resolve_at);          /* phase 1: the status row only */
    return A_OK;
}

/* the host-driven state-machine advance (the liveness model at the top
 * of the file): LIVE fires the staging batch; STAGING waits out the
 * submits, re-fires failures, then runs the resolve pre-flight; the
 * RESOLVING ack applies the B13 arbitration atomically and fires the
 * publish batch (or enters the B18 completion loop). Idempotent once
 * COMMITTED; terminal ABORTED reports BUSY. Every path that is not
 * A_OK leaves the txn safe to abandon or re-advance. */
int a_txn_commit(ATxn* t){
    if (!t) return A_ERR_IO;
    if (t->state == TXS_COMMITTED) return A_OK;     /* idempotent */
    if (t->state == TXS_ABORTED) return A_ERR_BUSY;

    if (t->state == TXS_LIVE){
        int rc = stage_and_fire(t);
        if (rc != A_OK) return rc;
        t->state = TXS_STAGING;
        /* fall through: synchronous dedup replays may already have acked */
    }
    if (t->state == TXS_STAGING){
        for (u32 i = 0; i < t->n_rows; i++)
            if (t->sub_state[i] == SUB_PENDING) return A_ERR_BUSY;
        int refired = 0;
        for (u32 i = 0; i < t->n_rows; i++)
            if (t->sub_state[i] == SUB_FAILED){ fire_row(t, i); refired = 1; }
        if (refired) return A_ERR_BUSY;

        int rc = resolve_fire(t);
        if (rc != A_OK) return rc;
        t->state = TXS_RESOLVING;
        return A_ERR_BUSY;
    }
    if (t->state == TXS_RESOLVING){
        /* phase 1 of the resolve batch: only the status row is in
         * flight. When it is durable, phase 2 first applies THE B13
         * LAW (see resolve_anchors_hold): the ack fired inside this
         * node's apply of the status entry, so the local view now
         * holds the status row and every entry ordered before it —
         * including any racing anchor clobber that the pre-flight in
         * resolve_fire could have missed in flight. Only a validation
         * that still holds fires the plain-key publish rows, in the
         * same transition that reports the commit — the split is what
         * keeps an abandoned txn's publishes out of raft (see
         * resolve_fire), and the re-validation is what keeps a raced-
         * out loser's publishes out of it too. */
        u32 ri = t->resolve_at;
        if (t->sub_state[ri] == SUB_PENDING) return A_ERR_BUSY;
        if (t->sub_state[ri] == SUB_FAILED){ fire_row(t, ri); return A_ERR_BUSY; }
        if (!t->pub_wait){
            int keep = resolve_anchors_hold(t);
            if (keep < 0) return keep;   /* transient read error: retry
                                          * the atomic pass, never un-commit
                                          * (alpha-storage-11) */
            if (!keep){
                /* alpha-storage-08 (0.0.1-alpha census: CLOSED AS
                 * DESIGNED — the observable un-commit window). A reader
                 * between this status row's local apply and the ABORTED
                 * overwrite's apply resolves the intent value, then sees
                 * it retract. The window is inherent to overwrite-based
                 * retraction under raft: the COMMITTED entry is applied
                 * (and replicated) before the arbitration runs AT its
                 * ack, and the only retraction is another entry, which
                 * applies strictly later — no coordinator-side change
                 * can close it (a synchronous overwrite only shrinks
                 * the POST-decision half; the window opens at the
                 * status row's own apply, before the decision exists),
                 * and gating the reader's COMMITTED resolution on the
                 * phase-2 publish would demote the status row from the
                 * commit point — a protocol redesign that breaks the
                 * frozen B13 contract and txn.h's reader law ("a reader
                 * that sees the intents can check the status row and
                 * resolve the value") for every mid-commit reader. The
                 * B13 window IS the designed arbitration: the loser
                 * never saw A_OK, no acked write is lost, and the shape
                 * (a racing-pair loser mid-arbitration, its value
                 * visible to a fresh reader for one apply latency) is
                 * the same staging-to-abort transition a parallel-commit
                 * reader observes in any overwrite-arbitrated protocol.
                 * The retraction's own submit stays the documented
                 * best-effort (the workload's fixup backstop re-lands
                 * it on a deposed coordinator). */
                fire_aborted_status(t);
                t->state = TXS_ABORTED;
                return A_ERR_BUSY;
            }
            /* B18: the publish-completion gate, run before any publish
             * fires at the ack. Two shapes must hold the batch:
             *   - a not-yet-settled view (not leading this key's
             *     group, or the applied prefix short of the commit
             *     index): the anchor-ours observation can be stale — a
             *     successor's committed-but-unapplied staging set (or
             *     its phase-2 publish) sits below the fire, and a
             *     publish submitted now lands ABOVE it: a regression
             *     of the plain key below a committed later writer,
             *     plus a finalize ordered after a successor that
             *     already acked (the late-ack shape). The completion
             *     loop re-fires at a settled view.
             *   - a SPARE row: the commit was consumed by a COMMITTED
             *     successor that already acked — reporting A_OK now
             *     would write the caller's shadow after the
             *     successor's. Hold (pub_decide's SPARE arm).
             * On the healthy path — a caught-up leader, every anchor
             * ours — every row decides FIRE under the gate, the batch
             * fires exactly as before, and the flow is unchanged. */
            {
                int hold = 0;
                for (u32 i = ri + 1; i < t->n_rows && !hold; i++){
                    int d = pub_decide(t, i - ri - 1, NULL, 1);
                    if (d == PUB_WAIT || d == PUB_SPARE) hold = 1;
                }
                if (hold){
                    t->pub_wait = 1;
                    return A_ERR_BUSY;
                }
            }
            for (u32 i = ri + 1; i < t->n_rows; i++) pub_fire(t, i);
            switch (pub_batch_classify(t)){
                case 0:
                    t->state = TXS_COMMITTED;
                    return A_OK;
                case 1:
                    /* B18: the coordinator was deposed before the
                     * publishes were accepted (not-leader rejects are
                     * synchronous — nothing entered the log). The
                     * commit decision stands; the completion loop
                     * lands the rows when leadership returns. */
                    t->pub_wait = 1;
                    return A_ERR_BUSY;
                default:
                    /* 2: mixed completion beside in-log siblings —
                     * finalize (see pub_batch_classify). */
                    t->state = TXS_COMMITTED;
                    return A_OK;
            }
        }
        /* B18: the publish-completion loop. The B13 decision made at
         * the ack is final; this only completes the availability rows
         * under the anchor law (pub_decide). Nothing is fired until
         * EVERY still-failed row has decided in this same call — a
         * pass that fires never leaves a row behind, so BUSY always
         * means "no publish of ours is in the log" and the deadline's
         * ABORTED overwrite can never resurrect a landed publish (the
         * 4A law). */
        {
            u8 dec[A_TXN_MAX_INTENTS];
            int uncommit = 0, blocked = 0, spared = 0;
            u32 n = 0;
            for (u32 i = ri + 1; i < t->n_rows; i++, n++){
                dec[n] = PUB_DROP;
                if (t->sub_state[i] != SUB_FAILED) continue;
                dec[n] = (u8)pub_decide(t, i - ri - 1, &uncommit, 1);
                if (dec[n] == PUB_WAIT){ blocked = 1; break; }
                if (dec[n] == PUB_SPARE) spared = 1;
            }
            if (blocked) return A_ERR_BUSY;
            if (spared)
                return A_ERR_BUSY;   /* consumed by an acked successor:
                                      * hold — no fires, no A_OK (the
                                      * SPARE arm resolves on a later
                                      * pass: the successor's phase-2
                                      * lands -> un-commit; its status
                                      * flips ABORTED -> DROP + A_OK) */
            if (uncommit && !t->pub_in_log){
                /* a successor published past our commit: the key has a
                 * later committed writer. Nothing of ours entered the
                 * log and no A_OK was returned — un-commit clean. */
                fire_aborted_status(t);
                t->state = TXS_ABORTED;
                return A_ERR_BUSY;
            }
            for (u32 i = ri + 1, q = 0; i < t->n_rows; i++, q++){
                if (t->sub_state[i] != SUB_FAILED) continue;
                if (uncommit || dec[q] != PUB_FIRE)
                    t->sub_state[i] = SUB_DROPPED;
                else
                    pub_fire(t, i);
            }
            switch (pub_batch_classify(t)){
                case 0:
                    t->state = TXS_COMMITTED;
                    return A_OK;
                case 1:
                    return A_ERR_BUSY;   /* still deposed: keep waiting */
                default:
                    t->state = TXS_COMMITTED;
                    return A_OK;
            }
        }
    }
    return A_ERR_IO;
}

void a_txn_abort(ATxn* t){
    if (!t) return;
    if (t->state == TXS_LIVE){
        t->state = TXS_ABORTED;                /* nothing was ever submitted */
        return;
    }
    if (t->state == TXS_STAGING || t->state == TXS_RESOLVING){
        /* best-effort ABORTED status so readers of the staged intents
         * resolve them as never-happened; fire-and-forget — the caller
         * keeps the txn alive until its in-flight rows quiesce (see free) */
        fire_aborted_status(t);
        t->state = TXS_ABORTED;
    }
}

/* the caller-side quiescence probe: how many rows still await their
 * pending callback (a_txn_free leaks the fixed-size txn while any are
 * SUB_PENDING — the frozen-API UAF guard). Callers that hold the txn
 * past A_OK (the wire txn bracket, whose commit's publish rows land
 * after the ack) poll this and free when it reaches zero. */
u32 a_txn_inflight(const ATxn* t){
    if (!t) return 0;
    u32 n = 0;
    for (u32 i = 0; i < t->n_rows; i++)
        if (t->sub_state[i] == SUB_PENDING) n++;
    return n;
}

void a_txn_free(ATxn* t){
    if (!t) return;
    for (u32 i = 0; i < t->n_rows; i++){
        if (t->sub_state[i] == SUB_PENDING){
            /* the cluster pending table still holds &sub_state[i] and
             * will invoke it on the next pump: freeing would be a UAF
             * under the frozen API, so leak the fixed-size txn and count
             * it (bounded by the abandon rate; see file header).
             *
             * DEREGISTER anyway (B12 retention): the caller calling
             * free has declared the txn done — nobody can read through
             * its own rec anymore (the only in-tree holder of a leaked
             * zombie is a graveyard that never reads). The pending
             * callbacks only ever WRITE sub_state[], which is exactly
             * why the object is leaked, so unregistering costs nothing
             * and stops the graveyard from blocking the txn-band sweep
             * forever (the W1D harness graves every abandoned
             * coordinator: 209 of 256 scan candidates blocked in one
             * observed poll). */
            a_txn_debug_zombie_leaks++;
            if (t->reg_prev) t->reg_prev->reg_next = t->reg_next;
            else if (g_live_txns == t) g_live_txns = t->reg_next;
            if (t->reg_next) t->reg_next->reg_prev = t->reg_prev;
            t->reg_prev = t->reg_next = NULL;
            return;
        }
    }
    if (t->reg_prev) t->reg_prev->reg_next = t->reg_next;
    else if (g_live_txns == t) g_live_txns = t->reg_next;
    if (t->reg_next) t->reg_next->reg_prev = t->reg_prev;
    t->reg_prev = t->reg_next = NULL;
    free(t);
}

/* ---------------- B12 retention: the txn-band sweep ----------------
 * Design (the law is documented in include/txn.h):
 *   eligibility  resolved status (COMMITTED/ABORTED) + HLC older than
 *                the window + not owned by any registered live ATxn
 *   per-key gate every intent spill must be readable (a torn set cannot
 *                prove the anchors do not name the txn); for keys whose
 *                anchor still names the txn, a COMMITTED sweep also
 *                verifies the published plain row carries the value
 *                (the fallback answer must equal the intent answer)
 *   fires        spills first, vrows next, status anchor LAST and only
 *                when no anchor names the txn and every earlier DEL was
 *                accepted (the status row is the sweep's only handle on
 *                the rest — it never goes ahead of them)
 * The sweep runs on the group-0 leader at an established term (the B1
 * readiness law: it reads the local applied view to manufacture rows),
 * at a fixed cadence and bounded batch, entirely through the ordinary
 * replicated submit path — fire-and-forget CL_OP_DEL rows under the
 * engine's no-session client, so each DEL is a raft entry like any
 * other write and inherits crash safety for free. */

#define RETAIN_PERIOD_US   250000ull   /* poll cadence: sweep capacity ~4x
                                        * the harness commit rate */
#define RETAIN_SWEEP_MAX   48         /* txns per poll (each ~2+2n submits;
                                        * keeps the shared 1024-slot pending
                                        * table well clear of the workload) */
#define RETAIN_CAND_MAX    2048       /* candidates collected per scan: must
                                        * dwarf the blocked-set residue
                                        * (registered graveyard txns and
                                        * window-edge txns are collected,
                                        * rejected, and must not starve
                                        * the sweepable tail in key order) */
#define RETAIN_MEMO_N      64         /* recently-swept ids: their DELs are
                                        * still in flight; do not re-fire */

static u64 g_retain_req;                        /* no-session submit ids */
static u64 g_retain_memo[RETAIN_MEMO_N];         /* round-robin memo ring */
static u32 g_retain_memo_i;
u64 a_txn_debug_swept;                         /* txns fully swept (debug; non-static like zombie_leaks — test_tx gates the sweep) */
static u64 a_txn_debug_sweep_rows;               /* DEL rows fired (debug) */

static void retain_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

static int retain_submit(ANode* n, u64 k){
    g_retain_req++;
    a_txn_debug_sweep_rows++;
    return a_node_client_submit(n, 0, g_retain_req, CL_OP_DEL,
                                k, 0, NULL, retain_sink, NULL);
}

u64 a_txn_debug_sweep_publishes = 0;  /* alpha-storage-07: lost-publish
                                       * repairs fired by the sweep */

/* alpha-storage-07 (0.0.1-alpha): a COMMITTED, named txn whose vrow
 * backs the value but whose PLAIN row is missing is the lost-publish
 * wedge (the deposed-coordinator truncation class — A_OK was reported
 * over publishes that were only PROPOSED, and nothing ever re-fired
 * them: the B18 loop only runs while the txn reports BUSY, and
 * a_txn_commit short-circuits on TXS_COMMITTED). The value stays
 * readable through the intent path, but the sweep's verify refuses
 * the txn forever (its rows are exactly the unbounded txn-band pile
 * the B12 law exists to bound). The sweep now REPAIRS the availability
 * row instead of refusing: anchor(k) still names the txn, so no
 * writer took the key since — the txn IS the last committed writer of
 * k and its vrow value is what the plain row must hold (the exact
 * PUB_FIRE arm of the B18 anchor law; a successor that had published
 * leaves the plain row PRESENT, and a successor mid-flight has already
 * moved the anchor — both shapes never reach here). The PUT rides the
 * ordinary replicated submit path like the sweep's own DELs and waits
 * for leadership of the key's group the same way; the verify still
 * refuses THIS poll, and the next poll after the publish lands sees
 * plain==vrow and sweeps. */
static void retain_publish(ANode* n, u64 k, u64 v){
    g_retain_req++;
    a_txn_debug_sweep_publishes++;
    (void)a_node_client_submit(n, 0, g_retain_req, CL_OP_PUT,
                               k, v, NULL, retain_sink, NULL);
}

static int retain_is_live(u64 txn_id){
    for (ATxn* t = g_live_txns; t; t = t->reg_next)
        if (t->id == txn_id && a_node_is_open(t->node)) return 1;
    return 0;
}

typedef struct RetainCand { u64 txn; u32 n_intents; u8 phase; } RetainCand;
typedef struct RetainScan {
    RetainCand c[RETAIN_CAND_MAX];
    u32 n;
} RetainScan;

static int retain_scan_cb(void* ctx, u64 k, u64 v){
    RetainScan* s = (RetainScan*)ctx;
    if (s->n >= RETAIN_CAND_MAX) return 1;        /* stop the walk */
    u8 phase = (u8)(v & 0xFF);
    if (phase != A_TXN_COMMITTED && phase != A_TXN_ABORTED)
        return 0;                                  /* STAGING rows are live
                                                    * protocol state, never
                                                    * sweep-eligible */
    u32 n = (u32)((v >> 8) & 0xFF);
    if (n > A_TXN_MAX_INTENTS) return 0;           /* corrupt word: leave */
    u64 txn = k ^ A_TXN_STATUS_BASE;                /* status_key is XOR */
    /* filter at collect time: the blocked-set residue grows with the
     * graveyard (registered-but-parked txns) — collecting them would
     * starve the sweepable tail once they exceed the cap (observed:
     * 217 of 256 slots blocked at one 90 v-s poll). */
    for (u32 m = 0; m < RETAIN_MEMO_N; m++)
        if (g_retain_memo[m] == txn) return 0;     /* DELs in flight */
    if (retain_is_live(txn)) return 0;
    s->c[s->n].txn = txn;
    s->c[s->n].n_intents = n;
    s->c[s->n].phase = phase;
    s->n++;
    return 0;
}

/* per-node poll scheduling, keyed by ANode* (single-threaded engine;
 * nodes are stable for their lifetime). Round-robin claim: a restarted
 * node gets a fresh slot, a dead pointer's slot is eventually reused. */
static struct { ANode* n; u64 next; } retain_sched[2*A_MAX_NODES];
static u32 retain_sched_i;

void a_txn_retention_poll(ANode* n, u64 now_us, u64 retain_us){
    if (!n || a_node_poisoned(n)) return;
    /* status rows and spills all ride group 0 (0x7F.. tops shard there);
     * vrow rows fold with their plain key and submit per-group — a
     * non-led group's DEL is refused and the row waits for a later poll. */
    if (!a_node_is_leader_of(n, 0)) return;
    /* B1 law: the sweep reads the local applied view to decide and to
     * manufacture rows — only an established term's view may do that. */
    if (!a_node_leader_ready(n, 0)) return;

    u64 slot = 0;
    for (u32 i = 0; i < 2*A_MAX_NODES; i++){
        if (retain_sched[i].n == n){ slot = i; goto scheduled; }
    }
    {
        /* claim a slot (round-robin over the table) */
        u32 i = retain_sched_i++ % (2*A_MAX_NODES);
        retain_sched[i].n = n;
        retain_sched[i].next = now_us + RETAIN_PERIOD_US;
        return;
    }
scheduled:
    if (now_us < retain_sched[slot].next) return;
    retain_sched[slot].next = now_us + RETAIN_PERIOD_US;

    u64 window_us = retain_us ? retain_us : A_TXN_RETAIN_DEF_US;
    u64 window_ms = window_us / 1000;
    /* not enough HLC history for anything to be a window old yet */
    if ((g_hlc_horizon >> 16) <= window_ms) return;

    ADb* db = a_node_db(n);
    RetainScan sc;
    sc.n = 0;
    a_db_scan(db, A_TXN_STATUS_BASE, A_TXN_STATUS_BASE | 0xFFFFFFFFFFFFull,
              0, retain_scan_cb, &sc);

    u32 swept = 0;
    u32 dbg_memo=0, dbg_live=0, dbg_h2=0, dbg_win=0, dbg_torn=0, dbg_named_bad=0;
    for (u32 i = 0; i < sc.n && swept < RETAIN_SWEEP_MAX; i++){
        RetainCand* c = &sc.c[i];
        /* in flight from a previous poll? */
        int memoed = 0;
        for (u32 m = 0; m < RETAIN_MEMO_N; m++)
            if (g_retain_memo[m] == c->txn){ memoed = 1; break; }
        if (memoed){ dbg_memo++; continue; }
        /* a live coordinator owns it: its own-rec reads the vrow */
        if (retain_is_live(c->txn)){ dbg_live++; continue; }
        u64 h2 = 0;
        if (a_db_get(db, status_spill_key(c->txn, 2), &h2, 0)!=A_OK || !h2){
            dbg_h2++; continue;                       /* torn identity: no window proof */
        }
        if (h2 >= g_hlc_horizon){ dbg_h2++; continue; }
        if ((g_hlc_horizon >> 16) - (h2 >> 16) < window_ms){ dbg_win++; continue; }

        /* every intent spill must be readable: a torn set cannot prove
         * the anchors do not name us (deleting a named txn's status row
         * would poison the key for writers — the limbo-anchor law) */
        u64 keys[A_TXN_MAX_INTENTS];
        int torn = 0;
        for (u32 q = 0; q < c->n_intents; q++){
            if (a_db_get(db, status_spill_key(c->txn, 3+q), &keys[q], 0)!=A_OK){
                torn = 1; break;
            }
        }
        if (torn){ dbg_torn++; continue; }

        /* anchor-named check + the COMMITTED publish-landed verify */
        int named = 0, ok = 1;
        for (u32 q = 0; q < c->n_intents && ok; q++){
            u64 anch = 0;
            if (a_db_get(db, a_txn_intent_key(keys[q]), &anch, 0)==A_OK &&
                anch == c->txn){
                named = 1;
                if (c->phase == A_TXN_COMMITTED){
                    u64 plain = 0, vr = 0;
                    int hp = a_db_get(db, keys[q], &plain, 0)==A_OK;
                    int hv = a_db_get(db, intent_vrow_key(keys[q], c->txn),
                                      &vr, 0)==A_OK;
                    /* the plain row must already answer what the intent
                     * path would: published-equal when the vrow backs
                     * it; the unbacked (phantom) shape may only sweep
                     * when the plain row is equally absent — deleting
                     * the lone copy loses the value. */
                    if (!hp || (hv && plain != vr)) ok = 0;
                    /* alpha-storage-07: the missing-plain shape with a
                     * backing vrow is the lost-publish wedge — repair
                     * the availability row (see retain_publish) and
                     * refuse this poll; the repaired verify passes on
                     * the next sweep and the txn stops leaking. */
                    if (!hp && hv)
                        retain_publish(n, keys[q], vr);
                }
            }
        }
        if (!ok){ dbg_named_bad++; continue; }

        /* fire: spills -> vrows; the status anchor LAST and only if
         * every earlier DEL was accepted (it is the sweep's handle). */
        int all = 1;
        for (u32 q = 0; q < 2 + c->n_intents; q++)
            if (retain_submit(n, status_spill_key(c->txn, q))!=A_OK) all = 0;
        for (u32 q = 0; q < c->n_intents; q++)
            if (retain_submit(n, intent_vrow_key(keys[q], c->txn))!=A_OK) all = 0;
        if (!named && all)
            retain_submit(n, a_txn_status_key(c->txn));
        g_retain_memo[g_retain_memo_i++ % RETAIN_MEMO_N] = c->txn;
        swept++;
        a_txn_debug_swept++;
    }
    if (getenv("CHQDBG"))
        fprintf(stderr, "[retain] node swept=%u this poll (total %llu rows %llu)"
                " cands=%u memo=%u live=%u h2=%u win=%u torn=%u namfail=%u\n",
                swept, (unsigned long long)a_txn_debug_swept,
                (unsigned long long)a_txn_debug_sweep_rows,
                sc.n, dbg_memo, dbg_live, dbg_h2, dbg_win, dbg_torn, dbg_named_bad);
}

void a_txn_retention_reset(void){
    /* the whole retention state is process-global; a harness part must
     * start from zero or its rerun diverges (determinism law). The
     * registry is simply forgotten: any still-registered ATxn is a
     * leaked zombie or a dead-coordinator grave from the previous part,
     * never read again. */
    g_live_txns = NULL;
    g_hlc_horizon = 0;
    g_retain_req = 0;
    memset(g_retain_memo, 0, sizeof g_retain_memo);
    g_retain_memo_i = 0;
    memset(retain_sched, 0, sizeof retain_sched);
    retain_sched_i = 0;
    a_txn_debug_swept = 0;
    a_txn_debug_sweep_rows = 0;
    a_txn_debug_sweep_publishes = 0;
}
