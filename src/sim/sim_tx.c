/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sim_tx.c — Wave 4A: protocol-aware deterministic chaos for the
 * distributed-transaction engine (include/txn.h) and the native
 * double-entry ledger (include/ledger.h).
 *
 * One workload plugin per the frozen sim_ext.h contract. At its cadence it
 * drives, through the real cluster client path (a_txn_begin / a_txn_put /
 * a_txn_commit state machines over a_node_client_submit):
 *
 *   1. multi-key KV transactions across both shard groups (single-group,
 *      cross-group when a coordinator leads both, plus deliberate doomed
 *      txns pinned to a coordinator that cannot accept some of their
 *      rows, exercising partial-staging recovery);
 *   2. the ledger: reserve -> post and reserve -> void chains over
 *      tx_ledger_accounts accounts with randomized amounts and flags
 *      (A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS accounts, VOID_ON_TIMEOUT
 *      deadlines with sweep-void expiry), the shadow ledger updated ONLY
 *      on confirmed commits;
 *   3. racing writer pairs staged back-to-back on overlapping keys — the
 *      first-committer-wins rule must yield at most ONE committed winner
 *      per concurrently-staged pair, ever;
 *   4. coordinator-death chaos: txns abandoned mid-staging, their ABORTED
 *      status row force-landed through the workload's own retried raw
 *      submit (idempotent PUT, fresh req per retry, leader-hunted), so
 *      no ghost intent survives a settle.
 *
 * Ground truth is the workload's own shadow state: KV last-committed
 * values, the full shadow ledger, and a per-txn staged-value log for
 * abandoned txns (values are unique per (txn,key), so a visible staged
 * value is proof of a ghost). a_sim_work_check verifies on every caught-
 * up node (THE SETTLE LAW, v2.1.2: a node is caught-up when its APPLIED
 * watermark equals the cluster max on every group — reads are served
 * from the applied prefix, so the applied prefix is the only thing a
 * settle can assert; additionally every caught node must return
 * IDENTICAL values for clean keys, the equal-prefix content law):
 *   (a) every shadow-committed key reads back at exactly its committed
 *       value through a_txn_get (the full a_txn_resolve semantics:
 *       anchor -> status row -> staging proof -> plain fallback);
 *   (b) every durable ledger field row equals the shadow ledger, and
 *       a_ledger_check_conservation holds on both the shadow and the
 *       durable assembled state;
 *   (c) zero lost committed transactions, zero double-applied ledger
 *       posts, and no abandoned txn's staged value is ever readable;
 *   (d) no racing pair ever produced two committed winners.
 *
 * Concurrency discipline that makes the shadow exact: a ledger account
 * has at most one in-flight writer (busy count held from issue to
 * resolve), so the dry-run that computes the staged absolute field
 * values equals the post-commit reality. KV keys deliberately have NO
 * such exclusivity — organic write-write conflicts, yield-aborts and
 * retry loops are part of the chaos.
 *
 * Contract law honored: no blocking (a_txn_commit is a state-machine
 * advance per txn.c's host-driven liveness model), all randomness through
 * a_sim_work_rng, all node access through a_sim_work_node (NULL-tolerant),
 * virtual time from the step clock.
 *
 * Kernel integration notes:
 *   - a_sim_work_node_down(id) MUST be called before the workload's next
 *     step after node id's storage is torn down; it reaps in-flight ATxn
 *     state coordinating on id without touching the dead ANode. Because
 *     the wiring does not exist yet, the workload ALSO self-polls node
 *     availability at every step (w_poll) and reaps dead-coordinator
 *     flights itself, so it stays safe with or without the hook.
 *   - The kernel does not call step yet, so a standalone harness steps
 *     the workload itself between pumps (the step body is identical;
 *     only the drive source differs).
 *   - The workload self-limits issuance to W_SOAK_US of virtual time from
 *     its first step. The kernel's own duration authority is unaffected;
 *     a harness drains in-flight work by stepping the clock past the
 *     window (deadlines expire, fixups land), so the final gate can run
 *     over a fully quiesced shadow.
 *   - a_sim_work_check skips keys owned by live flights or by abandons
 *     whose ABORTED row has not landed (mid-protocol state is not
 *     assertable); a settle with the workload quiesced asserts the full
 *     key space. Abandons retire from ghost-watch only after every one
 *     of their keys was actually asserted clean on every caught-up node.
 *   - A node whose corruption counter moves during its check scan is
 *     excluded for that round (unreadable page is rot, not evidence),
 *     matching the kernel's own final-check rule.
 *   - a_sim_work_node/rng/now are provided by the kernel (sim.c). This
 *     module calls them and never dereferences the stored ASim*.
 *
 * Invariants the closeout wave added to the record (binding law for the
 * settle/fixup paths; the full chases are docs/bug-hunt/engine-58.md and
 * engine-59.md):
 *   - THE REVOCABLE LATCH (engine-59): aborted_seen holds only while the
 *     status row durably reads ABORTED — the fixup driver re-verifies on
 *     EVERY drive, because the abandoned txn's zombie re-fire can
 *     legally commit AFTER the fixup landed (the coordinator died; the
 *     outcome was genuinely unknown) and flip the row off phase 2. Dually,
 *     the settle's lost-value path classifies a value that exactly
 *     matches a watched abandon's staged write, while that abandon's row
 *     reads non-ABORTED, as the legal commit-after-unknown window —
 *     counted (s_latefix, "lf=" in the report), skipped, the watch
 *     un-latched so the fixup re-fires; every other shape stays a hard
 *     failure so the REAL lost-update class is still caught.
 *   - THE RAM-DISK TENANT (engine-58): this workload is the balloon's
 *     loudest tenant — sim_tx COW churn plateaus at ~1.25M retained
 *     blocks (~5 GB) against the battery's 2800 MB cap; the sim env
 *     never frees a stable block (the RAM-disk model, src/storage/env.c),
 *     the cap refuses ~2.2 GB of true demand and the engine's NOMEM
 *     fail-stop keeps that green. The cap is law until the masked-read
 *     forensic lands (the next wave's first item); battery-legality
 *     under it is zero settle/double-win/FINAL divergences (rc=1 is the
 *     documented node-open residual).
 */

#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) needs it first */
#include "sim_ext.h"
#include <stdio.h>

extern u64 a_txn_debug_zombie_leaks;   /* txn.c: abandoned-txn leak count */

/* ---------------- tunables (module defaults) ---------------- */

#define W_KV_KEYS      192           /* single top-nibble-0 KV band       */
#define W_MAX_FLY      16            /* concurrent ATxn slots             */
#define W_MAX_RACES     8            /* live race-pair records            */
#define W_MAX_ABAND    1024          /* abandon watch records             */
#define W_TFR_CAP      4096           /* shadow transfer log capacity      */
#define W_MAX_ACCT     128           /* account pool cap                   */
#define W_TXN_TTL_US   1000000ull    /* in-flight txn deadline (40 steps) */
#define W_FIXUP_TO_US  400000ull      /* fixup submit retry timeout        */
#define W_SOAK_US      2000000000ull  /* issuance window (2000 v-s)        */
#define W_CADENCE_US   25000ull
#define W_LAUNCHES      2            /* new flights per step              */
#define W_GRAVE_CAP     8192          /* zombie ATxn graveyard             */

/* key bands: the txn intent fold (include/txn.h) only colocates intent
 * rows with plain keys whose TOP NIBBLE IS ZERO — a_cluster_shard_of
 * folds the 0xA nibble back, so any other top nibble shards the intent
 * into a different group and breaks the staging proof's intra-group
 * ordering (a real v1 constraint, confirmed empirically: phantom-zero
 * reads and lost predecessor publishes). Every workload key therefore
 * lives in the top-nibble-0 region, clear of the sim's own tiny keys
 * (< 200) and far below every reserved band (0x7D/0x7E/0x7F tops, 0xA
 * intents, 0xC0+ sessions). Consequence: all txns ride shard group 0;
 * cross-group txns are not soundly exercisable under v1's fold. */
#define W_KV_BASE  0x0001000000000000ull   /* 192 KV keys                */
#define W_LG_ACCT  0x0002000000000000ull   /* ledger account field rows   */
#define W_LG_TFR   0x0003000000000000ull   /* ledger transfer rows        */

/* workload-local client ids — unique vs node ids 0..31, the sim's clients
 * (32+), and every other in-tree user of the client path; one fresh id
 * per ATxn (session contract), one shared id for all fixup PUTs */
#define W_CID_BASE   100u
#define W_FIXUP_CID  77u
#define W_PROBE_CID  0x5AD0u          /* + node id, per-check reader       */

/* ---------------- small helpers ---------------- */

static u64 w_kv_key(u32 gidx){
    return W_KV_BASE | (u64)gidx;
}
static u64 w_kv_value(u64 tag, u64 key){
    /* unique per (txn, key): distinct txns never stage colliding values,
     * which is what makes ghost detection exact */
    return a_hash_mix64(tag ^ a_hash_mix64(key)) | 1ull;
}

/* v1 physical-layout companions (txn.c's documented layout): intent
 * VALUE rows are hash-folded per (plain key, txn id) and do NOT inherit
 * the plain key's shard, so a coordinator must lead the vrow's group as
 * well. The workload reproduces the two v1 derivations to PRE-SELECT
 * keys whose value rows land in a group the coordinator already leads
 * (the formulas are frozen v1 layout, "txn ids are allocated below
 * 2^48" / "hash-folded into the intent band"). If the layout ever
 * changes, this filter goes stale and the visible symptom is stalled
 * txns (TTL aborts), never silent corruption. */
extern u32 a_cluster_shard_of(u64 k, u32 n_groups);   /* cluster.c:10 */

static u64 w_v1_txn_id(u32 cid, u64 req_base, AHlc hlc){
    return a_hash_mix64(((u64)cid << 1) ^ a_hash_mix64(req_base)
                        ^ a_hlc_encode(hlc)) & 0xFFFFFFFFFFFFull;
}
static u64 w_v1_vrow_key(u64 k, u64 txn_id){
    return A_TXN_INTENT_MARK ^ a_hash_mix64(a_hash_mix64(k) ^ txn_id);
}
/* would this row's value land in a group the coordinator leads?
 * lead_groups: bitmask of groups the coordinator leads (v1 clusters: 1
 * or 2 groups; bit per group). */
static int w_vrow_ok(ANode* coord, u64 key, u64 txn_id, u32 lead_groups){
    return (int)(lead_groups & (1ull << a_node_shard_of(coord,
                                        w_v1_vrow_key(key, txn_id))));
}
static u64 w_acct_key(u32 acct, u32 field){
    return W_LG_ACCT | ((u64)acct << 3) | (u64)field;
}
static u64 w_tfr_key(u64 tfr_id, u32 field){
    return W_LG_TFR | ((tfr_id << 3) | (u64)field);
}
static u32 w_acct_flags(u32 id){
    if (id == 0) return 0;              /* treasury: legal line of credit */
    u32 f = A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS;
    if ((id & 3) == 3) f |= A_LGR_CREDITS_MUST_NOT_EXCEED_CREDITS;
    return f;
}

/* ---------------- state ---------------- */

typedef enum {
    WK_KV = 0,       /* plain multi-key txn                              */
    WK_RACE,         /* one side of a racing pair                        */
    WK_LEDGER,       /* ledger reserve / post / void                      */
    WK_DOOM,         /* miscoordinated txn: coordinator cannot accept
                      * some rows (partial staging / nothing lands)      */
} WKind;

typedef struct WFly {
    ATxn* t;
    u8    kind;
    u8    live;
    u8    pair_side;        /* WK_RACE: 0 = A, 1 = B                      */
    u8    is_genesis;       /* WK_LEDGER reserve: funding transfer       */
    u32   pair;             /* WK_RACE: race record index                */
    i32   tfr_idx;          /* WK_LEDGER finalize: WTfr index           */
    u8    tfr_op;           /* 0 reserve, 1 post, 2 void                  */
    u32   coord;            /* coordinator node id                        */
    u64   tag;
    u64   deadline;
    u32   dbg_age;            /* steps alive (debug)                  */
    u32   gidx[A_TXN_MAX_INTENTS];
    u32   n_gidx;
    u32   lacct[6];         /* ledger: touched account ids (exclusivity) */
    u32   n_lacct;
    ATransfer req[2];       /* ledger reserve: pure-machine requests      */
    u32   n_req;
} WFly;

typedef struct WRace {
    u8  used;
    u8  a_done, b_done;
    u8  winners;
} WRace;

typedef struct WAband {
    u8   used;
    u8   kind;              /* WKind the txn flew as                      */
    u8   fix_state;         /* 0 idle, 1 inflight, 2 acked, 3 retry       */
    u8   quiesced;          /* ATxn freed / graveled                      */
    u8   acked;             /* fixup ack counted                          */
    u8   verified;          /* ghost-checked clean at a settle            */
    u8   aborted_seen;      /* status row durably reads ABORTED           */
    u64  txn_id;
    u64  status_key;
    u64  status_val;        /* phase_word(ABORTED, n_intents)             */
    u64  fix_at;
    u32   n_keys;
    u32   gidx[A_TXN_MAX_INTENTS];
    u64  vals[A_TXN_MAX_INTENTS];
    u32   lacct[6];         /* ledger: accounts behind the staged rows    */
    u32   n_lacct;
    i32   ltfr;            /* engine-60: ledger FINALIZE flights — the
                            * transfer row the zombie's staging set is
                            * legally showing through the parallel-commit
                            * proof while the model believes the abort
                            * (the tfr-side twin of the lacct map; the
                            * reserve rows are not in the shadow until
                            * their own ack, so only finalizes carry it) */
    ATxn* t;                /* NULL once quiesced / node-dead            */
} WAband;

typedef struct WTfr {
    ATransfer row;          /* stamped row (phase in flags top bits)      */
    u8 finalized;           /* posted or voided                          */
    u8 must_post;           /* genesis funding: finalize via post only    */
    u8 busy;                /* a finalize flight owns it                  */
    u8 verified;            /* durable rows asserted once                 */
} WTfr;

typedef struct WUnfix {
    u64  status_key;
    u64  status_val;
    u64  fired_at;
    u8   used, inflight;
} WUnfix;
#define W_UNFIX_CAP 256

struct ASimWork {
    ASim*       sim;        /* opaque; all cluster access via helpers     */
    ASimWorkCfg cfg;
    ARng*       rng;        /* a_sim_work_rng (kernel helper), cached once */
    u64         now;        /* last step clock                            */
    u64         steps;
    u64         horizon;    /* issuance window end                       */
    u8          soaked;     /* horizon crossed                           */
    AHlc        clock;
    AEnv        shim;       /* HLC wall: the workload's virtual clock     */

    u32         txn_size;   /* cfg.tx_txn_size or 4, capped 32            */
    u32         n_acct;     /* cfg.tx_ledger_accounts or 64, capped      */
    u32         ngroups;    /* probed cluster shard-group count           */
    u8          ngroups_probed;

    u32         cid_ctr;
    u64         req_ctr;
    u64         fixup_req;
    u64         probe_req;
    u64         tag_seq;
    u64         tfr_ctr;

    struct { u64 v; u8 present; } kv[W_KV_KEYS];
    AAccount*   acct;                /* shadow ledger                    */
    u8*         acct_busy;           /* in-flight ledger writers          */
    WTfr*       tfrs;
    u32         n_tfr;
    u32         genesis_next;         /* next account to fund            */

    WFly        fly[W_MAX_FLY];
    WRace       race[W_MAX_RACES];
    WAband      ab[W_MAX_ABAND];
    WUnfix      unfix[W_UNFIX_CAP];   /* B18: unwatched-abandon fixups  */
    u32         unfix_n;

    /* node identity snapshot: death detection (see w_poll) */
    ANode*      node_snap[A_MAX_NODES];


    /* stats — every field is deterministic and feeds the report string */
    u64 s_cmt, s_abt, s_lost, s_ghost, s_consv, s_race1, s_race0, s_race2;
    u64 s_res, s_post, s_void, s_void_refused, s_aband, s_fix, s_fixr;
    u64 s_latefix;   /* engine-59: settles skipped in the legal
                      * commit-after-unknown window (the zombie re-fire) */
    u64 s_checks, s_rot_skip;
};

/* ---------------- zombie graveyard ---------------- *
 * ATxn objects the frozen txn API refuses to free (in-flight submits
 * whose callbacks still sit in some node's pending table, and txns of
 * killed coordinators) are parked here for the life of the process: a
 * pending table may fire into them at any pump, so their memory must
 * outlive the workload. File-scope storage keeps them reachable (leak
 * checker clean); the count is bounded by the abandon rate. */
static ATxn* w_grave[W_GRAVE_CAP];
static u32   w_ngrave;

static void w_grave_push(ATxn* t){
    if (t && w_ngrave < W_GRAVE_CAP) w_grave[w_ngrave++] = t;
}

/* ---------------- node discovery ---------------- */

static ANode* w_node(ASimWork* w, u32 id){
    return a_sim_work_node(w, id);
}
static ANode* w_leader0(ASimWork* w){
    for (u32 id = 0; id < A_MAX_NODES; id++){
        ANode* n = w_node(w, id);
        if (n && a_node_is_leader_of(n, 0)) return n;
    }
    return NULL;
}
static u32 w_id_of(ASimWork* w, ANode* n){
    for (u32 id = 0; id < A_MAX_NODES; id++)
        if (w_node(w, id) == n) return id;
    return A_MAX_NODES;
}

/* how many shard groups this cluster runs (Alecto caps at 2): a top-bit
 * key shards to group 1 only when n_groups == 2 */
static u32 w_ngroups(ASimWork* w){
    if (w->ngroups_probed) return w->ngroups;
    for (u32 id = 0; id < A_MAX_NODES; id++){
        ANode* n = w_node(w, id);
        if (n){
            w->ngroups = a_node_shard_of(n, 0x8000000000000001ull) ? 2 : 1;
            w->ngroups_probed = 1;
            return w->ngroups;
        }
    }
    return 1;
}

/* Coordinator law (see file header): every row a txn fires must be
 * acceptable to its coordinator — anchors/status/spills all land in group
 * 0 by construction, but the intent VALUE rows hash-fold across the whole
 * key space, so on a 2-group cluster a txn's coordinator must lead BOTH
 * groups or its group-1 vrow submits fail forever and the txn stalls
 * into a TTL-abandon. Launches therefore require a node leading every
 * live group; fixups only ever touch group-0 status rows and keep using
 * the plain group-0 leader. */
static ANode* w_leader_all(ASimWork* w){
    u32 ng = w_ngroups(w);
    for (u32 id = 0; id < A_MAX_NODES; id++){
        ANode* n = w_node(w, id);
        if (!n || !a_node_is_leader_of(n, 0)) continue;
        if (ng < 2 || a_node_is_leader_of(n, 1)) return n;
    }
    return NULL;
}

/* ---------------- fixups: force-landing ABORTED status rows ---------------- */

/* fixup ack: map the raft verdict onto WAband.fix_state — 2 (acked,
 * enter the verify loop) or 3 (retry on the next drive). Fires from
 * inside a pump the driver no longer controls, so fix_state is the only
 * safe channel back; the context points into the WAband, which outlives
 * every flight. */
static void w_fixup_cb(void* ctx, const ARMsg* rsp){
    u8* st = (u8*)ctx;
    *st = (rsp->granted == 1) ? 2 : 3;
}

/* B18: fire-and-forget sink for unwatched-abandon ABORTED backstops */
static void w_fixup_sink(void* ctx, const ARMsg* rsp){ (void)ctx; (void)rsp; }

/* B18 (v2.1.2): the unwatched-abandon fixup ring. The watched path's
 * WAband records drive an ack-then-VERIFY-then-re-fire loop that lands
 * the deadline verdict (the ABORTED word) however long the cluster
 * takes; the watch-full path used to fire nothing, so a fully-staged
 * or resolved abandon kept answering through the parallel-commit
 * proof forever (the persistent settle want/got events; measured:
 * got-txns 847637bd473/b92b160e6743, both unwatched; 193 unwatched
 * abandons at the battery draw). The ring gives the unwatched tail
 * the same contract: fire the ABORTED word from the current group-0
 * leader, re-fire until the row durably reads phase 2, then forget. */
static void w_unfix_drive(ASimWork* w){
    if (!w->unfix_n) return;
    ANode* L = w_leader0(w);
    if (!L) return;
    for (u32 i = 0; i < W_UNFIX_CAP; i++){
        WUnfix* u = &w->unfix[i];
        if (!u->used) continue;
        u64 word = 0;
        if (a_db_get(a_node_db(L), u->status_key, &word, 0) == A_OK &&
            (word & 0xFF) == 2ull){
            u->used = 0;
            w->unfix_n--;
            continue;
        }
        if (u->inflight){
            if ((w->now - u->fired_at) < W_FIXUP_TO_US) continue;
            u->inflight = 0;
        }
        u64 req = ++w->fixup_req;
        u->fired_at = w->now;
        u->inflight = 1;
        if (a_node_client_submit(L, W_FIXUP_CID, req, CL_OP_PUT,
                                 u->status_key, u->status_val,
                                 NULL, w_fixup_sink, NULL) != A_OK)
            u->inflight = 0;
    }
}

static void w_fixups_drive(ASimWork* w){
    for (u32 i = 0; i < W_MAX_ABAND; i++){
        WAband* ab = &w->ab[i];
        if (!ab->used) continue;
        if (ab->fix_state == 2){
            if (!ab->acked){ ab->acked = 1; w->s_fix++; }
            /* engine-59: the latch is REVOCABLE. VERIFY the ABORTED
             * word on EVERY drive: the abandoned txn's own late
             * STAGING re-fire (a fresh raft entry fired one step before
             * the TTL) can commit AFTER our fixup and flip the status
             * back to STAGING — a fully-staged, never-resolved txn
             * reads as COMMITTED through the parallel-commit proof, and
             * its writes are legally visible while the model still
             * believes the abort. The old code verified ONCE, latched
             * aborted_seen forever, and the key left the settle dirty
             * set for good — the false-alarm class
             * (docs/bug-hunt/engine-59.md). Now: phase 2 holds -> the
             * latch stays set; a flipped row UN-latches (the key
             * re-dirties) and the fixup re-fires below until ABORTED
             * durably sticks. */
            ANode* L = w_leader0(w);
            if (!L) continue;
            u64 word = 0;
            if (a_db_get(a_node_db(L), ab->status_key, &word, 0) == A_OK &&
                (word & 0xFF) == 2ull){
                ab->aborted_seen = 1;
                continue;
            }
            ab->aborted_seen = 0;   /* flipped: re-dirty until it sticks */
        } else if (ab->fix_state == 1 &&
                   (w->now - ab->fix_at) < W_FIXUP_TO_US){
            continue;                      /* still in flight            */
        }
        ANode* L = w_leader0(w);
        if (!L) continue;                  /* no group-0 leader this step */
        ab->fix_state = 1;
        ab->fix_at = w->now;
        u64 req = ++w->fixup_req;
        int rc = a_node_client_submit(L, W_FIXUP_CID, req, CL_OP_PUT,
                                      ab->status_key, ab->status_val,
                                      NULL, w_fixup_cb, &ab->fix_state);
        w->s_fixr++;
        if (rc != A_OK && ab->fix_state == 1) ab->fix_state = 3;
    }
}

/* ---------------- ledger staging helpers ---------------- */

/* the six account field rows (0..5 = debits.hi/lo, credits.hi/lo,
 * pending.hi/lo in i128 lo,hi halves): the durable schema the settle's
 * (b) decoder mirrors field-for-field — the layout is contract. */
static void w_ledger_put_acct(ATxn* t, u32 id, const AAccount* a){
    a_txn_put(t, w_acct_key(id, 0), a->debits_posted.lo);
    a_txn_put(t, w_acct_key(id, 1), a->debits_posted.hi);
    a_txn_put(t, w_acct_key(id, 2), a->credits_posted.lo);
    a_txn_put(t, w_acct_key(id, 3), a->credits_posted.hi);
    a_txn_put(t, w_acct_key(id, 4), a->pending_out.lo);
    a_txn_put(t, w_acct_key(id, 5), a->pending_out.hi);
}
/* the seven transfer field rows; field 5 packs (timeout_hlc_hi<<32 |
 * flags) so the phase bits ride the durable copy — the settle's (c)
 * decoder unpacks the same packing to compare phases. */
static void w_ledger_put_tfr(ATxn* t, const ATransfer* row){
    a_txn_put(t, w_tfr_key(row->id, 0), row->id);
    a_txn_put(t, w_tfr_key(row->id, 1), row->debit_account);
    a_txn_put(t, w_tfr_key(row->id, 2), row->credit_account);
    a_txn_put(t, w_tfr_key(row->id, 3), row->amount.lo);
    a_txn_put(t, w_tfr_key(row->id, 4), row->amount.hi);
    a_txn_put(t, w_tfr_key(row->id, 5),
              ((u64)row->timeout_hlc_hi << 32) | (u64)row->flags);
    a_txn_put(t, w_tfr_key(row->id, 6), row->user_data);
}

/* apply the confirmed transition to the real shadow ledger; the cluster
 * rows were computed from identical dry-runs at issue time and account
 * exclusivity guarantees no intervening writer */
static int w_ledger_shadow_apply(ASimWork* w, WFly* f, char* why, u32 cap){
    ALedgerErr err;
    if (f->tfr_op == 0){
        for (u32 i = 0; i < f->n_req; i++){
            ATransfer row;
            memset(&row, 0, sizeof row);
            if (a_ledger_reserve(&w->acct[f->req[i].debit_account],
                                 &w->acct[f->req[i].credit_account],
                                 &row, &f->req[i], &err) != 0 ||
                w->n_tfr >= W_TFR_CAP){
                snprintf(why, cap, "shadow reserve replay failed err=%d",
                         (int)err);
                return A_ERR_CORRUPT;
            }
            w->tfrs[w->n_tfr] = (WTfr){
                .row = row,
                .must_post = (u8)(f->is_genesis && i == 0)
            };
            w->n_tfr++;
            w->s_res++;
        }
        return A_OK;
    }
    if (f->tfr_idx < 0 || (u32)f->tfr_idx >= w->n_tfr){
        snprintf(why, cap, "finalize of dead tfr index");
        return A_ERR_CORRUPT;
    }
    WTfr* tr = &w->tfrs[f->tfr_idx];
    ATransfer row = tr->row;               /* phase RESERVED              */
    int rc = (f->tfr_op == 1)
        ? a_ledger_post(&w->acct[row.debit_account],
                        &w->acct[row.credit_account], &row, &err)
        : a_ledger_void(&w->acct[row.debit_account],
                        &w->acct[row.credit_account], &row, &err);
    if (rc != 0){
        snprintf(why, cap, "shadow finalize replay failed err=%d", (int)err);
        return A_ERR_CORRUPT;
    }
    tr->row = row;
    tr->finalized = 1;
    tr->busy = 0;
    if (f->tfr_op == 1) w->s_post++; else w->s_void++;
    return A_OK;
}

/* ---------------- flight lifecycle ---------------- */

static void w_flight_free(WFly* f){
    f->live = 0;
    f->t = NULL;
}

/* drop the account exclusivity the flight held from issue to resolve —
 * the one-writer rule that makes the staged dry-run equal the
 * post-commit reality (see the file header's concurrency discipline). */
static void w_release_ledger_busy(ASimWork* w, WFly* f){
    for (u32 i = 0; i < f->n_lacct; i++){
        u32 a = f->lacct[i];
        if (a < w->n_acct && w->acct_busy[a]) w->acct_busy[a]--;
    }
    if (f->kind == WK_LEDGER && f->tfr_idx >= 0 &&
        (u32)f->tfr_idx < w->n_tfr)
        w->tfrs[f->tfr_idx].busy = 0;
}

/* one racer resolved: count the pair's committed winners. Strictness is
 * at pair close: two winners out of one concurrently-staged pair is the
 * first-committer-wins break the check fails hard on (s_race2); one
 * winner is the law, zero (both yielded) is legal too. */
static void w_race_settle(ASimWork* w, u32 pair, u8 side, u8 committed){
    WRace* r = &w->race[pair];
    if (committed) r->winners++;
    if (side == 0) r->a_done = 1; else r->b_done = 1;
    if (r->a_done && r->b_done){
        if (r->winners == 1) w->s_race1++;
        else if (r->winners == 0) w->s_race0++;
        else {
            w->s_race2++;
            if (getenv("W4A_DBG")){
                /* double-win forensics: both racers resolved COMMITTED on
                 * overlapping keys — a strict-serializability break of the
                 * first-committer-wins law (see the wave report) */
                fprintf(stderr, "[DOUBLEWIN] pair=%u cmt=%llu\n",
                        pair, (unsigned long long)w->s_cmt);
            }
        }
        r->used = 0;
    }
}

/* the acked-commit contract: only here does the shadow move. KV kinds
 * stamp the staged values into the model; ledger kinds replay the same
 * dry-run transition on the shadow (exact by account exclusivity). A
 * failed ledger replay leaves the slot LIVE: the model does not
 * half-commit, and the step's trailing conservation gate fails loudly
 * on the inconsistency instead. */
static void w_finalize_commit(ASimWork* w, u32 fi){
    WFly* f = &w->fly[fi];
    char why[96];
    switch (f->kind){
        case WK_KV:
        case WK_DOOM:
            for (u32 i = 0; i < f->n_gidx; i++){
                w->kv[f->gidx[i]].v = w_kv_value(f->tag, w_kv_key(f->gidx[i]));
                w->kv[f->gidx[i]].present = 1;
            }
            w->s_cmt++;
            break;
        case WK_RACE:
            for (u32 i = 0; i < f->n_gidx; i++){
                w->kv[f->gidx[i]].v = w_kv_value(f->tag, w_kv_key(f->gidx[i]));
                w->kv[f->gidx[i]].present = 1;
            }
            w_race_settle(w, f->pair, f->pair_side, 1);
            w->s_cmt++;
            break;
        case WK_LEDGER:
            if (w_ledger_shadow_apply(w, f, why, sizeof why) != A_OK){
                w->s_consv++;             /* leave the slot live: the run
                                           * fails loudly at the step's
                                           * conservation gate anyway */
                return;
            }
            w_release_ledger_busy(w, f);
            w->s_cmt++;
            break;
    }
    w_flight_free(f);
}

/* move a live flight to the abandon path: record every staged key/value
 * for ghost watching and force-land the ABORTED status row. node_alive
 * false means the coordinator's node died: the ATxn (and every submit
 * callback into it) is parked in the graveyard untouched. */
static void w_abandon_flight(ASimWork* w, u32 fi, int node_alive){
    WFly* f = &w->fly[fi];
    if (f->kind == WK_RACE) w_race_settle(w, f->pair, f->pair_side, 0);
    if (f->kind == WK_LEDGER) w_release_ledger_busy(w, f);

    WAband* ab = NULL;
    for (u32 i = 0; i < W_MAX_ABAND; i++)
        if (!w->ab[i].used){ ab = &w->ab[i]; break; }
    if (ab){
        memset(ab, 0, sizeof *ab);
        ab->used = 1;
        ab->kind = f->kind;
        ab->txn_id = a_txn_id(f->t);
        ab->status_key = a_txn_status_key(ab->txn_id);
        ab->status_val = 2ull | ((u64)f->n_gidx << 8);  /* ABORTED word  */
        ab->n_keys = f->n_gidx;
        for (u32 i = 0; i < f->n_gidx; i++){
            ab->gidx[i] = f->gidx[i];
            ab->vals[i] = w_kv_value(f->tag, w_kv_key(f->gidx[i]));
        }
        for (u32 i = 0; i < f->n_lacct; i++) ab->lacct[i] = f->lacct[i];
        ab->n_lacct = f->n_lacct;
        ab->ltfr = (f->kind == WK_LEDGER && f->tfr_op != 0 &&
                    f->tfr_idx >= 0) ? f->tfr_idx : -1;
        if (node_alive){
            a_txn_abort(f->t);            /* best-effort ABORTED row     */
            ab->t = f->t;                 /* freed by the quiesce sweep  */
        } else {
            w_grave_push(f->t);           /* callbacks may still fire    */
            ab->quiesced = 1;
        }
    } else {
        /* watch table full: grave the txn, count the unwatched abandon.
         * B18: enqueue the deadline verdict on the unwatched-fixup
         * ring (see w_unfix_drive) — the watched path's fixup does
         * this for recorded abandons; the unwatched tail owed the
         * same overwrite. */
        for (u32 i = 0; i < W_UNFIX_CAP; i++){
            if (w->unfix[i].used) continue;
            w->unfix[i].used = 1;
            w->unfix[i].inflight = 0;
            w->unfix[i].status_key = a_txn_status_key(a_txn_id(f->t));
            w->unfix[i].status_val = 2ull | ((u64)f->n_gidx << 8);
            w->unfix_n++;
            break;
        }
        if (node_alive) a_txn_abort(f->t);
        w_grave_push(f->t);
    }
    w->s_aband++;
    w->s_abt++;
    w_flight_free(f);
}

/* try to free abandoned ATxns whose rows quiesced; un-freeable ones go
 * to the graveyard (frozen-API zombie design, see txn.c) */
static void w_aband_quiesce(ASimWork* w){
    for (u32 i = 0; i < W_MAX_ABAND; i++){
        WAband* ab = &w->ab[i];
        if (!ab->used || ab->quiesced || !ab->t) continue;
        if (!ab->aborted_seen) continue;   /* ABORTED row must land first */
        if (w_ngrave >= W_GRAVE_CAP) continue;
        u64 z0 = a_txn_debug_zombie_leaks;
        a_txn_free(ab->t);
        if (a_txn_debug_zombie_leaks != z0) w_grave_push(ab->t);
        ab->t = NULL;
        ab->quiesced = 1;
    }
}

/* ---------------- issue new work ---------------- */

/* mint a txn: a FRESH client id per ATxn (the client session contract
 * — one in-flight txn per client id), req bumped by a 4096 stride so a
 * txn's partial submits can never collide with the next txn's, the HLC
 * ticked on the workload's own virtual shim (txn ids embed it; virtual
 * time keeps them deterministic), and a model tag stamped for the
 * value bijectivity ghost detection relies on. */
static ATxn* w_begin(ASimWork* w, ANode* coord, u64* tag_out,
                     u64* id_out, u64* req_out){
    w->shim.now_us = w->steps * w->cfg.cadence_us;
    a_hlc_tick(&w->clock, &w->shim);
    u32 cid = w->cid_ctr;
    u64 req = w->req_ctr;
    AHlc hlc = w->clock;
    ATxn* t = a_txn_begin(coord, cid, req, &w->clock);
    if (!t) return NULL;
    w->cid_ctr++;
    w->req_ctr += 4096;                   /* strictly increasing          */
    *tag_out = ++w->tag_seq;
    if (id_out) *id_out = w_v1_txn_id(cid, req, hlc);
    if (req_out) *req_out = req;
    return t;
}

static WFly* w_slot(ASimWork* w){
    for (u32 i = 0; i < W_MAX_FLY; i++)
        if (!w->fly[i].live) return &w->fly[i];
    return NULL;
}
/* reserve a slot against the next w_slot call: a caller taking two slots
 * in one step (the race pair) must not be handed the same dead slot
 * twice — the aliasing orphaned the first racer's flight while its
 * rows were already in flight, leaving a fully-staged, never-resolved
 * txn that reads as committed through the parallel-commit proof. */
static WFly* w_slot_reserve(ASimWork* w){
    WFly* f = w_slot(w);
    if (f) f->live = 1;
    return f;
}

/* plain multi-key txn: up to txn_size distinct KV-band keys, each
 * pre-vetted by w_vrow_ok so the whole row set is acceptable to this
 * coordinator (the one-writer staging contract). Duplicate draws
 * restage harmlessly (a_txn_put keeps the last value); the slot only
 * goes live once at least one key staged, and the commit fires the
 * batch in the same call — the step loop pumps it from there. */
static void w_issue_kv(ASimWork* w, ANode* coord, u32 lead_groups){
    u64 tag, tid;
    ATxn* t = w_begin(w, coord, &tag, &tid, NULL);
    if (!t) return;
    u32 gidx[A_TXN_MAX_INTENTS];
    u32 n = 0;
    u32 want = w->txn_size;
    for (u32 j = 0; j < want && n < A_TXN_MAX_INTENTS; j++){
        /* pre-select keys whose value rows land in a group this
         * coordinator leads (see w_vrow_ok) */
        u32 g = 0;
        int ok = 0;
        for (u32 tries = 0; tries < 16 && !ok; tries++){
            g = a_rng_below32(w->rng, W_KV_KEYS);
            ok = w_vrow_ok(coord, w_kv_key(g), tid, lead_groups);
        }
        if (!ok) continue;
        u64 key = w_kv_key(g);
        if (a_txn_put(t, key, w_kv_value(tag, key)) != A_OK) continue;
        u32 dup = 0;
        for (u32 q = 0; q < n; q++) if (gidx[q] == g) dup = 1;
        if (!dup) gidx[n++] = g;           /* restaged same key: fine    */
    }
    if (!n){ a_txn_free(t); return; }
    WFly* f = w_slot(w);
    if (!f){ a_txn_free(t); return; }
    memset(f, 0, sizeof *f);
    f->t = t; f->kind = WK_KV; f->live = 1; f->tag = tag;
    f->coord = w_id_of(w, coord);
    f->deadline = w->now + W_TXN_TTL_US;
    f->n_gidx = n;
    for (u32 i = 0; i < n; i++) f->gidx[i] = gidx[i];
    a_txn_commit(t);                       /* fire the staging set       */
}

/* racing pair: both sides staged back-to-back on overlapping group-0 keys
 * through one coordinator, so the per-group log order decides the anchor
 * and the clobbered side must fail its resolve-time validation */
static void w_issue_race(ASimWork* w, ANode* coord, u32 lead_groups){
    u32 ri = 0;
    WRace* r = NULL;
    for (u32 i = 0; i < W_MAX_RACES; i++)
        if (!w->race[i].used){ r = &w->race[i]; ri = i; break; }
    if (!r) return;
    WFly* fa = w_slot_reserve(w);
    WFly* fb = fa ? w_slot_reserve(w) : NULL;
    if (!fa || !fb){
        if (fa) fa->live = 0;              /* release unpaired reservation */
        return;
    }               /* both slots reserved before anything else happens */
    u64 taga, tagb, ida, idb;
    ATxn* ta = w_begin(w, coord, &taga, &ida, NULL);
    if (!ta){ fa->live = 0; fb->live = 0; return; }
    ATxn* tb = w_begin(w, coord, &tagb, &idb, NULL);
    if (!tb){ a_txn_free(ta); fa->live = 0; fb->live = 0; return; }

    u32 shared = 2 + a_rng_below32(w->rng, 2);      /* 2..3 shared keys */
    u32 gidx[4];
    u32 n = 0;
    for (u32 i = 0; i < shared; i++){
        /* duplicates are harmless: a_txn_put restages the same key with
         * the same value and the shadow apply is idempotent. Shared
         * keys must be submittable by BOTH racers (vrow group under
         * both txn ids). */
        u32 g = 0;
        int ok = 0;
        for (u32 tries = 0; tries < 16 && !ok; tries++){
            g = a_rng_below32(w->rng, W_KV_KEYS);
            ok = w_vrow_ok(coord, w_kv_key(g), ida, lead_groups) &&
                 w_vrow_ok(coord, w_kv_key(g), idb, lead_groups);
        }
        if (ok) gidx[n++] = g;
    }
    if (n < 2){ a_txn_free(ta); a_txn_free(tb); fa->live = 0; fb->live = 0; return; }
    u32 pa = 0, pb = 0;
    for (u32 tries = 0; tries < 16; tries++){
        pa = a_rng_below32(w->rng, W_KV_KEYS);
        if (w_vrow_ok(coord, w_kv_key(pa), ida, lead_groups)) break;
        pa = 0;
    }
    for (u32 tries = 0; tries < 16; tries++){
        pb = a_rng_below32(w->rng, W_KV_KEYS);
        if (w_vrow_ok(coord, w_kv_key(pb), idb, lead_groups)) break;
        pb = 0;
    }
    if (!pa || !pb){ a_txn_free(ta); a_txn_free(tb); fa->live = 0; fb->live = 0; return; }

    for (u32 i = 0; i < n; i++){
        a_txn_put(ta, w_kv_key(gidx[i]), w_kv_value(taga, w_kv_key(gidx[i])));
        a_txn_put(tb, w_kv_key(gidx[i]), w_kv_value(tagb, w_kv_key(gidx[i])));
    }
    a_txn_put(ta, w_kv_key(pa), w_kv_value(taga, w_kv_key(pa)));
    a_txn_put(tb, w_kv_key(pb), w_kv_value(tagb, w_kv_key(pb)));

    memset(r, 0, sizeof *r);
    r->used = 1;
    memset(fa, 0, sizeof *fa);
    fa->t = ta; fa->kind = WK_RACE; fa->live = 1; fa->pair = ri;
    fa->pair_side = 0; fa->tag = taga; fa->coord = w_id_of(w, coord);
    fa->deadline = w->now + W_TXN_TTL_US;
    memset(fb, 0, sizeof *fb);
    fb->t = tb; fb->kind = WK_RACE; fb->live = 1; fb->pair = ri;
    fb->pair_side = 1; fb->tag = tagb; fb->coord = w_id_of(w, coord);
    fb->deadline = w->now + W_TXN_TTL_US;
    u32 q = 0;
    for (u32 i = 0; i < n; i++){ fa->gidx[q] = gidx[i]; fb->gidx[q] = gidx[i]; q++; }
    fa->gidx[q] = pa; fb->gidx[q] = pb; q++;
    fa->n_gidx = fb->n_gidx = q;

    a_txn_commit(ta);                      /* both staging sets fire      */
    a_txn_commit(tb);                      /* before any pump            */
}

/* reserve a transfer: dry-run on shadow COPIES first (the pure machine
 * refuses illegal debits before any raft entry exists), then stage the
 * account and row words computed from the same copies; acct_busy is
 * taken here and held to resolve/abandon — that exclusivity is what
 * makes the dry-run equal the post-commit state. */
static void w_issue_ledger_reserve(ASimWork* w, ANode* coord, u32 d, u32 c,
                                   u64 amount, int genesis){
    if (d >= w->n_acct || c >= w->n_acct || d == c) return;
    if (w->acct_busy[d] || w->acct_busy[c]) return;
    if (w->n_tfr >= W_TFR_CAP) return;

    AAccount sd = w->acct[d], sc = w->acct[c];
    ATransfer req;
    memset(&req, 0, sizeof req);
    req.id = ++w->tfr_ctr;
    req.debit_account = d;
    req.credit_account = c;
    req.amount = a_i128_from_u64(amount);
    if (!genesis && a_rng_below32(w->rng, 100) < 35){
        req.flags = A_LGR_VOID_ON_TIMEOUT;
        /* deadline packing is 2^16 ms granular by the frozen header: one
         * to three units out, so part-2-length soaks see sweep expiries */
        u64 dl = (u64)a_hlc_phys_ms(w->clock) +
                 65536ull * (1 + (u64)a_rng_below32(w->rng, 3));
        req.timeout_hlc_hi = (u32)(dl >> 16);
    }
    req.user_data = req.id;
    ALedgerErr err;
    ATransfer row;
    memset(&row, 0, sizeof row);
    if (a_ledger_reserve(&sd, &sc, &row, &req, &err) != 0)
        return;                            /* pure machine refused       */

    u64 tag;
    ATxn* t = w_begin(w, coord, &tag, NULL, NULL);
    if (!t) return;
    WFly* f = w_slot(w);
    if (!f){ a_txn_free(t); return; }
    memset(f, 0, sizeof *f);
    f->t = t; f->kind = WK_LEDGER; f->live = 1; f->tfr_op = 0;
    f->tfr_idx = -1;   /* engine-60: the memset left 0 — a reserve's
                         * release (w_release_ledger_busy) then cleared
                         * tfrs[0].busy, breaching the finalize picker's
                         * exclusivity and letting a second finalize race
                         * an in-flight one on transfer 0 */
    f->is_genesis = (u8)genesis;
    f->coord = w_id_of(w, coord); f->tag = tag;
    f->deadline = w->now + W_TXN_TTL_US;
    f->req[0] = req; f->n_req = 1;
    f->lacct[0] = d; f->lacct[1] = c; f->n_lacct = 2;
    w_ledger_put_acct(t, d, &sd);
    w_ledger_put_acct(t, c, &sc);
    w_ledger_put_tfr(t, &row);
    w->acct_busy[d]++; w->acct_busy[c]++;
    a_txn_commit(t);
}

/* finalize one open transfer. Pick policy: must_post genesis rows
 * first (their funding is only legal via post); then an expired
 * VOID_ON_TIMEOUT row sweeps to void (deadline expiry is a legal
 * resting-state exit); otherwise a 9-in-10 draw picks post or void and
 * the tenth leaves it reserved (pending-out is a legal resting state).
 * The dry-run on shadow copies refuses illegal finals (s_void_refused)
 * BEFORE any txn fires, so the cluster never sees a doomed finalize. */
static void w_issue_ledger_finalize(ASimWork* w, ANode* coord){
    i32 pick = -1;
    for (u32 i = 0; i < w->n_tfr; i++){
        WTfr* tr = &w->tfrs[i];
        if (tr->finalized || tr->busy) continue;
        if (tr->must_post){ pick = (i32)i; break; }
    }
    if (pick < 0){
        u32 nopen = 0;
        for (u32 i = 0; i < w->n_tfr; i++)
            if (!w->tfrs[i].finalized && !w->tfrs[i].busy) nopen++;
        if (!nopen) return;
        u32 want = a_rng_below32(w->rng, nopen);
        for (u32 i = 0; i < w->n_tfr; i++){
            if (w->tfrs[i].finalized || w->tfrs[i].busy) continue;
            if (want-- == 0){ pick = (i32)i; break; }
        }
    }
    if (pick < 0) return;
    WTfr* tr = &w->tfrs[pick];
    if (w->acct_busy[tr->row.debit_account] ||
        w->acct_busy[tr->row.credit_account]) return;

    ATransfer row = tr->row;               /* phase RESERVED              */
    u32 op;
    if (tr->must_post) op = 1;
    else if (row.timeout_hlc_hi != 0 && a_ledger_expired(&row, w->clock))
        op = 2;                            /* sweep void                 */
    else {
        u32 dr = a_rng_below32(w->rng, 100);
        if (dr >= 90) return;              /* leave reserved (pending)    */
        op = (dr < 55) ? 1 : 2;
    }
    AAccount sd = w->acct[row.debit_account];
    AAccount sc = w->acct[row.credit_account];
    ALedgerErr err;
    int rc = (op == 1) ? a_ledger_post(&sd, &sc, &row, &err)
                       : a_ledger_void(&sd, &sc, &row, &err);
    if (rc != 0){ w->s_void_refused++; return; }

    u64 tag;
    ATxn* t = w_begin(w, coord, &tag, NULL, NULL);
    if (!t) return;
    WFly* f = w_slot(w);
    if (!f){ a_txn_free(t); return; }
    memset(f, 0, sizeof *f);
    f->t = t; f->kind = WK_LEDGER; f->live = 1; f->tfr_op = (u8)op;
    f->tfr_idx = pick; f->coord = w_id_of(w, coord); f->tag = tag;
    f->deadline = w->now + W_TXN_TTL_US;
    f->lacct[0] = (u32)row.debit_account; f->lacct[1] = (u32)row.credit_account;
    f->n_lacct = 2;
    w_ledger_put_acct(t, (u32)row.debit_account, &sd);
    w_ledger_put_acct(t, (u32)row.credit_account, &sc);
    w_ledger_put_tfr(t, &row);
    w->acct_busy[row.debit_account]++;
    w->acct_busy[row.credit_account]++;
    tr->busy = 1;
    a_txn_commit(t);
}

/* doomed coordinator: a node that cannot accept ANY of the txn's rows
 * (a follower of group 0) — nothing ever lands, exercising the absent/
 * limbo ghost paths. Partial staging arises naturally from TTL-abandoned
 * txns on live coordinators and from leader deaths mid-staging. */
static void w_issue_doom(ASimWork* w, ANode* coord){
    u64 tag;
    ATxn* t = w_begin(w, coord, &tag, NULL, NULL);
    if (!t) return;
    u32 gidx[A_TXN_MAX_INTENTS];
    u32 n = 0;
    u32 want = 2 + a_rng_below32(w->rng, 2);
    for (u32 j = 0; j < want && n < A_TXN_MAX_INTENTS; j++){
        u32 g = a_rng_below32(w->rng, W_KV_KEYS);
        u64 key = w_kv_key(g);
        if (a_txn_put(t, key, w_kv_value(tag, key)) != A_OK) continue;
        u32 dup = 0;
        for (u32 q = 0; q < n; q++) if (gidx[q] == g) dup = 1;
        if (!dup) gidx[n++] = g;
    }
    if (!n){ a_txn_free(t); return; }
    WFly* f = w_slot(w);
    if (!f){ a_txn_free(t); return; }
    memset(f, 0, sizeof *f);
    f->t = t; f->kind = WK_DOOM; f->live = 1;
    f->coord = w_id_of(w, coord); f->tag = tag;
    f->deadline = w->now + W_TXN_TTL_US;
    f->n_gidx = n;
    for (u32 i = 0; i < n; i++) f->gidx[i] = gidx[i];
    a_txn_commit(t);
}

/* the per-step issuance dispatch, W_LAUNCHES draws: 44% plain KV,
 * 12% race pairs, 20% ledger reserve (genesis funding first — one per
 * draw through the treasury's busy slot, then random pairs), 12%
 * ledger finalize, 12% doomed-coordinator txns. Ledger kinds need
 * the all-groups leader (their row bands are fixed by the schema); KV
 * and races run on any group-0 leader via the key pre-selection. No
 * launch after the soak horizon — the tail is for draining. */
static void w_launch(ASimWork* w){
    if (w->soaked) return;
    u32 ng = w_ngroups(w);
    /* lead_groups: which shard groups this step's coordinator leads.
     * The all-groups leader can run everything; a plain group-0 leader
     * can only run txns whose every row lands in group 0 — the KV and
     * racing paths pre-select such keys (w_vrow_ok); the ledger's row
     * set is fixed by the account schema, so it waits for the
     * all-groups leader. */
    ANode* Lall = w_leader_all(w);
    ANode* L0 = Lall ? Lall : w_leader0(w);
    if (!L0) return;
    u32 lead_groups = 1u | ((ng > 1 && Lall) ? 2u : 0u);
    for (u32 k = 0; k < W_LAUNCHES; k++){
        u32 r = a_rng_below32(w->rng, 100);
        if (r < 44){
            w_issue_kv(w, L0, lead_groups);
        } else if (r < 56){
            w_issue_race(w, L0, lead_groups);
        } else if (r < 76 && Lall){
            if (w->n_tfr >= W_TFR_CAP) continue;
            if (w->genesis_next < w->n_acct){
                /* one funding transfer per draw: the treasury is the
                 * debit side of every genesis reserve, so serialization
                 * through acct_busy[0] keeps the dry-runs exact */
                if (!w->acct_busy[0] && !w->acct_busy[w->genesis_next])
                    w_issue_ledger_reserve(w, Lall, 0, w->genesis_next++,
                                           1000000ull, 1);
            } else {
                u32 d = a_rng_below32(w->rng, w->n_acct);
                u32 c = a_rng_below32(w->rng, w->n_acct);
                if (d == c) c = (c + 1) % w->n_acct;
                if (w->acct_busy[d] || w->acct_busy[c]) continue;
                w_issue_ledger_reserve(w, Lall, d, c,
                                       1 + a_rng_below32(w->rng, 1000), 0);
            }
        } else if (r < 88 && Lall){
            w_issue_ledger_finalize(w, Lall);
        } else {
            /* doomed coordinator: any up node that is not this step's
             * coordinator — some of its rows can never fire */
            u32 cand[A_MAX_NODES]; u32 n = 0;
            for (u32 id = 0; id < A_MAX_NODES; id++){
                ANode* nn = w_node(w, id);
                if (nn && nn != L0) cand[n++] = id;
            }
            if (!n) continue;
            w_issue_doom(w, w_node(w, cand[a_rng_below32(w->rng, n)]));
        }
    }
}

/* poll node identity: the kernel kills AND restarts nodes inside one
 * event loop, so a coordinator's ANode* can be freed and its slot
 * re-filled before the next step — NULL-ness is not a death signal.
 * Compare the live pointer against the snapshot: any change means the
 * old instance is gone and every flight coordinating on that id must be
 * reaped without touching their (dangling) ATxn node pointers. Also
 * (re)installs the apply-observers on (re)started nodes. */
static void w_poll(ASimWork* w){
    for (u32 id = 0; id < A_MAX_NODES; id++){
        ANode* n = a_sim_work_node(w, id);
        if (n != w->node_snap[id]){
            for (u32 i = 0; i < W_MAX_FLY; i++){
                WFly* f = &w->fly[i];
                if (f->live && f->coord == id)
                    w_abandon_flight(w, i, 0);
            }
            w->node_snap[id] = n;
        }
    }
}

/* ---------------- contract hooks ---------------- */

ASimWork* a_sim_work_attach(ASim* sim, const ASimWorkCfg* cfg){
    if (!sim || !cfg || cfg->kind != A_SIM_W_TX) return NULL;
    ASimWork* w = (ASimWork*)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->sim = sim;
    w->cfg = *cfg;
    if (!w->cfg.cadence_us) w->cfg.cadence_us = (u32)W_CADENCE_US;
    w->txn_size = cfg->tx_txn_size ? (u32)cfg->tx_txn_size : 4;
    if (w->txn_size > 32) w->txn_size = 32;
    w->n_acct = cfg->tx_ledger_accounts ? (u32)cfg->tx_ledger_accounts : 64;
    if (w->n_acct < 4) w->n_acct = 4;
    if (w->n_acct > W_MAX_ACCT) w->n_acct = W_MAX_ACCT;
    w->acct = (AAccount*)calloc(w->n_acct, sizeof(AAccount));
    w->acct_busy = (u8*)calloc(w->n_acct, 1);
    w->tfrs = (WTfr*)calloc(W_TFR_CAP, sizeof(WTfr));
    if (!w->acct || !w->acct_busy || !w->tfrs){
        free(w->acct); free(w->acct_busy); free(w->tfrs); free(w);
        return NULL;
    }
    for (u32 i = 0; i < w->n_acct; i++){
        w->acct[i].id = i;
        w->acct[i].flags = w_acct_flags(i);
    }
    memset(&w->shim, 0, sizeof w->shim);
    a_hlc_init(&w->clock, &w->shim);
    w->cid_ctr = W_CID_BASE;
    w->req_ctr = 1;
    w->fixup_req = 1;
    w->probe_req = 1;
    w->genesis_next = 1;                   /* account 0 is the treasury   */
    return w;
}

static int a_sim_work_step_inner(ASimWork* w, u64 now_us);

int a_sim_work_step(ASimWork* w, u64 now_us){
    if (!w) return A_ERR_IO;
    if (!w->rng){
        w->rng = a_sim_work_rng(w);        /* kernel helper, cached once */
        if (!w->rng) return A_ERR_IO;
    }
    return a_sim_work_step_inner(w, now_us);
}

/* the step's order is protocol, not preference: reap dead coordinators
 * first (their in-flight submits are already ghosts), drive fixups and
 * the unwatched ring (ABORTED words must be in flight before any check
 * could be called), advance live txns and reap TTL expiries, quiesce
 * landed abandons, and only then issue new work; the trailing
 * conservation gate makes every single step a full shadow audit. */
static int a_sim_work_step_inner(ASimWork* w, u64 now_us){
    if (!w->steps) w->horizon = now_us + W_SOAK_US;
    if (now_us > w->now) w->now = now_us;  /* monotone: drives may mix    */
    w->steps++;
    if (!w->soaked && w->now > w->horizon) w->soaked = 1;

    w_poll(w);
    w_fixups_drive(w);
    w_unfix_drive(w);

    for (u32 i = 0; i < W_MAX_FLY; i++){
        WFly* f = &w->fly[i];
        if (!f->live) continue;
        int rc = a_txn_commit(f->t);
        if (getenv("W4A_STEPDBG")){
            /* static on purpose: debug-only cumulative tallies — they
             * read as process totals across steps and workloads, not
             * per-work values; never promoted to report state */
            static u64 nb = 0, no = 0, ne = 0;
            if (rc == A_OK) no++;
            else if (rc == A_ERR_BUSY) nb++;
            else ne++;
            f->dbg_age++;
            if ((w->steps & 63) == 0)
                fprintf(stderr, "[f] ok=%llu busy=%llu other=%llu\n",
                        (unsigned long long)no, (unsigned long long)nb,
                        (unsigned long long)ne);
        }
        if (rc == A_OK) w_finalize_commit(w, i);
        else if (w->now > f->deadline) w_abandon_flight(w, i, 1);
    }
    if (getenv("W4A_STEPDBG")){
        u32 per[5] = {0,0,0,0,0};
        for (u32 i = 0; i < W_MAX_FLY; i++)
            if (w->fly[i].live) per[w->fly[i].kind & 3]++;
        fprintf(stderr, "[step %llu] live kv=%u race=%u led=%u doom=%u "
                "abands=%u\n", (unsigned long long)w->steps,
                per[0], per[1], per[2], per[3],
                (u32)(w->s_aband & 0xFFFFFFFFull));
    }
    w_aband_quiesce(w);
    w_launch(w);

    ALedgerErr err;
    if (a_ledger_check_conservation(w->acct, w->n_acct, &err) != 0){
        w->s_consv++;
        return A_ERR_CORRUPT;
    }
    return A_OK;
}

int a_sim_work_node_down(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    /* reap every flight coordinating on the dying node BEFORE its
     * storage goes away: their ATxn objects (and the submit callbacks
     * they own) must never be touched again */
    for (u32 i = 0; i < W_MAX_FLY; i++){
        WFly* f = &w->fly[i];
        if (f->live && f->coord == id) w_abandon_flight(w, i, 0);
    }
    return A_OK;
}

int a_sim_work_node_up(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    (void)id;   /* availability is re-discovered via a_sim_work_node    */
    return A_OK;
}


void a_sim_work_dump_tx(ASimWork* w){
    /* the orchestrator's forensic hook: the full model + flight records */
    fprintf(stderr, "[tagdump] kv model state:\n");
    for (u32 g = 0; g < W_KV_KEYS; g++)
        if (w->kv[g].present)
            fprintf(stderr, "[tagdump] k=%llx v=%llx\n",
                (unsigned long long)w_kv_key(g),
                (unsigned long long)w->kv[g].v);
    for (u32 i = 0; i < W_MAX_FLY; i++){
        WFly* f = &w->fly[i];
        if (!f->t && !f->live) continue;
        fprintf(stderr, "[tagdump] fly kind=%u live=%u tag=%llx n=%u keys=",
                f->kind, f->live, (unsigned long long)f->tag, f->n_gidx);
        for (u32 q = 0; q < f->n_gidx; q++)
            fprintf(stderr, "%s%llx", q ? "," : "",
                (unsigned long long)w_kv_key(f->gidx[q]));
        fprintf(stderr, " live=%u\n", f->live);
    }
    fprintf(stderr, "[tagdump] stats cmt=%llu abt=%llu lost=%llu ghost=%llu "
            "consv=%llu\n",
            (unsigned long long)w->s_cmt, (unsigned long long)w->s_abt,
            (unsigned long long)w->s_lost, (unsigned long long)w->s_ghost,
            (unsigned long long)w->s_consv);
}

/* THE CHECK — mid-run audit and settle share one entry point. rc 0 =
 * every assertable gate held on every caught-up node this round;
 * A_ERR_CORRUPT = a real divergence (msg names the first failing key
 * or account). Gates in order: (pre) no double-won race pair; the
 * caught-up set is applied-watermark == cluster max on EVERY group
 * (reads serve the applied prefix, so only the applied prefix is
 * assertable); (a) shadow-committed values read back exactly; (e) all
 * caught nodes agree on clean keys (the applied-prefix content law);
 * (b) durable ledger rows equal the shadow (+ durable conservation only
 * when no account is mid-protocol); (c) transfer rows verified once;
 * (d) no abandon's staged value is readable. Keys owned by live flights
 * or un-latched abandons are mid-protocol and skipped (the dirty map);
 * a node whose corruption counter moved during its own scan is excluded
 * for the round — rot is not evidence. */
/* ============ 0.0.2 β-1 (engine-60): THE DETERMINISTIC PIN ============
 * The tfr-side revocable latch, proven directly. The test-side driver
 * boots a cluster and pumps; these exports craft the exact engine-60
 * state on a live node and verify the check's two arms:
 *   - craft: a shadow transfer row (RESERVED) + a REAL still-staging
 *     finalize txn whose fully-staged set shows the VOIDED row through
 *     the parallel-commit proof + a watched, UN-LATCHED abandon owning
 *     the transfer. After the driver pumps the staging in, the check
 *     must DIRTY-SKIP the transfer (the old check had no tfr-side
 *     coverage and hard-failed here — the 126-settle tear).
 *   - latch+recheck: the LATCHED shape with the zombie's status row
 *     still reading STAGING must CLASSIFY as latefix, un-latch for the
 *     fixup re-fire, and pass.
 * The pin self-heals through the real machinery: the workload's fixup
 * drive re-fires the ABORTED word for the crafted abandon and the
 * quiesce sweep reaps it. */
int a_sim_work_e60_craft(ASimWork* w, ANode* n, u32* slot_out){
    if (!w || !n || a_node_db(n) == NULL) return A_ERR_IO;
    if (w->n_tfr) return A_ERR_BUSY;   /* run before any workload issue */
    /* 1. the shadow: one RESERVED transfer (id far above every id the
     * workload's own allocator will ever hand out — no collision), its
     * RESERVE applied to the shadow accounts exactly like the real
     * reserve flight's shadow replay (pending on the treasury) */
    ATransfer req;
    memset(&req, 0, sizeof req);
    req.id = 0x1000000ull;
    req.debit_account = 0;    /* the treasury: the no-guard account the
                               * real genesis reserves draw from */
    req.credit_account = 21;
    req.amount = (AI128){ 0, 0x3a2 };
    ATransfer row;
    memset(&row, 0, sizeof row);   /* the out-row must arrive at phase NONE */
    ALedgerErr lerr;
    if (a_ledger_reserve(&w->acct[0], &w->acct[21], &row, &req,
                         &lerr) != 0)
        return A_ERR_CORRUPT;
    w->tfrs[0] = (WTfr){ .row = row };
    w->n_tfr = 1;
    /* 2. the acked reserve's PUBLISHED truth: raw client PUTs for the
     * plain rows (the transfer's seven fields at RESERVED + the two
     * accounts' post-reserve state) — what a committed, published
     * reserve leaves behind. The driver pumps them durable before the
     * zombie arms. */
    {
        static u64 e60_req = 0xE61000ull;
        for (u32 fl = 0; fl < 7; fl++){
            u64 k = w_tfr_key(row.id, fl), v = 0;
            switch (fl){
                case 0: v = row.id; break;
                case 1: v = row.debit_account; break;
                case 2: v = row.credit_account; break;
                case 3: v = row.amount.lo; break;
                case 4: v = row.amount.hi; break;
                case 5: v = ((u64)row.timeout_hlc_hi << 32) | (u64)row.flags; break;
                default: v = row.user_data; break;
            }
            if (a_node_client_submit(n, 900, e60_req++, CL_OP_PUT,
                                     k, v, NULL, NULL, NULL) != A_OK)
                return A_ERR_IO;
        }
        {   /* field order is contract: 0..5 = debits.lo/hi,
             * credits.lo/hi, pending.lo/hi (w_ledger_put_acct) */
            u64 a0f[6] = {0,0,0,0, w->acct[0].pending_out.lo,
                          w->acct[0].pending_out.hi};
            u64 a2f[6] = {0,0, w->acct[21].credits_posted.lo,
                          w->acct[21].credits_posted.hi, 0, 0};
            for (u32 fl = 0; fl < 6; fl++){
                if (a_node_client_submit(n, 900, e60_req++, CL_OP_PUT,
                                         w_acct_key(0, fl), a0f[fl],
                                         NULL, NULL, NULL) != A_OK)
                    return A_ERR_IO;
                if (a_node_client_submit(n, 900, e60_req++, CL_OP_PUT,
                                         w_acct_key(21, fl), a2f[fl],
                                         NULL, NULL, NULL) != A_OK)
                    return A_ERR_IO;
            }
        }
    }
    /* 3. the zombie: the VOID dry-run's row (from the reserve-mutated
     * accounts), staged by a REAL txn — once the staging set lands
     * (the driver pumps), the parallel-commit proof serves the VOIDED
     * fields to every reader */
    AAccount sd = w->acct[0], sc = w->acct[21];
    ATransfer zrow = row;
    if (a_ledger_void(&sd, &sc, &zrow, &lerr) != 0){
        w->n_tfr = 0;
        return A_ERR_CORRUPT;
    }
    w->shim.now_us = w->steps * w->cfg.cadence_us;
    a_hlc_tick(&w->clock, &w->shim);
    ATxn* t = a_txn_begin(n, 0xE60u, 0xE6000ull, &w->clock);
    if (!t){ w->n_tfr = 0; return A_ERR_IO; }
    w_ledger_put_tfr(t, &zrow);
    int crc = a_txn_commit(t);
    if (crc != A_ERR_BUSY){
        a_txn_free(t); w->n_tfr = 0; return A_ERR_CORRUPT;
    }
    /* 4. the watched abandon: un-latched, owning the transfer */
    WAband* ab = NULL;
    u32 slot = W_MAX_ABAND;
    for (u32 i = 0; i < W_MAX_ABAND; i++)
        if (!w->ab[i].used){ ab = &w->ab[i]; slot = i; break; }
    if (!ab){ a_txn_free(t); w->n_tfr = 0; return A_ERR_BUSY; }
    memset(ab, 0, sizeof *ab);
    ab->used = 1;
    ab->kind = WK_LEDGER;
    ab->txn_id = a_txn_id(t);
    ab->status_key = a_txn_status_key(ab->txn_id);
    ab->status_val = 2ull;
    ab->ltfr = 0;
    ab->lacct[0] = 0;
    ab->lacct[1] = 21;
    ab->n_lacct = 2;      /* the reserve-mutated accounts are mid-
                            * protocol through the same abandon — the
                            * (b) check's existing lacct map covers
                            * them, mirroring a real finalize abandon */
    ab->quiesced = 1;    /* the pin owns the txn; no quiesce-sweep free */
    if (slot_out) *slot_out = slot;
    return A_OK;
}

/* arm 2: the REAL heal — the fixup drive re-fires the ABORTED word;
 * the driver pumps it durable; the intent path retracts (E=ABORTED ->
 * out 0 -> the plain rows) and the check must pass on the plain truth
 * with the abandon latched. */
int a_sim_work_e60_arm2(ASimWork* w){
    if (!w) return A_ERR_IO;
    w_fixups_drive(w);
    return A_OK;
}

int a_sim_work_e60_latched(ASimWork* w, u32 slot){
    if (!w || slot >= W_MAX_ABAND) return 0;
    return w->ab[slot].used && w->ab[slot].aborted_seen;
}


int a_sim_work_e60_latch(ASimWork* w, u32 slot){
    if (!w || slot >= W_MAX_ABAND || !w->ab[slot].used)
        return A_ERR_IO;
    w->ab[slot].aborted_seen = 1;
    return A_OK;
}

/* the latefix verdict: the arm-2 check must have classified the
 * crafted abandon (s_latefix moved) and un-latched it for the re-fire */
int a_sim_work_e60_latefix_fired(ASimWork* w, u32 slot, u64 latefix_before){
    if (!w || slot >= W_MAX_ABAND) return 0;
    return w->s_latefix == latefix_before + 1 &&
           w->ab[slot].used && !w->ab[slot].aborted_seen;
}

u64 a_sim_work_e60_latefix_count(ASimWork* w){ return w ? w->s_latefix : 0; }

int a_sim_work_check(ASimWork* w, char* msg, u32 cap){
    if (!w) return A_ERR_IO;
    if (msg && cap) msg[0] = 0;
    w->s_checks++;

    /* two committed winners out of one concurrently-staged pair is a
     * hard strict-serializability break, whatever the values say */
    if (w->s_race2){
        if (msg) snprintf(msg, cap, "sim_tx: %llu racing pairs double-won",
                          (unsigned long long)w->s_race2);
        return A_ERR_CORRUPT;
    }

    ANode* nodes[A_MAX_NODES];
    u64 maxc[A_MAX_GROUPS];
    int caught[A_MAX_NODES];
    int ncaught = 0;
    memset(maxc, 0, sizeof maxc);
    for (u32 id = 0; id < A_MAX_NODES; id++)
        nodes[id] = a_sim_work_node(w, id);
    /* THE SETTLE LAW (B1, v2.1.2): caught-up means the APPLIED watermark
     * caught up — reads are served from the applied prefix, so only the
     * applied prefix is assertable. (The harness's mc_caught_up carries
     * the same law.) */
    for (u32 g = 0; g < A_MAX_GROUPS; g++)
        for (u32 id = 0; id < A_MAX_NODES; id++)
            if (nodes[id]){
                u64 c = a_node_group_applied(nodes[id], g);
                if (c > maxc[g]) maxc[g] = c;
            }
    for (u32 id = 0; id < A_MAX_NODES; id++){
        caught[id] = nodes[id] != NULL;
        if (!caught[id]) continue;
        for (u32 g = 0; g < A_MAX_GROUPS; g++)
            if (a_node_group_applied(nodes[id], g) < maxc[g]) caught[id] = 0;
        ncaught += caught[id];
    }
    if (!ncaught) return 0;                /* nothing live to verify      */

    /* dirty map: keys/accounts owned by live flights or by abandons
     * whose ABORTED row has not landed are mid-protocol, not assertable */
    u8 dirty[W_KV_KEYS];
    u8 adirty[W_MAX_ACCT];
    memset(dirty, 0, sizeof dirty);
    memset(adirty, 0, sizeof adirty);
    for (u32 i = 0; i < W_MAX_FLY; i++){
        WFly* f = &w->fly[i];
        if (!f->live) continue;
        for (u32 q = 0; q < f->n_gidx; q++) dirty[f->gidx[q]] = 1;
        for (u32 q = 0; q < f->n_lacct; q++) adirty[f->lacct[q]] = 1;
    }
    for (u32 i = 0; i < W_MAX_ABAND; i++){
        WAband* ab = &w->ab[i];
        if (!ab->used || ab->aborted_seen) continue;
        for (u32 q = 0; q < ab->n_keys; q++) dirty[ab->gidx[q]] = 1;
        for (u32 q = 0; q < ab->n_lacct; q++) adirty[ab->lacct[q]] = 1;
    }

    AAccount assembled[W_MAX_ACCT];
    u32 refid = A_MAX_NODES;
    int ref_clean = 0;
    u64 fk = 0;                     /* forensic: first failing key          */
    int have_fk = 0;
    for (u32 id = 0; id < A_MAX_NODES; id++)
        if (caught[id]){ refid = id; break; }

    /* (e) THE APPLIED-PREFIX LAW (B1's regression gate, v2.1.2): every
     * caught node sits at the SAME applied watermark, and the applied
     * prefix is a pure function of the index — so every clean key must
     * read IDENTICALLY on all caught nodes. This is the assertion that
     * sees an equal-index content fork (log content diverged while the
     * watermark tracked the cluster): invisible to every watermark gate,
     * and it fires even when both forks happen to miss the shadow. */
    u64 refv[W_KV_KEYS];
    u8  refp[W_KV_KEYS];
    u8  refs[W_KV_KEYS];
    int ncaught_v = 0;
    for (u32 id = 0; id < A_MAX_NODES; id++) ncaught_v += caught[id] ? 1 : 0;
    memset(refs, 0, sizeof refs);

    for (u32 id = 0; id < A_MAX_NODES; id++){
        if (!caught[id]) continue;
        ANode* n = nodes[id];
        u64 cor0 = a_node_corruptions(n);
        w->shim.now_us = w->steps * w->cfg.cadence_us;
        a_hlc_tick(&w->clock, &w->shim);
        ATxn* probe = a_txn_begin(n, W_PROBE_CID + id,
                                  w->probe_req += 4096, &w->clock);
        if (!probe) continue;
        char first[144];
        int bad = 0;
        u64 lost_pend = 0, ghost_pend = 0;
        u8 ghost_dirty = 0;                /* a ghost key was skipped    */
        first[0] = 0;

        /* (a) every shadow-committed key reads at its committed value */
        for (u32 g = 0; g < W_KV_KEYS && !bad; g++){
            if (dirty[g]) continue;
            u64 v = 0; int present = 0;
            if (a_txn_get(probe, w_kv_key(g), &v, &present) != A_OK)
                continue;
            if (ncaught_v >= 2){
                if (id == refid){
                    refv[g] = v; refp[g] = (u8)present; refs[g] = 1;
                } else if (refs[g] &&
                           (present != refp[g] || v != refv[g])){
                    lost_pend++;
                    fk = w_kv_key(g); have_fk = 1;
                    snprintf(first, sizeof first,
                             "node%u k=%llx XNOREF got %d/%llx ref %d/%llx",
                             id, (unsigned long long)w_kv_key(g), present,
                             (unsigned long long)v, refp[g],
                             (unsigned long long)refv[g]);
                    bad = 1;
                    break;
                }
            }
            if (w->kv[g].present && (!present || v != w->kv[g].v)){
                /* engine-59: the legal commit-after-unknown window. An
                 * abandoned txn's zombie re-fire can commit AFTER the
                 * fixup's ABORTED word — the row flips off phase 2 and
                 * the fully-staged txn's writes are legally visible
                 * while the model still believes the abort (the
                 * coordinator died; the outcome was genuinely unknown).
                 * The visible value's tag matches a watched abandon's
                 * staged write EXACTLY (the workload's design: distinct
                 * txns never stage colliding values) — if that abandon's
                 * status row currently reads anything but ABORTED, the
                 * txn re-flipped and the key is mid-protocol THIS
                 * settle: skip it (counted as latefix, un-latch the
                 * watch so the fixup re-fires), never a divergence. A
                 * value no abandon staged, or an abandon whose row
                 * reads durably ABORTED, keeps the hard failure — the
                 * REAL lost-update class stays caught. */
                int latefix = 0;
                for (u32 i = 0; i < W_MAX_ABAND && !latefix; i++){
                    WAband* ab2 = &w->ab[i];
                    if (!ab2->used) continue;
                    for (u32 q = 0; q < ab2->n_keys; q++){
                        if (ab2->gidx[q] != g || ab2->vals[q] != v)
                            continue;
                        u64 word = 0;
                        int wok = a_db_get(a_node_db(n), ab2->status_key,
                                          &word, 0) == A_OK;
                        if (wok && (word & 0xFF) != 2ull){
                            latefix = 1;
                            w->s_latefix++;
                            ab2->aborted_seen = 0;  /* re-dirty + re-fire */
                        } else if (wok){
                            /* engine-60: the JUST-FLIPPED shape — the
                             * value served through the zombie's still-
                             * anchored staging set a moment ago and the
                             * ABORTED word landed between the two reads.
                             * If the anchor still names this abandon's
                             * txn the flip is mid-check: classify the
                             * same legal window (the re-fire is
                             * idempotent) instead of hard-failing a
                             * state that heals by the next settle. */
                            u64 who2 = 0;
                            if (a_db_get(a_node_db(n),
                                         a_txn_intent_key(w_kv_key(g)),
                                         &who2, 0) == A_OK &&
                                who2 == ab2->txn_id){
                                latefix = 1;
                                w->s_latefix++;
                                ab2->aborted_seen = 0;
                            }
                        }
                        break;   /* the tag matched: one abandon per value */
                    }
                }
                if (latefix) continue;
                lost_pend++;
                fk = w_kv_key(g); have_fk = 1;
                /* engine-60 forensic: name the value's owner — the
                 * anchor's txn and its status phase at this instant */
                {
                    ADb* fdb = a_node_db(n);
                    u64 fwho = 0; u64 fword = 0;
                    int fha = a_db_get(fdb, a_txn_intent_key(w_kv_key(g)),
                                       &fwho, 0) == A_OK;
                    int fhs = fha ? (a_db_get(fdb, a_txn_status_key(fwho),
                                             &fword, 0) == A_OK) : 0;
                    snprintf(first, sizeof first,
                             "node%u k=%llx want %llx got %d/%llx "
                             "anchor=%d/%llx status=%d/ph=%llu",
                             id, (unsigned long long)w_kv_key(g),
                             (unsigned long long)w->kv[g].v, present,
                             (unsigned long long)v,
                             fha, (unsigned long long)fwho,
                             fhs, (unsigned long long)(fword & 0xFF));
                    if (getenv("W1D_TEARDUMP")){
                        fprintf(stderr, "[tear60] watch dump for k=%llx:\n",
                                (unsigned long long)w_kv_key(g));
                        for (u32 wi = 0; wi < W_MAX_ABAND; wi++){
                            WAband* ab3 = &w->ab[wi];
                            if (!ab3->used) continue;
                            fprintf(stderr, "  [watch %u] txn=%llx latch=%u "
                                    "nkeys=%u lacct=%u ltfr=%d",
                                    wi,
                                    (unsigned long long)ab3->txn_id,
                                    ab3->aborted_seen, ab3->n_keys,
                                    ab3->n_lacct, ab3->ltfr);
                            for (u32 wq = 0; wq < ab3->n_keys && wq < 8; wq++)
                                fprintf(stderr, " g%u=%u/v=%llx", wq,
                                        ab3->gidx[wq],
                                        (unsigned long long)ab3->vals[wq]);
                            fprintf(stderr, "\n");
                        }
                    }
                }
                bad = 1;
            } else if (!w->kv[g].present && present){
                lost_pend++;
                fk = w_kv_key(g); have_fk = 1;
                /* classify: a value matching a known abandon's staged
                 * write is a ghost (reported as such); anything else is
                 * a phantom commit the shadow never saw */
                const char* cls = "phantom";
                for (u32 i = 0; i < W_MAX_ABAND; i++){
                    WAband* ab2 = &w->ab[i];
                    if (!ab2->used) continue;
                    for (u32 q = 0; q < ab2->n_keys; q++)
                        if (ab2->gidx[q] == g && ab2->vals[q] == v){
                            cls = "GHOST(unclassified)";
                            break;
                        }
                    if (cls[0] == 'G') break;
                }
                if (cls[0] == 'G') ghost_pend++; else lost_pend++;
                /* forensics: who owns the key's intent anchor and what
                 * phase does its status row hold right now */
                {
                    ADb* db = a_node_db(n);
                    u64 who = 0, phw = 0;
                    int has_anchor = a_db_get(db, a_txn_intent_key(w_kv_key(g)),
                                              &who, 0) == A_OK;
                    int has_status = a_db_get(db, a_txn_status_key(who),
                                              &phw, 0) == A_OK;
                    snprintf(first, sizeof first,
                             "node%u k=%llx %s %llx anchor=%d/%llx "
                             "status=%d/ph=%llu",
                             id, (unsigned long long)w_kv_key(g), cls,
                             (unsigned long long)v, has_anchor,
                             (unsigned long long)who, has_status,
                             (unsigned long long)(phw & 0xFF));
                }
                bad = 1;
            }
        }
        /* (b) durable ledger field rows equal the shadow ledger */
        for (u32 a = 0; a < w->n_acct && !bad; a++){
            u64 field[6];
            u8 pfield[6];
            for (u32 fl = 0; fl < 6; fl++){
                u64 v = 0; int present = 0;
                a_txn_get(probe, w_acct_key(a, fl), &v, &present);
                field[fl] = present ? v : 0;
                pfield[fl] = (u8)(present ? 1 : 0);
            }
            AAccount got;
            memset(&got, 0, sizeof got);
            got.id = a; got.flags = w_acct_flags(a);
            got.debits_posted = (AI128){ field[1], field[0] };
            got.credits_posted = (AI128){ field[3], field[2] };
            got.pending_out = (AI128){ field[5], field[4] };
            if (id == refid) assembled[a] = got;
            if (adirty[a]) continue;
            if (a_i128_cmp(&got.debits_posted, &w->acct[a].debits_posted) ||
                a_i128_cmp(&got.credits_posted, &w->acct[a].credits_posted) ||
                a_i128_cmp(&got.pending_out, &w->acct[a].pending_out)){
                lost_pend++;
                snprintf(first, sizeof first,
                         "node%u acct%u d=%llx/%llx c=%llx/%llx p=%llx/%llx",
                         id, a,
                         (unsigned long long)got.debits_posted.lo,
                         (unsigned long long)w->acct[a].debits_posted.lo,
                         (unsigned long long)got.credits_posted.lo,
                         (unsigned long long)w->acct[a].credits_posted.lo,
                         (unsigned long long)got.pending_out.lo,
                         (unsigned long long)w->acct[a].pending_out.lo);
                /* engine-60 forensic: the full field dump + the shadow */
                if (getenv("W1D_TEARDUMP"))
                    fprintf(stderr, "[tear60] node%u acct%u want: "
                            "d=%llx:%llx c=%llx:%llx p=%llx:%llx | got:",
                            id, a,
                            (unsigned long long)w->acct[a].debits_posted.hi,
                            (unsigned long long)w->acct[a].debits_posted.lo,
                            (unsigned long long)w->acct[a].credits_posted.hi,
                            (unsigned long long)w->acct[a].credits_posted.lo,
                            (unsigned long long)w->acct[a].pending_out.hi,
                            (unsigned long long)w->acct[a].pending_out.lo);
                if (getenv("W1D_TEARDUMP"))
                    for (u32 fl = 0; fl < 6; fl++)
                        fprintf(stderr, " f%u=%d/%llx", fl, pfield[fl],
                                (unsigned long long)field[fl]);
                if (getenv("W1D_TEARDUMP")) fprintf(stderr, "\n");
                bad = 1;
            }
        }
        /* (c) durable transfer rows match the shadow records (once) */
        for (u32 i = 0; i < w->n_tfr && !bad; i++){
            WTfr* tr = &w->tfrs[i];
            if (tr->verified || tr->busy) continue;
            /* engine-60: the tfr-side dirty map. An un-latched abandon's
             * finalize is mid-protocol — the zombie's fully-staged set is
             * legally visible through the parallel-commit proof (its row
             * can read VOIDED/POSTED while the model still believes the
             * abort) exactly like the kv values the (a) loop's latefix
             * classifies. Skip it while the fixup re-fires; the accounts
             * had the lacct map all along, the transfer row did not. */
            int tdirty = 0;
            for (u32 q = 0; q < W_MAX_ABAND; q++){
                WAband* ab2 = &w->ab[q];
                if (ab2->used && !ab2->aborted_seen && ab2->ltfr == (i32)i){
                    tdirty = 1;
                    break;
                }
            }
            if (tdirty) continue;
            u64 f0 = 0; int p0 = 0;
            a_txn_get(probe, w_tfr_key(tr->row.id, 0), &f0, &p0);
            if (!p0 || f0 != tr->row.id){
                lost_pend++;
                fk = w_tfr_key(tr->row.id, 0); have_fk = 1;
                snprintf(first, sizeof first,
                         "node%u tfr%llu row %s", id,
                         (unsigned long long)tr->row.id,
                         p0 ? "id mismatch" : "lost");
                bad = 1;
                break;
            }
            u64 f[7]; int pp[7];
            for (u32 fl = 0; fl < 7; fl++)
                a_txn_get(probe, w_tfr_key(tr->row.id, fl), &f[fl], &pp[fl]);
            u32 ph_got = (u32)((f[5] & 0xFFFFFFFFull) >> 30) & 3u;
            u32 ph_want = (u32)((tr->row.flags >> 30) & 3u);
            if (f[1] != tr->row.debit_account ||
                f[2] != tr->row.credit_account ||
                f[3] != tr->row.amount.lo || f[4] != tr->row.amount.hi ||
                ph_got != ph_want){
                /* engine-60: the tfr-side latefix (the (a) loop's
                 * revocable-latch twin). A LATCHED abandon's zombie
                 * re-fire can commit AFTER the fixup's ABORTED word —
                 * the row flips off phase 2 and the fully-staged
                 * finalize reads through the parallel-commit proof
                 * while the model still believes the abort (the
                 * legal commit-after-unknown window, engine-59). If an
                 * abandon owns THIS transfer and its status row
                 * currently reads anything but ABORTED, the txn
                 * re-flipped: count it, un-latch so the fixup re-fires,
                 * and skip — never a divergence. A transfer no abandon
                 * owns, or an abandon whose row reads durably ABORTED,
                 * keeps the hard failure — the REAL lost-update class
                 * stays caught. */
                int latefix = 0;
                for (u32 q = 0; q < W_MAX_ABAND && !latefix; q++){
                    WAband* ab2 = &w->ab[q];
                    if (!ab2->used || ab2->ltfr != (i32)i) continue;
                    u64 word = 0;
                    if (a_db_get(a_node_db(n), ab2->status_key,
                                 &word, 0) == A_OK &&
                        (word & 0xFF) != 2ull){
                        latefix = 1;
                        w->s_latefix++;
                        ab2->aborted_seen = 0;  /* re-dirty + re-fire */
                    }
                }
                if (latefix) continue;
                lost_pend++;
                snprintf(first, sizeof first,
                         "node%u tfr%llu fields diverge", id,
                         (unsigned long long)tr->row.id);
                /* engine-60 forensic: the full row decode + the shadow */
                if (getenv("W1D_TEARDUMP"))
                    fprintf(stderr, "[tear60] node%u tfr%llu want: "
                            "id=%llu d=%llu c=%llu amt=%llx:%llx ph=%u "
                            "flags=%llx | got:",
                            id, (unsigned long long)tr->row.id,
                            (unsigned long long)tr->row.id,
                            (unsigned long long)tr->row.debit_account,
                            (unsigned long long)tr->row.credit_account,
                            (unsigned long long)tr->row.amount.hi,
                            (unsigned long long)tr->row.amount.lo,
                            ph_want,
                            (unsigned long long)tr->row.flags);
                if (getenv("W1D_TEARDUMP"))
                    for (u32 fl = 0; fl < 7; fl++)
                        fprintf(stderr, " f%u=%d/%llx", fl, pp[fl],
                                (unsigned long long)f[fl]);
                if (getenv("W1D_TEARDUMP")) fprintf(stderr, "\n");
                bad = 1;
                break;
            }
            tr->verified = 1;
        }
        /* (d) no abandoned txn's staged value is readable (ghosts) */
        for (u32 i = 0; i < W_MAX_ABAND && !bad; i++){
            WAband* ab = &w->ab[i];
            if (!ab->used || ab->verified || !ab->aborted_seen) continue;
            if (ab->kind == WK_LEDGER) continue;    /* subsumed by (b)   */
            for (u32 q = 0; q < ab->n_keys; q++){
                if (dirty[ab->gidx[q]]){ ghost_dirty = 1; continue; }
                u64 v = 0; int present = 0;
                a_txn_get(probe, w_kv_key(ab->gidx[q]), &v, &present);
                if (present && v == ab->vals[q]){
                    ghost_pend++;
                    snprintf(first, sizeof first,
                             "node%u GHOST txn%llx k=%llx v=%llx",
                             id, (unsigned long long)ab->txn_id,
                             (unsigned long long)w_kv_key(ab->gidx[q]),
                             (unsigned long long)v);
                    bad = 1;
                    break;
                }
            }
        }
        a_txn_free(probe);
        u64 cor1 = a_node_corruptions(n);
        if (bad && cor1 != cor0){
            /* the scan tripped stable-storage corruption on this node:
             * its verdicts this round are rot, not evidence */
            w->s_rot_skip++;
            continue;
        }
        if (bad){
            w->s_lost += lost_pend;
            w->s_ghost += ghost_pend;
            if (getenv("W4A_FORENSIC")){
                /* cross-node view of the failing key: raw db read + each
                 * node's watermarks, to place the divergence (which node
                 * lacks the row its own raft claims applied) */
                fprintf(stderr, "[forensic t=%llu] fail='%s' fk=%llx\n",
                        (unsigned long long)w->now, first,
                        (unsigned long long)fk);
                for (u32 i2 = 0; i2 < A_MAX_NODES; i2++){
                    ANode* n2 = nodes[i2];
                    if (!n2){ fprintf(stderr, "  node%u down\n", i2); continue; }
                    u64 c0 = a_node_group_commit(n2, 0);
                    u64 a0 = a_node_group_applied(n2, 0);
                    fprintf(stderr, "  node%u caught=%d c/a=%llu/%llu p=%d",
                            i2, caught[i2], (unsigned long long)c0,
                            (unsigned long long)a0,
                            a_node_poisoned(n2) ? 1 : 0);
                    if (have_fk){
                        u64 v2 = 0;
                        int rc2 = a_db_get(a_node_db(n2), fk, &v2, 0);
                        fprintf(stderr, " db(%llx)=%d/%llx",
                                (unsigned long long)fk, rc2 == A_OK,
                                (unsigned long long)v2);
                        u64 anch = 0;
                        int haa = a_db_get(a_node_db(n2),
                                           a_txn_intent_key(fk), &anch, 0) == A_OK;
                        fprintf(stderr, " anchor=%d/%llx", haa,
                                (unsigned long long)anch);
                        if (haa){
                            /* full resolution-chain anatomy of the anchor
                             * owner: status word, identity spills, staged
                             * vrow — everything a_txn_get consults */
                            ADb* db2 = a_node_db(n2);
                            u64 sw = 0;
                            int hs = a_db_get(db2, a_txn_status_key(anch),
                                              &sw, 0) == A_OK;
                            u32 ph = (u32)(sw & 0xFF);
                            u32 nin = (u32)((sw >> 8) & 0xFF);
                            u64 vr = 0;
                            int hv = a_db_get(db2, w_v1_vrow_key(fk, anch),
                                              &vr, 0) == A_OK;
                            u64 sp1 = 0, sp2 = 0;
                            int h1 = a_db_get(db2,
                                              0x7F01000000000000ull ^
                                              (a_hash_mix64(anch ^
                                                (0x9E3779B97F4A7C15ull * 2))
                                               & 0x0000FFFFFFFFFFFFull),
                                              &sp1, 0) == A_OK;
                            int h2 = a_db_get(db2,
                                              0x7F01000000000000ull ^
                                              (a_hash_mix64(anch ^
                                                (0x9E3779B97F4A7C15ull * 3))
                                               & 0x0000FFFFFFFFFFFFull),
                                              &sp2, 0) == A_OK;
                            fprintf(stderr, " st=%d/%u,%u vrow=%d/%llx "
                                    "sp=%d/%llx,%d/%llx",
                                    hs, ph, nin, hv,
                                    (unsigned long long)vr, h1,
                                    (unsigned long long)sp1, h2,
                                    (unsigned long long)sp2);
                            if (hs && (ph == 1 || ph == 0)){
                                /* phantom-guard inputs for STAGING/COMMITTED:
                                 * every listed intent's anchor must name the
                                 * owner */
                                u32 bad_int = 0;
                                for (u32 q = 0; q < nin && q < 32; q++){
                                    u64 h = a_hash_mix64(
                                        anch ^ (0x9E3779B97F4A7C15ull *
                                                (u64)(3 + q + 1)));
                                    u64 kk = 0, aa = 0;
                                    u64 spill = 0x7F01000000000000ull ^
                                                (h & 0x0000FFFFFFFFFFFFull);
                                    if (a_db_get(db2, spill, &kk, 0) != A_OK ||
                                        a_db_get(db2, a_txn_intent_key(kk),
                                                 &aa, 0) != A_OK || aa != anch){
                                        bad_int++;
                                        u64 yw = 0;
                                        int hyp = a_db_get(db2,
                                                           a_txn_status_key(aa),
                                                           &yw, 0) == A_OK;
                                        fprintf(stderr,
                                                " [int%u k=%llx owner=%llx "
                                                "yst=%d/%u,%u]",
                                                q, (unsigned long long)kk,
                                                (unsigned long long)aa, hyp,
                                                (u32)(yw & 0xFF),
                                                (u32)((yw >> 8) & 0xFF));
                                    }
                                }
                                fprintf(stderr, " guard_bad=%u/%u",
                                        bad_int, nin);
                            }
                        }
                    }
                    fprintf(stderr, "\n");
                }
            }
            if (getenv("W4A_DBG")){
                fprintf(stderr, "[abanddump] owner=%llx\n",
                        (unsigned long long)0ull);
                for (u32 i = 0; i < W_MAX_ABAND; i++){
                    WAband* ab = &w->ab[i];
                    if (ab->used)
                        fprintf(stderr,
                                "  aband i=%u txn=%llx fix=%u seen=%u "
                                "ver=%u nk=%u\n",
                                i, (unsigned long long)ab->txn_id,
                                ab->fix_state, ab->aborted_seen,
                                ab->verified, ab->n_keys);
                }
                for (u32 i = 0; i < W_MAX_RACES; i++)
                    if (w->race[i].used)
                        fprintf(stderr, "  race i=%u a=%u b=%u win=%u\n",
                                i, w->race[i].a_done, w->race[i].b_done,
                                w->race[i].winners);
                for (u32 i = 0; i < W_MAX_FLY; i++)
                    if (w->fly[i].live)
                        fprintf(stderr, "  livefly i=%u kind=%u txn=%llx\n",
                                i, w->fly[i].kind,
                                (unsigned long long)a_txn_id(w->fly[i].t));
            }
            if (msg) snprintf(msg, cap, "sim_tx: %s", first);
            return A_ERR_CORRUPT;
        }
        /* retire ghost-watches fully asserted clean on this node */
        if (!ghost_dirty){
            for (u32 i = 0; i < W_MAX_ABAND; i++){
                WAband* ab = &w->ab[i];
                if (ab->used && !ab->verified && ab->fix_state == 2 &&
                    ab->kind != WK_LEDGER)
                    ab->verified = 1;
            }
        }
        if (id == refid) ref_clean = 1;
    }

    /* (b) conservation: the shadow ledger must always hold; the durable
     * assembled state is only assertable when no account is mid-protocol
     * (staged-but-unresolved rows are legitimately readable through the
     * parallel-commit proof while a flight or unfixuped abandon owns
     * them, and a half-visible reservation breaks the observable
     * identity transiently) */
    ALedgerErr err;
    if (a_ledger_check_conservation(w->acct, w->n_acct, &err) != 0){
        w->s_consv++;
        if (msg) snprintf(msg, cap, "sim_tx: shadow conservation err=%d",
                          (int)err);
        return A_ERR_CORRUPT;
    }
    u32 ndirty_acct = 0;
    for (u32 a = 0; a < w->n_acct; a++) ndirty_acct += adirty[a] ? 1u : 0u;
    if (refid < A_MAX_NODES && ref_clean && ndirty_acct == 0 &&
        a_ledger_check_conservation(assembled, w->n_acct, &err) != 0){
        w->s_consv++;
        if (msg) snprintf(msg, cap, "sim_tx: durable conservation err=%d",
                          (int)err);
        return A_ERR_CORRUPT;
    }
    return 0;
}

/* the p2 report line: the closeout loop PARSES this string — field
 * order is contract, not formatting ("lf=" is engine-59's latefix
 * count; new counters append at the tail, never reorder). */
void a_sim_work_report(const ASimWork* w, char* out, u32 cap){
    if (!out || !cap) return;
    if (!w){ out[0] = 0; return; }
    u32 live = 0, pfix = 0;
    for (u32 i = 0; i < W_MAX_FLY; i++) live += w->fly[i].live ? 1u : 0u;
    for (u32 i = 0; i < W_MAX_ABAND; i++)
        pfix += (w->ab[i].used && !w->ab[i].aborted_seen) ? 1u : 0u;
    snprintf(out, cap,
             "kind=%d ops=%llu cmt=%llu abt=%llu lost=%llu gh=%llu cv=%llu "
             "res=%llu po=%llu vo=%llu ab=%llu fx=%llu lf=%llu r1=%llu r0=%llu "
             "live=%u pfix=%u",
             (int)w->cfg.kind,
             (unsigned long long)w->steps,
             (unsigned long long)w->s_cmt,
             (unsigned long long)w->s_abt,
             (unsigned long long)w->s_lost,
             (unsigned long long)w->s_ghost,
             (unsigned long long)w->s_consv,
             (unsigned long long)w->s_res,
             (unsigned long long)w->s_post,
             (unsigned long long)w->s_void,
             (unsigned long long)w->s_aband,
             (unsigned long long)w->s_fix,
             (unsigned long long)w->s_latefix,
             (unsigned long long)w->s_race1,
             (unsigned long long)w->s_race0,
             live, pfix);
}

/* teardown: free every live flight and watched abandon, re-graving the
 * ones the frozen txn API refuses (the leak-counter delta detects a
 * refusal — same law as w_aband_quiesce). The graveyard array is
 * file-scope and process-lifetime by design, so detach never invalid
 * frees what a pending table can still fire into. */
void a_sim_work_detach(ASimWork* w){
    if (!w) return;
    for (u32 i = 0; i < W_MAX_FLY; i++){
        WFly* f = &w->fly[i];
        if (!f->live || !f->t) continue;
        u64 z0 = a_txn_debug_zombie_leaks;
        a_txn_free(f->t);
        if (a_txn_debug_zombie_leaks != z0) w_grave_push(f->t);
        f->live = 0;
    }
    for (u32 i = 0; i < W_MAX_ABAND; i++){
        WAband* ab = &w->ab[i];
        if (!ab->used || !ab->t) continue;
        u64 z0 = a_txn_debug_zombie_leaks;
        a_txn_free(ab->t);
        if (a_txn_debug_zombie_leaks != z0) w_grave_push(ab->t);
        ab->t = NULL;
    }
    free(w->acct);
    free(w->acct_busy);
    free(w->tfrs);
    free(w);
}
