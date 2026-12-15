/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_RAFT_H
#define A_RAFT_H
#include "alecto.h"
#include "env.h"
#include "proto.h"
#include "twheel.h"

/* Raft, one instance per group. Log durability: WAL-framed file records
 * (CRC32C each); term/vote/membership/commit-hint in double-buffered meta
 * blocks. Membership changes via joint consensus: a phase-1 ENT_CONFIG
 * carries (C_old ++ C_new, |C_old|) and activates the joint state (elections
 * and commits then need majorities in BOTH sets); the leader then appends a
 * phase-2 ENT_CONFIG carrying C_new alone, collapsing to single config.
 *
 * 0.0.2 AMENDMENT A1 — PRE-VOTE + CHECK-QUORUM (the liveness half):
 * Raft without a pre-election phase does not guarantee liveness under
 * rejoining servers: a node isolated behind a partition hits its
 * election deadline, and the pre-amendment campaign PERSISTED a new
 * term on every attempt — the node's term climbed with nobody else
 * adopting it, and the healed partition delivered a term-bomb that
 * unseated a perfectly healthy leader (the "election storm" the
 * availability-mode literature catalogs; decentralizedthoughts'
 * liveness proof requires the fix). The amendment adds two laws:
 *
 *   PRE-VOTE  — a would-be candidate first runs a DISPOSABLE
 *     PM_PREVOTE round at term+1 (nothing persisted, no state change
 *     on either side). Only a quorum of grants starts the real
 *     campaign, so a node that cannot reach a quorum can NEVER
 *     inflate its term; the healed rejoiner arrives at the cluster's
 *     own term and simply adopts the healthy leader. The grant rule
 *     mirrors the real vote exactly — the §3.6.2 deny windows
 *     (leader contact / quorum-anchored leadership), the
 *     up-to-dateness check, the resync refusal — because a pre-vote
 *     the deny windows do not gate would launder a real election the
 *     deny exists to block, and the inflated term would return.
 *
 *   CHECK-QUORUM — a leader that has not re-proven a quorum (fresh
 *     accepts from a majority of every config set) within one
 *     election_us steps down on its own. The quorum anchor
 *     (alpha-consensus-01) already tracked exactly this evidence for
 *     the vote-deny; the amendment makes its expiry DO something: a
 *     partitioned leader demotes itself instead of zombie-heartbeating
 *     a half-cluster, and its own pre-vote (blocked by the partition)
 *     keeps its term flat until the heal. Liveness bound: a leader
 *     that loses its quorum is gone within one election_us; a leader
 *     that keeps it keeps serving. Single-member groups are exempt
 *     (their leader is the quorum; the B15 self-election law holds). */

typedef enum { RAFT_FOLLOWER=0, RAFT_CANDIDATE, RAFT_LEADER,
               RAFT_PRE_CANDIDATE } RaftState;

typedef struct ARaftMember { u32 ids[A_MAX_NODES]; u32 n; } ARaftMember;
typedef struct ARaftCfgSet { ARaftMember a, b; int joint; } ARaftCfgSet;

enum { ENT_NORMAL=0, ENT_CONFIG=1 };

typedef struct ARaftEnt {
    u64 term, index;
    u8  type;
    u8  n_ops;
    AWalOp ops[A_MAX_OPS];
    u32 cfg_n, cfg_old_n;          /* ENT_CONFIG: cfg[] = old ++ new */
    u32 cfg[2*A_MAX_NODES];
    u32 vlen;                      /* v2.1 variable-width op: vlen>0 means
                                    * exactly one op whose value is vdata[]
                                    * (inline, copied with the entry) */
    u8  vdata[A_MAX_VLEN];
} ARaftEnt;

typedef struct ARaftCfg {
    u32 self_id;
    u32 group;
    u64 election_us, heartbeat_us;
    u64 snap_threshold;
    /* ---- 0.0.2 A4 (attached to item 40): the snapshot/compaction
     * POLICY as config — etcd's snapshot-count pattern. The trigger
     * and the retention are SEPARATE dials:
     *   snap_count   — entries accumulated since the last snapshot
     *                 before the next builds (0 = the engine default:
     *                 the legacy snap_threshold value — the old
     *                 single-knob configs keep their exact trigger).
     *   snap_retain  — how many APPLIED entries the log KEEPS past the
     *                 new snapshot point (0 = the engine default:
     *                 2 x the count — the plan's own bound, "log
     *                 retention bounded at 2x the snapshot interval").
     *                 Retention is the recovery-time dial: a follower
     *                 that lags less than the retention resyncs from
     *                 the LOG (fast, incremental) instead of a full
     *                 snapshot (slower, whole-state); the price is the
     *                 log's memory/WAL footprint, bounded at 3x the
     *                 count by construction. The old behavior (compact
     *                 everything applied, retention zero) is
     *                 snap_retain=1 — the one value that keeps
     *                 nothing but the tail. */
    u64 snap_count;
    u64 snap_retain;
    /* 0.0.2 item 42 (lease formalization): the deployment's declared
     * clock-skew bound — the lease grant math consumes it (the clamp
     * at resolve_lease_ttl); 0 = the default margin alone. See the
     * SKEW BOUND LAW at A_RAFT_LEASE_MARGIN_US. */
    u64 max_skew_us;
    u64 lease_ttl_us;   /* A1 (alpha wave-1): leader-lease reads. 0 = the
                         * cluster-layer engine default; 1 = lease OFF
                         * (ReadIndex only); N>1 = that TTL, clamped to
                         * election_us - A_RAFT_LEASE_MARGIN (a TTL that
                         * cannot be proven inside the followers' earliest
                         * election window is never granted). */
} ARaftCfg;

/* A1 (alpha wave-1) — the off-log read path.
 *
 * ReadIndex: one confirm round per read BATCH. The round proposes a
 * barrier entry (an ENT_NORMAL no-op, exactly the become_leader shape)
 * and treats its quorum acceptance as the leadership confirmation:
 * an accept carrying match >= the barrier's index can only be a reply
 * to a message that carried that entry — a message the leader sent at
 * or after the round began — and an accept at the current term proves
 * the accepting follower had not moved to a higher term when it
 * processed it. This transport's empty heartbeats carry no round
 * identity (the AppendRep payload is term/match/reject only), so the
 * barrier's freshly-allocated index IS the round id: no wire change,
 * no reply-staleness window. The reply must be >= commit_index at
 * confirm time (match >= barrier index > commit_index at begin), and
 * reads serve only after commit_index has advanced to the barrier —
 * i.e. from the fully applied state at the confirmed point.
 *
 * Lease: after a round confirms, reads may serve directly from applied
 * state until leader-clock now < lease_until = barrier_propose_time +
 * ttl, ttl <= election_us - A_RAFT_LEASE_MARGIN. The margin covers the
 * follower-side clock skew budget and the accept/observation lag; a
 * leader-clock step (a backward jump, or a timer fire beyond slop)
 * breaks the lease on the spot — the next read re-opens a round.
 * FAIL-SAFE LAW: whenever the lease cannot be proven unexpired, the
 * read falls back to the ReadIndex round. Never a stale read for
 * speed. */
#define A_RAFT_LEASE_MARGIN_US 30000ull
#define A_RAFT_CLOCK_SLOP_US   25000ull
/* ---- 0.0.2 item 42 (lease formalization): THE SKEW BOUND LAW --------
 * The lease proof grants reads until (barrier propose + ttl) on the
 * LEADER's clock while every follower's election window runs on ITS OWN
 * clock. The proof's arithmetic holds iff the followers' clocks cannot
 * run AHEAD of the leader's by more than the margin: a follower skewed
 * +S challenges S earlier in real time than the leader's clock admits,
 * so the grantable TTL is clamped to
 *
 *     election_us - (A_RAFT_LEASE_MARGIN_US + max_skew_us)
 *
 * where max_skew_us is the DEPLOYMENT'S declared clock-skew bound (the
 * cluster config, ARaftCfg.max_skew_us; 0 = the 30 ms default margin
 * alone — the alpha's calibrated regime, sim skew ±2 ms). THE LAW THE
 * MATH ENFORCES: when the declared skew meets or exceeds the election
 * window minus the margin, the clamp resolves to ZERO — the lease
 * cannot be granted, lease reads turn OFF by themselves, and every
 * read takes the always-correct ReadIndex round. The item's gate
 * ("linearizability zero violations at +/-500 ms skew, both read
 * modes") is exactly this: at a 500 ms declared skew bound the
 * lease-on configuration degenerates to ReadIndex by CONSTRUCTION and
 * both modes hold zero (the fallback is not a behavior toggle, it is
 * arithmetic — a deployment cannot misconfigure itself into a stale
 * read, only into a slower one). */


/* 0.0.2 A6 (attached to item 40): the CATCH-UP STORM CONTROL — the
 * leader's cap on CONCURRENT snapshot transfers. Without it, N learners
 * joining at once each open a whole-state stream (the leader memcpy's
 * its snapshot per 1 KiB chunk per stream): 8 simultaneous catch-ups
 * are 8x the read I/O against the same admission budget every client
 * op and every heartbeat draws from. The cap serializes stream
 * ADMISSION (a stream holds its slot until EOF flips it to the log
 * path); waiting learners retry on every heartbeat — the wait is
 * bounded by the transfers ahead, and the log path is never gated
 * (only streams below the snapshot base take slots). */
#define A_SNAP_XFER_CAP 2

/* a_raft_read_begin outcomes */
enum {
    A_RAFT_READ_SERVE = 0,    /* linearizable now: serve from applied state */
    A_RAFT_READ_ROUND = 1,    /* a confirm round is (now) in flight: queue */
    A_RAFT_READ_FALLBACK = 2, /* not leader / term not established / resync:
                               * serialize the read through the log */
};

typedef struct ARaftIO {
    void* ctx;
    int (*persist_meta)(void* ctx, u64 term, u32 voted_for, u64 commit_hint,
                        const ARaftCfgSet* cfg, u64 snap_idx, u64 snap_term);
    int (*persist_entries)(void* ctx, const ARaftEnt* ents, u32 n);
    int (*persist_staged)(void* ctx, const ARaftEnt* ents, u32 n);
                           /* alpha (the m3/Part-E flush-count law): append
                            * WITHOUT the durability barrier — the leader's
                            * propose path stages bursts, and one
                            * persist_commit flush covers the whole batch
                            * before commit may pass it. Commit is gated on
                            * r->durable_upto; an entry is never counted
                            * for quorum, applied, or acked before its WAL
                            * record is flushed. Followers and every rare
                            * leader-side entry (no-op at election, config
                            * changes, compaction tails) keep the flushing
                            * persist_entries form — a follower's accept IS
                            * its durability claim. */
    int (*persist_commit)(void* ctx);   /* flush the staged WAL records */
    int (*apply)(void* ctx, const ARaftEnt* e);
    int (*snapshot_build)(void* ctx, u64 idx, u64 term);   /* state at (idx,term) */
    int (*log_reset)(void* ctx);   /* compaction covered the old log: rotate the WAL */
    void (*poison)(void* ctx, u32 group);
                             /* the node's applied prefix diverged from the
                              * cluster (phantom commit): fail-stop. The
                              * restart's replay-conflict reset then wipes the
                              * group and the leader resyncs it via snapshot. */
    int (*snapshot_install)(void* ctx, const ARMsg* chunk, u64* next_off);
                            /* A_OK when complete; *next_off = assembled offset
                             * (the leader must never ack past a dropped chunk) */
    int (*snapshot_read)(void* ctx, u64 off, u8* buf, u32* len); /* latest snapshot */
    int (*send)(void* ctx, u32 to, ARMsg* m);   /* group is stamped by the sender */
} ARaftIO;

typedef struct ARaft {
    ARaftCfg cfg;
    ARaftIO io;
    AEnv* env;
    ARng* rng;
    ATimers* timers;

    u64 current_term;
    u32 voted_for;
    u64 snap_idx, snap_term;
    ARaftCfgSet cfgs;

    RaftState state;
    u32 leader_hint;
    u64 commit_index, last_applied;
    /* ---- 0.0.2 item 39 (membership 2.0): the learner set -----------
     * Learners receive REPLICATION but never vote, never campaign
     * (is_voter consults the config sets), and never count in any
     * quorum (votes_quorum / count_matched / ri_quorum iterate the
     * config members only) — the catch-up half of the online add:
     * the leader streams entries and snapshots to the joining node
     * while the COMMIT QUORUM is untouched, and the promote (the
     * single-server config change, Ongaro §4.2) happens only once the
     * learner is within A_LEARNER_PROMOTE_LAG of the log head — a
     * voter that enters the quorum already carrying the data.
     *
     * DURABILITY CONTRACT (documented): the learner list is VOLATILE
     * leader state — it is NOT part of the replicated config (no wire
     * format, no meta field, no config-entry payload). A leader change
     * or restart drops it; the operator's add-learner call is
     * IDEMPOTENT and re-issues at the new leader (the sim's churn
     * drive and the daemon's admin surface both do exactly this). The
     * PROMOTED voter is durable — it rides a committed config entry
     * like every other membership fact. */
    ARaftMember learners;
    u64 match_leader;      /* follower: highest log index VERIFIED against the
                            * live leader (accepted AppendEntries prev/batch,
                            * or a snapshot install). The leader's commit
                            * field may only advance commit_index up to here;
                            * clamping to our own log tail instead applied a
                            * deposed leader's stale uncommitted suffix as
                            * committed — a content fork at equal commit
                            * index (B1, v2.1.2). */
    int resync_needed;   /* group state was reset (divergence): no campaigns,
                          * no votes, no client service until a leader snapshot
                          * reinstalls the data */
    u32 votes[A_MAX_NODES/32+1];
    /* alpha-consensus-02 (the forensic: the old contiguous ARaftEnt array
     * doubled by realloc — at a 65536-entry log that is a fresh 314MB
     * contiguous region per node, 3x that transiently across a 3-node
     * process, and the VA cap fails it as A_ERR_NOMEM at the exact
     * doubling boundary → the apply/persist-path fail-stop). The paged
     * log grows one 64-entry page (322KB) at a time; the pointer table
     * doubles instead (8B slots). Entry positions are relative to the
     * window start (snap_idx+1); all access goes through log_at(). */
#define A_LOG_PAGE 64
    ARaftEnt** log_pages;  /* [pos/A_LOG_PAGE][pos%A_LOG_PAGE] */
    u32 log_page_cap;      /* allocated pointer slots */
    u32 log_pages_n;       /* materialized pages */
    u32 log_n;
    int timers_owned;      /* 0 when the heap is shared (node-owned) */
    u64 next_index[A_MAX_NODES], match_index[A_MAX_NODES];
    /* leader: highest log index carried by the ONE unacked AppendReq in
     * flight to this peer (transport delivers in order). New entries
     * wait for its reply instead of re-sending overlapping prefixes —
     * without this each AppendRep/propose triggers an overlapping
     * 16-entry frame and a follower WAL flush per frame (the SMR
     * preload storm the per-frame piggyback-ack fix exposed). */
    u64 sent_upto[A_MAX_NODES];
    u64 snap_off[A_MAX_NODES];     /* leader: snapshot send progress */
    u64 election_deadline;         /* follower: earliest allowed election */
    u64 elections_won;
    u64 noop_seq;
    /* ---- 0.0.2 amendment A1 (pre-vote): the disposable campaign ------- */
    u64 pre_term;        /* the prospective term this pre-vote round runs
                          * at (current_term + 1, frozen at round start);
                          * replies are matched against it */
    u64 pre_open_us;     /* 0.0.2 A1 (the seed-7 forensic): when THIS
                          * round opened. A grant is evidence about the
                          * ROUND'S PRESENT — "right now, with my log as
                          * it stands and your windows as they stand, you
                          * would win" — and a reply that crawled through
                          * a congested transport for many seconds is a
                          * statement about a world that has since moved
                          * (the rejoin gate caught a 65-second-stale
                          * grant completing a round whose request went
                          * out a full minute earlier, electing a
                          * long-behind rejoiner over a healthy leader).
                          * Grants older than one election window than
                          * the round's opening are dead letters: the
                          * retry round re-solicits them, and the
                          * responder re-evaluates against the CURRENT
                          * deny windows and log state — the re-ask is
                          * free and the re-answer is the only one that
                          * means anything. */
    u64 prevote_rounds;  /* introspection: pre-vote rounds opened (the
                          * retry loop re-runs the round at every election
                          * deadline while the quorum stays unreachable —
                          * term-flat retries are the amendment's whole
                          * point, and the counter is how the rejoin gate
                          * proves the machinery actually ran) */
    u64 campaigns;       /* introspection: REAL elections started (the
                          * term actually bumped and persisted). The
                          * election-storm gate reads this: an isolated
                          * node's campaign delta across a partition must
                          * be zero — pre-vote rounds are not campaigns */
    u64 term_ready_idx;   /* leader: index of this term's commit-establishing
                           * no-op. The leader is client-ready only once
                           * commit_index reaches it: before that its local
                           * db still reflects the stale durable commit hint
                           * while its writes land in the fresh term, so
                           * stage-time reads manufactured claims about a
                           * world 1000 entries old (B1 v2.1.2 residual:
                           * the k=97 stale re-publish clobber). */

    /* ---- A1 (alpha wave-1): the read confirm round + the lease ------- */
    u64 ri_index;         /* the round's barrier entry index; 0 = idle */
    u64 ri_term;          /* term the round opened in (stale rounds die) */
    u64 ri_begin_t;       /* leader clock at barrier propose (lease base) */
    u32 ri_acked[A_MAX_NODES/32+1];
    int ri_confirmed;     /* quorum accepted the barrier at ri_term */
    u64 ri_rounds;        /* introspection: rounds opened (barrier entries) */
    u64 lease_until;      /* leader clock: reads may serve before this */
    u64 lease_ttl;        /* resolved effective TTL (0 = lease off) */
    u64 clock_last;       /* jump detection: last env->now_us observed */
    u64 timer_target;     /* scheduled tick fire time (forward-jump check) */
    u64 leader_seen_us;   /* A1 vote-deny anchor: last valid leader
                            * contact (AppendReq at the current term);
                            * 0 = never heard from a leader */
    u64 quorum_seen_us;   /* A1 vote-deny anchor (the leader, alpha-consensus-01):
                            * last QUORUM-CONFIRMED contact — the election win,
                            * then the last arriving accept that completed a
                            * fresh quorum count. A leader that cannot prove a
                            * contact within election_us stops denying higher-
                            * term challengers and lets the cluster replace it
                            * (the liveness wedge); a leader that keeps its
                            * quorum keeps denying (the lease proof's leg). */
    u64 ack_us[A_MAX_NODES]; /* per-member: arrival time of its last AppendRep
                            * accept at this term (the quorum anchor's
                            * freshness evidence) */
    u64 durable_upto;     /* alpha (group-persist): highest log index whose WAL
                            * record is FLUSHED. advance_commit may not set
                            * commit_index past an index above this. */
    u64 staged_top;       /* highest index appended via the staged (unflushed)
                            * propose path; after a successful persist_commit
                            * flush it becomes durable_upto */
    /* ---- 0.0.2 A6 (catch-up storm control): the active snapshot-
     * stream census + the chunk counter (the gate's instruments). A
     * peer holds a stream slot iff it is below the snapshot base AND
     * its transfer has begun (snap_off > 0, next_index <= snap_idx);
     * send_append_or_snapshot admits new streams only under
     * A_SNAP_XFER_CAP, and the peak is what the storm gate reads. */
    u64 snap_chunks;      /* introspection: PM_SNAP_REQ chunks sent */
    u64 snap_stream_peak; /* introspection: max concurrent streams seen */
    u8  snap_open[A_MAX_NODES]; /* 0.0.2 A6: the SEND-side admission
                                 * marker — snap_off[] is ACK progress,
                                 * so a census keyed on it admitted a
                                 * whole storm in the window before the
                                 * first chunk's ack returned (measured:
                                 * peak 6 against a cap of 2). snap_open
                                 * is set at first-chunk SEND and cleared
                                 * at EOF (the flip to the log path), at
                                 * the follower-ahead abort, and on the
                                 * become_leader reset — the census the
                                 * cap actually enforces. */
    /* ---- 0.0.2 A2 (leadership transfer): the planned handoff -------
     * The leader-side state: transfer_to names the chosen successor and
     * DRAINS the leader (propose refuses A_ERR_BUSY — in-flight entries
     * keep committing; the leader stays leader until the successor's
     * higher term arrives). The successor receives PM_TIMEOUT_NOW once
     * its match_index reaches the leader's last (a lagging successor
     * would lose the immediate election or win stale — the transfer
     * catches it up first). The OLD leader's vote-deny has a transfer
     * exception: it GRANTS the successor's RequestVote (the handoff IS
     * the pre-approval) and adopts the term — without the exception the
     * §3.6.2 deny would block the transfer inside the leader's own
     * quorum window. transfer_deadline bounds the whole operation: a
     * successor that never catches up (or died) aborts the transfer and
     * the leader resumes serving — liveness over ceremony. */
    u32 transfer_to;            /* 0 = no transfer in flight */
    u64 transfer_deadline;      /* abort the drain and resume here */
} ARaft;

void a_raft_init(ARaft* r, AEnv* env, const ARaftCfg* cfg, ARaftIO io,
                 u64 term, u32 voted_for, u64 commit_hint, u64 snap_idx, u64 snap_term,
                 const ARaftCfgSet* cfgs);
void a_raft_free(ARaft* r);
void a_raft_persist_meta(ARaft*);   /* flush meta (used by divergence reset) */
void a_raft_mark_resync(ARaft*);     /* divergence reset: await snapshot */
int  a_raft_load_entry(ARaft* r, const ARaftEnt* e);   /* recovery:
                                                         * A_OK | A_ERR_DIVERGED */
void a_raft_start(ARaft* r);                            /* schedule first timer */

void a_raft_tick(ARaft* r, u64 now);
void a_raft_handle(ARaft* r, u32 src, const ARMsg* m);
int  a_raft_propose(ARaft* r, const AWalOp* ops, u32 n_ops);
int  a_raft_propose_v(ARaft* r, const AWalOp* ops, u32 n_ops,
                       const void* v, u32 vlen);   /* variable-width op:
                                    * one entry, n_ops==1, value carried
                                    * inside the entry (v2.1) */
int  a_raft_change_member(ARaft* r, u32 node_id, int add);
/* ---- 0.0.2 A2: leadership transfer (the planned handoff) ----------
 * The graceful-drain fast path: the leader chooses its successor,
 * refuses new client proposals (the drain), catches the successor up,
 * and hands the term over in one round trip (PM_TIMEOUT_NOW — the
 * successor's election is pre-approved; the old leader's vote-deny
 * carries the exception that grants it). A transfer that cannot
 * complete inside one election window aborts and the leader resumes
 * serving. The gate: drain under load, zero unavailable writes, the
 * handoff faster than any timeout election. */
int  a_raft_transfer_leadership(ARaft* r, u32 to);

/* 0.0.2 item 39: the catch-up-enough bar for learner promotion. Eight
 * entries is one replication frame at the pack-16 shape — a promote at
 * this lag enters the voter into the quorum carrying all but one frame
 * of the log, and the normal replication path closes the gap at
 * network speed (the new voter acks indices as it receives them; no
 * commit stalls on the promote). */
#define A_LEARNER_PROMOTE_LAG 8
/* ---- 0.0.2 item 39 (membership 2.0): the online add, catch-up first */
/* Register `node_id` as a LEARNER on this leader: replication flows to
 * it (entries + snapshot streams — the same send_append_or_snapshot
 * path voters use), no quorum anywhere counts it. Idempotent. The
 * learner list is volatile leader state (see the ARaft field comment):
 * re-issue after leader changes/restarts. */
int  a_raft_add_learner(ARaft* r, u32 node_id);
/* Promote a learner to voter via the SINGLE-SERVER config change
 * (Ongaro §4.2.2: one entry, C_new alone, no joint window — any two
 * majorities of configs differing by one server intersect, so the
 * two-phase machinery is unnecessary for the exposed API and remains
 * only to replay historical joint entries). Refuses A_ERR_BUSY while
 * the learner trails the log head by more than A_LEARNER_PROMOTE_LAG —
 * the caller retries; the quorum never stalls behind a cold node. */
int  a_raft_promote_learner(ARaft* r, u32 node_id);
/* The caught-up-enough check the promote gate uses (introspection for
 * the admin surface + the gate battery). */
int  a_raft_learner_caught_up(ARaft* r, u32 node_id);

u64  a_raft_last_index(ARaft* r);
u64  a_raft_first_index(ARaft* r);
int  a_raft_is_leader(ARaft* r);
u64  a_raft_term(ARaft* r);
u64  a_raft_commit_index(ARaft* r);
u64  a_raft_applied_index(ARaft* r);
u32  a_raft_quorum_of(const ARaftMember* m);
int  a_raft_in_config(ARaft* r, u32 id);

/* ---- A1 (alpha wave-1): the off-log read path ---------------------- */
/* Begin (or join) a read. A_RAFT_READ_SERVE: the caller may serve from
 * applied state right now (single-member leadership, or a lease that is
 * proven unexpired). A_RAFT_READ_ROUND: a confirm round is in flight;
 * the caller queues the read and polls a_raft_read_confirm after every
 * raft event. A_RAFT_READ_FALLBACK: serialize the read through the log
 * (the pre-A1 path). */
int  a_raft_read_begin(ARaft* r);
/* 1: the round confirmed — *read_index is the linearization barrier,
 *     the caller serves queued reads from applied state, then calls
 *     a_raft_read_close. 0: round still pending. -1: the round is dead
 *     (deposed / term changed) — drain the queue via the log path. */
int  a_raft_read_confirm(ARaft* r, u64* read_index);
/* Close the served round: the next read opens a fresh one. */
void a_raft_read_close(ARaft* r);
/* Introspection: reads servable without a round right now (lease live). */
int  a_raft_read_lease_valid(ARaft* r);
#endif
