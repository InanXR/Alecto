/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CLUSTER_H
#define A_CLUSTER_H
#include "alecto.h"
#include "env.h"
#include "db.h"
#include "raft.h"
#include "transport.h"
#include "proto.h"
#include "twheel.h"

/* One Alecto node: a database (raft mode: the raft logs are the WAL), a raft
 * instance per shard group, and the reliable transport. Client ops (put/del/
 * get/scan) enter through the leader's group log, so every result reflects a
 * committed, replicated state — reads included (linearizable by log). */

typedef enum {
    CL_OP_PUT=0, CL_OP_DEL=1, CL_OP_GET=2, CL_OP_SCAN=3,   /* scan carries a query */
    CL_OP_PUT_V=4,        /* variable-width put: value bytes ride the entry */
} ClOp;

typedef struct AClusterCfg {
    u32 self_id;
    u32 n_nodes;            /* initial members: ids 0..n_nodes-1 */
    u32 n_groups;           /* shard groups */
    u64 election_us, heartbeat_us;
    u64 snap_threshold;     /* log entries before compaction */
    /* 0.0.2 A4 (with item 40): the snapshot policy dials, passed
     * straight to every group's ARaftCfg (0/0 = the engine defaults:
     * count falls back to snap_threshold, retention to 2x the count —
     * the plan's "log retention bounded at 2x the snapshot interval"
     * bound; see include/raft.h for the full contract). */
    u64 snap_count;         /* 0 = legacy snap_threshold trigger */
    u64 snap_retain;        /* 0 = 2x count; 1 = the old retain-nothing */
    /* 0.0.2 item 42 (lease formalization): the deployment's declared
     * clock-skew bound, passed to every group's ARaftCfg — the lease
     * grant math consumes it (a bound that meets the election window
     * disables the lease BY ARITHMETIC; see include/raft.h's SKEW
     * BOUND LAW). 0 = the 30 ms default margin alone. */
    u64 max_skew_us;
    u64 txn_retain_us;      /* B12 retention window (v2.1.2): resolved txns
                             * older than this (in the txn HLC domain) are
                             * eligible for the txn-band sweep. 0 = the
                             * engine default (include/txn.h). */
    u64 lease_ttl_us;       /* A1 (alpha wave-1): leader-lease reads. Passed
                              * straight to the raft (ARaftCfg semantics:
                              * 0 = engine default per the A1 chaos-gate
                              * verdict, 1 = lease OFF (ReadIndex only),
                              * N>1 = that TTL, clamped under
                              * election_us - A_RAFT_LEASE_MARGIN_US). */
    u32 ri_batch;           /* A1: max reads held per group's confirm
                              * round (the batching knob). 0 = default
                              * A_RI_QCAP (512); reads beyond the cap
                              * take the log path. */
    ADbCfg db;
} AClusterCfg;

typedef struct ANode ANode;

ANode* a_node_open(AEnv* env, const char* dir, const AClusterCfg* cfg);
void   a_node_close(ANode*);

/* ===== 0.0.2 w-sec (item 65): the Noise transport's node glue =====
 * Opt-in: an un-armed node is byte-identical to the pre-item tree.
 * Arm with the node's OWN X25519 static scalar; pin each peer's static
 * PUBLIC key (the zero-dep SPIFFE equivalent). The lower id initiates
 * the IK handshake; a wrong pin fails closed — no session, no payload
 * flow (the transport's own gate, proven in test_noise). */
int a_node_arm_noise(ANode* n, const u8 own_static_sk[32]);
int a_node_pin_noise(ANode* n, u32 peer_id, const u8 peer_static_pk[32]);
/* the transport's live-session query (the daemon's boot log line) */
int a_node_noise_ready(ANode* n, u32 peer_id);

/* transport ingress (raw datagram from src) */
void   a_node_input(ANode*, u32 src, const u8* buf, u32 len);
/* drive timers + retransmits */
void   a_node_tick(ANode*);
u64    a_node_next_event(ANode*);   /* earliest timer/tx timeout (0 if none) */

/* local client submit (used by sim clients + real client lib):
 * cb invoked with the encoded PM_CLIENT_RSP payload when the op completes */
typedef void (*AClientCb)(void* ctx, const ARMsg* rsp);
int  a_node_client_submit(ANode*, u32 client_id, u64 req_id, u8 op,
                          u64 k, u64 v, const char* qtext, AClientCb cb, void* ctx);

/* variable-width submit (v2.1): ONE raft entry carrying one op whose
 * value is `vlen` bytes (1..A_MAX_VLEN). Only CL_OP_PUT_V is valid;
 * same dedup / leader / session-row semantics as the fixed path; the
 * callback's rsp.v carries the applied value length. */
int  a_node_client_submit_v(ANode*, u32 client_id, u64 req_id, u8 op,
                            u64 k, const void* v, u32 vlen,
                            AClientCb cb, void* ctx);

/* admin */
int  a_node_change_member(ANode*, u32 node_id, int add);   /* all groups */
int  a_node_change_member_group(ANode*, u32 group, u32 node_id, int add);
/* 0.0.2 item 39: the learner path — the online add's catch-up half.
 * add_learner_group: replication without quorum rights (idempotent;
 * volatile leader state — re-issue after leader changes). promote_
 * learner_group: refuses A_ERR_BUSY while the learner trails the log
 * head by more than A_LEARNER_PROMOTE_LAG, then commits the
 * single-server config entry (Ongaro §4.2). */
int  a_node_add_learner_group(ANode*, u32 group, u32 node_id);
int  a_node_promote_learner_group(ANode*, u32 group, u32 node_id);
/* 0.0.2 A2: leadership transfer — the graceful-drain handoff (the
 * leader refuses new client proposals, catches the successor to the
 * log head, and pre-approves its immediate election; one election
 * window to complete or the leader resumes). */
int  a_node_transfer_leadership_group(ANode*, u32 group, u32 to);

/* apply observer (sim ground truth): called for each committed client op */
typedef void (*AApplyObs)(void* ctx, u32 group, u64 index, u8 op, u64 k, u64 v);
void a_node_set_observer(ANode*, void* ctx, AApplyObs fn);

/* introspection for sim/checker */
int  a_node_is_leader_of(ANode*, u32 group);
int  a_node_leader_ready(ANode*, u32 group);   /* leader whose term is
                                                * commit-established: safe to
                                                * run coordinator passes */
u32  a_node_leader_hint(ANode*, u32 group);
u64  a_node_group_commit(ANode*, u32 group);
u64  a_node_group_applied(ANode*, u32 group);
u64  a_node_group_term(ANode*, u32 group);
/* 0.0.2 item 39: membership introspection — the gate battery's
 * in-config check (voter vs learner vs stranger). */
int  a_node_in_config_group(ANode*, u32 group, u32 id);
/* 0.0.2 amendment A1 (pre-vote): election introspection — the rejoin
 * gate reads campaigns (real term bumps; an isolated node's delta must
 * be zero) and prevote_rounds (the disposable probes that ran instead;
 * > 0 proves the ladder is alive, not just quiet). */
u64  a_node_group_campaigns(ANode*, u32 group);
u64  a_node_group_prevotes(ANode*, u32 group);
/* 0.0.2 items 40+A6: the snapshot-catch-up gate's instruments —
 * chunks streamed, the peak concurrent streams (the storm cap's
 * proof), and the group's durable snapshot point. */
u64  a_node_snap_chunks(ANode*, u32 group);
u64  a_node_snap_stream_peak(ANode*, u32 group);
u64  a_node_snap_idx(ANode*, u32 group);
/* 0.0.2 A3 (follower flow control): the group's log-tail and window
 * bound instruments — the flow-control gate reads them (log length
 * and commit lag stay bounded under 10x speed skew). */
u64  a_node_group_last_index(ANode*, u32 group);
ADb* a_node_db(ANode*);
/* the replicated session-row (idempotence watermark) key: band mid +
 * client; one group's band is the whole space (half-width 2^63) */
u64  a_cluster_session_key(u32 n_groups, u32 gi, u32 client);
u32  a_node_shard_of(ANode*, u64 k);
void a_node_checkpoint(ANode*);
u64  a_node_corruptions(ANode*);
int  a_node_poisoned(ANode*);   /* fail-stop: local state diverged from the log */
int  a_node_is_open(ANode*);    /* B12 retention: is this ANode open? (a
                                 * closed node's ATxns are contractually
                                 * dead and do not block the sweep) */
void a_node_registry_reset(void);  /* harness part boundary (determinism) */
void a_node_stats(ANode*, u64* retx, u64* sent, u64* acked);
/* 0.0.2 item 38: the node's live transport peer-stream count — the
 * one-connection-per-pair gate's instrument (see transport.h). */
u32  a_node_xport_peers(ANode*);

/* A1 (alpha wave-1) read-path introspection (bench + gates):
 *   served   — GETs served off-log (single-member confirm, lease, or a
 *              confirmed ReadIndex round)
 *   rounds   — confirm rounds opened (barrier entries proposed)
 *   fallback — GETs serialized through the log (pre-A1 path)
 *   queued   — GETs currently waiting in a round */
void a_node_read_stats(ANode*, u64* served, u64* rounds, u64* fallback, u64* queued);
#endif
