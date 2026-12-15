/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_SIM_H
#define A_SIM_H
#include "alecto.h"
#include "env.h"
#include "cluster.h"
#include "check.h"
#include "transport.h"

/* Deterministic simulation kernel: a whole 5-node cluster + clients inside
 * one single-threaded discrete-event loop, driven by one 64-bit seed. All
 * non-determinism (clocks, rng, disk, network) is virtualized through AEnv.
 * Faults: asymmetric partitions, packet drop/dup/reorder, node kills
 * mid-fsync (unflushed buffers dropped, torn sectors), lying drive caches,
 * silent bit flips, clock skew, and joint-consensus membership churn. */

typedef struct ASimCfg {
    u64 seed;
    u32 n_nodes;          /* initial voters (ids 0..n-1) */
    u32 n_groups;
    u32 n_clients;
    u64 vduration_us;     /* virtual run length */
    u64 think_us;         /* client think time */
    u64 op_timeout_us;    /* client retry timeout */
    u64 election_us;      /* raft election timeout (default 500ms) */
    u64 heartbeat_us;     /* raft heartbeat interval (default 150ms) */
    u64 key_space;        /* keys uniform in [0, key_space) */
    int allow_scans;      /* 10% of ops become SCAN queries */
    u32 pool_pages;       /* per-node buffer pool pages */
    u64 snap_threshold;
    /* fault rates (mean intervals in virtual us; 0 disables) */
    u64 kill_interval, restart_min, restart_max;
    u64 part_interval, part_min, part_max;
    u64 flip_interval;
    u64 lie_interval, lie_min, lie_max;      /* lying drive caches */
    u64 skew_interval;                       /* clock skew drifts */
    /* 0.0.2 item 42: the skew fault's RANGE (default +/-2 ms, the
     * alpha's calibration). The item's gate runs the chaos engine at
     * +/-500 ms — the extreme-skew fault class — against both read
     * modes (tests/test_lease_skew.c drives this field). */
    u64 skew_range_us;
    u64 member_interval;                     /* membership churn */
    u32 pkt_drop_pct, pkt_dup_pct;
    u32 net_latency_min_us, net_latency_max_us;
    int verbose;
    /* 0.0.2 amendment A1 (pre-vote): the scripted-fault selector.
     * 0 = the classic chaos engine (kill/partition/rot/lie/skew/member
     * churn at the cfg's fault intervals — every existing gate runs
     * this shape, byte-identical). 1 = the REJOIN scenario: all random
     * faults suppressed; a deterministic two-phase script (isolate a
     * follower, heal, settle; isolate a leader, heal, settle) drives
     * the exact "rejoining server" class the amendment exists for,
     * and the run's stats carry the storm/unseat verdicts. */
    u32 scenario;
} ASimCfg;

typedef struct ASimStats {
    u64 events, pkt_delivered, pkt_dropped, pkt_duplicated;
    u64 crashes, restarts, partitions, bitflips, lies, skew_events, member_changes;
    u64 client_ops, client_acked, client_timeouts, client_retries;
    u64 elections;              /* summed across groups */
    u32 caught_up;              /* members at max commit at final check */
    u64 commits_observed;
    u64 disk_reads, disk_writes, disk_flushes;
    u64 jit_compiles;
    /* ---- 0.0.2 amendment A1 (pre-vote): the rejoin scenario's verdict
     * counters (zero in every classic-chaos run; the scenario fills them) */
    u64 election_storms;   /* REAL campaigns (term bumps) started by an
                            * ISOLATED node during its partition — pre-vote
                            * must hold this at exactly zero */
    u64 rejoin_unseats;    /* healthy-leader changes across a heal window
                            * (leader id or term moved while the baseline
                            * leader stayed alive and connected) */
    u64 prevote_rounds;    /* sum of the disposable probe rounds the cluster
                            * ran (the machinery-alive proof) */
    u64 scenario_done;    /* 1 = the scripted scenario completed all
                            * phases (a stalled scenario must not read
                            * as a quiet pass) */
} ASimStats;

typedef struct ASim ASim;

ASim*  a_sim_new(const ASimCfg* cfg);
void   a_sim_free(ASim*);

/* run to completion (vduration), then check + report.
 * returns 0 = PASS, 1 = linearizability violation, 2 = lost acked writes,
 * 3 = state divergence/silent corruption, 4 = internal error */
int    a_sim_run(ASim*);

const ASimStats* a_sim_stats(ASim*);
u64    a_sim_checkpoint_hash(ASim*);   /* state digest for repro verification */
AChecker* a_sim_checker(ASim*);
ANode** a_sim_nodes(ASim*);        /* indexed by node id; NULL if down */

void a_sim_cfg_defaults(ASimCfg* c, u64 seed, u64 vhours_x10);
#endif
