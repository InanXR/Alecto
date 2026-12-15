/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 4B battery: sim_dbsp — protocol-aware deterministic
 * chaos for DBSP incremental views + local-first sync.
 *
 * Standalone main. Deterministic: every stream derives from argv[1]
 * (default 1) via a_rng_seed / a_env_sim_new — no time(), no rand().
 * Exit 0 on pass; last line "test_sim_dbsp: N/N passed".
 *
 * HARNESS PATTERN (reported friction: src/sim/sim.c at 76ae6ca does not
 * yet invoke the a_sim_work_* hooks or implement a_sim_work_node/rng/
 * now, so this test IS the driver): a 5-node, 2-group raft cluster is
 * built from the public primitives (a_env_sim_new + a_node_open + a
 * send-hook packet pump — the tests/test_dbsp.c wave-2D pattern), with
 * the kernel's fault model reproduced at its own cadence: node kills
 * mid-fsync (torn/lying drive caches via the public ASimFile controls),
 * asymmetric partitions, packet drop/dup, silent bit flips, clock skew.
 * Raft apply events are relayed to the workload through
 * a_simw4_dbsp_observe() from per-node observers (re-installed on every
 * restart — the observer the future kernel will chain), and the
 * workload is stepped at its cadence and checked at every settle.
 *
 * The client loop mirrors the sim's: think, fire, redirect-chase
 * (NOT_LEADER hints only — those never proposed, so retrying the same
 * (client, req) is zombie-free), timeout-abandon (never retransmit a
 * proposed op — the CDC feed must see each raft index exactly once).
 *
 * Battery:
 *   1. NO_CDC: pure DBSP delta-vs-batch differential, 10k random op
 *      batches (put/del/update/over-delete, multi-op batches), zero
 *      mismatches, no cluster.
 *   2..5. Seeds base..base+3 @ 0.1 v-h: views match shadow after every
 *      settle; sync streams exact; reconnects exact. Report per-seed
 *      view/commit counts.
 *   6. One seed @ 0.5 v-h stretch.
 *   7. Determinism: same seed twice -> identical reports + digests.
 *
 * argv: [seed] [vh_x10_units] [scope]
 *   scope: full (default) | dev (no stretch) | san (T1 + seeds 1-2 +
 *   short determinism) | one (just the base seed soak)
 */

#include "catalog.h"      /* BEFORE sim_ext.h: cdc.h names ACatalog */
#include "sim_ext.h"
#include "sync.h"
#include "cluster.h"
#include "env.h"
#include "db.h"
#include "rng.h"
#include "wal.h"
#include "dbsp.h"
#include "cdc.h"
#include "hmap.h"
#include "alecto.h"
#include "proto.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- non-frozen driver contract with src/sim/sim_dbsp.c ---- */
typedef struct ASimw4Bind {
    ANode* (*node_of)(void* ctx, u32 id);   /* NULL if down */
    void*  node_ctx;
    u32    n_nodes;
    u32    ctl_host;
    u32    chaos_host;
} ASimw4Bind;

typedef struct AW4Stats {
    u64 fed, settles, view_checks, sub_checks, sub_versions;
    u64 db_scans;
    u64 crashes_host, crashes_node, recovers_ckpt, recovers_fresh, recovers_rot;
    u64 ckpt_ok, ckpt_fail, rotations, reconnects, rehydrates, pushes, push_landed;
    u64 phantom, dup_apply, reuse_events, db_scan_skip, replay_cmp_skip;
} AW4Stats;

extern int  a_simw4_dbsp_bind(ASimWork*, const ASimw4Bind*);
extern int  a_simw4_dbsp_start(ASimWork*);
extern int  a_simw4_dbsp_shape_verify(ASimWork*);
extern void a_simw4_dbsp_observe(ASimWork*, u32 group, u64 index, u8 op,
                                 u64 k, u64 v);
extern int  a_simw4_dbsp_apply(ASimWork*, u32 group, u64 index,
                               const AWalOp* ops, u32 n_ops);
extern u64  a_simw4_dbsp_band(const ASimWork*);
extern u64  a_simw4_dbsp_digest(const ASimWork*);
extern void a_simw4_dbsp_faults_active(ASimWork*, int active);
extern int  a_simw4_dbsp_stats(const ASimWork*, AW4Stats*);
extern int  a_simw4_dbsp_failmsg(const ASimWork*, char* out, u32 cap);
extern u64  a_simw4_dbg_reg(const ASimWork*, u32 which);
extern u64  a_simw4_dbg_ids(const ASimWork*, u32 i);

static u64 g_seed = 1;
static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(...) do{ printf("ok  "); printf(__VA_ARGS__); printf("\n"); \
    g_pass++; return 0; }while(0)

/* ======================= the mini chaos kernel ========================= */

#define TN        5
#define TCLIENTS  8
#define TQ_CAP    16384
#define PUMP_US   2000ull
#define SETTLE_US 1500000ull
#define CONV_US   600000ull

typedef struct TPkt { u32 src, dst; u8* buf; u32 len; u64 due; int live; } TPkt;

static void t_clients(void);

static AEnv*  t_env[TN];
static ANode* t_node[TN];
static int    t_up[TN];
static i64    t_skew[TN];
static u8     t_part[TN][TN];
static TPkt   t_q[TQ_CAP];
static u32    t_qn;
static u64    t_now;
static u64    t_stop_at;
static ARng   t_netrng, t_clrng, t_chrng;
static ASimWork* t_work;
static u64    t_band;
static u64    t_fault_events, t_clean_faults;
static int    t_any_faults;    /* sticky: a lie/tear/rot ever ran — the
                                * db-vs-feed divergence can surface ASYN-
                                * CHRONOUSLY (the poisoned leader holds
                                * the phantom row until a resync or
                                * restart truncates it), so the phantom
                                * permission is run-level, exactly like
                                * the kernel's a_check_set_phantom(lies>0) */
static u64    t_think_us = 80000ull;
static u64    t_deadline_us = 400000ull;
static u64    t_lie_until, t_lie_a, t_lie_b;
static u64    t_part_until;
static u64    t_chaos_at;
static u64    t_restart_at[TN];
static u64    t_obs_events;
static u64    t_pkts, t_drops, t_dups;

/* client pool */
typedef struct TCl {
    int   st;              /* 0 idle, 1 inflight, 2 redirect-chase */
    u64   req, next_due, deadline;
    u8    op; u64 k, v;
    u32   target, redirs;
} TCl;
static TCl t_cl[TCLIENTS];
static u64 t_acked, t_abandoned, t_redirs, t_late, t_fired;

/* per-seed summary (determinism comparison) */
typedef struct TRun {
    char report[224];
    char wline[224];
    u64  digest;
    int  ok;
} TRun;
static TRun t_run;

/* ---------------- cluster plumbing ---------------- */

static ANode* t_node_of(void* ctx, u32 id){
    (void)ctx;
    return (id < TN) ? t_node[id] : NULL;
}

static u64 t_obs_events, t_obs_cat, t_obs_node[TN];
static u64 t_qfull, t_qmax;

static void t_observer(void* ctx, u32 group, u64 index, u8 op, u64 k, u64 v){
    u32 ni = (u32)(uintptr_t)ctx;
    t_obs_events++;
    if (ni < TN) t_obs_node[ni]++;
    if (op == AWAL_PUT && (k >> 56) == 0x7D) t_obs_cat++;
    if (t_work) a_simw4_dbsp_observe(t_work, group, index, op, k, v);
}

static u64 t_mt[TN][TN][16];
static int t_net_trace(void){
    static int cached = -1;
    if (cached < 0) cached = (getenv("W4NET") != NULL);
    return cached;
}

static int t_send(AEnv* env, u32 dst, const void* buf, u32 len){
    u32 src = env->self_id;
    if (t_net_trace() && len >= 40 && src < TN && dst < TN){
        AFrame f;
        if (a_frame_decode((const u8*)buf, len, &f) == A_OK)
            t_mt[src][dst][f.mtype & 15]++;
    }
    if (src < TN && dst < TN && t_part[src][dst]){ t_drops++; return A_OK; }
    if (t_qn >= TQ_CAP - 1){ t_qfull++; return A_ERR_BUSY; }
    if (a_rng_below32(&t_netrng, 100) < 2){ t_drops++; return A_OK; }
    u64 lat = 100 + a_rng_next(&t_netrng) % 500;
    int copies = (a_rng_below32(&t_netrng, 100) < 1) ? 2 : 1;
    for (int c = 0; c < copies; c++){
        if (t_qn == TQ_CAP) return A_ERR_BUSY;
        TPkt* e = &t_q[t_qn++];
        e->src = src; e->dst = dst; e->len = len;
        e->due = t_now + lat + (c ? lat / 2 + 1 : 0);
        e->buf = (u8*)malloc(len);
        if (!e->buf){ t_qn--; return A_ERR_NOMEM; }
        memcpy(e->buf, buf, len);
        e->live = 1;
        t_pkts++;
        if (copies == 2) t_dups++;
    }
    return A_OK;
}

static void t_node_open(int i){
    if (t_up[i]) return;
    AClusterCfg cc;
    memset(&cc, 0, sizeof cc);
    cc.self_id = (u32)i;
    cc.n_nodes = TN;
    cc.n_groups = 2;
    cc.election_us = 500000;
    cc.heartbeat_us = 150000;
    cc.snap_threshold = 400;
    cc.db.pool_pages = 1024;
    cc.db.retain_versions = 32;
    /* v2.1.1 wave 1: the sim env buffers every written block in RAM —
     * a 1 GB WAL-rotation ceiling alone eats 1 GB of RSS before any
     * checkpoint turns it over (the fts/test_parallel blowup class; the
     * fix-session law). The harness's own ckpt_tick cadence drives
     * rotation; 4 MB is headroom over it. Peak RSS: 2.06 GB -> bounded. */
    cc.db.ckpt_wal_bytes = 1ull << 22;
    char dir[32];
    snprintf(dir, sizeof dir, "/w4node-%d", i);
    t_node[i] = a_node_open(t_env[i], dir, &cc);
    if (!t_node[i]) return;
    a_node_set_observer(t_node[i], (void*)(uintptr_t)i, t_observer);
    t_up[i] = 1;
}

static void t_node_kill(int i){
    if (!t_up[i]) return;
    a_node_close(t_node[i]);
    t_node[i] = NULL;
    t_up[i] = 0;
    a_sim_crash_all(t_env[i]);           /* unflushed buffers drop or tear */
    t_fault_events++;
    t_any_faults = 1;
    if (t_work) a_sim_work_node_down(t_work, (u32)i);
}

static void t_set_tear(int i, int on){
    u32 nfiles = a_sim_file_count(t_env[i]);
    for (u32 f = 0; f < nfiles; f++){
        ASimFile* sf = a_sim_file_at(t_env[i], f);
        if (sf) sf->tear_on_crash = (u8)on;
    }
}

static void t_set_lie(int i, int on){
    u32 nfiles = a_sim_file_count(t_env[i]);
    for (u32 f = 0; f < nfiles; f++){
        ASimFile* sf = a_sim_file_at(t_env[i], f);
        if (sf) sf->lie_pct = (u32)(on ? 100 : 0);
    }
}

/* ---------------- chaos schedule ---------------- */

static void t_chaos_fire(void){
    u64 r = a_rng_next(&t_chrng) % 100;
    if (r < 20){
        /* kill any up node. ALL nodes are killable: the xport epoch-resync
         * adopts the seq of a PM_ACK frame (whose seq is the acker's
         * receive counter) as the new stream baseline, so after a peer
         * restarts, its tx window to this node can wedge until OUR next
         * restart unwedges it — every node must cycle to stay reachable
         * (engine observation, reported as wave-4 friction). The ctl and
         * chaos view hosts crash and recover through their own restore +
         * replay paths — which is the point of invariant (c).
         *
         * Rate: hot enough that every node cycles several times per seed
         * (the wedge self-heals only on the PAIR's next restart), gentle
         * enough that leadership windows actually commit — the CDC feed
         * needs real committed history. */
        u32 cand[TN], n = 0;
        for (u32 i = 0; i < TN; i++) if (t_up[i]) cand[n++] = i;
        if (n){
            u32 victim = cand[a_rng_below32(&t_chrng, n)];
            t_node_kill((int)victim);
            t_restart_at[victim] = t_now + 20000 +
                                   a_rng_next(&t_chrng) % 80000;
        }
    } else if (r < 40){
        /* asymmetric partition (node 0 included: the ctl host is never
         * killed but is not partition-proof) */
        for (u32 a = 0; a < TN; a++)
            for (u32 b = 0; b < TN; b++)
                if (a != b && a_rng_below32(&t_chrng, 100) < 30)
                    t_part[a][b] = 1;
        t_part_until = t_now + 50000 + a_rng_next(&t_chrng) % 150000;
    } else if (r < 52){
        /* silent bit rot on a chaos-node's stable storage */
        u32 victim = 1 + a_rng_below32(&t_chrng, TN - 1);
        u32 nfiles = a_sim_file_count(t_env[victim]);
        u64 blk = a_rng_next(&t_chrng);
        u32 byte = (u32)a_rng_next(&t_chrng);
        u8  mask = (u8)(1u << a_rng_below32(&t_chrng, 8));
        if (nfiles){
            ASimFile* sf = a_sim_file_at(t_env[victim], (u32)(blk % nfiles));
            blk = (sf && sf->nblocks) ? (blk % sf->nblocks) : blk;
        }
        a_sim_bitflip(t_env[victim], blk, byte, mask);
        t_fault_events++;
        t_any_faults = 1;
    } else if (r < 62){
        /* lying drive cache on a minority of nodes */
        if (t_lie_until < t_now && t_lie_a == 0){
            u32 victim = 1 + a_rng_below32(&t_chrng, TN - 1);
            t_lie_a = victim;
            t_set_lie((int)victim, 1);
            t_lie_until = t_now + 10000 + a_rng_next(&t_chrng) % 30000;
            t_fault_events++;
            t_any_faults = 1;
        } else if (t_lie_until < t_now && t_lie_b == 0){
            u32 victim = 1 + a_rng_below32(&t_chrng, TN - 1);
            if ((u64)victim != t_lie_a){
                t_lie_b = victim;
                t_set_lie((int)victim, 1);
                t_lie_until = t_now + 10000 + a_rng_next(&t_chrng) % 30000;
                t_fault_events++;
                t_any_faults = 1;
            }
        }
    } else if (r < 72){
        /* clock skew drift */
        u32 victim = 1 + a_rng_below32(&t_chrng, TN - 1);
        t_skew[victim] = (i64)(a_rng_next(&t_chrng) % 4000) - 2000;
    } else {
        /* arm torn-write flags for the next crash on a random node */
        u32 victim = 1 + a_rng_below32(&t_chrng, TN - 1);
        t_set_tear((int)victim, (int)(a_rng_below32(&t_chrng, 100) < 50));
        t_fault_events++;
        t_any_faults = 1;
    }
    t_chaos_at = t_now + 500000 + a_rng_next(&t_chrng) % 500000;
}

/* ---------------- pump ---------------- */

static void t_deliver(void){
    if (t_qn > t_qmax) t_qmax = t_qn;
    for (u32 i = 0; i < t_qn; i++){
        TPkt* e = &t_q[i];
        if (!e->live || e->due > t_now) continue;
        e->live = 0;
        if (e->dst < TN && t_up[e->dst])
            a_node_input(t_node[e->dst], e->src, e->buf, e->len);
        free(e->buf);
        e->buf = NULL;
    }
    /* compact */
    u32 w = 0;
    for (u32 i = 0; i < t_qn; i++){
        if (t_q[i].live) t_q[w++] = t_q[i];
    }
    t_qn = w;
}

static int t_step_once(int do_clients){
    t_now += PUMP_US;
    /* restarts due */
    for (u32 i = 0; i < TN; i++){
        if (!t_up[i] && t_restart_at[i] && t_now >= t_restart_at[i]){
            t_restart_at[i] = 0;
            t_node_open((int)i);
            if (t_work) a_sim_work_node_up(t_work, (u32)i);
        }
    }
    /* node ticks */
    for (u32 i = 0; i < TN; i++){
        if (!t_up[i]) continue;
        t_env[i]->now_us = (u64)((i64)t_now + t_skew[i]);
        a_node_tick(t_node[i]);
        if (a_node_poisoned(t_node[i])){
            t_node_kill((int)i);
            t_restart_at[i] = t_now + 20000 + a_rng_next(&t_chrng) % 80000;
        }
    }
    t_deliver();
    /* faults lifecycle */
    if (t_part_until && t_now >= t_part_until){
        memset(t_part, 0, sizeof t_part);
        t_part_until = 0;
    }
    if (t_lie_until && t_now >= t_lie_until){
        if (t_lie_a){ t_set_lie((int)t_lie_a, 0); t_lie_a = 0; }
        if (t_lie_b){ t_set_lie((int)t_lie_b, 0); t_lie_b = 0; }
        t_lie_until = 0;
    }
    if (t_chaos_at && t_now >= t_chaos_at) t_chaos_fire();
    /* workload at its cadence */
    if (t_work){
        int rc = a_sim_work_step(t_work, t_now);
        if (rc != A_OK){
            char msg[160];
            a_simw4_dbsp_failmsg(t_work, msg, sizeof msg);
            printf("FAIL workload step: %s\n", msg);
            return -1;
        }
    }
    if (do_clients) t_clients();
    return 0;
}

static int t_caught_up(void){
    /* Convergence = a live QUORUM at each group's max commit. The xport
     * window-wedge hazard (engine friction, see the workload header) can
     * leave a replica lagging until its own next restart; the invariant
     * suite runs over the convergent subset and the db oracle follows
     * the applied frontier (w4_best_node), so stragglers neither block
     * settles nor poison the checks — they are counted and reported. */
    u64 maxc[2] = {0};
    u32 nmax[2] = {0, 0}, nup = 0;
    for (u32 g = 0; g < 2; g++)
        for (u32 i = 0; i < TN; i++)
            if (t_up[i]){
                u64 c = a_node_group_commit(t_node[i], g);
                if (c > maxc[g]) maxc[g] = c;
            }
    for (u32 i = 0; i < TN; i++){
        if (!t_up[i]) continue;
        nup++;
        for (u32 g = 0; g < 2; g++)
            if (a_node_group_applied(t_node[i], g) >= maxc[g]) nmax[g]++;
    }
    if (nup < 3) return 0;
    return nmax[0] >= 3 && nmax[1] >= 3;
}

/* pump until cond or bound; returns 0 if cond held */
static int t_pump_until(int (*cond)(void), u64 bound_us, int do_clients){
    u64 give_up = t_now + bound_us;
    while (t_now < give_up){
        if (cond && cond()) return 0;
        int rc = t_step_once(do_clients);
        if (rc != 0) return rc;
    }
    return cond && cond() ? 0 : -1;
}

static int cond_leader0(void){
    for (u32 i = 0; i < TN; i++)
        if (t_up[i] && a_node_is_leader_of(t_node[i], 0)) return 1;
    return 0;
}

/* ---------------- clients ---------------- */

static void t_cl_cb(void* ctx, const ARMsg* rsp){
    TCl* c = (TCl*)ctx;
    if (rsp->client_id != (u32)(0x100 + (c - t_cl))) return;
    if (c->st == 0 || rsp->req_id != c->req) { t_late++; return; }
    if (rsp->granted == 2){
        c->st = 2;                       /* redirect: pump chases the hint */
        c->target = (rsp->v < TN) ? (u32)rsp->v : c->target;
        return;
    }
    if (rsp->granted == 1) t_acked++;
    c->st = 0;
    c->next_due = t_now + t_think_us;
}

static u32 t_pick_live(void){
    u32 tries = TN;
    u32 pick = (u32)a_rng_below32(&t_clrng, TN);
    while (tries--){
        if (t_up[pick]) return pick;
        pick = (pick + 1) % TN;
    }
    return TN;
}

static void t_clients(void){
    for (int i = 0; i < TCLIENTS; i++){
        TCl* c = &t_cl[i];
        if (c->st == 0){
            if (t_now >= t_stop_at || t_now < c->next_due) continue;
            c->req++;
            c->op = (a_rng_below32(&t_clrng, 100) < 70) ? CL_OP_PUT
                                                        : CL_OP_DEL;
            c->k = t_band | a_rng_below32(&t_clrng, 63);  /* key 63 is the
                                                           * mobile client's */
            c->v = a_rng_below32(&t_clrng, 4096);
            c->target = t_pick_live();
            if (c->target >= TN){ c->next_due = t_now + t_think_us; continue; }
            c->redirs = 0;
            c->deadline = t_now + t_deadline_us;
            c->st = 1;
            t_fired++;
            int rc = a_node_client_submit(t_node[c->target],
                                          (u32)(0x100 + i), c->req, c->op,
                                          c->k, c->v, NULL, t_cl_cb, c);
            if (rc != A_OK && c->st == 1){ c->st = 0; }  /* busy: cb fired
                                                          * only for redirects */
        } else if (c->st == 2){
            if (t_now > c->deadline || c->redirs >= 8){
                c->st = 0;
                c->next_due = t_now + t_think_us;
                t_abandoned++;
                continue;
            }
            if (!t_up[c->target]) c->target = t_pick_live();
            if (c->target >= TN) continue;
            c->redirs++;
            t_redirs++;
            int rc = a_node_client_submit(t_node[c->target],
                                          (u32)(0x100 + i), c->req, c->op,
                                          c->k, c->v, NULL, t_cl_cb, c);
            if (rc != A_OK && c->st == 2){
                c->st = 0;                /* submitted nowhere: give up
                                           * this attempt cleanly */
                c->next_due = t_now + t_think_us;
            }
        } else if (t_now > c->deadline){
            c->st = 0;                    /* timeout-abandon: NEVER
                                           * retransmit a proposed op */
            c->next_due = t_now + t_think_us;
            t_abandoned++;
        }
    }
}

/* ---------------- soak ---------------- */

static void t_cluster_new(u64 seed){
    memset(t_env, 0, sizeof t_env);
    memset(t_node, 0, sizeof t_node);
    memset(t_up, 0, sizeof t_up);
    memset(t_skew, 0, sizeof t_skew);
    memset(t_part, 0, sizeof t_part);
    memset(t_cl, 0, sizeof t_cl);
    memset(t_restart_at, 0, sizeof t_restart_at);
    t_qn = 0;
    t_now = 0;
    t_lie_a = t_lie_b = t_lie_until = 0;
    t_part_until = 0;
    t_chaos_at = 20000;
    t_fault_events = t_clean_faults = 0;
    t_any_faults = 0;
    t_obs_events = 0;
    t_pkts = t_drops = t_dups = 0;
    t_acked = t_abandoned = t_redirs = t_late = t_fired = 0;
    t_netrng = a_rng_seed(seed, 0x4B02);
    t_clrng  = a_rng_seed(seed, 0x4B03);
    t_chrng  = a_rng_seed(seed, 0x4B04);
    for (u32 i = 0; i < TN; i++){
        t_env[i] = a_env_sim_new(seed, 100 + (u64)i);
        t_env[i]->self_id = i;
        t_env[i]->send = t_send;
        t_env[i]->sim_lat.read_us = 10;
        t_env[i]->sim_lat.write_us = 20;
        t_env[i]->sim_lat.flush_us = 100;
    }
    for (u32 i = 0; i < TN; i++) t_node_open((int)i);
}

static void t_cluster_free(void){
    for (u32 i = 0; i < TN; i++){
        if (t_up[i] && t_node[i]) a_node_close(t_node[i]);
        t_node[i] = NULL;
        t_up[i] = 0;
    }
    for (u32 i = 0; i < TN; i++){
        if (t_env[i]) a_env_free(t_env[i]);
        t_env[i] = NULL;
    }
    for (u32 i = 0; i < t_qn; i++) if (t_q[i].buf) free(t_q[i].buf);
    t_qn = 0;
}

static int t_settle(int final, char* why, u32 wcap){
    /* converge: live nodes catch up to the max commit per group */
    int rc = t_pump_until(t_caught_up, CONV_US, 0);
    if (rc != 0 && !final) return 0;      /* no quiesce this settle */
    AW4Stats before;
    a_simw4_dbsp_stats(t_work, &before);
    u64 phantom_before = before.phantom;
    u64 scans_before = before.db_scans;
    a_simw4_dbsp_faults_active(t_work,
                               t_any_faults ||
                               (int)(t_fault_events > t_clean_faults));
    char msg[160];
    int crc = a_sim_work_check(t_work, msg, sizeof msg);
    if (crc != 0){
        snprintf(why, wcap, "check failed rc=%d: %.110s", crc, msg);
        return -1;
    }
    AW4Stats after;
    a_simw4_dbsp_stats(t_work, &after);
    /* the clean latch advances only when a db-vs-feed comparison
     * actually RAN this settle and came back matching — a settle that
     * skipped the compare (sync cdc mid-rotation) must not launder a
     * stale fault window into a clean one */
    if (after.phantom == phantom_before && after.db_scans > scans_before)
        t_clean_faults = t_fault_events;   /* clean window: raise the bar */
    return 0;
}

static int t_soak(u64 seed, u64 vsec, TRun* out){
    char tag[32];
    snprintf(tag, sizeof tag, "seed=%llu", (unsigned long long)seed);
    t_cluster_new(seed);
    t_stop_at = vsec * 1000000ull;
    t_think_us = 80000ull * ((vsec + 359) / 360);  /* stretch runs keep the
                                                     * commit volume inside
                                                     * the capture-log cap */
    ASimWorkCfg wcfg;
    memset(&wcfg, 0, sizeof wcfg);
    wcfg.kind = A_SIM_W_DBSP;
    wcfg.cadence_us = 50000;
    wcfg.rng_seed = seed;
    t_work = a_sim_work_attach(NULL, &wcfg);
    CHECK(t_work != NULL, "attach");
    ASimw4Bind bind;
    memset(&bind, 0, sizeof bind);
    bind.node_of = t_node_of;
    bind.n_nodes = TN;
    bind.ctl_host = 0;
    bind.chaos_host = 1;
    CHECK(a_simw4_dbsp_bind(t_work, &bind) == A_OK, "bind");
    t_band = a_simw4_dbsp_band(t_work);
    CHECK(t_band != 0, "source band");
    CHECK(t_band >> 56 != 0x7D && t_band >> 56 != 0x7E &&
          t_band >> 56 != 0x7F && (t_band >> 60) != 0xA, "band clear of reserved");

    /* elect, then start (shape registration rides the catalog band) */
    CHECK(t_pump_until(cond_leader0, 2000000ull, 0) == 0, "no leader");
    fprintf(stderr, "[phase] leader elected at %llu vms\n",
            (unsigned long long)(t_now / 1000ull));
    int started = 0;
    for (int tries = 0; tries < 400 && !started; tries++){
        int rc = a_simw4_dbsp_start(t_work);
        if (rc == A_OK){ started = 1; break; }
        CHECK(t_step_once(0) == 0, "pump during start");
    }
    CHECK(started, "workload start (shape register needs a group-0 leader)");
    for (int tries = 0; tries < 600; tries++){
        if (a_simw4_dbsp_shape_verify(t_work) == A_OK) break;
        /* rows lost with a mid-flight leader death: re-register (the
         * catalog band puts are idempotent) — but at a calm cadence, so
         * one round of submits can commit before the next attempt */
        int src = a_simw4_dbsp_start(t_work);
        if ((tries & 31) == 0)
            fprintf(stderr, "[phase] verify try %d start rc=%d t=%llu vms "
                    "obs=%llu\n", tries, src,
                    (unsigned long long)(t_now / 1000ull),
                    (unsigned long long)t_obs_events);
        CHECK(src != A_ERR_IO, "re-start");
        for (int sub = 0; sub < 50; sub++)
            CHECK(t_step_once(0) == 0, "pump during shape verify");
    }
    CHECK(a_simw4_dbsp_shape_verify(t_work) == A_OK, "shape roundtrip "
          "(obs_cat=%llu obs=%llu up=%d%d%d%d%d "
          "c0=%llu/%llu/%llu/%llu/%llu a0=%llu/%llu/%llu/%llu/%llu "
          "t0=%llu/%llu/%llu/%llu/%llu "
          "reg ok=%llu busy=%llu corr=%llu other=%llu ids=%llu/%llu/%llu)",
          (unsigned long long)t_obs_cat, (unsigned long long)t_obs_events,
          t_up[0], t_up[1], t_up[2], t_up[3], t_up[4],
          (unsigned long long)(t_up[0] ? a_node_group_commit(t_node[0], 0) : 0),
          (unsigned long long)(t_up[1] ? a_node_group_commit(t_node[1], 0) : 0),
          (unsigned long long)(t_up[2] ? a_node_group_commit(t_node[2], 0) : 0),
          (unsigned long long)(t_up[3] ? a_node_group_commit(t_node[3], 0) : 0),
          (unsigned long long)(t_up[4] ? a_node_group_commit(t_node[4], 0) : 0),
          (unsigned long long)(t_up[0] ? a_node_group_applied(t_node[0], 0) : 0),
          (unsigned long long)(t_up[1] ? a_node_group_applied(t_node[1], 0) : 0),
          (unsigned long long)(t_up[2] ? a_node_group_applied(t_node[2], 0) : 0),
          (unsigned long long)(t_up[3] ? a_node_group_applied(t_node[3], 0) : 0),
          (unsigned long long)(t_up[4] ? a_node_group_applied(t_node[4], 0) : 0),
          (unsigned long long)(t_up[0] ? a_node_group_term(t_node[0], 0) : 0),
          (unsigned long long)(t_up[1] ? a_node_group_term(t_node[1], 0) : 0),
          (unsigned long long)(t_up[2] ? a_node_group_term(t_node[2], 0) : 0),
          (unsigned long long)(t_up[3] ? a_node_group_term(t_node[3], 0) : 0),
          (unsigned long long)(t_up[4] ? a_node_group_term(t_node[4], 0) : 0),
          (unsigned long long)a_simw4_dbg_reg(t_work, 0),
          (unsigned long long)a_simw4_dbg_reg(t_work, 1),
          (unsigned long long)a_simw4_dbg_reg(t_work, 2),
          (unsigned long long)a_simw4_dbg_reg(t_work, 3),
          (unsigned long long)a_simw4_dbg_ids(t_work, 0),
          (unsigned long long)a_simw4_dbg_ids(t_work, 1),
          (unsigned long long)a_simw4_dbg_ids(t_work, 2));
    fprintf(stderr, "[phase] shapes verified at %llu vms\n",
            (unsigned long long)(t_now / 1000ull));

    /* the soak loop */
    u64 next_settle = SETTLE_US;
    u64 settles = 0;
    u64 last_prog = 0;
    while (t_now < t_stop_at){
        int rc = t_step_once(1);
        if (rc != 0){
            char msg[160];
            a_simw4_dbsp_failmsg(t_work, msg, sizeof msg);
            printf("FAIL soak seed=%llu: workload step: %s\n",
                   (unsigned long long)seed, msg);
            a_sim_work_detach(t_work);
            t_work = NULL;
            t_cluster_free();
            g_fail++;
            return 1;
        }
        if (t_now - last_prog >= 30000000ull){
            last_prog = t_now;
            fprintf(stderr, "[soak %llu/%llu vsec] settles=%llu fed?\n",
                    (unsigned long long)(t_now / 1000000ull),
                    (unsigned long long)(t_stop_at / 1000000ull),
                    (unsigned long long)settles);
        }
        if (t_now >= next_settle){
            char why[160];
            int src = t_settle(0, why, sizeof why);
            if (src != 0){
                printf("FAIL soak seed=%llu: %s (faults=%llu clean=%llu)\n",
                       (unsigned long long)seed, why,
                       (unsigned long long)t_fault_events,
                       (unsigned long long)t_clean_faults);
                a_sim_work_report(t_work, t_run.wline, sizeof t_run.wline);
                printf("  %s\n", t_run.wline);
                a_sim_work_detach(t_work);
                t_work = NULL;
                t_cluster_free();
                g_fail++;
                return 1;
            }
            settles++;
            next_settle = t_now + SETTLE_US;
        }
    }
    /* drain + final gate */
    CHECK(t_pump_until(t_caught_up, 2000000ull, 0) == 0, "final converge");
    t_stop_at = t_now + 1;                  /* clients retire */
    char why[160];
    int src = t_settle(1, why, sizeof why);
    if (src != 0){
        printf("FAIL soak seed=%llu final: %s (faults=%llu clean=%llu)\n",
               (unsigned long long)seed, why,
               (unsigned long long)t_fault_events,
               (unsigned long long)t_clean_faults);
        a_sim_work_report(t_work, t_run.wline, sizeof t_run.wline);
        printf("  %s\n", t_run.wline);
        a_sim_work_detach(t_work);
        t_work = NULL;
        t_cluster_free();
        g_fail++;
        return 1;
    }
    settles++;

    AW4Stats st;
    a_simw4_dbsp_stats(t_work, &st);
    a_sim_work_report(t_work, t_run.wline, sizeof t_run.wline);
    t_run.digest = a_simw4_dbsp_digest(t_work);
    snprintf(t_run.report, sizeof t_run.report,
        "seed=%llu vsec=%llu fired=%llu acked=%llu abandon=%llu redir=%llu "
        "obs=%llu settles=%llu views=%llu subchk=%llu subv=%llu "
        "crash=%llu/%llu recov=%llu/%llu/%llu ckpt=%llu/%llu rot=%llu "
        "rehyd=%llu push=%llu/%llu phant=%llu reuse=%llu digest=%016llx",
        (unsigned long long)seed, (unsigned long long)(t_now / 1000000ull),
        (unsigned long long)t_fired, (unsigned long long)t_acked,
        (unsigned long long)t_abandoned, (unsigned long long)t_redirs,
        (unsigned long long)t_obs_events, (unsigned long long)settles,
        (unsigned long long)st.view_checks,
        (unsigned long long)st.sub_checks,
        (unsigned long long)st.sub_versions,
        (unsigned long long)st.crashes_host, (unsigned long long)st.crashes_node,
        (unsigned long long)st.recovers_ckpt, (unsigned long long)st.recovers_fresh,
        (unsigned long long)st.recovers_rot,
        (unsigned long long)st.ckpt_ok, (unsigned long long)st.ckpt_fail,
        (unsigned long long)st.rotations, (unsigned long long)st.rehydrates,
        (unsigned long long)st.pushes, (unsigned long long)st.push_landed,
        (unsigned long long)st.phantom, (unsigned long long)st.reuse_events,
        (unsigned long long)t_run.digest);
    printf("%s\n", t_run.report);
    printf("  %s\n", t_run.wline);
    if (out) *out = t_run;

    a_sim_work_detach(t_work);
    t_work = NULL;
    t_cluster_free();
    g_pass++;
    return 0;
}

/* ======================= test battery =================================== */

/* 1. NO_CDC: pure DBSP delta-vs-batch differential over 10k batches */
static int t_nocdc(void){
    ASimWorkCfg wcfg;
    memset(&wcfg, 0, sizeof wcfg);
    wcfg.kind = A_SIM_W_DBSP;
    wcfg.flags = A_SIM_WF_NO_CDC;
    wcfg.rng_seed = g_seed ^ 0x4B4D5350ull;
    ASimWork* w = a_sim_work_attach(NULL, &wcfg);
    CHECK(w != NULL, "nocdc attach");
    ARng r = a_rng_seed(wcfg.rng_seed, 0x4B10);
    AWalOp ops[8];
    for (u64 b = 1; b <= 10000; b++){
        memset(ops, 0, sizeof ops);
        u32 n = 1 + a_rng_below32(&r, 8);
        for (u32 i = 0; i < n; i++){
            ops[i].op = (a_rng_below32(&r, 10) < 6) ? AWAL_PUT : AWAL_DEL;
            ops[i].k = a_rng_below32(&r, 64);
            ops[i].v = a_rng_below32(&r, 4096);
        }
        int rc = a_simw4_dbsp_apply(w, 0, b, ops, n);
        CHECK(rc == A_OK, "nocdc apply %llu rc=%d",
              (unsigned long long)b, rc);
        if ((b % 250) == 0 || b == 10000){
            char msg[160];
            int crc = a_sim_work_check(w, msg, sizeof msg);
            CHECK(crc == A_OK, "nocdc check @%llu: %s",
                  (unsigned long long)b, msg);
        }
    }
    AW4Stats st;
    a_simw4_dbsp_stats(w, &st);
    printf("nocdc: batches=%llu view_checks=%llu\n",
           (unsigned long long)st.fed, (unsigned long long)st.view_checks);
    CHECK(st.view_checks > 40000, "differential coverage");
    a_sim_work_detach(w);
    OK("NO_CDC pure DBSP differential (10k batches)");
}

/* 2..6: cluster soaks */
static int t_seed(u64 seed, u64 vsec){
    TRun run;
    memset(&run, 0, sizeof run);
    int rc = t_soak(seed, vsec, &run);
    if (rc != 0) return 1;
    OK("soak seed=%llu @ %llu vsec", (unsigned long long)seed,
       (unsigned long long)vsec);
}

/* 7. determinism: same seed twice -> identical reports */
static int t_determ(u64 seed, u64 vsec){
    TRun a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    int rc = t_soak(seed, vsec, &a);
    if (rc != 0) return 1;
    rc = t_soak(seed, vsec, &b);
    if (rc != 0) return 1;
    CHECK(strcmp(a.report, b.report) == 0, "determinism: report differs\n"
          "  A: %s\n  B: %s", a.report, b.report);
    CHECK(a.digest == b.digest, "determinism: digest %016llx vs %016llx",
          (unsigned long long)a.digest, (unsigned long long)b.digest);
    OK("determinism: seed=%llu twice -> identical reports",
       (unsigned long long)seed);
}

extern int a_debug;    /* src/sim/sim.c diagnostics switch (probe.h) */

int main(int argc, char** argv){
    u64 base = 1, units = 1;
    const char* scope = "full";
    if (argc > 1) base = strtoull(argv[1], NULL, 10);
    if (argc > 2) units = strtoull(argv[2], NULL, 10);
    if (argc > 3) scope = argv[3];
    g_seed = base;
    if (getenv("SIMPROG")) a_debug = 1;   /* engine diagnostics on */
    u64 dev_vsec = units * 360;            /* 1 unit = 0.1 v-h */
    u64 stretch_vsec = units * 1800;       /* stretch = 0.5 v-h */

    printf("test_sim_dbsp: seed=%llu units=%llu scope=%s\n",
           (unsigned long long)base, (unsigned long long)units, scope);

    if (t_nocdc()) goto done;
    if (!strcmp(scope, "san")){
        if (t_seed(base, dev_vsec)) goto done;
        if (t_seed(base + 1, dev_vsec)) goto done;
        if (t_determ(base + 7, 60)) goto done;
    } else if (!strcmp(scope, "dev")){
        if (t_seed(base, dev_vsec)) goto done;
        if (t_seed(base + 1, dev_vsec)) goto done;
        if (t_seed(base + 2, dev_vsec)) goto done;
        if (t_seed(base + 3, dev_vsec)) goto done;
        if (t_determ(base + 7, 60)) goto done;
    } else if (!strcmp(scope, "one")){
        if (t_seed(base, dev_vsec)) goto done;
    } else if (!strcmp(scope, "det")){
        if (t_determ(base, 60)) goto done;
    } else if (!strcmp(scope, "stretch")){
        if (t_seed(base, stretch_vsec)) goto done;
    } else {
        if (t_seed(base, dev_vsec)) goto done;
        if (t_seed(base + 1, dev_vsec)) goto done;
        if (t_seed(base + 2, dev_vsec)) goto done;
        if (t_seed(base + 3, dev_vsec)) goto done;
        if (t_seed(base, stretch_vsec)) goto done;
        if (t_determ(base + 7, 60)) goto done;
    }
done:
    printf("test_sim_dbsp: %d/%d passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
