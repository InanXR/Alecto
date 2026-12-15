/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_flowctrl.c — 0.0.2 amendment A3's own gate: "no unbounded
 * memory growth at 10x speed skew between leader and slowest follower"
 * (the Redpanda replication-RFC failure mode: the fast leader floods a
 * slow follower, and SOMETHING — the log, the window, the buffers —
 * grows without bound until the process dies).
 *
 * THE BACKPRESSURE CHAIN THIS BATTERY PINS (each link already law in
 * the tree; the gate proves the chain holds under the skew):
 *   1. the transport window: the leader's unacked frames per peer cap
 *      at cwnd (A_ERR_BUSY refuses the rest — the raft heartbeat
 *      retries when a slot frees);
 *   2. the follower's receive hold: 64 reorder slots, bounded;
 *   3. the leader's LOG: the A4 retention bound (count + retain) —
 *      the log may never grow past the snapshot interval plus the
 *      retention window, no matter how far the slowest follower lags;
 *   4. the snapshot fallback: a follower lagging past the log window
 *      resyncs through the bounded stream (A6-capped), not through
 *      log growth.
 *
 * THE SHAPE: 3 nodes, 1 group; the slow follower's storage runs at
 * 10x the write latency (the sim env's per-node latency model); the
 * load runs continuously. The gate: the leader's log length stays
 * inside the A4 bound, the commit frontier keeps advancing (the fast
 * follower carries the quorum — availability does not wait on the
 * slowest), and the slow follower CONVERGES once the load rests (the
 * bounded buffers drained, not leaked).
 *
 * Deterministic: the driven clock + the seeded latency model. Last
 * line "test_flowctrl: N/N passed".
 */

#include "alecto.h"
#include "catalog.h"     /* the sim env chain needs it first */
#include "env.h"
#include "cluster.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

enum { TN = 3 };
#define SNAP_COUNT  300
#define SNAP_RETAIN 600     /* 2x the interval: the A4 default bound */

typedef struct FPkt { struct FPkt* next; u32 dst, src, len; u8 buf[1400]; } FPkt;
static FPkt* q_head;
static FPkt* q_tail;
static AEnv*  f_envs[TN];
static ANode* f_nodes[TN];
static u64    f_now;
static u64    f_key = 0x12345000000ull;
static u64    f_seq;
static u64    f_acked;

static void f_ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp && rsp->granted == 1 && (rsp->op == CL_OP_PUT || rsp->op == CL_OP_DEL))
        f_acked++;
}

static int f_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > 1400) return A_OK;
    FPkt* p = (FPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

static void f_pump(int rounds){
    for (int r = 0; r < rounds; r++){
        f_now += 2000;
        while (q_head){
            FPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && f_nodes[p->dst]){
                f_envs[p->dst]->now_us = f_now + (u64)p->dst * 137;
                a_node_input(f_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!f_nodes[i]) continue;
            f_envs[i]->now_us = f_now + (u64)i * 137;
            a_node_tick(f_nodes[i]);
        }
    }
}

static void f_load(int rounds){
    for (int r = 0; r < rounds; r++){
        f_now += 2000;
        for (u32 i = 0; i < TN; i++){
            if (!f_nodes[i] || !a_node_is_leader_of(f_nodes[i], 0)) continue;
            f_seq++;
            (void)a_node_client_submit(f_nodes[i], 88, f_seq, CL_OP_PUT,
                                       f_key + (f_seq % 32), f_seq,
                                       NULL, f_ack_cb, NULL);
            break;
        }
        while (q_head){
            FPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && f_nodes[p->dst]){
                f_envs[p->dst]->now_us = f_now + (u64)p->dst * 137;
                a_node_input(f_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!f_nodes[i]) continue;
            f_envs[i]->now_us = f_now + (u64)i * 137;
            a_node_tick(f_nodes[i]);
        }
    }
}

static int lead_ready(void){
    for (u32 i = 0; i < TN; i++)
        if (f_nodes[i] && a_node_leader_ready(f_nodes[i], 0)) return (int)i;
    return -1;
}

int main(void){
    for (u32 i = 0; i < TN; i++){
        f_envs[i] = a_env_sim_new(0xF10C + i, i);
        f_envs[i]->self_id = i;
        f_envs[i]->send = f_hook;
        /* THE 10x SPEED SKEW: node 2's storage runs 10x the write and
         * flush latency (the sim env's per-node latency model — the
         * Redpanda RFC's slow-follower shape) */
        f_envs[i]->sim_lat.read_us = 10;
        f_envs[i]->sim_lat.write_us = 20;
        f_envs[i]->sim_lat.flush_us = 100;
        if (i == 2){
            f_envs[i]->sim_lat.write_us = 200;
            f_envs[i]->sim_lat.flush_us = 1000;
        }
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = TN;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = SNAP_COUNT;
        cc.snap_count = SNAP_COUNT;
        cc.snap_retain = SNAP_RETAIN;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/fcnode-%u", i);
        f_nodes[i] = a_node_open(f_envs[i], dir, &cc);
    }
    for (u32 i = 0; i < TN; i++)
        CHECK(f_nodes[i] != NULL, "node %u opened", i);
    if (g_fail) return 1;

    int lead = -1;
    for (int i = 0; i < 3000 && lead < 0; i++){
        f_pump(1);
        lead = lead_ready();
    }
    CHECK(lead >= 0, "a leader elected");
    if (lead < 0) return 1;

    /* THE LOAD: sustained, heavy, through the 10x-skew window */
    u64 log_max = 0;
    int lead_id = lead;
    for (int phase = 0; phase < 8; phase++){
        f_load(400);
        lead = lead_ready();
        if (lead >= 0){
            lead_id = lead;
            u64 log_len = a_node_group_last_index(f_nodes[lead_id], 0)
                        - a_node_snap_idx(f_nodes[lead_id], 0);
            if (log_len > log_max) log_max = log_len;
        }
    }
    u64 commit = a_node_group_commit(f_nodes[lead_id], 0);
    CHECK(commit > 1000, "the load committed through the skew (%llu)",
          (unsigned long long)commit);
    /* THE BOUND: the leader's log never exceeds the A4 window — the
     * 10x-skewed follower lags, the window refuses to grow for it */
    u64 bound = SNAP_COUNT + SNAP_RETAIN + SNAP_COUNT/*build slack*/ + 64;
    CHECK(log_max <= bound,
          "NO UNBOUNDED GROWTH AT 10x SKEW: leader log peaked at %llu "
          "(bound %llu = count + retain + slack)",
          (unsigned long long)log_max, (unsigned long long)bound);

    /* availability: the fast follower carried the quorum throughout */
    CHECK(f_acked > 500, "commits flowed while the slowest follower lagged "
          "(%llu acked)", (unsigned long long)f_acked);

    /* CONVERGENCE: rest the load; the slow follower drains its bounded
     * buffers and catches the applied frontier */
    f_pump(3000);
    lead = lead_ready();
    CHECK(lead >= 0, "leader after the rest");
    u64 gap = a_node_group_commit(f_nodes[lead], 0)
            - a_node_group_applied(f_nodes[2], 0);
    CHECK(gap <= A_LEARNER_PROMOTE_LAG,
          "the 10x-slow follower converged after the load rested "
          "(gap=%llu)", (unsigned long long)gap);

    for (u32 i = 0; i < TN; i++){
        a_node_close(f_nodes[i]);
        a_env_free(f_envs[i]);
    }
    a_node_registry_reset();
    printf("test_flowctrl: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
