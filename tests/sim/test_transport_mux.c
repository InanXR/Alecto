/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_transport_mux.c — 0.0.2 item 38's own gate: per-node multiplexed
 * connections (the TiKV model).
 *
 * PART 1 — THE GATE, FROM THE PLAN ROW: "N groups on 3 nodes: 1
 * connection per pair" (the plan states 64; the A_MAX_GROUPS raise sits
 * with item 43 per the plan's own row, because the CDC view-checkpoint
 * manifest's per-group slots are a frozen format that must widen in the
 * same commit — see include/alecto.h). This test is written against the
 * CONSTANT: it runs every group the tree supports, drives client traffic
 * through every group's shard range, and asserts each node's transport
 * holds exactly TWO live peer streams — one per remote NODE, every
 * group multiplexed over them. When 43 raises the constant the gate
 * re-runs itself at the full shape with zero edits.
 *
 * PART 2 — THE RESERVATION LAW (0.0.2 A1's transport leg, unit-proven):
 * two raw transports wired directly (no nodes): saturate the forward
 * stream's window with BULK frames (client class) until it refuses, then
 * prove a RAFT-class frame still admits through the reserved share —
 * the seed-7 forensic's fix, pinned. The hard slot bound is exercised
 * too: the window may never admit past A_SND_WND frames in flight.
 *
 * Deterministic: no clocks but the driven virtual `now`, no randomness
 * beyond the rafts' seeded spreads. Last line "test_transport_mux: N/N
 * passed".
 */

#include "alecto.h"
#include "catalog.h"     /* the sim env chain needs it first */
#include "env.h"
#include "cluster.h"
#include "transport.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* ---------------- part 1: the 3-node x all-groups cluster ---------------- */
enum { TN = 3, TG = A_MAX_GROUPS };

typedef struct MuxPkt { struct MuxPkt* next; u32 dst, src, len; u8 buf[1400]; } MuxPkt;
static MuxPkt* q_head;
static MuxPkt* q_tail;
static AEnv*  m_envs[TN];
static ANode* m_nodes[TN];
static u64    m_now;

static int mux_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > 1400) return A_OK;
    MuxPkt* p = (MuxPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

static void mux_pump(int rounds){
    for (int r = 0; r < rounds; r++){
        m_now += 2000;
        while (q_head){
            MuxPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && m_nodes[p->dst]){
                m_envs[p->dst]->now_us = m_now + (u64)p->dst * 137;
                a_node_input(m_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!m_nodes[i]) continue;
            m_envs[i]->now_us = m_now + (u64)i * 137;
            a_node_tick(m_nodes[i]);
        }
    }
}

/* local-submit ack receiver: PUT replies carry granted=1 + the applied
 * value; the counter below just proves the op round-tripped */
static void mux_ack_cb(void* ctx, const ARMsg* rsp){
    u64* slot = (u64*)ctx;
    if (rsp && rsp->granted == 1 && (rsp->op == CL_OP_PUT || rsp->op == CL_OP_DEL))
        *slot = 1;
}

static void test_mux_gate(u64 seed){
    for (u32 i = 0; i < TN; i++){
        m_envs[i] = a_env_sim_new(seed + 0x5000 + i, i);
        CHECK(m_envs[i] != NULL, "env %u", i);
        if (!m_envs[i]) return;
        m_envs[i]->self_id = i;
        m_envs[i]->send = mux_hook;
        m_nodes[i] = NULL;
    }
    for (u32 i = 0; i < TN; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = TN;
        cc.n_groups = TG;               /* THE GATE SHAPE: every group
                                       * the tree supports (A_MAX_GROUPS) */
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30; /* compaction-free run */
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/muxnode-%u", i);
        m_nodes[i] = a_node_open(m_envs[i], dir, &cc);
        CHECK(m_nodes[i] != NULL, "node %u opened (%u GStates)", i, (u32)TG);
    }
    if (g_fail) return;

    /* elect: every group x 3 nodes, pre-vote ladder, generous pump */
    int led[TG];
    memset(led, 0, sizeof led);
    int nled = 0;
    for (int it = 0; it < 6000 && nled < (int)TG; it++){
        mux_pump(1);
        nled = 0;
        for (u32 g = 0; g < TG; g++){
            led[g] = 0;
            for (u32 i = 0; i < TN; i++)
                if (m_nodes[i] && a_node_leader_ready(m_nodes[i], g)){ led[g] = (int)i; nled++; break; }
        }
    }
    CHECK(nled == (int)TG, "all %d groups elected leaders (%d/%d)",
          (int)TG, nled, (int)TG);

    /* client traffic across every group's shard range: one PUT per group
     * through the leader's client path, LOCAL submissions (callback
     * replies) so the peer-stream count measures node<->node streams
     * only — the network-client class is part 2's unit. Leadership can
     * churn while the pump runs (the pre-vote ladder re-elects early);
     * un-acked groups retry at their CURRENT leader with a fresh req id
     * — the real client discipline, and the dedup table makes every
     * retry safe. */
    static u64 acked_arr[TG];
    memset(acked_arr, 0, sizeof acked_arr);
    for (int attempt = 0; attempt < 8; attempt++){
        for (u32 g = 0; g < TG; g++){
            if (acked_arr[g]) continue;
            int lead = -1;
            for (u32 i = 0; i < TN; i++)
                if (m_nodes[i] && a_node_leader_ready(m_nodes[i], g)){ lead = (int)i; break; }
            if (lead < 0) continue;
            u64 w = A_U64_MAX / TG + 1;
            /* mid-band key: group g's range base + half-width + 1234 — clears
             * every reserved band (the 0xA txn-intent band folds at the
             * BASE of group 5's range to group 0; the catalog/branch/
             * status nibbles 0x7D-0x7F and the session-row slivers at
             * gi*w + w/2 + client sit below the +1234 offset) */
            u64 k = (u64)g * w + (w >> 1) + 1234 + g;
            (void)a_node_client_submit(m_nodes[lead], 700 + g, (u64)attempt + 1,
                                       CL_OP_PUT, k, 0xC0FFEE00ull + g,
                                       NULL, mux_ack_cb, (void*)&acked_arr[g]);
        }
        mux_pump(100);
        u64 done = 0;
        for (u32 g = 0; g < TG; g++) done += acked_arr[g] ? 1 : 0;
        if (done == TG) break;
    }
    u64 acked = 0;
    for (u32 g = 0; g < TG; g++)
        if (acked_arr[g]) acked++;
    CHECK(acked == TG, "all %d groups acked their client op (%llu/%d)",
          (int)TG, (unsigned long long)acked, (int)TG);
    /* and the durable check: every group's key readable at its CURRENT
     * leader (the applied prefix) */
    u64 applied = 0;
    for (u32 g = 0; g < TG; g++){
        u64 w = A_U64_MAX / TG + 1;
        u64 k = (u64)g * w + (w >> 1) + 1234 + g;
        for (u32 i = 0; i < TN; i++){
            if (!m_nodes[i] || !a_node_leader_ready(m_nodes[i], g)) continue;
            ADb* db = a_node_db(m_nodes[i]);
            u64 v = 0;
            if (a_db_get(db, k, &v, 0) == A_OK && v == 0xC0FFEE00ull + g) applied++;
            break;
        }
    }
    CHECK(applied == TG, "all %d groups committed their client op (%llu/%d)",
          (int)TG, (unsigned long long)applied, (int)TG);

    /* THE GATE: two live peer streams per node — one per remote pair,
     * every group multiplexed over them (never one per (peer,group)) */
    for (u32 i = 0; i < TN; i++){
        u32 peers = a_node_xport_peers(m_nodes[i]);
        CHECK(peers == TN - 1,
              "node %u holds exactly %u peer streams for %u groups (got %u)",
              i, TN - 1, (u32)TG, peers);
    }

    for (u32 i = 0; i < TN; i++){
        a_node_close(m_nodes[i]);
        m_nodes[i] = NULL;
        a_env_free(m_envs[i]);
        m_envs[i] = NULL;
    }
    a_node_registry_reset();
}

/* ------------- part 2: the reservation law, unit-proven ------------- */
typedef struct RuCtx { ATransport* x; u32 peers; } RuCtx;
static RuCtx* g_ructx;    /* the send hook's context (the sim.c g_sim pattern) */

static int ru_send(AEnv* env, u32 dst, const void* buf, u32 len){
    (void)buf;
    /* the loopback-less unit: nothing delivers, nothing acks — the
     * window stays pinned exactly as the forensic measured it */
    (void)env; (void)dst;
    g_ructx->peers++;
    return A_OK;
}
static void ru_recv(void* ctx, u32 src, u32 stream, u16 mtype, const u8* p, u32 len){
    (void)ctx; (void)src; (void)stream; (void)mtype; (void)p; (void)len;
}

static void test_reservation(u64 seed){
    AEnv* env = a_env_sim_new(seed + 0x6000, 9);
    CHECK(env != NULL, "reservation: env");
    if (!env) return;
    env->self_id = 9;
    RuCtx ctx = { 0 };
    g_ructx = &ctx;
    env->send = ru_send;
    ATransport* x = a_transport_new(env, 9, NULL, ru_recv);
    CHECK(x != NULL, "reservation: transport");
    if (!x){ a_env_free(env); return; }

    u8 frame[64];
    memset(frame, 7, sizeof frame);
    u32 bulk_ok = 0, raft_ok = 0, bulk_busy = 0;
    /* pin the window with BULK (client class) until it refuses — cwnd
     * seeds at 16, so the first 16 fit and the refusals begin after */
    for (u32 i = 0; i < 24; i++){
        int rc = a_transport_send(x, 1, 0, PM_CLIENT_RSP, frame, sizeof frame);
        if (rc == A_OK) bulk_ok++;
        else bulk_busy++;
    }
    CHECK(bulk_busy > 0, "reservation: bulk saturates the window (refusals=%u)", bulk_busy);
    /* THE LAW: a raft frame still admits through the reserved share */
    for (u32 i = 0; i < 8; i++){
        int rc = a_transport_send(x, 1, 0, PM_APPEND_REQ, frame, sizeof frame);
        if (rc == A_OK) raft_ok++;
    }
    CHECK(raft_ok >= 2, "reservation: raft frames admitted under bulk saturation (%u/8)", raft_ok);
    /* the hard slot bound: nothing admits past A_SND_WND in flight */
    u32 hard = 0;
    for (u32 i = 0; i < A_SND_WND + 8; i++){
        if (a_transport_send(x, 1, 0, PM_VOTE_REQ, frame, sizeof frame) == A_OK) hard++;
    }
    CHECK(hard <= A_SND_WND, "reservation: in-flight hard bound held (%u <= %u)",
          hard, (u32)A_SND_WND);

    a_transport_free(x);
    a_env_free(env);
}

int main(int argc, char** argv){
    u64 seed = 31337;
    if (argc > 1) seed = strtoull(argv[1], 0, 10);
    test_mux_gate(seed);
    test_reservation(seed);
    printf("test_transport_mux: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
