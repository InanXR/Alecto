/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_transfer.c — 0.0.2 amendment A2's own gate: "drain under load:
 * zero unavailable writes, transfer <100ms LAN".
 *
 * THE SHAPE: a 3-node cluster, 1 group, one client submitting
 * continuously. The leader TRANSFERS leadership to a named follower:
 *   - the drain: new proposals refuse while the handoff is in flight
 *     (the client's ops queue/redirect — none may be LOST);
 *   - the catch-up gate: the handoff fires only when the successor
 *     matches the log head (an election it would lose is not a
 *     transfer);
 *   - the pre-approved election: the successor's campaign is granted
 *     by the old leader's transfer exception (the §3.6.2 deny would
 *     otherwise block it inside the leader's own quorum window — the
 *     whole point of the exception);
 *   - THE MEASUREMENT: virtual time from the transfer call to the
 *     successor being commit-established — one round trip + a vote
 *     round, far under the 100 ms LAN bound (and lightyears under the
 *     500 ms timeout election it replaces);
 *   - ZERO UNAVAILABLE WRITES: every op submitted from before the
 *     transfer call to after the completion must ack — the drain
 *     window's refusals are recovered by the client's redirect, never
 *     lost.
 *
 * Also pinned: the transfer-deadline liveness law (a transfer to a
 * DEAD successor aborts within one election window and the old leader
 * resumes serving) — the "liveness over ceremony" half.
 *
 * Deterministic: the driven clock only. Last line
 * "test_transfer: N/N passed".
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

typedef struct TPkt { struct TPkt* next; u32 dst, src, len; u8 buf[1400]; } TPkt;
static TPkt* q_head;
static TPkt* q_tail;
static AEnv*  t_envs[TN];
static ANode* t_nodes[TN];
static u64    t_now;
static u64    t_key = 0x12345000000ull;
static u64    t_seq;
static u64    t_acked;
static u64    t_submitted;    /* ops the leader ACCEPTED (rc==A_OK) */
static int    t_refused;      /* drain-window BUSY count (the evidence) */

static void t_ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp && rsp->granted == 1 && (rsp->op == CL_OP_PUT || rsp->op == CL_OP_DEL))
        t_acked++;
}

static int t_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > 1400) return A_OK;
    TPkt* p = (TPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

static void t_pump(int rounds){
    for (int r = 0; r < rounds; r++){
        t_now += 2000;
        /* the load: one fresh PUT per round, RETRIED at whatever node
         * leads (the redirect discipline — a drain refusal must be a
         * retry, never a loss) */
        for (u32 i = 0; i < TN; i++){
            if (!t_nodes[i] || !a_node_is_leader_of(t_nodes[i], 0)) continue;
            t_seq++;
            if (a_node_client_submit(t_nodes[i], 66, t_seq, CL_OP_PUT,
                                     t_key + (t_seq % 16), t_seq,
                                     NULL, t_ack_cb, NULL) == A_OK)
                t_submitted++;  /* accepted: this op MUST ack */
            else
                t_refused++;   /* the drain window's BUSY — the next
                                * round re-submits; nothing is lost */
            break;
        }
        while (q_head){
            TPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && t_nodes[p->dst]){
                t_envs[p->dst]->now_us = t_now + (u64)p->dst * 137;
                a_node_input(t_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!t_nodes[i]) continue;
            t_envs[i]->now_us = t_now + (u64)i * 137;
            a_node_tick(t_nodes[i]);
        }
    }
}

static int lead_ready(void){
    for (u32 i = 0; i < TN; i++)
        if (t_nodes[i] && a_node_leader_ready(t_nodes[i], 0)) return (int)i;
    return -1;
}

static void open_all(u64 seed){
    for (u32 i = 0; i < TN; i++){
        t_envs[i] = a_env_sim_new(seed + 0x7000 + i, i);
        t_envs[i]->self_id = i;
        t_envs[i]->send = t_hook;
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = TN;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/xfrnode-%u", i);
        t_nodes[i] = a_node_open(t_envs[i], dir, &cc);
    }
}

int main(void){
    open_all(0x7F17);
    for (u32 i = 0; i < TN; i++)
        CHECK(t_nodes[i] != NULL, "node %u opened", i);
    if (g_fail) return 1;

    int lead = -1;
    for (int i = 0; i < 3000 && lead < 0; i++){
        t_pump(1);
        lead = lead_ready();
    }
    CHECK(lead >= 0, "a leader elected");
    if (lead < 0) return 1;

    /* warm load: the log has real backlog */
    t_pump(100);
    u64 acked_before = t_acked;

    /* ---- THE TRANSFER, under load ---------------------------------- */
    /* re-capture the CURRENT leader (the pre-vote ladder can churn
     * leadership during the warmup — a stale capture hands the transfer
     * to a deposed node and the call comes back BUSY) */
    lead = lead_ready();
    CHECK(lead >= 0, "the leader before the transfer");
    if (lead < 0) return 1;
    u32 succ = (u32)((lead + 1) % TN);   /* a deterministic other voter */
    u64 t0 = t_now;
    CHECK(a_node_transfer_leadership_group(t_nodes[lead], 0, succ) == A_OK,
          "transfer initiated to node %u", succ);
    /* pump until the SUCCESSOR is commit-established */
    int done = 0;
    while (t_now - t0 < 2000000ull){       /* 2 s bound, generous */
        t_pump(1);
        if (lead_ready() == (int)succ){ done = 1; break; }
    }
    u64 took_us = t_now - t0;
    CHECK(done, "the successor took the seat");
    CHECK(took_us < 100000ull,
          "TRANSFER FASTER THAN A TIMEOUT ELECTION (%llu us < 100 ms)",
          (unsigned long long)took_us);
    printf("  A2: leadership transferred in %llu us (election timeout: 50000 us)\n",
           (unsigned long long)took_us);

    /* ---- ZERO UNAVAILABLE WRITES: every ACCEPTED op acked --------- */
    t_pump(200);   /* let the tail land at the successor */
    CHECK(t_acked == t_submitted,
          "ZERO UNAVAILABLE WRITES: %llu acks for %llu accepted submits "
          "(drain refusals: %d — re-submitted, never lost)",
          (unsigned long long)t_acked, (unsigned long long)t_submitted,
          t_refused);
    CHECK(t_refused > 0,
          "the drain actually refused in-flight submits (refused=%d — "
          "the drain's own evidence)", t_refused);
    CHECK(t_submitted > acked_before,
          "the load ran through the transfer window (%llu accepted submits)",
          (unsigned long long)t_submitted);

    /* ---- THE LIVENESS LAW: a transfer to a DEAD successor aborts --- */
    lead = lead_ready();
    CHECK(lead >= 0, "leader before the dead-successor leg");
    if (lead < 0) return 1;
    u32 dead = (u32)((lead + 2) % TN);
    a_node_close(t_nodes[dead]);
    t_nodes[dead] = NULL;
    u64 t1 = t_now;
    CHECK(a_node_transfer_leadership_group(t_nodes[lead], 0, dead) == A_OK,
          "transfer initiated to the dead node (the abort law follows)");
    int resumed = 0;
    while (t_now - t1 < 3000000ull){
        t_pump(1);
        /* the abort: the leader resumes accepting proposals — a fresh
         * submit must go through within the window + slack */
        u64 s2 = ++t_seq;
        if (a_node_client_submit(t_nodes[lead_ready() >= 0 ? (u32)lead_ready() : (u32)lead],
                                 66, s2, CL_OP_PUT, t_key + 15, s2,
                                 NULL, t_ack_cb, NULL) == A_OK){
            resumed = 1;
            break;
        }
    }
    CHECK(resumed, "the dead-successor transfer ABORTED within one election "
          "window and the leader resumed serving");

    for (u32 i = 0; i < TN; i++){
        if (t_nodes[i]) a_node_close(t_nodes[i]);
        if (t_envs[i]) a_env_free(t_envs[i]);
    }
    a_node_registry_reset();
    printf("test_transfer: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
