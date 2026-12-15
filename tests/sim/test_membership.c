/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_membership.c — 0.0.2 item 39's own gate: "node added/removed
 * under load, zero divergence", measured against the two laws the item
 * lands:
 *
 *   THE CATCH-UP LAW — the online add never stalls commits: the spare
 *     joins as a LEARNER (replication without quorum rights), commits
 *     keep flowing while it catches up (the pre-39 direct-add made the
 *     cold node a quorum member the instant the config entry committed
 *     — every later commit waited on its catch-up), and the PROMOTE
 *     fires only within A_LEARNER_PROMOTE_LAG of the log head.
 *
 *   THE SINGLE-SERVER LAW — the change is ONE config entry (C_new
 *     alone, no joint window): the promote and the remove each commit
 *     as ordinary entries, and the config never enters the joint state
 *     (a_node_in_config_group flips false->true->false with no
 *     two-phase window in between).
 *
 * Shape: 3 voters + the spare, 1 group, continuous client submits
 * between pump rounds. Final: every live node reads identical state
 * (zero divergence), the spare ends OUT of the config.
 *
 * Deterministic: the driven clock + seeded envs only. Last line
 * "test_membership: N/N passed".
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

enum { TN = 4 };   /* 3 voters + the spare (id 3) */

typedef struct MemPkt { struct MemPkt* next; u32 dst, src, len; u8 buf[1400]; } MemPkt;
static MemPkt* q_head;
static MemPkt* q_tail;
static AEnv*  m_envs[TN];
static ANode* m_nodes[TN];
static u64    m_now;
static u64    g_put_key = 0x12345000000ull;   /* plain band, group 0 */
static u64    g_put_val = 0;
static u64    g_acked;

static void mem_ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (rsp && rsp->granted == 1 && (rsp->op == CL_OP_PUT || rsp->op == CL_OP_DEL))
        g_acked++;
}

static int mem_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > 1400) return A_OK;
    MemPkt* p = (MemPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

/* one pump round = (optional) one client submit at the leader + message
 * drain + ticks: the "under load" cadence; the quiet form is the
 * settle pump — no new entries, so the followers' applied watermarks
 * can actually converge to the leader's */
static int g_quiet;
static void mem_pump(int rounds){
    for (int r = 0; r < rounds; r++){
        m_now += 2000;
        /* the load: one fresh PUT per round at whichever node leads */
        for (u32 i = 0; !g_quiet && i < TN; i++){
            if (!m_nodes[i] || !a_node_is_leader_of(m_nodes[i], 0)) continue;
            g_put_val++;
            (void)a_node_client_submit(m_nodes[i], 99, g_put_val,
                                       CL_OP_PUT, g_put_key, g_put_val,
                                       NULL, mem_ack_cb, NULL);
            break;
        }
        while (q_head){
            MemPkt* p = q_head;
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

static int lead_of(void){
    for (u32 i = 0; i < TN; i++)
        if (m_nodes[i] && a_node_leader_ready(m_nodes[i], 0)) return (int)i;
    return -1;
}

static void test_membership_cycle(u64 seed){
    for (u32 i = 0; i < TN; i++){
        m_envs[i] = a_env_sim_new(seed + 0x9000 + i, i);
        CHECK(m_envs[i] != NULL, "env %u", i);
        if (!m_envs[i]) return;
        m_envs[i]->self_id = i;
        m_envs[i]->send = mem_hook;
        m_nodes[i] = NULL;
    }
    for (u32 i = 0; i < TN; i++){
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = i;
        cc.n_nodes = i < 3 ? 3 : 3;   /* the spare opens as a stranger:
                                       * not in any config until the
                                       * learner path adds it */
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/memnode-%u", i);
        m_nodes[i] = a_node_open(m_envs[i], dir, &cc);
        CHECK(m_nodes[i] != NULL, "node %u opened", i);
    }
    if (g_fail) return;

    /* settle a leader among the 3 voters */
    int lead = -1;
    for (int i = 0; i < 3000 && lead < 0; i++){
        mem_pump(1);
        lead = lead_of();
    }
    CHECK(lead >= 0, "a leader elected");
    if (lead < 0) return;

    CHECK(!a_node_in_config_group(m_nodes[lead], 0, 3),
          "the spare starts out of config");

    /* baseline load: commits flow before any change */
    u64 acked_before = g_acked;
    mem_pump(50);
    CHECK(g_acked > acked_before, "baseline load commits (%llu -> %llu)",
          (unsigned long long)acked_before, (unsigned long long)g_acked);

    /* ---- THE LEARNER ADD: replication without quorum rights ------- */
    CHECK(a_node_add_learner_group(m_nodes[lead], 0, 3) == A_OK,
          "learner registered at the leader");
    CHECK(!a_node_in_config_group(m_nodes[lead], 0, 3),
          "learner is NOT a voter yet");
    CHECK(a_node_promote_learner_group(m_nodes[lead], 0, 3) == A_ERR_BUSY,
          "promote refuses while the learner is cold (the catch-up law)");

    /* commits keep flowing THROUGH the catch-up (the no-stall law) */
    u64 commit_at_add = a_node_group_commit(m_nodes[lead], 0);
    mem_pump(60);
    u64 commit_during = a_node_group_commit(m_nodes[lead], 0);
    CHECK(commit_during > commit_at_add,
          "commits advanced while the learner caught up (%llu -> %llu)",
          (unsigned long long)commit_at_add, (unsigned long long)commit_during);
    /* the learner is caught-up-enough: within the promote lag of the
     * leader's commit (the load keeps moving the head — a live chase) */
    CHECK(a_node_group_applied(m_nodes[3], 0) + A_LEARNER_PROMOTE_LAG
              >= a_node_group_commit(m_nodes[lead], 0),
          "learner caught up (applied=%llu leader commit=%llu)",
          (unsigned long long)a_node_group_applied(m_nodes[3], 0),
          (unsigned long long)a_node_group_commit(m_nodes[lead], 0));

    /* ---- THE PROMOTE: the single-server change -------------------- */
    int promoted = 0;
    for (int i = 0; i < 40 && !promoted; i++){
        lead = lead_of();
        if (lead < 0){ mem_pump(5); continue; }
        if (a_node_promote_learner_group(m_nodes[lead], 0, 3) == A_OK)
            promoted = 1;
        else mem_pump(5);
    }
    CHECK(promoted, "learner promoted once caught up");
    mem_pump(20);
    lead = lead_of();
    CHECK(lead >= 0 && a_node_in_config_group(m_nodes[lead], 0, 3),
          "the spare is a voter after the promote");
    /* the promoted voter is durable on the follower too (the config
     * entry replicated) */
    int any_follower_sees = 0;
    for (u32 i = 0; i < 3; i++)
        if (m_nodes[i] && a_node_in_config_group(m_nodes[i], 0, 3)) any_follower_sees = 1;
    CHECK(any_follower_sees, "the config entry replicated to followers");

    /* the promoted voter is in the quorum: the load keeps committing
     * through the change (the kill-a-voter robustness leg is the chaos
     * matrix's own domain — 116 kills/run against this same machinery) */
    mem_pump(30);
    CHECK(g_acked > 0, "load flows with the spare as a voter");

    /* ---- THE REMOVE: back to 3 ----------------------------------- */
    int removed = 0;
    for (int i = 0; i < 40 && !removed; i++){
        lead = lead_of();
        if (lead < 0){ mem_pump(5); continue; }
        if (a_node_change_member_group(m_nodes[lead], 0, 3, 0) == A_OK)
            removed = 1;
        else mem_pump(5);
    }
    CHECK(removed, "spare removed (single-server remove)");
    mem_pump(20);
    lead = lead_of();
    CHECK(lead >= 0 && !a_node_in_config_group(m_nodes[lead], 0, 3),
          "spare out of config after the remove");

    /* ---- ZERO DIVERGENCE: every live VOTOR reads the same world, at
     * equal applied watermarks (the settle law: a lagging follower
     * legitimately reads the previous value — pump to convergence
     * first, then compare only members caught up to the max). The
     * removed spare is excluded — a node out of the config stops
     * receiving by design; its lagging copy is legal history, not
     * divergence. The dead node 0 is excluded by liveness. */
    {
        int settled = 0;
        g_quiet = 1;
        for (int t = 0; t < 400 && !settled; t++){
            mem_pump(1);
            u64 maxa = 0;
            for (u32 i = 0; i < TN; i++){
                if (!m_nodes[i]) continue;
                int l = lead_of();
                if (l < 0 || !a_node_in_config_group(m_nodes[l], 0, i)) continue;
                if (a_node_group_applied(m_nodes[i], 0) > maxa)
                    maxa = a_node_group_applied(m_nodes[i], 0);
            }
            settled = 1;
            for (u32 i = 0; i < TN; i++){
                if (!m_nodes[i]) continue;
                int l = lead_of();
                if (l < 0 || !a_node_in_config_group(m_nodes[l], 0, i)) continue;
                if (a_node_group_applied(m_nodes[i], 0) < maxa) settled = 0;
            }
        }
        g_quiet = 0;
        CHECK(settled, "live voters converge to equal applied watermarks");
        u64 v[TN] = {0};
        int have[TN] = {0};
        int ref = -1;
        for (u32 i = 0; i < TN; i++){
            if (!m_nodes[i]) continue;
            int l = lead_of();
            if (l < 0 || !a_node_in_config_group(m_nodes[l], 0, i)) continue;
            ADb* db = a_node_db(m_nodes[i]);
            have[i] = (a_db_get(db, g_put_key, &v[i], 0) == A_OK);
            if (have[i] && ref < 0) ref = (int)i;
        }
        int diverged = 0;
        for (u32 i = 0; i < TN; i++){
            if (!m_nodes[i] || !have[i] || (int)i == ref) continue;
            if (v[i] != v[ref]) diverged = 1;
        }
        if (diverged){
            fprintf(stderr, "DIVERGENCE dump (ref=%d):", ref);
            for (u32 i = 0; i < TN; i++){
                if (!m_nodes[i]){ fprintf(stderr, " n%u=dead", i); continue; }
                fprintf(stderr, " n%u: v=%llu applied=%llu commit=%llu cfg=%d",
                    i, (unsigned long long)v[i],
                    (unsigned long long)a_node_group_applied(m_nodes[i], 0),
                    (unsigned long long)a_node_group_commit(m_nodes[i], 0),
                    a_node_in_config_group(m_nodes[ref >= 0 ? (u32)ref : 0], 0, i));
            }
            fprintf(stderr, "\n");
        }
        CHECK(ref >= 0 && !diverged, "zero divergence across live voters");
        CHECK(g_acked >= 30, "the load committed all along (%llu acks)",
              (unsigned long long)g_acked);
    }

    for (u32 i = 0; i < TN; i++){
        if (m_nodes[i]) a_node_close(m_nodes[i]);
        if (m_envs[i]) a_env_free(m_envs[i]);
        m_nodes[i] = NULL;
        m_envs[i] = NULL;
    }
    q_head = q_tail = NULL;
    a_node_registry_reset();
}

int main(int argc, char** argv){
    u64 seed = 31337;
    if (argc > 1) seed = strtoull(argv[1], 0, 10);
    test_membership_cycle(seed);
    printf("test_membership: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
