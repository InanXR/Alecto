/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_dedup_failover.c — 0.0.2 amendment A5's own gate: THE
 * CLIENT-DEDUP DURABILITY CONTRACT — "dedup must survive leader
 * failover: replayed commits apply exactly once, the window
 * documented" (the load-bearing seam under the error changelist's
 * probe fix: a client that lost its ack mid-failover must be able to
 * probe and re-issue without double-applying).
 *
 * THE THREE PROOFS, all on one 3-node cluster, 1 group:
 *
 *   PROOF 1 — the REPLAYED COMMIT ACROSS FAILOVER applies exactly
 *     once: a committed op (ack lost), the leader KILLED, the
 *     cluster re-elects, and the client RE-ISSUES the same
 *     (client, req) at the new leader. The new leader's reply table
 *     is empty (tier 1 died with the old leader) so the replay
 *     re-proposes — the entry commits — and the ZOMBIE CHECK (the
 *     replicated session rows, tier 2) skips the op: exactly once.
 *     Proven by bytes: the replay carries a DIFFERENT value (same
 *     (client, req), the test's probe payload) — a double-apply
 *     would overwrite the key; the skip leaves the original.
 *     The client still gets its ack (the re-proposed entry commits).
 *
 *   PROOF 2 — the UNKNOWN-OUTCOME WINDOW (the probe's exact case):
 *     the leader is killed BETWEEN propose and commit — the entry
 *     died uncommitted, the client knows nothing. The re-issue at
 *     the new leader proposes fresh and applies ONCE (no zombie to
 *     save it — the original never landed): the probe contract's
 *     "re-issue if absent" leg.
 *
 *   PROOF 3 — the LOCAL REPLAY (same leader): the reply table serves
 *     the recorded response without a new log entry at all (tier 1):
 *     the group's commit watermark must not move.
 *
 * The window's boundary (the one-in-flight contract) is documented at
 * apply_ent (cluster.c) and the wave report; this battery pins the
 * in-contract behaviors.
 *
 * Deterministic: the driven clock only. Last line
 * "test_dedup_failover: N/N passed".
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

typedef struct DPkt { struct DPkt* next; u32 dst, src, len; u8 buf[1400]; } DPkt;
static DPkt* q_head;
static DPkt* q_tail;
static AEnv*  d_envs[TN];
static ANode* d_nodes[TN];
static u64    d_now;
static u64    d_key = 0x12345000000ull;
static u64    d_acked;
static u64    d_last_rsp_v;
static u32    d_last_rsp_granted;

static void d_ack_cb(void* ctx, const ARMsg* rsp){
    (void)ctx;
    if (!rsp) return;
    if (rsp->granted == 1 && (rsp->op == CL_OP_PUT || rsp->op == CL_OP_DEL)){
        d_acked++;
        d_last_rsp_v = rsp->v;
    }
    d_last_rsp_granted = rsp->granted;
}

static int d_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    if (len > 1400) return A_OK;
    DPkt* p = (DPkt*)malloc(sizeof *p);
    if (!p) return A_OK;
    memset(p, 0, sizeof *p);
    p->dst = dst; p->src = env->self_id; p->len = len;
    memcpy(p->buf, buf, len);
    if (q_tail) q_tail->next = p; else q_head = p;
    q_tail = p;
    return A_OK;
}

static void d_pump(int rounds){
    for (int r = 0; r < rounds; r++){
        d_now += 2000;
        while (q_head){
            DPkt* p = q_head;
            q_head = p->next;
            if (!q_head) q_tail = NULL;
            if (p->dst < TN && d_nodes[p->dst]){
                d_envs[p->dst]->now_us = d_now + (u64)p->dst * 137;
                a_node_input(d_nodes[p->dst], p->src, p->buf, p->len);
            }
            free(p);
        }
        for (u32 i = 0; i < TN; i++){
            if (!d_nodes[i]) continue;
            d_envs[i]->now_us = d_now + (u64)i * 137;
            a_node_tick(d_nodes[i]);
        }
    }
}

static int lead_of(void){
    for (u32 i = 0; i < TN; i++)
        if (d_nodes[i] && a_node_leader_ready(d_nodes[i], 0)) return (int)i;
    return -1;
}

static void open_all(u64 seed){
    for (u32 i = 0; i < TN; i++){
        d_envs[i] = a_env_sim_new(seed + 0xB000 + i, i);
        d_envs[i]->self_id = i;
        d_envs[i]->send = d_hook;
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
        snprintf(dir, sizeof dir, "/ddnode-%u", i);
        d_nodes[i] = a_node_open(d_envs[i], dir, &cc);
    }
}

static void kill_node(int i){
    a_node_close(d_nodes[i]);
    d_nodes[i] = NULL;
}

/* wait for a commit-established leader among the LIVE nodes */
static int wait_leader(int max_pumps){
    for (int i = 0; i < max_pumps; i++){
        d_pump(1);
        if (lead_of() >= 0) return lead_of();
    }
    return -1;
}

int main(void){
    open_all(0xD00D);
    for (u32 i = 0; i < TN; i++)
        CHECK(d_nodes[i] != NULL, "node %u opened", i);
    if (g_fail) return 1;

    int lead = wait_leader(3000);
    CHECK(lead >= 0, "a leader elected");
    if (lead < 0) return 1;

    /* ---- PROOF 1: the replayed commit ACROSS the failover -------- */
    /* the original op: client 77, req 1, value 111 — committed */
    CHECK(a_node_client_submit(d_nodes[lead], 77, 1, CL_OP_PUT,
                              d_key, 111, NULL, d_ack_cb, NULL) == A_OK,
          "original submit");
    d_pump(40);
    {
        u64 v = 0;
        CHECK(a_db_get(a_node_db(d_nodes[lead]), d_key, &v, 0) == A_OK && v == 111,
              "original committed (v=%llu)", (unsigned long long)v);
    }
    /* the ack is "lost": kill the leader, fail over */
    int old_lead = lead;
    kill_node(old_lead);
    lead = wait_leader(3000);
    CHECK(lead >= 0 && lead != old_lead, "failover elected a new leader");
    if (lead < 0) return 1;

    /* THE REPLAY: same (client 77, req 1), a probe-distinguishing value
     * (222) — the zombie check must skip the op; the entry still
     * commits and the client still gets its ack */
    {
        /* the durability precondition, probed: the new leader's own db
         * carries the replicated session row (the tier-2 evidence the
         * zombie check reads) */
        /* cluster.c's own session-row math (one group's band is the
         * whole space: half-width 2^63; the old A_U64_MAX/1+1 wrapped
         * to 0 and put the row at the raw client id — the bench_reads
         * k=500 collision this API fixes) */
        u64 skey = a_cluster_session_key(1, 0, 77);
        u64 row = 0;
        int rc = a_db_get(a_node_db(d_nodes[lead]), skey, &row, 0);
        CHECK(rc == A_OK && row == 1,
              "the replicated session row lives on the new leader "
              "(rc=%d row=%llu want 1)", rc, (unsigned long long)row);
    }
    u64 acks_before = d_acked;
    u64 commit_before = a_node_group_commit(d_nodes[lead], 0);
    CHECK(a_node_client_submit(d_nodes[lead], 77, 1, CL_OP_PUT,
                              d_key, 222, NULL, d_ack_cb, NULL) == A_OK,
          "replay submit at the new leader (its reply table is empty)");
    d_pump(40);
    {
        u64 v = 0;
        CHECK(a_db_get(a_node_db(d_nodes[lead]), d_key, &v, 0) == A_OK && v == 111,
              "EXACTLY ONCE across failover: the replayed op did NOT apply "
              "(v=%llu, want 111)", (unsigned long long)v);
        CHECK(d_acked > acks_before,
              "the replay still acked (the entry DID commit — the client "
              "is owed its answer)");
        CHECK(a_node_group_commit(d_nodes[lead], 0) > commit_before,
              "the re-proposed entry committed (dedup happens at apply, "
              "not propose — the documented shape)");
    }

    /* restore quorum for the next proof: the killed leader rejoins as
     * a lagging follower (its own log replays; the resync law) */
    {
        char dir[32];
        snprintf(dir, sizeof dir, "/ddnode-%u", (u32)old_lead);
        AClusterCfg cc;
        memset(&cc, 0, sizeof cc);
        cc.self_id = (u32)old_lead;
        cc.n_nodes = TN;
        cc.n_groups = 1;
        cc.election_us = 50000;
        cc.heartbeat_us = 15000;
        cc.snap_threshold = 1ull << 30;
        cc.db.pool_pages = 256;
        cc.db.retain_versions = 32;
        cc.db.ckpt_wal_bytes = 1ull << 30;
        d_nodes[old_lead] = a_node_open(d_envs[old_lead], dir, &cc);
        CHECK(d_nodes[old_lead] != NULL, "the killed leader reopened");
    }
    (void)wait_leader(500);

    /* ---- PROOF 2: the unknown-outcome window (propose died uncommitted) */
    /* the pending op rides the log of the CURRENT leader; kill it BEFORE
     * any quorum: the entry dies uncommitted, nothing applied anywhere */
    u64 k2 = d_key + 1;
    /* submit WITHOUT pumping: the propose is in the leader's log, no
     * replication has left the building */
    CHECK(a_node_client_submit(d_nodes[lead], 78, 1, CL_OP_PUT,
                              k2, 333, NULL, d_ack_cb, NULL) == A_OK,
          "unknown-outcome submit");
    int lead2 = lead;
    kill_node(lead2);
    lead = wait_leader(3000);
    CHECK(lead >= 0 && lead != lead2, "second failover elected a new leader");
    if (lead < 0) return 1;
    /* re-issue at the new leader: nothing applied this op anywhere —
     * the re-issue must APPLY (the "re-issue if absent" leg) */
    CHECK(a_node_client_submit(d_nodes[lead], 78, 1, CL_OP_PUT,
                              k2, 333, NULL, d_ack_cb, NULL) == A_OK,
          "probe re-issue after the unknown outcome");
    d_pump(40);
    {
        u64 v = 0;
        CHECK(a_db_get(a_node_db(d_nodes[lead]), k2, &v, 0) == A_OK && v == 333,
              "the re-issue APPLIED once (the original never landed)");
    }

    /* ---- PROOF 3: the local replay (tier 1, same leader) ------------ */
    u64 commit0 = a_node_group_commit(d_nodes[lead], 0);
    d_last_rsp_granted = 0;
    CHECK(a_node_client_submit(d_nodes[lead], 78, 1, CL_OP_PUT,
                              k2, 444, NULL, d_ack_cb, NULL) == A_OK,
          "local replay submit");
    CHECK(d_last_rsp_granted == 1,
          "the reply table served the recorded response (granted=%u, no pump)",
          d_last_rsp_granted);
    d_pump(5);
    CHECK(a_node_group_commit(d_nodes[lead], 0) == commit0,
          "the local replay proposed NOTHING (commit watermark unchanged)");

    for (u32 i = 0; i < TN; i++){
        if (d_nodes[i]) a_node_close(d_nodes[i]);
        if (d_envs[i]) a_env_free(d_envs[i]);
    }
    a_node_registry_reset();
    printf("test_dedup_failover: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
