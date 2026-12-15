/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_rejoin.c — 0.0.2 amendment A1's own battery: the rejoining-server
 * gate across the 13-seed matrix (seeds 1..12 + 31337, the same matrix the
 * alpha-consensus-01 chaos gate froze).
 *
 * WHAT IT RUNS: for every seed, one scripted REJOIN scenario over the full
 * deterministic kernel (5 real ANode rafts, 16 clients, the checker):
 *
 *   PHASE A — the follower bomb: a settled cluster, one follower
 *     hard-partitioned for 30 v-seconds (60 election timeouts), healed,
 *     settled. THE GATE: the isolated follower started ZERO real
 *     campaigns (st.election_storms flat — pre-vote held its term flat;
 *     the pre-amendment code inflated the term once per election timeout
 *     in exactly this window) and NO group's leader or term moved across
 *     the heal (st.rejoin_unseats flat — the rejoiner never unseated a
 *     healthy leader).
 *
 *   PHASE B — the leader bomb: the group-0 leader partitioned. CheckQuorum
 *     steps it down inside one election_us, the healthy majority elects a
 *     replacement, the deposed leader (its log carrying every uncommitted
 *     client op it accepted while isolated) rejoins on heal. THE GATE: its
 *     campaign counter is flat across the isolation, it holds no seat at
 *     the settle, and the post-heal leadership is frozen through settle.
 *
 * Every run must also: pass the kernel's own linearizability/final-state
 * gates (rc == 0), complete the script (st.scenario_done == 1 — a stalled
 * scenario may never read as a quiet pass), and have exercised the probe
 * machinery (st.prevote_rounds > 0 — a flat campaign counter with zero
 * probes would be a dead election path, not a liveness win).
 *
 * Determinism: every draw flows through the kernel's named rng streams;
 * same seed => same history. Last line "test_rejoin: N/N passed".
 *
 * Machine law: one binary, sequential seeds, nice'd by the check-v2
 * runner like every other battery member.
 */

#include "alecto.h"
#include "catalog.h"     /* the sim's check chain needs it first */
#include "sim.h"
#include <stdio.h>
#include <stdlib.h>

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* the 13-seed matrix: 1..12 + 31337 (the alpha-consensus-01 law) */
static const u64 seeds[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 31337 };

/* vduration: generous over the script's own length (~72 v-s + settle);
 * the scenario ends the run itself at DONE (quit_at = now) */
#define REJOIN_VDUR_US 150000000ull

int main(int argc, char** argv){
    /* No args (or the battery's conventional single seed arg, which every
     * check-v2 binary receives): the FULL 13-seed matrix — the amendment
     * gate is defined across it, so that is what the battery must run.
     * Two explicit args: a matrix subrange [lo, hi] in 1..13, for
     * bisection (seed N of the matrix, not the raw seed value). */
    u64 seed_lo = 1, seed_hi = 13;
    if (argc >= 3){   /* two explicit args: matrix subrange [lo, hi] */
        seed_lo = strtoull(argv[1], 0, 10);
        seed_hi = strtoull(argv[2], 0, 10);
        if (seed_lo < 1) seed_lo = 1;
        if (seed_hi > 13) seed_hi = 13;
        if (seed_lo > seed_hi) seed_lo = seed_hi;
    }

    for (u64 si = seed_lo - 1; si < seed_hi; si++){
        u64 seed = seeds[si];
        ASimCfg cfg;
        a_sim_cfg_defaults(&cfg, seed, REJOIN_VDUR_US);
        cfg.scenario = 1;           /* the rejoin script owns the faults */
        cfg.kill_interval = 0;      /* belt-and-suspenders: no random fault
                                     * class may fire inside the script */
        cfg.part_interval = 0;
        cfg.flip_interval = 0;
        cfg.lie_interval = 0;
        cfg.skew_interval = 0;
        cfg.member_interval = 0;
        /* THE SCENARIO'S CALIBRATED LOAD (the rejoin-gate forensic): the
         * classic battery's 16-client flood (every key in [0,200) shards
         * to ONE hot group) is calibrated FOR its own chaos shape —
         * kills every ~1 vsec recycle every peer stream (a restart
         * rerolls the transport epoch and every window), so congestion
         * crawls never run long. Run that flood inside a no-restart
         * script and the transport's loss-recovery crawls (cwnd pinned
         * at 4 by AIMD under the 2% drop schedule, retransmit backoff
         * capped at 8x80ms — and worse: wedged streams measured at
         * multi-second delivery gaps between HEALTHY peers) outlive
         * every deny window and quorum anchor, and blind voters grant
         * each other legal-looking elections. That is a transport
         * finding, filed for item 38/52/54 (the wedge reproduces with
         * pre-vote disabled — it is not this amendment's regression;
         * the classic chaos matrix with its restart churn stays the
         * transport's stress gate). THIS battery measures the
         * amendment's own claim — the REJOINER's election behavior —
         * on a cluster whose clocks and windows the transport can
         * actually honor: the classic election/heartbeat regime, four
         * gentle clients (8 ops/s), the same scripted partitions.
         * Every deny window, anchor, and freshness bound is exercised;
         * the storms/unseats counters measure term inflation and
         * unseats, not packet-loss budgets. */
        cfg.n_clients = 4;
        cfg.think_us = 500000;
        /* the scripted partitions are this gate's ONLY fault source:
         * the kernel's random 2% drop / 1% dup schedule is what feeds
         * the no-restart transport wedge (the retransmit/epoch
         * machinery documented at the scenario — multi-second
         * delivery stalls between healthy peers even at this gentle
         * load, 3043 jam lines in one seed). Random-loss stress
         * coverage belongs to the classic chaos matrix, which heals
         * streams through its constant kill/restart churn — that
         * battery is re-run as this wave's storm gate. */
        cfg.pkt_drop_pct = 0;
        cfg.pkt_dup_pct = 0;

        ASim* s = a_sim_new(&cfg);
        CHECK(s != NULL, "seed %llu: sim allocated", (unsigned long long)seed);
        if (!s) continue;
        int rc = a_sim_run(s);
        const ASimStats* st = a_sim_stats(s);

        CHECK(rc == 0, "seed %llu: kernel gates (rc=%d)", (unsigned long long)seed, rc);
        CHECK(st->scenario_done == 1,
              "seed %llu: scenario completed (done=%llu)",
              (unsigned long long)seed, (unsigned long long)st->scenario_done);
        CHECK(st->election_storms == 0,
              "seed %llu: ELECTION STORM — isolated node ran %llu real campaigns",
              (unsigned long long)seed, (unsigned long long)st->election_storms);
        CHECK(st->rejoin_unseats == 0,
              "seed %llu: UNSEAT — %llu healthy-leader changes across heals",
              (unsigned long long)seed, (unsigned long long)st->rejoin_unseats);
        CHECK(st->prevote_rounds > 0,
              "seed %llu: pre-vote machinery exercised (rounds=%llu)",
              (unsigned long long)seed, (unsigned long long)st->prevote_rounds);
        printf("  seed %llu: storms=%llu unseats=%llu prevotes=%llu commits=%llu\n",
            (unsigned long long)seed,
            (unsigned long long)st->election_storms,
            (unsigned long long)st->rejoin_unseats,
            (unsigned long long)st->prevote_rounds,
            (unsigned long long)st->commits_observed);
        a_sim_free(s);
        a_node_registry_reset();   /* harness part boundary (determinism) */
    }

    printf("test_rejoin: %u/%u passed\n", g_pass, g_fail + g_pass);
    return g_fail ? 1 : 0;
}
