/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_lease_skew.c — 0.0.2 item 42's own gate: "linearizability zero
 * violations at +/-500 ms skew" — the extreme-skew fault class against
 * BOTH read modes.
 *
 * THE FORMALIZATION UNDER TEST (include/raft.h's SKEW BOUND LAW): the
 * lease proof's arithmetic consumes the deployment's declared skew
 * bound — the grantable TTL clamps to election_us - (margin +
 * max_skew). At the gate's +/-500 ms on a 500 ms election window the
 * clamp resolves to ZERO: the lease turns itself off BY ARITHMETIC and
 * the lease-on leg degenerates to the always-correct ReadIndex path.
 * Both modes therefore hold zero violations — not because the lease
 * survives half a second of skew, but because the math refuses to
 * pretend it can, and a deployment cannot misconfigure itself into a
 * stale read, only into a slower one.
 *
 * The runs: the full chaos engine (kills, partitions, rot, lies,
 * member churn) with the skew fault re-armed at +/-500 ms and firing
 * every 300 ms — the fault class the item names — at both
 * ALECTO_LEASE_READS legs, seeds 1..4 + 31337, 0.1 v-hours each,
 * every run demanding rc == 0 (zero linearizability violations, zero
 * lost acks, zero divergence) from the kernel's own checker.
 *
 * Deterministic: the kernel's named rng streams only. Last line
 * "test_lease_skew: N/N passed".
 */

#include "alecto.h"
#include "catalog.h"     /* the sim env chain needs it first */
#include "sim.h"
#include <stdio.h>
#include <stdlib.h>

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

static const u64 seeds[] = { 1, 2, 3, 4, 31337 };

/* the knob the A1 chaos gate already froze: ALECTO_LEASE_READS
 * "0" = lease OFF explicitly, "1" = lease ON at the standard TTL */
static const char* lease_envs[] = { "0", "1" };

int main(void){
    for (int mode = 0; mode < 2; mode++){
        for (u64 si = 0; si < sizeof seeds / sizeof seeds[0]; si++){
            u64 seed = seeds[si];
            ASimCfg cfg;
            a_sim_cfg_defaults(&cfg, seed, 360000000ull);   /* 0.1 v-hours */
            /* THE GATE'S FAULT CLASS: extreme, constant clock skew */
            cfg.skew_range_us = 500000;                    /* +/-500 ms */
            cfg.skew_interval = 300000;                    /* re-drift constantly */
            setenv("ALECTO_LEASE_READS", lease_envs[mode], 1);

            ASim* s = a_sim_new(&cfg);
            CHECK(s != NULL, "mode=%s seed %llu: sim allocated",
                  lease_envs[mode], (unsigned long long)seed);
            if (!s) continue;
            int rc = a_sim_run(s);
            CHECK(rc == 0,
                  "mode=%s seed %llu: EXTREME SKEW (+/-500ms) rc=%d "
                  "(violations/lost/divergence)",
                  lease_envs[mode], (unsigned long long)seed, rc);
            printf("  mode=%s seed %llu: rc=%d commits=%llu crashes=%llu skews=%llu\n",
                lease_envs[mode], (unsigned long long)seed, rc,
                (unsigned long long)a_sim_stats(s)->commits_observed,
                (unsigned long long)a_sim_stats(s)->crashes,
                (unsigned long long)a_sim_stats(s)->skew_events);
            a_sim_free(s);
            a_node_registry_reset();
        }
    }
    unsetenv("ALECTO_LEASE_READS");
    printf("test_lease_skew: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
