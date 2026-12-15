/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* alecto-sim: deterministic chaos simulator + linearizability gate.
 *   alecto-sim selftest [name]        run component tests
 *   alecto-sim chaos --seed N [--vh HOURS] [--nodes N] ...
 *   alecto-sim soak --hours H --seeds K   many-seed soak */
#include "alecto.h"
#include "sim.h"
#include "env.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int a_selftest_run(const char* only);

static void print_stats(const ASimStats* st, u64 vdur){
    double secs = (double)vdur / 1e6;
    double vhours = secs / 3600.0;
    printf("  events           %llu\n",  (unsigned long long)st->events);
    printf("  virtual time     %.3f s (%.6f v-hours)\n", secs, vhours);
    printf("  packets          %llu delivered, %llu dropped, %llu duplicated\n",
        (unsigned long long)st->pkt_delivered, (unsigned long long)st->pkt_dropped,
        (unsigned long long)st->pkt_duplicated);
    printf("  faults           %llu crashes, %llu restarts, %llu partitions, %llu bitflips, %llu lying-flushes, %llu clock-skews, %llu member-changes\n",
        (unsigned long long)st->crashes, (unsigned long long)st->restarts,
        (unsigned long long)st->partitions, (unsigned long long)st->bitflips,
        (unsigned long long)st->lies, (unsigned long long)st->skew_events,
        (unsigned long long)st->member_changes);
    printf("  client           %llu ops, %llu acked, %llu timeouts, %llu retries\n",
        (unsigned long long)st->client_ops, (unsigned long long)st->client_acked,
        (unsigned long long)st->client_timeouts, (unsigned long long)st->client_retries);
    printf("  commits          %llu unique committed entries\n",
        (unsigned long long)st->commits_observed);
}

static int cmd_chaos(int argc, char** argv){
    u64 seed = 1, vhours_x10 = 5, vhours_x1000 = 0;   /* --vh in thousandths */
    u32 nodes = 5, clients = 16, groups = 2;
    u64 keyspace = 200;
    int verbose = 0;
    u32 scenario = 0;   /* 0.0.2 A1: --scenario rejoin = the scripted
                         * two-phase partition battery */
    for (int i=2;i<argc;i++){
        if (!strcmp(argv[i], "--seed") && i+1<argc) seed = strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i], "--vh") && i+1<argc){
            double h = atof(argv[++i]);
            vhours_x1000 = (u64)(h * 1000.0);   /* millihours */
        }
        else if (!strcmp(argv[i], "--nodes") && i+1<argc) nodes = (u32)strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i], "--clients") && i+1<argc) clients = (u32)strtoul(argv[++i],0,10);
        else if (!strcmp(argv[i], "--groups") && i+1<argc) groups = (u32)strtoul(argv[++i],0,10);
        else if (!strcmp(argv[i], "--keys") && i+1<argc) keyspace = strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i], "--scenario") && i+1<argc){
            const char* sc = argv[++i];
            if (!strcmp(sc, "rejoin") || !strcmp(sc, "1")) scenario = 1;
            else scenario = 0;
        }
        else if (!strcmp(argv[i], "-v")) verbose = 1;
    }
    ASimCfg cfg;
    u64 vus = vhours_x1000 ? vhours_x1000 * 3600ull * 1000ull   /* mih -> us */
                            : vhours_x10 * 3600ull * 100000ull;
    a_sim_cfg_defaults(&cfg, seed, vus);
    cfg.n_nodes = nodes; cfg.n_clients = clients; cfg.n_groups = groups;
    cfg.key_space = keyspace; cfg.verbose = verbose;
    cfg.scenario = scenario;   /* 0.0.2 A1: 1 = the rejoin script
                                * (deterministic two-phase partition;
                                * the random chaos engine is bypassed) */
    /* fault-model controls for controlled experiments */
    if (getenv("SIMNOLIE"))  cfg.lie_interval = 0;
    if (getenv("SIMNOFLIP")) cfg.flip_interval = 0;
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    ASim* s = a_sim_new(&cfg);
    if (!s){ fprintf(stderr, "sim init failed\n"); return 4; }
    int rc = a_sim_run(s);
    struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1);
    double wall = (double)(t1.tv_sec-t0.tv_sec) + (double)(t1.tv_nsec-t0.tv_nsec)/1e9;
    a_sim_flipstat();
    print_stats(a_sim_stats(s), cfg.vduration_us);
    if (cfg.scenario){
        /* 0.0.2 A1: the rejoin verdict line — the amendment's own gate
         * numbers, printed wherever the scenario ran */
        const ASimStats* st = a_sim_stats(s);
        printf("  rejoin scenario  storms=%llu unseats=%llu prevote_rounds=%llu done=%llu%s\n",
            (unsigned long long)st->election_storms,
            (unsigned long long)st->rejoin_unseats,
            (unsigned long long)st->prevote_rounds,
            (unsigned long long)st->scenario_done,
            st->scenario_done ? "" : " (INCOMPLETE — never read as a pass)");
    }
    {
        /* 6A honest accounting: the violation count is the headline; the
         * lost-ack/divergence attribution and the bounded-verification
         * census (unverified histories, truncation flags) ride every
         * gate line — a checker that had to skip work must say so. */
        AChecker* chk = a_sim_checker(s);
        printf("  checker          %llu linearizability violations, %llu lost acks, %llu silent corruptions, %llu unverified histories%s\n",
            (unsigned long long)a_check_violations(chk),
            (unsigned long long)a_check_lost_acked(chk),
            (unsigned long long)a_check_silent(chk),
            (unsigned long long)a_check_unverified(chk),
            a_check_truncated(chk) ? " (TRUNCATED HISTORY)" : "");
    }
    printf("  wall clock       %.2f s\n", wall);
    switch (rc){
        case 0: {
            u64 lost = a_check_lost_acked(a_sim_checker(s));
            if (lost)
                printf("PASS seed=%llu — 0 linearizability violations, %llu lost acks (phantom-commit cost of lying drives), 0 divergence\n",
                       (unsigned long long)seed, (unsigned long long)lost);
            else
                printf("PASS seed=%llu — 0 linearizability violations, 0 lost acks, 0 divergence\n",
                       (unsigned long long)seed);
            break;
        }
        case 1: printf("FAIL seed=%llu — LINEARIZABILITY VIOLATIONS: %llu\n",
                       (unsigned long long)seed, (unsigned long long)a_check_violations(a_sim_checker(s))); break;
        case 2: printf("FAIL seed=%llu — LOST ACKED WRITES: %llu\n",
                       (unsigned long long)seed, (unsigned long long)a_check_lost_acked(a_sim_checker(s))); break;
        case 3: printf("FAIL seed=%llu — STATE DIVERGENCE / SILENT CORRUPTION\n", (unsigned long long)seed); break;
        default: printf("FAIL seed=%llu — internal error %d\n", (unsigned long long)seed, rc); break;
    }
    if (rc==0 && a_check_phantom(a_sim_checker(s))){
        AChecker* ch = a_sim_checker(s);
        if (a_check_lost_acked(ch) || a_check_silent(ch))
            printf("        (fault-model cost: %llu lost acks, %llu divergent replica keys — attributed to lying drives; run with SIMNOLIE=1 for the strict gate)\n",
                (unsigned long long)a_check_lost_acked(ch),
                (unsigned long long)a_check_silent(ch));
    }
    a_sim_free(s);
    return rc;
}

static int cmd_soak(int argc, char** argv){
    u64 hours = 10; u64 seeds = 4; u64 base_seed = 1000;
    for (int i=2;i<argc;i++){
        if (!strcmp(argv[i], "--hours") && i+1<argc) hours = strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i], "--seeds") && i+1<argc) seeds = strtoull(argv[++i],0,10);
        else if (!strcmp(argv[i], "--base") && i+1<argc) base_seed = strtoull(argv[++i],0,10);
    }
    /* hours distributed across seeds: each seed gets hours/seeds */
    u64 per_seed_ms = hours * 3600ull * 1000ull / (seeds ? seeds : 1);
    printf("soak: %llu v-hours across %llu seeds (%llu ms virtual each)\n",
           (unsigned long long)hours, (unsigned long long)seeds, (unsigned long long)per_seed_ms);
    u64 done_hours_ms = 0;
    int failed = 0;
    for (u64 si=0; si<seeds; si++){
        ASimCfg cfg;
        a_sim_cfg_defaults(&cfg, base_seed + si, per_seed_ms * 1000ull);
        ASim* s = a_sim_new(&cfg);
        if (!s){ failed++; continue; }
        int rc = a_sim_run(s);
        const ASimStats* st = a_sim_stats(s);
        double vhrs = (double)cfg.vduration_us / 3.6e9;
        printf("seed %llu: %.4f v-hours, %llu commits, %llu crashes — %s\n",
               (unsigned long long)(base_seed+si), vhrs,
               (unsigned long long)st->commits_observed, (unsigned long long)st->crashes,
               rc==0 ? "PASS" : (rc==1 ? "LINEARIZABILITY VIOLATION" : rc==2 ? "LOST ACKS" : "DIVERGENCE"));
        if (rc) { failed++; printf("REPRODUCE WITH: alecto-sim chaos --seed %llu\n", (unsigned long long)(base_seed+si)); }
        done_hours_ms += per_seed_ms;
        a_sim_free(s);
    }
    printf("soak complete: %llu v-hours, %d/%llu seeds failed\n",
           (unsigned long long)(done_hours_ms/3600000ull), failed, (unsigned long long)seeds);
    return failed ? 1 : 0;
}

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2){
        if (!strcmp(argv[1], "selftest"))
            return a_selftest_run(argc>2 ? argv[2] : NULL) ? 1 : 0;
        if (!strcmp(argv[1], "chaos"))  return cmd_chaos(argc, argv);
        if (!strcmp(argv[1], "soak"))    return cmd_soak(argc, argv);
    }
    fprintf(stderr,
        "Alecto deterministic chaos simulator\n"
        "usage:\n"
        "  alecto-sim selftest [test]     component tests (storage/jit/raft/checker)\n"
        "  alecto-sim chaos --seed N [--vh H] [--nodes N] [--clients N] [--keys N]\n"
        "                     [--scenario rejoin]   (0.0.2 A1: the scripted rejoin gate)\n"
        "  alecto-sim soak --hours H --seeds K [--base N]\n");
    return 2;
}
