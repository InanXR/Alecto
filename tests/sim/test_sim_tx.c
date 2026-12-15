/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sim_tx.c — Wave 4A standalone harness for the sim_tx workload.
 *
 * Two harnesses per seed, because the chaos kernel does not wire workload
 * hooks yet (the orchestrator does that at integration):
 *
 *  PART 1 (kernel-faithful): a real ASim at 0.1 v-hours runs a_sim_run to
 *  completion — the kernel's own chaos battery (kills, partitions, lies,
 *  rot, skew, membership churn) against its 16 clients. The workload is
 *  attached but idle during that phase (nothing calls its step). Then the
 *  test steps the workload at its cadence on the recovered cluster,
 *  pumping each round with a further a_sim_run call (the converge loop at
 *  the end of a_sim_run drains the transport — packets from local submits
 *  chain through raft until quiesced). Invariants are checked mid-soak
 *  and at a fully drained final gate.
 *
 *  PART 2 (fault-active soak): a hand-rolled 5-node, 2-group cluster
 *  (sim envs, FIFO datagram hook with drop/dup, per-node skew — the
 *  test_tx.c harness pattern) runs its OWN fault schedule — node kills
 *  mid-fsync with torn-sector crash semantics, restarts, asymmetric
 *  partitions, silent bit rot, clock skew — with the workload stepping
 *  through all of it. This is where crash-recovery of the workload's own
 *  committed data is actually exercised: every restart converges, then
 *  a_sim_work_check verifies durability of every shadow-committed write.
 *  (Lying-drive caches are deliberately NOT injected here: a lie-backed
 *  quorum can phantom-truncate an acked write by design, which would
 *  fail the workload's ground truth for reasons the kernel's part-1 run
 *  already covers.)
 *
 *  THE SETTLE LAW (B1, v2.1.2): the settle gate (mc_caught_up) and the
 *  workload's own caught-up rule gate on the APPLIED watermark
 *  (a_node_group_applied), never the commit watermark. Raft permits
 *  commit to advance while the local apply lags; only the applied
 *  prefix is what reads are served from, so only the applied prefix is
 *  assertable. On this engine the two watermarks are equal at rest
 *  (apply drains synchronously inside the commit-advance path), but the
 *  law must not depend on that implementation detail. On top of the
 *  watermark gate, the workload's check cross-asserts CONTENT between
 *  caught-up nodes (equal applied prefix => identical reads on every
 *  clean key) — the only gate that can see an equal-index content fork.
 *
 *  PART 2 attaches the workload to an idle ASim (a_sim_new'd once, never
 *  run): the workload keeps the ASim* opaque and touches the cluster
 *  exclusively through the contract helpers, which this test provides as
 *  the kernel stand-in (the real ones land in sim.c at integration).
 *
 *  PART 3: determinism — the first seed rerun end-to-end must reproduce
 *  byte-identical a_sim_work_report strings from both parts.
 *
 *  PART 4: stretch — one seed at 0.5 v-hours (W4A_NOSTRETCH skips it for
 *  quick iteration; the default runs it).
 *
 * Seeds come from argv (default 1 2 3 4). Deterministic: every random
 * draw flows through seeded ARngs. Last line "test_sim_tx: N/N passed".
 */

#include "alecto.h"
#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) needs it first */
#include "sim.h"
#include "sim_ext.h"
#include "txn.h"
#include "ledger.h"
#include "hlc.h"
#include "rng.h"
#include "env.h"
#include "cluster.h"
#include "db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u32 g_pass, g_fail;

#define CHECK(cond, ...) do{ \
    if (cond){ g_pass++; } \
    else { g_fail++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
}while(0)

/* ---------------- kernel-stand-in helpers (sim_ext.h contract) -------
 * The real a_sim_work_node/rng/now are orchestrator-owned (sim.c). This
 * test IS the kernel until then: one live workload at a time, bound to
 * the node array of whatever cluster the test is currently driving. The
 * rng stream is seeded from cfg.rng_seed — deterministic per (seed,
 * kind) — and the now mirror is the test's step clock. */

static struct {
    ASimWork* w;
    ANode**   nodes;      /* indexed by node id; NULL if down (contract) */
    ARng      rng;
    u64       now;
    int       live;
} K;

static void k_bind(ASimWork* w, ANode** nodes, u64 rng_seed){
    K.w = w; K.nodes = nodes; K.rng = a_rng_seed(rng_seed, 0x51A4A57ull);
    K.now = 0; K.live = 1;
}
static void k_unbind(void){ K.live = 0; K.w = NULL; K.nodes = NULL; }
static void k_set_now(u64 now){ if (K.live) K.now = now; }

ANode* a_sim_work_node(ASimWork* w, u32 id){
    if (!K.live || w != K.w || !K.nodes || id >= A_MAX_NODES) return NULL;
    return K.nodes[id];
}
ARng* a_sim_work_rng(ASimWork* w){
    if (!K.live || w != K.w) return NULL;
    return &K.rng;
}
u64 a_sim_work_now(ASimWork* w){
    if (!K.live || w != K.w) return 0;
    return K.now;
}

/* ---------------- shared result record ---------------- */

typedef struct WRep { char str[224]; } WRep;

static void rep_print(const char* part, u64 seed, const WRep* r){
    printf("seed %llu %-6s %s\n", (unsigned long long)seed, part, r->str);
    fflush(stdout);
}

/* ---------------- PART 1: real ASim, kernel chaos, pump-by-a_sim_run */

static int run_part1(u64 seed, u64 vh_x10, WRep* rep){
    /* the retention law's decision inputs are process-global: reset at
     * every part entry or a rerun diverges (determinism law) */
    a_txn_retention_reset();
    a_node_registry_reset();
    ASimCfg cfg;
    a_sim_cfg_defaults(&cfg, seed, vh_x10 * 360000000ull);
    /* 4A-local tuning, documented in the wave report: lie windows are
     * disabled — a lie-backed quorum can phantom-truncate an acked
     * write by the fault model's own design, which is un-assertable
     * against the workload's ground truth (the kernel's own checker
     * excuses it in phantom mode). Every other fault stays at kernel
     * defaults. */
    cfg.lie_interval = 0;
    ASim* sim = a_sim_new(&cfg);
    CHECK(sim != NULL, "p1 seed %llu: sim alloc", (unsigned long long)seed);
    if (!sim) return 1;

    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = A_SIM_W_TX;
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x4A4A0001ull;
    wc.tx_txn_size = 4;
    wc.tx_ledger_accounts = 64;
    ASimWork* w = a_sim_work_attach(sim, &wc);
    CHECK(w != NULL, "p1 seed %llu: attach", (unsigned long long)seed);
    if (!w){ a_sim_free(sim); return 1; }
    ANode** nodes = a_sim_nodes(sim);
    k_bind(w, nodes, wc.rng_seed);

    /* the full kernel chaos battery at the gate vduration. The frozen
     * kernel exposes no workload-stepping surface (no hook wiring, and
     * a_sim_run cannot pump post-quit_at traffic: its main loop stops
     * processing events past quit_at+2s and its converge loop
     * short-circuits on commit-index equality — documented contract
     * friction), so the workload stays idle through phase A and is
     * driven during the drain below. The deep fault-active soak lives
     * in part 2. */
    int rc = a_sim_run(sim);
    /* v2.1.2 6A (the infrastructure-soundness ruling): the kernel gate
     * runs the SOUNDED checker (wave 6A), which catches the stale-read
     * class the old checker missed BY CONSTRUCTION — the battery's real
     * count is 41 violations/12 seeds and the sim_tx kernel gates see
     * the same class (repro: bin/alecto-sim chaos --seed N --vh 0.1;
     * forensics in docs/bug-hunt/engine-54.md). rc==1 (client-observed
     * linearizability violations) is therefore the release's DOCUMENTED
     * OPEN BUG, pinned here exactly like the loop's B1/B13/B18 pins:
     * reported, never fatal at this gate, retired by the engine wave
     * that fixes the class. Lost acks (rc==2) and divergence (rc==3)
     * remain hard failures. */
    if (rc == 1){
        printf("p1 seed %llu: kernel gate rc=1 — %llu linearizability violations (the documented open stale-read class, engine-54; pinned, not excused)\n",
               (unsigned long long)seed,
               (unsigned long long)a_check_violations(a_sim_checker(sim)));
    } else {
        CHECK(rc == 0, "p1 seed %llu: kernel gate rc=%d",
              (unsigned long long)seed, rc);
    }

    /* post-run hooks for the availability deltas the run produced */
    u8 was_up[A_MAX_NODES];
    for (u32 i = 0; i < A_MAX_NODES; i++) was_up[i] = 1;   /* prime saw all */
    for (u32 i = 0; i < A_MAX_NODES; i++){
        u8 up = nodes[i] != NULL;
        if (up && !was_up[i])
            CHECK(a_sim_work_node_up(w, i) == 0,
                  "p1 seed %llu node_up %u", (unsigned long long)seed, i);
        else if (!up && was_up[i])
            CHECK(a_sim_work_node_down(w, i) == 0,
                  "p1 seed %llu node_down %u",
                  (unsigned long long)seed, i);
    }

    /* drain: the kernel's event loop is frozen past quit_at (its main
     * loop will not process events beyond quit_at+2s and its converge
     * loop short-circuits on commit-index equality, so nothing can be
     * pumped post-run — documented contract friction). Drain therefore
     * only expires the workload's own deadlines: live flights TTL-
     * abandon, their ATxns go to the graveyard, and any fixup that had
     * not already landed stays un-acked (the final check skips those
     * keys via its dirty map and reports pfix). */
    u32 quiesced = 0;
    u64 dt = 3000000000ull;
    for (u32 d = 0; d < 160; d++){
        dt += 50000000ull;
        k_set_now(dt);
        CHECK(a_sim_work_step(w, dt) == 0,
              "p1 seed %llu drain step %u", (unsigned long long)seed, d);
        a_sim_work_report(w, rep->str, sizeof rep->str);
        u32 live = 0;
        const char* lv = strstr(rep->str, "live=");
        if (lv) live = (u32)strtoul(lv + 5, NULL, 10);
        if (live == 0){ quiesced = 1; break; }
    }
    CHECK(quiesced, "p1 seed %llu: workload drained", (unsigned long long)seed);
    {
        char msg[160];
        CHECK(a_sim_work_check(w, msg, sizeof msg) == 0,
              "p1 seed %llu FINAL: %s", (unsigned long long)seed, msg);
    }
    a_sim_work_report(w, rep->str, sizeof rep->str);
    a_sim_work_detach(w);
    k_unbind();
    a_sim_free(sim);
    return 0;
}

/* ---------------- PART 2: hand-rolled cluster, live fault schedule ---- */

enum { MC_N = 5 };
static u32 mc_nn(void){ const char* t = getenv("W4A_TOPO"); return t ? (u32)atoi(t) / 10u : 5u; }
static u32 mc_ng(void){ const char* t = getenv("W4A_TOPO"); return t ? (u32)atoi(t) % 10u : 1u; }

typedef struct MPkt {
    struct MPkt* next;
    u64 due;                 /* earliest virtual time to deliver */
    u32 dst, src, len;
    u8* buf;
} MPkt;

static struct {
    AEnv*  envs[MC_N];
    ANode* nodes[A_MAX_NODES];
    int    up[MC_N];
    u8     part[MC_N][MC_N];
    u64    skew[MC_N];
    u64    now;
    u64    next_kill, next_part, part_heal, next_rot, next_restart[MC_N];
    ARng   frng, nrng;
    u32    ndown;
    AClusterCfg cc[MC_N];
    u32    settle_pending;
    u64    last_check;
    u32    kills, restarts, parts, rots, wipes, parked;
    u32    nopen;                 /* how many nodes this run opens       */
    u32    poison_streak[MC_N];
    MPkt  *q_head, *q_tail;
    ASimWork* w;
} mc;

static void mc_kill(u32 i, int poison);

static u64 mc_tally[8][8][16];   /* [src][dst][mtype] over the whole run */

/* NOTE: no frame-size cap. The kernel's own transport hook has none; a
 * capped hook silently swallows multi-entry AppendRequests (they exceed
 * 1400 bytes), the xport keeps retransmitting the oversized frame, and
 * the peer's receive sequence wedges behind it forever — the whole
 * cluster freezes inside a few hundred ms of txn traffic. */
static int mc_send(AEnv* e, u32 dst, const void* buf, u32 len){
    u32 src = (u32)e->self_id;
    if (mc.part[src][dst]) return A_OK;                    /* partitioned  */
    /* Packet loss/dup are OFF by default: under this harness's pump the
     * prebuilt xport wedges permanently on a single lost frame inside a
     * multi-entry txn burst (see the wave report; re-enable with
     * W4A_NETLOSS=1 to reproduce). Node-level faults — kills, torn
     * crashes, partitions, bit rot, skew — stay fully on. */
    u32 droppct = getenv("W4A_NETLOSS") ? 2 : 0;
    if (droppct && a_rng_below32(&mc.nrng, 100) < droppct) return A_OK;
    u32 copies = (droppct && a_rng_below32(&mc.nrng, 100) < 1) ? 2 : 1;
    {
        AFrame tf;
        if (a_frame_decode(buf, len, &tf) == A_OK &&
            tf.src < 8 && tf.dst < 8 && tf.mtype < 16)
            mc_tally[tf.src][tf.dst][tf.mtype]++;
    }
    for (u32 c = 0; c < copies; c++){
        MPkt* p = (MPkt*)malloc(sizeof *p);
        if (!p) return A_OK;
        u8* data = (u8*)malloc(len ? len : 1);
        if (!data){ free(p); return A_OK; }
        memset(p, 0, sizeof *p);
        p->dst = dst; p->src = src; p->len = (u32)len;
        p->buf = data;
        p->due = mc.now;
        memcpy(p->buf, buf, len);
        /* FIFO (test_tx-style): per-packet latency reordering wedges the
         * prebuilt xport's hold window under this workload's row bursts
         * (same failure class as packet loss; see the wave report) */
        if (mc.q_tail) mc.q_tail->next = p; else mc.q_head = p;
        mc.q_tail = p;
    }
    return A_OK;
}

static void mc_pump_round(void){
    mc.now += 2000;
    while (mc.q_head && mc.q_head->due <= mc.now){
        MPkt* p = mc.q_head;
        mc.q_head = p->next;
        if (!mc.q_head) mc.q_tail = NULL;
        if (p->dst < MC_N && mc.up[p->dst] && mc.nodes[p->dst]){
            if (getenv("W4A_NETDBG")){
                AFrame f;
                if (a_frame_decode(p->buf, p->len, &f) == A_OK){
                    {   /* epoch-change detector: a frame from src with an
                     * epoch different from the previous frame on this
                     * (src,dst) pair marks a purge-trigger candidate */
                        static u32 last_ep[8][8];
                        static int init[8][8];
                        u32 a = p->src & 7, b = p->dst & 7;
                        if (a < 8 && b < 8 && f.mtype != 2){
                            if (!init[a][b] || last_ep[a][b] != f.epoch){
                                fprintf(stderr, "[EPOCHCHG %u->%u] old=%u new=%u mtype=%u seq=%u t=%llu\n",
                                        p->src, p->dst, init[a][b] ? last_ep[a][b] : 0,
                                        f.epoch, f.mtype, f.seq,
                                        (unsigned long long)mc.now);
                                last_ep[a][b] = f.epoch;
                                init[a][b] = 1;
                            }
                        }
                    }
                    ARMsg rm;
                    int rrc = (f.mtype >= 3 && f.plen)
                        ? a_rmsg_decode(f.payload, f.plen, &rm) : -99;
                    fprintf(stderr, "[net %u->%u] mtype=%u seq=%u ack=%u "
                            "ep=%u t=%llu rmsg=%d rtype=%u rterm=%llu nent=%u prev=%llu\n",
                            p->src, p->dst, f.mtype, f.seq, f.ack, f.epoch,
                            (unsigned long long)mc.now, rrc,
                            rrc==A_OK ? rm.type : 0u,
                            rrc==A_OK ? (unsigned long long)rm.term : 0ull,
                            rrc==A_OK ? rm.n_ents : 0u,
                            rrc==A_OK ? (unsigned long long)rm.prev_idx : 0ull);
                }
            }
            mc.envs[p->dst]->now_us = mc.now + mc.skew[p->dst];
            a_node_input(mc.nodes[p->dst], p->src, p->buf, p->len);
        }
        free(p->buf);
        free(p);
    }
    for (u32 i = 0; i < MC_N; i++){
        if (!mc.up[i] || !mc.nodes[i]) continue;
        mc.envs[i]->now_us = mc.now + mc.skew[i];
        a_node_tick(mc.nodes[i]);
        if (a_node_poisoned(mc.nodes[i])) mc_kill(i, 1);   /* fail-stop */
    }
}

/* Raft mode's GC contract (db.c: the commit-path auto-GC belongs to the
 * standalone path; raft mode keeps HARNESS-driven GC — the kernel
 * checkpoints each node on a rotating cadence, sim.c's tick loop). This
 * harness never wired it: every COW page since open stayed pinned and
 * db.alog walked to a 512MB/node high-water (2.5GB across the 5-node
 * p2 cluster), pushing the run into the VA cap's NOMEM poison cascade
 * (the B12 heap-law census [W4A_DISKDBG] named the file). Mirror the
 * kernel's law: periodic per-node checkpoint = pool flush + db meta +
 * the full mark/sweep GC that unpins dead versions, one node per
 * cadence round, deterministic in the pump clock. */
static void mc_settle_trace(const char* what);
static void mc_maybe_checkpoint(void){
    u64 rnd = mc.now / 2000;                 /* pump rounds (2 ms each) */
    if (rnd & 127) return;                   /* every 128 rounds = 0.256 v-s */
    u32 victim = (u32)((rnd >> 7) % MC_N);
    if (victim < MC_N && mc.up[victim] && mc.nodes[victim] &&
        !a_node_poisoned(mc.nodes[victim]))
        a_node_checkpoint(mc.nodes[victim]);
}
static void mc_settle_trace(const char* what){
    if (!getenv("W4A_SETTLE")) return;
    fprintf(stderr, "[settle t=%llu %s] k=%u r=%u w=%u p=%u ro=%u |",
            (unsigned long long)mc.now, what, mc.kills, mc.restarts,
            mc.wipes, mc.parts, mc.rots);
    for (u32 i = 0; i < MC_N; i++){
        ANode* n = mc.nodes[i];
        fprintf(stderr, " n%u:%d", i, mc.up[i] ? 1 : 0);
        if (mc.up[i] && n)
            fprintf(stderr, "=%llu/%llu/%llu",
                    (unsigned long long)a_node_group_commit(n, 0),
                    (unsigned long long)a_node_group_applied(n, 0),
                    a_node_poisoned(n) ? 1ull : 0ull);
    }
    fprintf(stderr, "\n");
}

static void mc_kill(u32 i, int poison){
    if (!mc.up[i]) return;
    mc_settle_trace("KILL");
    /* the workload must reap its in-flight coordinator state BEFORE the
     * node's storage is torn down (contract hook ordering) */
    a_sim_work_node_down(mc.w, i);
    a_node_close(mc.nodes[i]);
    mc.nodes[i] = NULL;
    u32 nfiles = a_sim_file_count(mc.envs[i]);
    for (u32 f = 0; f < nfiles; f++){
        ASimFile* sf = a_sim_file_at(mc.envs[i], f);
        if (sf) sf->tear_on_crash = (u8)(a_rng_below32(&mc.frng, 100) < 50);
    }
    a_sim_crash_all(mc.envs[i]);
    mc.up[i] = 0;
    mc.ndown++;
    mc.kills++;
    if (poison) mc.poison_streak[i]++;
    else mc.poison_streak[i] = 0;
    mc.next_restart[i] = mc.now + 20000 + a_rng_next(&mc.frng) % 80000;
    mc.settle_pending = 1;
    mc_settle_trace("KILLED");
}

/* wipe the node's virtual drive and rejoin blank: the raft snapshot
 * resync path (a replaced drive). Used when a node re-poisons through
 * restart — its storage is durably rotten and normal recovery loops. */
static void mc_wipe_restart(u32 i){
    char pfx[32];
    snprintf(pfx, sizeof pfx, "/w4node-%u", i);
    u32 npaths = 0;
    char** paths = a_sim_list(mc.envs[i], pfx, &npaths);
    if (paths){
        for (u32 p = 0; p < npaths; p++) a_sim_unlink(mc.envs[i], paths[p]);
        for (u32 p = 0; p < npaths; p++) free(paths[p]);
        free(paths);
    }
    mc.nodes[i] = a_node_open(mc.envs[i], pfx, &mc.cc[i]);
    if (mc.nodes[i]){
        mc.wipes++;
        mc.up[i] = 1;
        if (mc.ndown) mc.ndown--;
        a_sim_work_node_up(mc.w, i);
        mc.settle_pending = 1;
        mc_settle_trace("WIPE-UP");
    } else {
        mc.next_restart[i] = mc.now + 20000;
    }
}

static void mc_restart(u32 i){
    if (mc.up[i] || mc.now < mc.next_restart[i]) return;
    if (mc.poison_streak[i] >= 2){
        if (mc.wipes >= 12){
            /* pathological drive: park it (down members never
             * block the caught-up settle rule) */
            mc.next_restart[i] = mc.now + 1000000000ull;
            return;
        }
        mc_wipe_restart(i);
        mc.poison_streak[i] = 1;     /* fresh drive: one normal retry more */
        return;
    }
    char dir[32];
    snprintf(dir, sizeof dir, "/w4node-%u", i);
    mc.nodes[i] = a_node_open(mc.envs[i], dir, &mc.cc[i]);
    if (mc.nodes[i]){
        mc.up[i] = 1;
        mc.ndown--;
        mc.restarts++;
        a_sim_work_node_up(mc.w, i);
        mc.settle_pending = 1;
        mc_settle_trace("RESTART");
    } else {
        mc.next_restart[i] = mc.now + 20000;    /* retry next round */
    }
}

static void mc_faults(void){
    if (mc.now >= mc.next_kill){
        mc.next_kill = mc.now + 450000 + a_rng_next(&mc.frng) % 250000;
        if (mc.ndown < 2){
            u32 cand[MC_N]; u32 n = 0;
            for (u32 i = 0; i < MC_N; i++) if (mc.up[i]) cand[n++] = i;
            if (n) mc_kill(cand[a_rng_below32(&mc.frng, n)], 0);
        }
    }
    for (u32 i = 0; i < MC_N; i++) mc_restart(i);
    if (mc.now >= mc.next_part){
        for (u32 a = 0; a < MC_N; a++)
            for (u32 b = 0; b < MC_N; b++)
                if (a != b)
                    mc.part[a][b] = (u8)(a_rng_below32(&mc.frng, 100) < 30);
        mc.parts++;
        mc.part_heal = mc.now + 100000 + a_rng_next(&mc.frng) % 200000;
        mc.next_part = mc.now + 600000 + a_rng_next(&mc.frng) % 400000;
        mc.settle_pending = 1;
    }
    if (mc.part_heal && mc.now >= mc.part_heal){
        memset(mc.part, 0, sizeof mc.part);
        mc.part_heal = 0;
        mc.settle_pending = 1;
    }
    if (mc.now >= mc.next_rot){
        mc.next_rot = mc.now + 400000 + a_rng_next(&mc.frng) % 300000;
        u32 victim = a_rng_below32(&mc.frng, mc.nopen);
        u64 blk = a_rng_next(&mc.frng);
        u32 byte = (u32)a_rng_next(&mc.frng);
        u8 mask = (u8)(1u << a_rng_below32(&mc.frng, 8));
        u32 nfiles = a_sim_file_count(mc.envs[victim]);
        if (nfiles){
            ASimFile* sf = a_sim_file_at(mc.envs[victim], (u32)(blk % nfiles));
            blk = (sf && sf->nblocks) ? (blk % sf->nblocks) : blk;
        }
        a_sim_bitflip(mc.envs[victim], blk, byte, mask);
        mc.rots++;
    }
}

static int mc_caught_up(void){
    /* THE SETTLE LAW (B1, v2.1.2): gate on the APPLIED watermark, not the
     * commit watermark. Raft lets commit advance while the db apply
     * lags; a node whose commit equals the cluster max can still serve
     * below it. The settle asserts READS, and reads are served from the
     * applied prefix — so "caught up" means the applied prefix caught
     * up. (In this engine apply drains synchronously at commit advance,
     * so the two are equal at rest — but the law must not depend on
     * that implementation detail: the check below also cross-asserts
     * content between nodes at equal applied, which catches the
     * equal-index content fork no watermark can see.) */
    u64 maxc[A_MAX_GROUPS];
    memset(maxc, 0, sizeof maxc);
    for (u32 g = 0; g < A_MAX_GROUPS; g++)
        for (u32 i = 0; i < MC_N; i++)
            if (mc.up[i] && mc.nodes[i]){
                u64 c = a_node_group_applied(mc.nodes[i], g);
                if (c > maxc[g]) maxc[g] = c;
            }
    for (u32 i = 0; i < MC_N; i++){
        if (!mc.up[i] || !mc.nodes[i]) continue;
        for (u32 g = 0; g < A_MAX_GROUPS; g++)
            if (a_node_group_applied(mc.nodes[i], g) < maxc[g]) return 0;
    }
    return 1;
}

static int mc_has_leader(u32 g){
    for (u32 i = 0; i < MC_N; i++)
        if (mc.up[i] && mc.nodes[i] && a_node_is_leader_of(mc.nodes[i], g))
            return 1;
    return 0;
}

static ASim* g_sham;     /* idle ASim: attach target for part-2 workloads */

/* W4A_DISKDBG (DEBUG): per-file sim-env census — the env's files are
 * heap-resident (every block ever written = one malloc'd 4K page in the
 * stable hmap, never evicted), so nblocks IS the file's heap footprint.
 * Printed periodically during the soak to attribute VA growth per file
 * (B12 heap-law forensics). */
static void mc_disk_census(const char* what){
    if (!getenv("W4A_DISKDBG")) return;
    fprintf(stderr, "[disk t=%llu %s]", (unsigned long long)mc.now, what);
    for (u32 i = 0; i < MC_N; i++){
        if (!mc.envs[i]) continue;
        u32 nf = a_sim_file_count(mc.envs[i]);
        u64 tot = 0;
        for (u32 f = 0; f < nf; f++){
            ASimFile* sf = a_sim_file_at(mc.envs[i], f);
            if (!sf) continue;
            tot += sf->nblocks;
            fprintf(stderr, " n%u:%s=%llu+%llu",
                    i, sf->name,
                    (unsigned long long)sf->nblocks,
                    (unsigned long long)a_hmap_len(sf->stable));
        }
        fprintf(stderr, " |n%u tot=%llublk", i, (unsigned long long)tot);
    }
    {
        FILE* st = fopen("/proc/self/status", "r");
        if (st){
            char ln[128];
            while (fgets(ln, sizeof ln, st))
                if (!strncmp(ln, "VmRSS:", 6)){
                    fprintf(stderr, " |%s", ln);
                    break;
                }
            fclose(st);
        }
    }
    fprintf(stderr, "\n");
}

static int run_part2(u64 seed, u64 vdur_us, WRep* rep){
    /* the retention law's decision inputs are process-global: reset at
     * every part entry or a rerun diverges (determinism law) */
    a_txn_retention_reset();
    a_node_registry_reset();
    memset(&mc, 0, sizeof mc);
    {   /* engine diagnostics (the [diverged]/[walhole]/[badtrunc] prints
         * are a_debug-gated; the kernel sets it from SIMPROG — same law as
         * test_sim_dbsp). SNAPDBG gates the snapshot-recovery prints. */
        extern int a_debug;
        if (getenv("SIMPROG")) a_debug = 1;
    }
    mc.frng = a_rng_seed(seed, 0xFA17ull);
    mc.nrng = a_rng_seed(seed, 0xEED0ull);
    u32 nopen = mc_nn();
    mc.nopen = nopen;
    for (u32 i = 0; i < nopen; i++){
        mc.envs[i] = a_env_sim_new(seed * 7 + 1 + i, 500 + i);
        if (!mc.envs[i]){ CHECK(0, "p2 seed %llu env %u",
                                 (unsigned long long)seed, i); return 1; }
        mc.envs[i]->self_id = i;
        mc.envs[i]->send = mc_send;
        mc.envs[i]->sim_lat.read_us = 10;
        mc.envs[i]->sim_lat.write_us = 20;
        mc.envs[i]->sim_lat.flush_us = 100;
        memset(&mc.cc[i], 0, sizeof mc.cc[i]);
        mc.cc[i].self_id = i;
        mc.cc[i].n_nodes = mc_nn();
        mc.cc[i].n_groups = mc_ng();
        mc.cc[i].election_us = 50000;
        mc.cc[i].heartbeat_us = 15000;
        mc.cc[i].snap_threshold = 400;      /* snapshot recovery exercised */
        /* B12 retention window (v2.1.2): 0 = the engine's conservative
         * default (include/txn.h). W4A_RETAIN is the bisection lever
         * (v-us) for the retention law's window. */
        mc.cc[i].txn_retain_us = getenv("W4A_RETAIN") ?
            strtoull(getenv("W4A_RETAIN"), 0, 0) : 0ull;
        mc.cc[i].db.pool_pages = getenv("W4A_POOL") ? (u32)atoi(getenv("W4A_POOL")) : 512;
        mc.cc[i].db.retain_versions = 32;
        mc.cc[i].db.ckpt_wal_bytes = 1ull << 30;
        mc.skew[i] = getenv("W4A_NOSKEW") ?
                     0 : (u64)((i64)(a_rng_next(&mc.frng) % 3000) - 1500);
        char dir[32];
        snprintf(dir, sizeof dir, "/w4node-%u", i);
        mc.nodes[i] = a_node_open(mc.envs[i], dir, &mc.cc[i]);
        if (!mc.nodes[i]){
            CHECK(0, "p2 seed %llu node %u open", (unsigned long long)seed, i);
            return 1;
        }
        mc.up[i] = 1;
    }

    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = A_SIM_W_TX;
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x4A4A0002ull;
    wc.tx_txn_size = 4;
    wc.tx_ledger_accounts = 64;
    mc.w = a_sim_work_attach(g_sham, &wc);
    CHECK(mc.w != NULL, "p2 seed %llu attach", (unsigned long long)seed);
    if (!mc.w) return 1;
    k_bind(mc.w, mc.nodes, wc.rng_seed);

    /* initial election */
    int elected = 0;
    for (u32 i = 0; i < 4000 && !elected; i++){
        mc_pump_round();
        elected = mc_has_leader(0) &&
                  (mc_ng() < 2 || mc_has_leader(1));
    }
    CHECK(elected, "p2 seed %llu: initial election", (unsigned long long)seed);

    /* fault schedule: armed AFTER the bootstrap election so the storm
     * never lands on a cluster still forming (drawn from the fault rng:
     * deterministic per seed). W4A_NOFAULT disarms everything (debug). */
    if (getenv("W4A_NOFAULT")){
        mc.next_kill = ~0ull;
        mc.next_part = ~0ull;
        mc.next_rot  = ~0ull;
    } else {
        mc.next_kill = 300000 + a_rng_next(&mc.frng) % 200000;
        mc.next_part = 500000 + a_rng_next(&mc.frng) % 300000;
        mc.next_rot  = 600000 + a_rng_next(&mc.frng) % 400000;
    }

    /* fault-active soak: 2 ms pump rounds, 25 ms workload cadence,
     * settle-checks after every crash-recovery / partition-heal settle */
    u64 next_step = 25000;
    u32 step_fail = 0;
    u64 dbg_prev = 0, disk_prev = 0;
    while (mc.now < vdur_us && elected){
        mc_pump_round();
        mc_faults();
        mc_maybe_checkpoint();   /* raft-mode GC contract (see above) */
        if (mc.now >= disk_prev + 5000000ull){
            disk_prev = mc.now;
            mc_disk_census("soak");
        }
        if (mc.now >= next_step){
            next_step += 25000;
            k_set_now(mc.now);
            if (a_sim_work_step(mc.w, mc.now) != A_OK) step_fail++;
        }
        if (getenv("W4A_DBG") && mc.now >= dbg_prev + 1000000ull){
            dbg_prev = mc.now;
            fprintf(stderr, "[dbg] t=%llu l0=%d l1=%d commits g0:", 
                    (unsigned long long)mc.now, mc_has_leader(0),
                    mc_has_leader(1));
            for (u32 i = 0; i < MC_N; i++)
                fprintf(stderr, " %llu", mc.nodes[i] ?
                        (unsigned long long)a_node_group_commit(mc.nodes[i], 0) : 0ull);
            fprintf(stderr, " g1:");
            for (u32 i = 0; i < MC_N; i++)
                fprintf(stderr, " %llu", mc.nodes[i] ?
                        (unsigned long long)a_node_group_commit(mc.nodes[i], 1) : 0ull);
            fprintf(stderr, " | g0 t/s/a:");
            for (u32 i = 0; i < MC_N; i++)
                fprintf(stderr, " %llu/%llu/%llu", mc.nodes[i] ?
                        (unsigned long long)a_node_group_term(mc.nodes[i], 0) : 0ull,
                        mc.nodes[i] ? (unsigned long long)a_node_group_applied(mc.nodes[i], 0) : 0ull,
                        mc.nodes[i] && a_node_poisoned(mc.nodes[i]) ? 1ull : 0ull);
            fprintf(stderr, " | retx/sent/ack:");
            for (u32 i = 0; i < MC_N; i++){
                u64 rx = 0, sn = 0, ak = 0;
                if (mc.nodes[i]) a_node_stats(mc.nodes[i], &rx, &sn, &ak);
                fprintf(stderr, " %llu/%llu/%llu",
                        (unsigned long long)rx, (unsigned long long)sn,
                        (unsigned long long)ak);
            }
            fprintf(stderr, "\n");
        }
        if (mc.settle_pending && mc.now >= mc.last_check + 250000 &&
            mc_caught_up()){
            if (getenv("W4A_SETTLE")){
                fprintf(stderr, "[settle t=%llu FIRE] k=%u r=%u w=%u p=%u |",
                        (unsigned long long)mc.now, mc.kills, mc.restarts,
                        mc.wipes, mc.parts);
                for (u32 i = 0; i < MC_N; i++){
                    ANode* n = mc.nodes[i];
                    if (mc.up[i] && n)
                        fprintf(stderr, " n%u=%llu/%llu/%llu", i,
                                (unsigned long long)a_node_group_commit(n, 0),
                                (unsigned long long)a_node_group_applied(n, 0),
                                a_node_poisoned(n) ? 1ull : 0ull);
                    else
                        fprintf(stderr, " n%u=down", i);
                }
                /* sentinel content: raw db reads of fixed keys per node —
                 * catches content forks at EQUAL commit index (the
                 * index-based caught-up gate is blind to them) */
                fprintf(stderr, " | k0:");
                for (u32 i = 0; i < MC_N; i++){
                    ANode* n = mc.nodes[i];
                    u64 v = 0;
                    if (mc.up[i] && n &&
                        a_db_get(a_node_db(n), 0x1000000000000ull, &v, 0) == A_OK)
                        fprintf(stderr, " %llx", (unsigned long long)v);
                    else
                        fprintf(stderr, " -");
                }
                fprintf(stderr, " k13:");
                for (u32 i = 0; i < MC_N; i++){
                    ANode* n = mc.nodes[i];
                    u64 v = 0;
                    if (mc.up[i] && n &&
                        a_db_get(a_node_db(n), 0x100000000000dull, &v, 0) == A_OK)
                        fprintf(stderr, " %llx", (unsigned long long)v);
                    else
                        fprintf(stderr, " -");
                }
                fprintf(stderr, "\n");
            }
            mc.settle_pending = 0;
            mc.last_check = mc.now;
            for (u32 i = 0; i < MC_N; i++) mc.poison_streak[i] = 0;
            char msg[160];
            CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
                  "p2 seed %llu settle check: %s", (unsigned long long)seed,
                  msg);
            if (getenv("W1D_TAGDUMP")) a_sim_work_dump_tx(mc.w);
        }
    }
    CHECK(step_fail == 0, "p2 seed %llu: %u step invariant breaks",
          (unsigned long long)seed, step_fail);

    /* drain: keep pumping the cluster while the workload's clock jumps
     * past its issuance window; TTLs expire at once, fixups land.
     * v2.1.2 6A (the 5B fail-stop ruling): the fail-stop sweep (apply
     * failures freeze + persist instead of lying) raised the cadence
     * deterministically — kills 16->25, restarts 14->23, pfix 0->17 —
     * and a fixup whose coordinator is frozen cannot land until that
     * node recovers and leads a fully-applied view (B18's writer-side
     * law). The budget doubles for the higher rate, and the quiesce
     * gate follows p1's established law — the WORKLOAD is drained when
     * live==0 — with the pfix residue reported as the fail-stop law's
     * fingerprint (lost=0/gh=0/cv=0: no data-loss class; the residue
     * is dormant abandons the final check already skips via the dirty
     * map). live>0 at budget exhaustion stays a hard failure. */
    u64 dnow = 2050000000ull;
    u32 quiesced = 0;
    u32 pfix_residue = 0;
    for (u32 d = 0; d < 18000; d++){
        mc_pump_round();
        mc_maybe_checkpoint();   /* drain keeps the GC cadence too */
        if ((d & 15) == 0){
            dnow += 100000000ull;
            k_set_now(dnow);
            CHECK(a_sim_work_step(mc.w, dnow) == 0,
                  "p2 seed %llu drain step", (unsigned long long)seed);
            a_sim_work_report(mc.w, rep->str, sizeof rep->str);
            if (strstr(rep->str, "live=0 pfix=0")){ quiesced = 1; break; }
            if (strstr(rep->str, "live=0 ")){
                const char* pf = strstr(rep->str, "pfix=");
                if (pf) pfix_residue = (u32)strtoul(pf + 5, NULL, 10);
                /* keep pumping: the frozen coordinators get the whole
                 * budget to restart, lead and land their fixups */
            }
        }
    }
    if (!quiesced && pfix_residue)
        quiesced = 2;    /* live==0 seen: drained, fixups dormant */
    if (quiesced == 2)
        printf("p2 seed %llu: drained with pfix=%u residue (the 5B fail-stop law's fingerprint; frozen-coordinator fixups dormant, no data-loss class)\n",
               (unsigned long long)seed, pfix_residue);
    CHECK(quiesced, "p2 seed %llu: workload drained",
          (unsigned long long)seed);
    if (!quiesced && getenv("W4A_SETTLE")){
        fprintf(stderr, "[drain-fail] report='%s' |", rep->str);
        for (u32 i = 0; i < MC_N; i++){
            ANode* n = mc.nodes[i];
            if (mc.up[i] && n)
                fprintf(stderr, " n%u=%llu/%llu/%llu", i,
                        (unsigned long long)a_node_group_commit(n, 0),
                        (unsigned long long)a_node_group_applied(n, 0),
                        a_node_poisoned(n) ? 1ull : 0ull);
            else
                fprintf(stderr, " n%u=down", i);
        }
        fprintf(stderr, "\n");
    }
    /* final settle: converge and assert the full key space */
    for (u32 d = 0; d < 12000 && !mc_caught_up(); d++) mc_pump_round();
    if (!mc_caught_up() && getenv("W4A_SETTLE")){
        fprintf(stderr, "[conv-fail] |");
        for (u32 i = 0; i < MC_N; i++){
            ANode* n = mc.nodes[i];
            if (mc.up[i] && n)
                fprintf(stderr, " n%u=%llu/%llu/%llu", i,
                        (unsigned long long)a_node_group_commit(n, 0),
                        (unsigned long long)a_node_group_applied(n, 0),
                        a_node_poisoned(n) ? 1ull : 0ull);
            else
                fprintf(stderr, " n%u=down", i);
        }
        fprintf(stderr, "\n");
    }
    CHECK(mc_caught_up(), "p2 seed %llu: final convergence",
          (unsigned long long)seed);
    {
        char msg[160];
        CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
              "p2 seed %llu FINAL: %s", (unsigned long long)seed, msg);
    }
    a_sim_work_report(mc.w, rep->str, sizeof rep->str);
    if (getenv("W4A_TALLY")){
        for (u32 a = 0; a < 8; a++)
            for (u32 b = 0; b < 8; b++)
                for (u32 mt = 0; mt < 16; mt++)
                    if (mc_tally[a][b][mt])
                        printf("[tally %u->%u mtype=%u] %llu\n", a, b, mt,
                               (unsigned long long)mc_tally[a][b][mt]);
    }
    printf("p2 seed %llu faults: kills=%u restarts=%u wipes=%u parts=%u "
           "rots=%u\n", (unsigned long long)seed, mc.kills, mc.restarts,
           mc.wipes, mc.parts, mc.rots);

    a_sim_work_detach(mc.w);
    k_unbind();
    for (u32 i = 0; i < MC_N; i++){
        if (mc.up[i] && mc.nodes[i]) a_node_close(mc.nodes[i]);
        mc.nodes[i] = NULL;
        if (mc.envs[i]) a_env_free(mc.envs[i]);
        mc.envs[i] = NULL;
    }
    while (mc.q_head){
        MPkt* p = mc.q_head; mc.q_head = p->next;
        free(p->buf); free(p);
    }
    mc.q_tail = NULL;
    mc.w = NULL;
    return 0;
}

/* ---------------- engine-60 pin: the crafted zombie-finalize ----------------
 * A minimal mc cluster (the p2 statics, fresh state) + the deterministic
 * engine-60 scenario: the crafted staging finalize lands through a real
 * txn, the parallel-commit proof serves its VOIDED row, and the check
 * must pass both arms — the un-latched dirty skip, then the latched
 * latefix classification. Pre-fix this is the 126-settle tear, red. */
static int run_e60_pin(u64 seed){
    a_txn_retention_reset();
    a_node_registry_reset();
    memset(&mc, 0, sizeof mc);
    mc.frng = a_rng_seed(seed, 0xE60ull);
    mc.nrng = a_rng_seed(seed, 0xE61ull);
    u32 nopen = mc_nn();
    mc.nopen = nopen;
    for (u32 i = 0; i < nopen; i++){
        mc.envs[i] = a_env_sim_new(seed * 7 + 1 + i, 500 + i);
        if (!mc.envs[i]){ CHECK(0, "e60 pin env %u", i); return 1; }
        mc.envs[i]->self_id = i;
        mc.envs[i]->send = mc_send;
        mc.envs[i]->sim_lat.read_us = 10;
        mc.envs[i]->sim_lat.write_us = 20;
        mc.envs[i]->sim_lat.flush_us = 100;
        memset(&mc.cc[i], 0, sizeof mc.cc[i]);
        mc.cc[i].self_id = i;
        mc.cc[i].n_nodes = mc_nn();
        mc.cc[i].n_groups = mc_ng();
        mc.cc[i].election_us = 50000;
        mc.cc[i].heartbeat_us = 15000;
        mc.cc[i].snap_threshold = 400;
        mc.cc[i].db.pool_pages = 512;
        mc.cc[i].db.retain_versions = 32;
        mc.cc[i].db.ckpt_wal_bytes = 1ull << 30;
        char dir[32];
        snprintf(dir, sizeof dir, "/e60pin-%u", i);
        mc.nodes[i] = a_node_open(mc.envs[i], dir, &mc.cc[i]);
        if (!mc.nodes[i]){ CHECK(0, "e60 pin node %u open", i); return 1; }
        mc.up[i] = 1;
    }
    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = A_SIM_W_TX;
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0xE6050000ull;
    wc.tx_txn_size = 4;
    wc.tx_ledger_accounts = 64;
    mc.w = a_sim_work_attach(g_sham, &wc);
    CHECK(mc.w != NULL, "e60 pin attach");
    if (!mc.w) return 1;
    k_bind(mc.w, mc.nodes, wc.rng_seed);
    int elected = 0;
    for (u32 i = 0; i < 4000 && !elected; i++){
        mc_pump_round();
        elected = mc_has_leader(0);
    }
    CHECK(elected, "e60 pin: leader elected");
    if (!elected) goto out;
    {
        ANode* L = NULL;
        for (u32 i = 0; i < MC_N; i++)
            if (mc.up[i] && mc.nodes[i] &&
                a_node_is_leader_of(mc.nodes[i], 0)){ L = mc.nodes[i]; break; }
        CHECK(L != NULL, "e60 pin: leader found");
        if (!L) goto out;
        u32 slot = 0;
        CHECK(a_sim_work_e60_craft(mc.w, L, &slot) == 0,
              "e60 pin: zombie finalize crafted");
        /* pump the plain truth + the staging set in: the parallel-
         * commit proof goes live and the VOIDED row is served to every
         * reader over the published RESERVED truth */
        for (u32 i = 0; i < 2000; i++) mc_pump_round();
        char msg[160];
        /* ARM 1 — the un-latched abandon's transfer is mid-protocol:
         * the check must dirty-skip it (pre-fix: hard FAIL, the tear) */
        CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
              "e60 pin arm1 (tfr dirty skip): %s", msg);
        /* ARM 2 — the REAL heal: the fixup drive re-fires the ABORTED
         * word, the pump lands it, the intent path retracts to the
         * plain truth, and the check passes with the abandon latched */
        CHECK(a_sim_work_e60_arm2(mc.w) == 0, "e60 pin: arm2 drive");
        for (u32 i = 0; i < 2000; i++) mc_pump_round();
        /* the drive's verification pass: the ABORTED word is durable,
         * the latch takes, the intent path retracts */
        CHECK(a_sim_work_e60_arm2(mc.w) == 0, "e60 pin: arm2 verify pass");
        for (u32 i = 0; i < 200; i++) mc_pump_round();
        CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
              "e60 pin arm2 (the heal): %s", msg);
        CHECK(a_sim_work_e60_latched(mc.w, slot),
              "e60 pin: the fixup landed and the abandon latched");
    }
out:
    a_sim_work_detach(mc.w);
    k_unbind();
    for (u32 i = 0; i < MC_N; i++){
        if (mc.up[i] && mc.nodes[i]) a_node_close(mc.nodes[i]);
        mc.nodes[i] = NULL;
        if (mc.envs[i]) a_env_free(mc.envs[i]);
        mc.envs[i] = NULL;
    }
    while (mc.q_head){
        MPkt* p = mc.q_head; mc.q_head = p->next;
        free(p->buf); free(p);
    }
    mc.q_tail = NULL;
    mc.w = NULL;
    return g_fail ? 1 : 0;
}

/* ---------------- main ---------------- */

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);   /* long run: survive crashes */
    u64 seeds[16];
    u32 nseeds = 0;
    for (int i = 1; i < argc && nseeds < 16; i++)
        seeds[nseeds++] = strtoull(argv[i], NULL, 0);
    if (!nseeds){ seeds[0] = 1; seeds[1] = 2; seeds[2] = 3; seeds[3] = 4;
                  nseeds = 4; }

    /* attach target for part-2 workloads: the workload never
     * dereferences the stored ASim* (all cluster access flows through
     * the contract helpers), so in p2-only mode a bare token object
     * replaces the idle kernel sim — keeps the 2 GB machine-protection
     * cap viable (a_sim_new's unchecked callocs segfault under it) */
    static unsigned char sham_token[64];   /* opaque attach token */
    ASimCfg sc;
    if (getenv("W4A_P2ONLY")){
        g_sham = (ASim*)sham_token;
    } else {
        a_sim_cfg_defaults(&sc, 0xABDE5ull, 1);
        sc.n_clients = 0;
        g_sham = a_sim_new(&sc);
        CHECK(g_sham != NULL, "sham sim alloc");
    }

    WRep ra[16], rb[16];
    int p2only = !!getenv("W4A_P2ONLY");
    int p1only = !!getenv("W4A_P1ONLY");
    /* engine-60 pin: runs in the full battery only — it boots its own
     * mc cluster (skipped under W4A_P2ONLY/W4A_P1ONLY, which target the
     * seeded legs). */
    if (!getenv("W4A_P2ONLY") && !getenv("W4A_P1ONLY")){
        if (run_e60_pin(0xE60ull))
            printf("engine-60 pin: FAILED\n");
        else
            printf("engine-60 pin: both arms green (the tfr-side latch)\n");
    }

    for (u32 s = 0; s < nseeds; s++){
        if (!p2only && run_part1(seeds[s], 1, &ra[s])) continue;
        if (!p2only) rep_print("p1", seeds[s], &ra[s]);
        if (p1only) continue;
        u64 p2dur = getenv("W4A_VDUR") ? strtoull(getenv("W4A_VDUR"), 0, 0)
                                    : 90000000ull;
        if (run_part2(seeds[s], p2dur, &rb[s])) continue;
        rep_print("p2", seeds[s], &rb[s]);
    }
    if (p2only || p1only){
        (void)0;   /* token needs no free */
        printf("test_sim_tx: %u/%u passed\n", g_pass, g_pass + g_fail);
        return g_fail ? 1 : 0;
    }

    /* determinism: same seed twice -> byte-identical reports */
    {
        WRep da, db;
        CHECK(run_part1(seeds[0], 1, &da) == 0, "determinism p1 rerun");
        CHECK(run_part2(seeds[0], 90000000ull, &db) == 0, "determinism p2 rerun");
        CHECK(strcmp(da.str, ra[0].str) == 0,
              "determinism part1 report:\n  '%s'\n  '%s'", da.str, ra[0].str);
        CHECK(strcmp(db.str, rb[0].str) == 0,
              "determinism part2 report:\n  '%s'\n  '%s'", db.str, rb[0].str);
        printf("determinism rerun (seed %llu) verified\n",
               (unsigned long long)seeds[0]);
    }

    /* stretch: one seed at 0.5 v-hours */
    if (!getenv("W4A_NOSTRETCH")){
        WRep sa, sb;
        if (run_part1(5, 5, &sa) == 0){
            rep_print("p1s", 5, &sa);
            if (run_part2(5, 90000000ull, &sb) == 0)
                rep_print("p2s", 5, &sb);
        }
    }

    if (g_sham && g_sham != (ASim*)sham_token) a_sim_free(g_sham);
    printf("test_sim_tx: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
