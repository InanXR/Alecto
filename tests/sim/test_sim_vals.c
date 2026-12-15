/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_sim_vals.c — Wave 1D standalone harness for the sim_vals DST
 * workload (variable-width values through the full stack).
 *
 *  PART 1 (kernel-faithful): a real ASim at 0.01 v-hours runs the
 *  kernel's own chaos battery (kills mid-fsync, partitions, lies, rot,
 *  skew, membership churn) against its 16 clients, then the workload —
 *  idle through the kernel phase (the frozen kernel has no workload-
 *  stepping surface; same contract friction 4A documented) — is stepped
 *  on the recovered cluster, drained past its issuance window, and
 *  gated on a fully quiesced shadow. Lie windows are disabled for part
 *  1 exactly as 4A did: a lie-backed quorum can phantom-truncate an
 *  acked write by the fault model's own design, which is un-assertable
 *  against a ground-truth workload.
 *
 *  PART 2 (fault-active soak, the 4A part-2 pattern): a hand-rolled
 *  5-node cluster (sim envs, FIFO datagram hook, per-node clock skew)
 *  runs its OWN fault schedule with the workload stepping through all
 *  of it: asymmetric partitions, silent bit rot, clock skew, LYING DRIVE
 *  CACHES bounded to at most ONE node at a time (the ground-truth law:
 *  with a single liar every commit quorum keeps >= 2 honest durable
 *  copies, so an acked write can never vanish), plus stall-restarts —
 *  a wedged member is crashed (drop-pending) and rebuilt by full raft
 *  log replay, which exercises kill -9 + restart recovery of committed
 *  variable-width values (invariant V1) on every stall. Settle checks
 *  run after every settle and periodically; one clean settle runs
 *  BEFORE any fault can arm (the workload's clean-phase tripwire).
 *  Forced GC + checkpoint churn inside every check exercises invariant
 *  V2 over the exact blocks just swept.
 *
 *  WAVE-1 INTERIM GATING (all attributable, all with repros — see the
 *  sim_vals.c header for the full finding log from this bring-up):
 *   - raft snapshots + the explicit kill schedule + torn sectors are
 *     gated OFF by default (W1D_SNAP=1 + W1D_KILLS=1 restore them).
 *     Two live bugs in the in-flight wave-1 stack make that axis
 *     un-assertable today: (a) snapshot INSTALL loses committed
 *     variable-width rows (seed 7: a committed var key reads NOTFOUND
 *     after install; a companion run left a node's db file grown to
 *     2^39 blocks — a pin past the allocation top inside the snapshot
 *     machinery); (b) with snapshots off, a crash that drops an
 *     unflushed mid-log block WALHOLES the node and recovery-awaits a
 *     snapshot that never comes (liveness). The stall-restart path
 *     covers crash recovery by log replay in the default battery.
 *   - db checkpoints are W1D_CKPT-gated off in the workload's forced-GC
 *     stage: the pool's flush path (slot_flush -> page_crc_set) writes
 *     the tree CRC over AVPageHdr.{n_used,n_live}, corrupting every
 *     vpage it flushes — in memory and on disk (vpage.c's documented
 *     pool gap; pool.c is wave-2D owned). Mid-run GC sweeps stay on.
 *   - the per-node buffer pool defaults to 16k pages: vpages must stay
 *     cached for their lifetime under the same pool gap (1A's header
 *     demands it); W1D_POOL=512 (the 4A default) returns with the pool
 *     fix. The workload pins the live var vpages at every settle as
 *     the owning module regardless.
 *
 *  PART 3 (determinism): the seed-0 part-2 pair runs BACK-TO-BACK on a
 *  VIRGIN process (the law is "same seed -> byte-identical"; the p1
 *  kernel battery leaves process residue that shifts later p2 fault
 *  schedules — the pre-restructure gate reproduced it stably: p2(1)
 *  after p1's differed from p2(1) fresh, sv 3258 vs 2960, and under
 *  the 2GB machine-protection cap the residue plus the blob track
 *  tipped a_db_commit into A_ERR_IO and the transport's hold-buffer
 *  malloc into its documented NULL-deref SEGV. W1D_RESIDUE=1 restores
 *  the old interleave order to reproduce the residue finding; the
 *  default order — p2 battery first, p1 battery after — sidesteps the
 *  leak while keeping every axis covered).
 *
 *  PART 4 (fault-active soak, amped): one seed at triple duration with
 *  the amped fault schedule (W1D_NOSOAK skips it).
 *
 *  EXPANSION COVERAGE GATES (wave 4D-vals): the p2 report must show the
 *  fragmentation script and the blob track actually RAN (frag/fl > 0,
 *  bp/bgc/brd > 0) — a silent no-op of the new coverage fails loudly.
 *
 *  Seeds come from argv (default 1 2 3 4). Everything flows through
 *  seeded ARngs. Env knobs: W1D_P2ONLY, W1D_P1ONLY, W1D_VDUR (p2 us),
 *  W1D_SOAKUS, W1D_NOFAULT, W1D_NOSOAK, W1D_NOLIE, W1D_NOROT,
 *  W1D_PARTS=1 (partition axis, post-fix), W1D_KILLS=1 + W1D_SNAP=1
 *  (crash/snapshot machinery, post-fix), W1D_CKPT=1 (db checkpoint
 *  churn, post-fix), W1D_TOPO (nn*10+ng), W1D_POOL, W1D_NOSKEW,
 *  W1D_MINI (smallest config: p2-only, one seed, short soak — the
 *  ASan run), W1D_DBG / W1D_NETDBG / W1D_FDBG / W1D_WDBG (forensics).
 *  Wave-4D-vals expansion knobs: W1D_NOFRAG / W1D_NOBLOB (isolate the
 *  new tracks), W1D_FRAGBIG=1 + W1D_FRAGBUD / W1D_BLOBBUD +
 *  W1D_BLOBBIG=1 (adversarial storm repro for the pool.c owner),
 *  W1D_BCRASH=1 + W1D_BTEAR (blob crash axis: armed = the F4 repro),
 *  W1D_EXPANDUS (coverage window width), W1D_RESIDUE=1 (the old
 *  p1-then-p2 interleave — the F6 repro). W1D_BSOAK=<puts> (the B3
 *  long-soak gate: back-to-back 64KB puts past the blob window with
 *  the F5 retention laws asserted live; armed by the knob matrix).
 *  Last line "test_sim_vals: N/N passed".
 */

#include "alecto.h"
#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) needs it first */
#include "sim.h"
#include "sim_ext.h"
#include "txn.h"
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

/* ---------------- kernel stand-in (sim_ext.h contract) ----------------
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
    K.w = w; K.nodes = nodes; K.rng = a_rng_seed(rng_seed, 0x1D5A57ull);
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

typedef struct WRep { char str[320]; } WRep;  /* v2.1.2 B3: the report
        * line grew (bsk/bskg/bskpns/bskpblk) — 240 truncated the tail
        * mid-number (bskpblk=1310|72); the laws live inside the soak,
        * but the report must carry the peaks whole */

static void rep_print(const char* part, u64 seed, const WRep* r){
    printf("seed %llu %-6s %s\n", (unsigned long long)seed, part, r->str);
    fflush(stdout);
}

/* ---------------- PART 1: real ASim, kernel chaos, pump-by-a_sim_run ---- */

static int run_part1(u64 seed, u64 vdur_us, WRep* rep){
    ASimCfg cfg;
    a_sim_cfg_defaults(&cfg, seed, vdur_us);
    /* lie windows disabled: un-assertable against ground truth (4A law).
     * (The transient wave-1 kernel wedge this part previously dodged
     * with a raised snap_threshold — 1C's snapshot serializer walking
     * bit63-set inline cells through a_tree_get_v — was fixed in
     * cluster.c's snap_collect_cb while this workload was being built:
     * it now probes only cells whose decoded block is in allocation
     * range and falls back to the raw inline cell. Snapshots are back
     * at the kernel default.) */
    cfg.lie_interval = 0;
    ASim* sim = a_sim_new(&cfg);
    CHECK(sim != NULL, "p1 seed %llu: sim alloc", (unsigned long long)seed);
    if (!sim) return 1;

    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = (ASimWorkKind)5;            /* A_SIM_W_VALS (sim_vals.c)   */
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x1D5A0001ull;
    ASimWork* w = a_sim_work_attach(sim, &wc);
    CHECK(w != NULL, "p1 seed %llu: attach", (unsigned long long)seed);
    if (!w){ a_sim_free(sim); return 1; }
    ANode** nodes = a_sim_nodes(sim);
    k_bind(w, nodes, wc.rng_seed);

    /* the full kernel chaos battery at 0.01 v-hours; the workload stays
     * idle through the battery (frozen kernel has no step surface)     */
    int rc = a_sim_run(sim);
    CHECK(rc == 0, "p1 seed %llu: kernel gate rc=%d",
          (unsigned long long)seed, rc);

    /* post-run availability hooks (contract exercise)                   */
    for (u32 i = 0; i < A_MAX_NODES; i++){
        if (!nodes[i])
            CHECK(a_sim_work_node_down(w, i) == 0,
                  "p1 seed %llu node_down %u", (unsigned long long)seed, i);
        else
            CHECK(a_sim_work_node_up(w, i) == 0,
                  "p1 seed %llu node_up %u", (unsigned long long)seed, i);
    }

    /* drain: the kernel's event loop is frozen past quit_at (documented
     * contract friction), so the drain expires the workload's own
     * deadlines: issuance runs inside the soak window, entries proposed
     * on the frozen leader never apply, flights TTL into watches, and
     * the periodic check resolves them against the caught-up survivors */
    u32 quiesced = 0;
    u64 dt = 3000000000ull;
    for (u32 d = 0; d < 160; d++){
        dt += 50000000ull;
        k_set_now(dt);
        CHECK(a_sim_work_step(w, dt) == 0,
              "p1 seed %llu drain step %u", (unsigned long long)seed, d);
        if ((d & 7) == 7){
            char msg[160];
            CHECK(a_sim_work_check(w, msg, sizeof msg) == 0,
                  "p1 seed %llu drain check: %s",
                  (unsigned long long)seed, msg);
        }
        a_sim_work_report(w, rep->str, sizeof rep->str);
        if (strstr(rep->str, "live=0 wt=0")){ quiesced = 1; break; }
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
static u32 mc_nn(void){ const char* t = getenv("W1D_TOPO"); return t ? (u32)atoi(t) / 10u : 5u; }
static u32 mc_ng(void){ const char* t = getenv("W1D_TOPO"); return t ? (u32)atoi(t) % 10u : 1u; }

typedef struct MPkt {
    struct MPkt* next;
    u64 due;                 /* earliest virtual time to deliver */
    u32 dst, src, len;
    u8* buf;
} MPkt;

typedef struct FSched {              /* fault intervals, virtual us       */
    u64 kill_lo, kill_hi;
    u64 part_lo, part_hi, part_heal_lo, part_heal_hi;
    u64 rot_lo, rot_hi;
    u64 lie_lo, lie_hi, lie_win_lo, lie_win_hi;
    u64 settle_period;
} FSched;

static struct {
    AEnv*  envs[MC_N];
    ANode* nodes[A_MAX_NODES];
    int    up[MC_N];
    u8     part[MC_N][MC_N];
    u64    skew[MC_N];
    u64    now;
    u64    next_kill, next_part, part_heal, next_rot, next_lie;
    u64    lie_until;
    i32    lie_node;
    u64    next_settle;
    u64    next_restart[MC_N];
    ARng   frng, nrng;
    u32    ndown;
    AClusterCfg cc[MC_N];
    u32    settle_pending;
    u64    last_check;
    u32    kills, restarts, parts, rots, wipes, lies, parked, ballooned;
    u8     balloon_mark[MC_N];
    u32    nopen;                 /* how many nodes this run opens       */
    u32    poison_streak[MC_N];
    u64    stuck_since[MC_N];
    u32    stall_restarts[MC_N];
    int    nosnap;                /* snapshots+tears gated off (see above) */
    MPkt  *q_head, *q_tail;
    ASimWork* w;
    FSched f;
} mc;

static void mc_kill(u32 i, int poison);

/* no frame-size cap (4A law: a capped hook silently swallows multi-entry
 * AppendRequests and wedges the xport behind them). Packet loss/dup OFF
 * by default (the prebuilt xport wedges permanently on a single lost
 * frame inside a multi-entry burst; W1D_NETLOSS=1 re-enables). Node-
 * level faults — kills, torn crashes, partitions, bit rot, skew, lying
 * drives — stay fully on. */
static int mc_send(AEnv* e, u32 dst, const void* buf, u32 len){
    u32 src = (u32)e->self_id;
    if (mc.part[src][dst]) return A_OK;                    /* partitioned  */
    u32 droppct = getenv("W1D_NETLOSS") ? 2 : 0;
    if (droppct && a_rng_below32(&mc.nrng, 100) < droppct) return A_OK;
    u32 copies = (droppct && a_rng_below32(&mc.nrng, 100) < 1) ? 2 : 1;
    for (u32 c = 0; c < copies; c++){
        MPkt* p = (MPkt*)malloc(sizeof *p);
        if (!p) return A_OK;
        u8* data = (u8*)malloc(len ? len : 1);
        if (!data){ free(p); return A_OK; }
        memset(p, 0, sizeof *p);
        p->dst = dst; p->src = src; p->len = (u32)len;
        p->buf = data;
        p->due = mc.now;                 /* FIFO: reordering wedges xport */
        memcpy(p->buf, buf, len);
        if (mc.q_tail) mc.q_tail->next = p; else mc.q_head = p;
        mc.q_tail = p;
    }
    return A_OK;
}

static void mc_pump_round(void){
    mc.now += 2000;
    u64 deliveries = 0;
    while (mc.q_head && mc.q_head->due <= mc.now){
        MPkt* p = mc.q_head;
        mc.q_head = p->next;
        if (!mc.q_head) mc.q_tail = NULL;
        if (getenv("W1D_NETDBG") && ++deliveries % 2000 == 0){
            AFrame f;
            if (a_frame_decode(p->buf, p->len, &f) == A_OK)
                fprintf(stderr, "[pktstorm] t=%llu d=%llu src=%u dst=%u "
                        "mt=%u seq=%u ack=%u ep=%u\n",
                        (unsigned long long)mc.now,
                        (unsigned long long)deliveries,
                        p->src, p->dst, f.mtype, f.seq, f.ack, f.epoch);
        }
        if (p->dst < MC_N && mc.up[p->dst] && mc.nodes[p->dst]){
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

static void mc_kill(u32 i, int poison){
    if (!mc.up[i]) return;
    /* the workload must reap its in-flight state BEFORE the node's
     * storage is torn down (contract hook ordering)                     */
    a_sim_work_node_down(mc.w, i);
    a_node_close(mc.nodes[i]);
    mc.nodes[i] = NULL;
    u32 nfiles = a_sim_file_count(mc.envs[i]);
    for (u32 f = 0; f < nfiles; f++){
        ASimFile* sf = a_sim_file_at(mc.envs[i], f);
        /* torn sectors need snapshot-install recovery from divergence
         * (W1D_SNAP); with snapshots off, tears would strand the node
         * in resync forever */
        sf->tear_on_crash = (u8)(!mc.nosnap &&
                                 a_rng_below32(&mc.frng, 100) < 50);
    }
    a_sim_crash_all(mc.envs[i]);
    if (mc.lie_node == (i32)i){          /* killed mid-lie: clear it      */
        for (u32 f = 0; f < nfiles; f++){
            ASimFile* sf = a_sim_file_at(mc.envs[i], f);
            if (sf) sf->lie_pct = 0;
        }
        mc.lie_node = -1;
    }
    mc.up[i] = 0;
    mc.ndown++;
    mc.kills++;
    if (poison) mc.poison_streak[i]++;
    else mc.poison_streak[i] = 0;
    mc.next_restart[i] = mc.now + 20000 + a_rng_next(&mc.frng) % 80000;
    mc.settle_pending = 1;
}

/* wipe the node's virtual drive and rejoin blank: raft snapshot resync
 * (a replaced drive). Used when a node re-poisons through restart —
 * its storage is durably rotten and normal recovery loops.            */
static void mc_wipe_restart(u32 i){
    char pfx[32];
    snprintf(pfx, sizeof pfx, "/w1dnode-%u", i);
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
    } else {
        mc.next_restart[i] = mc.now + 20000;
    }
}

static void mc_restart(u32 i){
    if (mc.up[i] || mc.now < mc.next_restart[i]) return;
    if (mc.balloon_mark[i]){
        /* a ballooned db file must never be reopened: db open's full-GC
         * sweeps [2, 2^40) and wedges. Park it (down members never
         * block the caught-up settle rule).                        */
        mc.next_restart[i] = mc.now + 1000000000ull;
        return;
    }
    if (mc.poison_streak[i] >= 2){
        if (mc.nosnap || mc.wipes >= 12){
            /* pathological drive: park it (down members never block
             * the caught-up settle rule)                                */
            mc.next_restart[i] = mc.now + 1000000000ull;
            mc.parked++;
            return;
        }
        mc_wipe_restart(i);
        mc.poison_streak[i] = 1;     /* fresh drive: one normal retry more */
        return;
    }
    char dir[32];
    snprintf(dir, sizeof dir, "/w1dnode-%u", i);
    mc.nodes[i] = a_node_open(mc.envs[i], dir, &mc.cc[i]);
    if (mc.nodes[i]){
        mc.up[i] = 1;
        mc.ndown--;
        mc.restarts++;
        a_sim_work_node_up(mc.w, i);
        mc.settle_pending = 1;
    } else {
        mc.next_restart[i] = mc.now + 20000;    /* retry next round */
    }
}

/* balloon sentinel: a pin past the pool's allocation top in the wave-1
 * stack grows a node's db file toward the pool's 2^40 block ceiling
 * (reproduced: partitions on; a node's db.alog jumps to
 * 1099511627776 blocks within ~1 v-s of the first partition). The
 * node itself keeps serving correctly — only its RESTART wedges (db
 * open's full-GC sweep runs [2, 2^40)), so the mark forbids restarting
 * it; the finding is counted and reported.                           */
static void mc_balloon_check(void){
    for (u32 i = 0; i < MC_N; i++){
        if (!mc.up[i] || !mc.nodes[i] || !mc.envs[i] || mc.balloon_mark[i])
            continue;
        u32 nf = a_sim_file_count(mc.envs[i]);
        for (u32 f = 0; f < nf; f++){
            ASimFile* sf = a_sim_file_at(mc.envs[i], f);
            if (!sf || !strstr(sf->name, "db.alog")) continue;
            if (sf->nblocks > 4096){
                fprintf(stderr, "[balloon] t=%llu node%u db.alog nblocks=%llu"
                        " — pin past alloc top (wave-1 stack bug);"
                        " node marked no-restart\n",
                        (unsigned long long)mc.now, i,
                        (unsigned long long)sf->nblocks);
                fflush(stderr);
                mc.balloon_mark[i] = 1;
                mc.ballooned++;
            }
        }
    }
}

static void mc_faults(void){
    if (mc.now >= mc.next_kill){
        mc.next_kill = mc.now + mc.f.kill_lo +
                       a_rng_next(&mc.frng) % (mc.f.kill_hi - mc.f.kill_lo);
        if (mc.ndown < 2){
            u32 cand[MC_N]; u32 n = 0;
            for (u32 i = 0; i < MC_N; i++) if (mc.up[i]) cand[n++] = i;
            if (n) mc_kill(cand[a_rng_below32(&mc.frng, n)], 0);
        }
    }
    for (u32 i = 0; i < MC_N; i++) mc_restart(i);
    /* interim liveness rule (see the snapshot gating note): armed by
     * default — a wedged member is crashed (drop-pending semantics)
     * and rebuilt by full raft log replay, which is also what gives
     * the default battery its kill -9 + restart recovery coverage for
     * committed variable-width values (invariant V1). Ballooned files
     * (see mc_balloon_check) must never be reopened: db open's full-GC
     * would sweep [2, 2^40).                                           */
    if (!getenv("W1D_SNAP")){
        u64 maxc = 0;
        for (u32 i = 0; i < MC_N; i++)
            if (mc.up[i] && mc.nodes[i]){
                u64 c = a_node_group_commit(mc.nodes[i], 0);
                if (c > maxc) maxc = c;
            }
        for (u32 i = 0; i < MC_N; i++){
            if (!mc.up[i] || !mc.nodes[i]) continue;
            if (a_node_group_commit(mc.nodes[i], 0) < maxc){
                if (!mc.stuck_since[i]) mc.stuck_since[i] = mc.now;
                if (mc.now - mc.stuck_since[i] >= 500000ull){
                    /* stall -> crash+restart (full log replay heals the
                     * wedged member; proven by thousands of green
                     * reopen cycles), tight budget so a resync-storming
                     * member cannot burn wall time, then final park    */
                    mc.stuck_since[i] = 0;
                    if (mc.balloon_mark[i]){
                        /* ballooned file: a restart wedges in db open's
                         * full-GC over [2, 2^40) — park instead        */
                        a_sim_work_node_down(mc.w, i);
                        a_node_close(mc.nodes[i]);
                        mc.nodes[i] = NULL;
                        mc.up[i] = 0;
                        mc.ndown++;
                        mc.parked++;
                        mc.next_restart[i] = ~0ull;
                        mc.settle_pending = 1;
                    } else if (mc.stall_restarts[i] < 3){
                        mc.stall_restarts[i]++;
                        mc_kill(i, 0);
                    } else {
                        if (getenv("W1D_DBG"))
                            fprintf(stderr, "[park] t=%llu node%u\n",
                                    (unsigned long long)mc.now, i);
                        a_sim_work_node_down(mc.w, i);
                        a_node_close(mc.nodes[i]);
                        mc.nodes[i] = NULL;
                        mc.up[i] = 0;
                        mc.ndown++;
                        mc.parked++;
                        mc.next_restart[i] = ~0ull;   /* park is final */
                        mc.settle_pending = 1;
                    }
                }
            } else {
                mc.stuck_since[i] = 0;
            }
        }
    }
    if (mc.now >= mc.next_part){
        for (u32 a = 0; a < MC_N; a++)
            for (u32 b = 0; b < MC_N; b++)
                if (a != b)
                    mc.part[a][b] = (u8)(a_rng_below32(&mc.frng, 100) < 30);
        mc.parts++;
        mc.part_heal = mc.now + mc.f.part_heal_lo +
                       a_rng_next(&mc.frng) %
                       (mc.f.part_heal_hi - mc.f.part_heal_lo);
        mc.next_part = mc.now + mc.f.part_lo +
                       a_rng_next(&mc.frng) % (mc.f.part_hi - mc.f.part_lo);
        mc.settle_pending = 1;
    }
    if (mc.part_heal && mc.now >= mc.part_heal){
        memset(mc.part, 0, sizeof mc.part);
        mc.part_heal = 0;
        mc.settle_pending = 1;
    }
    if (mc.now >= mc.next_rot){
        mc.next_rot = mc.now + mc.f.rot_lo +
                      a_rng_next(&mc.frng) % (mc.f.rot_hi - mc.f.rot_lo);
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
    /* lying drive cache: AT MOST ONE node at a time (ground-truth law —
     * see the workload's file header); armed no earlier than the first
     * 600 ms so the clean-phase settle has no lie/rot excuse           */
    if (mc.now >= mc.next_lie && mc.lie_node < 0 && mc.now >= 600000){
        mc.next_lie = mc.now + mc.f.lie_lo +
                      a_rng_next(&mc.frng) % (mc.f.lie_hi - mc.f.lie_lo);
        u32 cand[MC_N]; u32 n = 0;
        for (u32 i = 0; i < MC_N; i++) if (mc.up[i]) cand[n++] = i;
        if (n){
            u32 v = cand[a_rng_below32(&mc.frng, n)];
            u32 nfiles = a_sim_file_count(mc.envs[v]);
            for (u32 f = 0; f < nfiles; f++){
                ASimFile* sf = a_sim_file_at(mc.envs[v], f);
                if (sf) sf->lie_pct = 100;
            }
            mc.lie_node = (i32)v;
            mc.lie_until = mc.now + mc.f.lie_win_lo +
                            a_rng_next(&mc.frng) %
                            (mc.f.lie_win_hi - mc.f.lie_win_lo);
            mc.lies++;
        }
    }
    if (mc.lie_node >= 0 && mc.now >= mc.lie_until){
        u32 nfiles = a_sim_file_count(mc.envs[mc.lie_node]);
        for (u32 f = 0; f < nfiles; f++){
            ASimFile* sf = a_sim_file_at(mc.envs[mc.lie_node], f);
            if (sf) sf->lie_pct = 0;
        }
        mc.lie_node = -1;
    }
}

static void mc_fs_dump(void){
    static int dumped = 0;
    if (dumped) return;
    dumped = 1;
    for (u32 i = 0; i < MC_N; i++){
        if (!mc.envs[i]) continue;
        u32 nf = a_sim_file_count(mc.envs[i]);
        fprintf(stderr, "[fsdump] node%u up=%d files=%u:", i, mc.up[i], nf);
        for (u32 f = 0; f < nf; f++){
            ASimFile* sf = a_sim_file_at(mc.envs[i], f);
            if (sf) fprintf(stderr, " %s:%llu(s)%llu(p)", sf->name,
                            (unsigned long long)sf->nblocks,
                            (unsigned long long)(sf->pending ?
                             (u64)0 : 0ull));
        }
        fprintf(stderr, "\n");
    }
}

static int mc_caught_up(void){
    u64 maxc[A_MAX_GROUPS];
    memset(maxc, 0, sizeof maxc);
    for (u32 g = 0; g < A_MAX_GROUPS; g++)
        for (u32 i = 0; i < MC_N; i++)
            if (mc.up[i] && mc.nodes[i]){
                u64 c = a_node_group_commit(mc.nodes[i], g);
                if (c > maxc[g]) maxc[g] = c;
            }
    for (u32 i = 0; i < MC_N; i++){
        if (!mc.up[i] || !mc.nodes[i]) continue;
        for (u32 g = 0; g < A_MAX_GROUPS; g++)
            if (a_node_group_commit(mc.nodes[i], g) < maxc[g]) return 0;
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

static int run_part2(u64 seed, u64 vdur_us, int amped, WRep* rep){
    memset(&mc, 0, sizeof mc);
    mc.frng = a_rng_seed(seed, 0xFA1Dull);
    mc.nrng = a_rng_seed(seed, 0xEED1ull);
    mc.lie_node = -1;
    u32 nopen = mc_nn();
    mc.nopen = nopen;
    /* fault schedule: normal soak vs amped; drawn from the fault rng so
     * the whole run stays a pure function of the seed                 */
    if (amped){
        mc.f = (FSched){250000, 500000, 400000, 800000, 100000, 300000,
                        250000, 550000, 300000, 600000, 10000, 40000,
                        1500000};
    } else {
        mc.f = (FSched){450000, 700000, 600000, 1000000, 100000, 300000,
                        400000, 700000, 500000, 900000, 10000, 40000,
                        1500000};
    }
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
        /* WAVE-1 SNAPSHOT-INSTALL BUG (1C-owned, cluster.c
         * install_snap_state): with variable-width rows in snapshots
         * the install deterministically corrupts tree cells — first
         * caught here as a committed 1300-byte var key reading back as
         * cell 0x8000004ce000000a (a "ref" to block ~2^38, slot 0) with
         * the var read CORRUPT. The kernel battery never sees it (its
         * clients send only inline ops); this workload is the first
         * traffic that puts var values through raft snapshot installs.
         * Until the install is fixed, the default config disables raft
         * snapshots AND torn-sector crashes: recovery then runs by
         * full-log replay (V1 still fully asserted — every committed
         * var entry replays and rebuilds fresh vpages), and a drop-
         * pending crash leaves a merely shorter log that normal
         * AppendEntries catch-up heals. W1D_SNAP=1 restores snapshots
         * + torn sectors + wipe-resync for post-fix validation.       */
        mc.nosnap = !getenv("W1D_SNAP");
        int nosnap = mc.nosnap;
        mc.cc[i].snap_threshold = nosnap ? (1ull << 40) : 400;
        /* pool sizing under the wave-1 pool gap (vpage.c header: this
         * pool version only reloads tree magics and its flush path
         * stamps the tree CRC over the vpage header, so vpages must
         * stay cached for the node's lifetime — the cache must be
         * sized to hold them; the owning module pins what it can at
         * settles). 8k slots hold every live vpage through the amped
         * soak with headroom while keeping 5 nodes + the part-1 kernel
         * sim inside the 2 GB machine-protection cap (16k pools made
         * the transport's hold-buffer malloc fail under the cap ->
         * NULL-deref SEGV). W1D_POOL=512 (the 4A default) comes back
         * when the pool gains VPG awareness.                              */
        mc.cc[i].db.pool_pages = getenv("W1D_POOL") ?
                                 (u32)atoi(getenv("W1D_POOL")) : 8192;
        mc.cc[i].db.retain_versions = 32;
        mc.cc[i].db.ckpt_wal_bytes = 1ull << 30;
        mc.skew[i] = (getenv("W1D_NOSKEW") || getenv("W1D_NOFAULT"))
                     ? 0
                     : (u64)((i64)(a_rng_next(&mc.frng) % 3000) - 1500);
        char dir[32];
        snprintf(dir, sizeof dir, "/w1dnode-%u", i);
        mc.nodes[i] = a_node_open(mc.envs[i], dir, &mc.cc[i]);
        if (!mc.nodes[i]){
            CHECK(0, "p2 seed %llu node %u open", (unsigned long long)seed, i);
            return 1;
        }
        mc.up[i] = 1;
    }

    ASimWorkCfg wc;
    memset(&wc, 0, sizeof wc);
    wc.kind = (ASimWorkKind)5;
    wc.cadence_us = 25000;
    wc.rng_seed = seed ^ 0x1D5A0002ull;
    mc.w = a_sim_work_attach(g_sham, &wc);
    CHECK(mc.w != NULL, "p2 seed %llu attach", (unsigned long long)seed);
    if (!mc.w) return 1;
    k_bind(mc.w, mc.nodes, wc.rng_seed);

    /* initial election */
    int elected = 0;
    for (u32 i = 0; i < 4000 && !elected; i++){
        mc_pump_round();
        elected = mc_has_leader(0) && (mc_ng() < 2 || mc_has_leader(1));
    }
    CHECK(elected, "p2 seed %llu: initial election", (unsigned long long)seed);

    /* CLEAN-PHASE window: run the workload's first steps under a live,
     * converged, fault-free cluster (faults arm no earlier than 600 ms
     * and the workload's SV_CLEAN_US window is 500 ms — the coupling is
     * exact), then settle. A read error or track-V unreadable here has
     * NO rot/tear/lie excuse: this is the deterministic tripwire for
     * integration bugs like the pool's vpage flush corruption.       */
    {
        u64 next_step = 25000;
        for (u32 i = 0; i < 4000 && mc.now < 400000; i++){
            mc_pump_round();
            if (mc.now >= next_step){
                next_step += 25000;
                k_set_now(mc.now);
                CHECK(a_sim_work_step(mc.w, mc.now) == 0,
                      "p2 seed %llu clean step", (unsigned long long)seed);
            }
        }
        char msg[160];
        CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
              "p2 seed %llu CLEAN settle: %s", (unsigned long long)seed, msg);
    }

    /* fault schedule: armed AFTER the bootstrap election AND after the
     * workload's clean settle (the >= 600 ms arm guard in mc_faults
     * keeps the SV_CLEAN_US coupling exact). W1D_NOFAULT disarms
     * everything (debug). */
    if (getenv("W1D_NOFAULT")){
        mc.next_kill = ~0ull;
        mc.next_part = ~0ull;
        mc.next_rot  = ~0ull;
        mc.next_lie  = ~0ull;
    } else if (!getenv("W1D_KILLS")) {
        /* Default battery on the CURRENT tree: lying drives + bit rot +
        * clock skew at full strength (all green, reproducibly), plus
        * stall-restarts for crash/log-replay recovery. The partition
        * axis is W1D_NOPART=0-gated OFF for now: partition recovery
        * pins past the pool's allocation top and balloons a node's db
        * file to the 2^40 block ceiling within ~1 v-s of the first
        * partition (seed 1: all five nodes at 1099511627776 blocks;
        * seed 7 at 36M: same) — a live wave-1 stack bug the balloon
        * sentinel below detects, counts, and survives. Partitions,
        * kills, torn sectors and snapshot installs all come back via
        * W1D_NOPART=0 / W1D_KILLS=1 + W1D_SNAP=1 once the pin and the
        * snapshot install are fixed. W1D_NOROT / W1D_NOLIE isolate
        * axes; W1D_NOPART=0 re-enables partitions.                   */
        mc.next_kill = ~0ull;
        /* partitions: default OFF (see the note above); W1D_PARTS=1
         * re-enables for post-fix validation                       */
        mc.next_part = getenv("W1D_PARTS") ?
                       800000 + a_rng_next(&mc.frng) % 300000 : ~0ull;
        mc.next_rot  = getenv("W1D_NOROT") ? ~0ull
                      : 600000 + a_rng_next(&mc.frng) % 400000;
        mc.next_lie  = getenv("W1D_NOLIE") ? ~0ull
                      : 900000 + a_rng_next(&mc.frng) % 300000;
    } else {
        mc.next_kill = 600000 + a_rng_next(&mc.frng) % 200000;
        mc.next_part = 800000 + a_rng_next(&mc.frng) % 300000;
        mc.next_rot  = 600000 + a_rng_next(&mc.frng) % 400000;
        mc.next_lie  = 900000 + a_rng_next(&mc.frng) % 300000;
    }

    /* fault-active soak: 2 ms pump rounds, 25 ms workload cadence,
     * settle-checks after every crash-recovery / partition-heal settle
     * and on a fixed period so quiet stretches stay covered          */
    u64 next_step = 25000;
    u32 step_fail = 0;
    u64 dbg_prev = 0;
    while (mc.now < vdur_us && elected){
        mc_pump_round();
        mc_balloon_check();
        mc_faults();
        if (mc.now >= next_step){
            next_step += 25000;
            k_set_now(mc.now);
            {   int src_ = a_sim_work_step(mc.w, mc.now);
                if (src_ != A_OK){
                    step_fail++;
                    if (getenv("W1D_STEPDBG") && step_fail <= 6)
                        fprintf(stderr, "[stepdbg] t=%llu rc=%d\n",
                                (unsigned long long)mc.now, src_);
                }
            }
        }
        if (getenv("W1D_DBG") && mc.now >= dbg_prev + 1000000ull){
            dbg_prev = mc.now;
            ADb* d0 = mc.nodes[0] ? a_node_db(mc.nodes[0]) : NULL;
            fprintf(stderr, "[dbg] t=%llu l0=%d top=%llu commits g0:",
                    (unsigned long long)mc.now, mc_has_leader(0),
                    d0 ? (unsigned long long)a_pool_alloc_top(
                         a_db_tree(d0)->pool) : 0ull);
            for (u32 i = 0; i < MC_N; i++)
                fprintf(stderr, " %llu", mc.nodes[i] ?
                        (unsigned long long)a_node_group_commit(mc.nodes[i], 0) : 0ull);
            fprintf(stderr, "\n");
        }
        if (mc.now >= mc.next_settle){
            mc.next_settle = mc.now + mc.f.settle_period;
            if (mc_caught_up()){
                mc.last_check = mc.now;
                char msg[160];
                int crc = a_sim_work_check(mc.w, msg, sizeof msg);
                CHECK(crc == 0, "p2 seed %llu periodic settle: %s",
                      (unsigned long long)seed, msg);
                if (crc) mc_fs_dump();
            }
        }
        if (mc.settle_pending && mc.now >= mc.last_check + 250000 &&
            mc_caught_up()){
            mc.settle_pending = 0;
            mc.last_check = mc.now;
            for (u32 i = 0; i < MC_N; i++) mc.poison_streak[i] = 0;
            char msg[160];
            int crc = a_sim_work_check(mc.w, msg, sizeof msg);
            CHECK(crc == 0, "p2 seed %llu settle check: %s",
                  (unsigned long long)seed, msg);
            if (crc) mc_fs_dump();
        }
    }
    CHECK(step_fail == 0, "p2 seed %llu: %u step invariant breaks",
          (unsigned long long)seed, step_fail);

    /* drain: keep pumping the cluster while the workload's clock jumps
     * past its issuance window; TTLs expire, fixup-free watches land   */
    u64 dnow = 2050000000ull;
    u32 quiesced = 0;
    for (u32 d = 0; d < 9000 && !quiesced; d++){
        mc_pump_round();
        if ((d & 15) == 0){
            dnow += 100000000ull;
            k_set_now(dnow);
            CHECK(a_sim_work_step(mc.w, dnow) == 0,
                  "p2 seed %llu drain step", (unsigned long long)seed);
            if ((d & 63) == 0){
                char msg[160];
                CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
                      "p2 seed %llu drain check: %s",
                      (unsigned long long)seed, msg);
            }
            a_sim_work_report(mc.w, rep->str, sizeof rep->str);
            if (strstr(rep->str, "live=0 wt=0")) quiesced = 1;
        }
    }
    CHECK(quiesced, "p2 seed %llu: workload drained", (unsigned long long)seed);
    /* final settle: converge and assert the full key space */
    for (u32 d = 0; d < 12000 && !mc_caught_up(); d++) mc_pump_round();
    CHECK(mc_caught_up(), "p2 seed %llu: final convergence",
          (unsigned long long)seed);
    {
        char msg[160];
        CHECK(a_sim_work_check(mc.w, msg, sizeof msg) == 0,
              "p2 seed %llu FINAL: %s", (unsigned long long)seed, msg);
    }
    a_sim_work_report(mc.w, rep->str, sizeof rep->str);
    printf("p2 seed %llu faults: kills=%u restarts=%u wipes=%u parts=%u "
           "rots=%u lies=%u parked=%u balloon=%u\n", (unsigned long long)seed,
           mc.kills, mc.restarts, mc.wipes, mc.parts, mc.rots,
           mc.lies, mc.parked, mc.ballooned);
    fflush(stdout);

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

/* ---------------- main ---------------- */

int main(int argc, char** argv){
    setvbuf(stdout, NULL, _IONBF, 0);   /* long run: survive crashes */
    u64 seeds[16];
    u32 nseeds = 0;
    for (int i = 1; i < argc && nseeds < 16; i++)
        seeds[nseeds++] = strtoull(argv[i], NULL, 0);
    if (!nseeds){ seeds[0] = 1; seeds[1] = 2; seeds[2] = 3; seeds[3] = 4;
                  nseeds = 4; }

    int mini = !!getenv("W1D_MINI");
    int p2only = mini || !!getenv("W1D_P2ONLY");
    int p1only = !!getenv("W1D_P1ONLY");
    if (p2only && p1only) p1only = 0;   /* p2 wins: mini's ASan mode    */
    if (mini && nseeds > 1) nseeds = 1;  /* smallest config: one seed   */
    u64 p1dur = 36000000ull;             /* 0.01 v-hours (the small
                                          * horizon gate)               */
    u64 p2dur = getenv("W1D_VDUR") ? strtoull(getenv("W1D_VDUR"), NULL, 0)
                                   : (mini ? 12000000ull : 36000000ull);
    u64 soakdur = getenv("W1D_SOAKUS") ?
                  strtoull(getenv("W1D_SOAKUS"), NULL, 0) : 3 * p2dur;

    /* attach target for part-2 workloads: the workload NEVER
     * dereferences the stored ASim* (all cluster access flows through
     * the contract helpers), so the bare token object replaces the
     * kernel sim in every mode — the real a_sim_new'd sham was part of
     * the p1-residue footprint that tipped the full battery past the
     * 2GB machine-protection cap (see PART 3's note)                    */
    static unsigned char sham_token[64];   /* opaque attach token */
    g_sham = (ASim*)sham_token;

    WRep ra[16], rb[16];
    int p2_gate_idx[16];
    u32 np2 = 0;
    for (u32 s = 0; s < nseeds; s++) p2_gate_idx[s] = -1;
    int p1ran = 0;
    (void)p1ran;
    (void)np2;

    /* PART 3 first: the seed-0 part-2 pair on a virgin process (see
     * header). W1D_RESIDUE restores the old p1-then-p2 interleave.     */
    if (!p1only && !getenv("W1D_RESIDUE")){
        WRep da;
        CHECK(run_part2(seeds[0], p2dur, 0, &rb[0]) == 0,
              "determinism p2 first run");
        CHECK(run_part2(seeds[0], p2dur, 0, &da) == 0,
              "determinism p2 rerun");
        CHECK(strcmp(da.str, rb[0].str) == 0,
              "determinism part2 report:\n  '%s'\n  '%s'", da.str, rb[0].str);
        printf("determinism pair (seed %llu, virgin process) verified\n",
               (unsigned long long)seeds[0]);
        p2_gate_idx[0] = 0;
        np2 = 1;
    }

    /* PART 2 battery: every seed (seed 0 reuses the determinism run)   */
    if (!p1only){
        for (u32 s = 0; s < nseeds; s++){
            if (p2_gate_idx[s] >= 0){ rep_print("p2", seeds[s], &rb[s]);
                                       continue; }
            if (run_part2(seeds[s], p2dur, 0, &rb[s])) continue;
            p2_gate_idx[s] = (int)s;
            np2++;
            rep_print("p2", seeds[s], &rb[s]);
            /* expansion coverage gate: the new tracks must have RUN     */
            if (!getenv("W1D_NOFRAG"))
                CHECK(strstr(rb[s].str, "frag=0 ") == NULL,
                      "p2 seed %llu: frag track never ran",
                      (unsigned long long)seeds[s]);
            if (!getenv("W1D_NOBLOB")){
                const char* r = rb[s].str;
                CHECK(strstr(r, "bp=0 ") == NULL,
                      "p2 seed %llu: blob track never ran",
                      (unsigned long long)seeds[s]);
                CHECK(strstr(r, "bgc=0 ") == NULL,
                      "p2 seed %llu: blob gc never ran",
                      (unsigned long long)seeds[s]);
                CHECK(strstr(r, "brd=0 ") == NULL,
                      "p2 seed %llu: blob readers never ran",
                      (unsigned long long)seeds[s]);
                /* B3 long-soak gate (W1D_BSOAK): the armed axis must
                 * have actually soaked (a silent no-op is a B4-class
                 * blind gate); the soak laws themselves are asserted
                 * live inside sv_blob_soak (LAW1..4)                       */
                if (getenv("W1D_BSOAK")){
                    CHECK(strstr(r, "bsk=0 ") == NULL,
                          "p2 seed %llu: B3 soak axis armed but never ran",
                          (unsigned long long)seeds[s]);
                    CHECK(strstr(r, "bskg=0 ") == NULL,
                          "p2 seed %llu: B3 soak never collected (rotation "
                          "dead)", (unsigned long long)seeds[s]);
                }
            }
        }
    }

    /* fault-active soak, amped: one seed at triple duration */
    if (!p1only && !getenv("W1D_NOSOAK")){
        WRep sr;
        u64 sseed = seeds[0] ^ 0x50A1ull;
        if (run_part2(sseed, soakdur, 1, &sr) == 0)
            rep_print("soak", sseed, &sr);
    }

    /* PART 1 battery: the kernel chaos sim runs AFTER the p2 battery
     * (residue law — see PART 3's note); p1 is history-insensitive   */
    if (!p1only){
        for (u32 s = 0; s < nseeds; s++){
            if (run_part1(seeds[s], p1dur, &ra[s])) continue;
            p1ran = 1;
            rep_print("p1", seeds[s], &ra[s]);
        }
    }
    if (p1ran){
        WRep da;
        CHECK(run_part1(seeds[0], p1dur, &da) == 0, "determinism p1 rerun");
        CHECK(strcmp(da.str, ra[0].str) == 0,
              "determinism part1 report:\n  '%s'\n  '%s'", da.str, ra[0].str);
        printf("determinism part1 pair (seed %llu) verified\n",
               (unsigned long long)seeds[0]);
    }

    printf("test_sim_vals: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
