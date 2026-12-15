/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_SIM_EXT_H
#define A_SIM_EXT_H
#include "alecto.h"
#include "sim.h"
#include "txn.h"
#include "ledger.h"
#include "dbsp.h"
#include "cdc.h"
#include "vector.h"
#include "fts.h"
#include "variant.h"
#include "branch.h"
#include "rls.h"
#include "auth.h"
#include "wasm_vm.h"

/* Wave 4: protocol-aware DST workloads — TigerBeetle-style targeted chaos.
 * Each module is a DETERMINISTIC workload plugin the chaos kernel drives at
 * its own event cadence; each declares its own hard invariants checked at
 * the final gate AND after every crash-recovery cycle.
 *
 * Contract law: every hook is invoked from the single-threaded event loop;
 * hooks must not block, must route all randomness through the ASim's rng
 * (passed in), and must survive any node being down (hooks receive the
 * node id and handle A_ERR_BUSY/NULL nodes gracefully). */

typedef struct ASimWork ASimWork;     /* opaque workload state */

typedef enum {
    A_SIM_W_TX = 1,        /* 4A: distributed txn + ledger chaos */
    A_SIM_W_DBSP = 2,      /* 4B: incremental-view + sync chaos */
    A_SIM_W_INDEX = 3,     /* 4C: vector/fts/variant/branch fuzz */
    A_SIM_W_SEC = 4,      /* 4D: multi-tenant security fuzz */
} ASimWorkKind;

typedef struct ASimWorkCfg {
    ASimWorkKind kind;
    u32 cadence_us;         /* event period: workload step every N us */
    u64 rng_seed;           /* workload-local rng stream seed */
    /* kind-specific tuning (all default-0 = module defaults) */
    u64 tx_txn_size;        /* 4A: intents per txn (default 4) */
    u64 tx_ledger_accounts; /* 4A: account pool size (default 64) */
    u64 ix_ops;             /* 4C: index ops per step (default 8) */
    u64 sec_tenants;        /* 4D: concurrent tenants (default 16) */
    u32 flags;
} ASimWorkCfg;

#define A_SIM_WF_NO_CDC   0x1   /* 4B: skip CDC wiring (pure DBSP soak) */
#define A_SIM_WF_NO_WASM  0x2   /* 4D: skip wasm fuzz pass */

/* ---- lifecycle (called by the sim kernel at a_sim_run) ---- */

/* attach a workload to a running sim; NULL on bad cfg/OOM. The workload
 * uses the sim's nodes/envs directly (a_sim_nodes()). */
ASimWork* a_sim_work_attach(ASim* sim, const ASimWorkCfg* cfg);

/* one workload step: run when sim->now crosses the cadence. Returns A_OK,
 * or negative to signal an invariant ALREADY broken (the kernel fails the
 * run loudly). */
int  a_sim_work_step(ASimWork* w, u64 now_us);

/* ---- hooks the kernel calls around crash/restart of node `id` ---- */
int  a_sim_work_node_down(ASimWork* w, u32 id);
int  a_sim_work_node_up(ASimWork* w, u32 id);

/* ---- invariant checks ---- */
/* after EVERY crash-recovery cycle the kernel has settled (all live nodes
 * caught up), it calls check; and once more at the final gate. Returns 0
 * = consistent, negative + fills msg on violation. */
int  a_sim_work_check(ASimWork* w, char* msg, u32 cap);

/* debug (the orchestrator's alpha wave-2 forensic): dump the tx
 * workload's full model state + flight records to stderr — decodes
 * settle want/got values against the workload's own history. */
void a_sim_work_dump_tx(ASimWork* w);

/* stats line for the final report: "kind=N ops=X ..." (bounded 200 B) */
void a_sim_work_report(const ASimWork* w, char* out, u32 cap);

/* ---- 0.0.2 β-1 (engine-60): the tfr-side latch's deterministic pin.
 * craft() builds the exact engine-60 state on a live leader — a shadow
 * RESERVED transfer with its plain truth published (the acked
 * reserve's rows, via raw client PUTs), a REAL still-staging finalize
 * txn whose fully-staged set shows the VOIDED row through the
 * parallel-commit proof, and a watched UN-LATCHED abandon owning the
 * transfer. The driver pumps, then a_sim_work_check must pass (the
 * tfr dirty skip — pre-fix this hard-fails, the 126-settle tear);
 * arm2() fires the real fixup drive, the driver pumps the ABORTED
 * word durable, the intent path retracts to the plain truth, and the
 * recheck must pass with the abandon latched (latched()). */
int a_sim_work_e60_craft(ASimWork* w, ANode* n, u32* slot_out);
int a_sim_work_e60_arm2(ASimWork* w);
int a_sim_work_e60_latched(ASimWork* w, u32 slot);

void a_sim_work_detach(ASimWork* w);

/* ---- kernel integration (implemented in sim.c by the orchestrator) ----
 * The chaos kernel exposes these so workloads can drive clients: */

/* submit a client op through node `id`'s client path (async; ack via the
 * workload's own bookkeeping — reuse a_node_client_submit directly if a
 * synchronous try is enough). Down/redirecting nodes return A_ERR_BUSY. */
ANode* a_sim_work_node(ASimWork* w, u32 id);   /* NULL if down */

/* workload-visible rng: deterministic per (seed, kind) */
ARng*  a_sim_work_rng(ASimWork* w);

/* virtual now (matches the kernel's clock) */
u64    a_sim_work_now(ASimWork* w);

#endif
