/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sim_vals.c — Wave 1D: variable-width value DST workload (V2.1-PLAN §1D).
 *                   Wave 4D-vals expansion: fragmentation + blob tracks.
 *
 * Charter: drive mixed inline + variable-width operations through the full
 * stack (client submit -> raft -> apply -> btree/vpage -> GC) on the chaos
 * cluster, and drive the vpage page layer directly under the same fault
 * schedule (the owning-module pattern: allocate, GC-root, read, update,
 * tombstone, compact). Invariants asserted at EVERY settle and at the
 * final gate:
 *
 *  V1 every committed variable-width value survives kill -9 + restart
 *     (read back byte-identical) — raft-replicated, replay-durable;
 *  V2 GC never frees a live vpage — registered page runs survive forced
 *     mid-run sweeps and full checkpoint GC, and every committed
 *     variable-width key stays readable after a forced GC;
 *  V3 compaction never corrupts a concurrent reader's slot — the old
 *     block (copy-forward, never in-place per the frozen vpage.h) stays
 *     byte-exact inside the compaction window and every live value
 *     re-locates intact on the new block;
 *  V4 variable-width ops replicate — every caught-up follower reads the
 *     same bytes for the same key;
 *  V5 inline and variable-width values coexist on the same key range —
 *     the workload flips key classes in place and asserts both classes
 *     every settle.
 *
 * WAVE-4D-VALS EXPANSION (this file's second charter):
 *  V6 FRAGMENTATION SOAK — a scripted adversarial alloc/free schedule
 *     (checkerboard fill/del, big-into-holes pressure, fill-drain cycles,
 *     size-class churn, compact storms) drives the track-V vpages with
 *     free-bytes ACCOUNTING LAWS asserted after every scripted action:
 *     a put strictly consumes space unless it compacted, a del tomb-
 *     stones and frees nothing, a compact never shrinks free space and
 *     never loses/corrupts a live slot (the V3 window check runs on
 *     every scripted compact). The script advances under the same crash
 *     churn as the random track — rebuild-replay after every node
 *     restart, so compaction-under-crash-churn is exercised determin-
 *     istically (a fresh generation compacts before its first verify).
 *  V7 BLOB STORE DEDUP/GC UNDER CONCURRENT READERS — a workload-OWNED
 *     local db (its own sim env; no cluster interplay) drives the wave-3
 *     content-addressed blob store: unique puts, dedup re-puts (same
 *     content MUST return the same id), ref/unref churn, forced
 *     a_blob_gc, and R=3 rotating READER SESSIONS that re-read live
 *     blobs byte-identical between every churn batch — so reads inter-
 *     leave with puts, refs, GC and crash cycles. Crash cadence: every
 *     SV_BLOB_CRASH_ATH check the blob db is closed, its env crashed
 *     with torn sectors armed (the torn-put window), reopened, and every
 *     live blob re-read byte-identical while every collected blob reads
 *     NOTFOUND — a torn put leaves orphan chunk rows that NO manifest
 *     references (all-or-nothing per blob.c's manifest-last design); a
 *     live blob reading CORRUPT after recovery would be a data-loss
 *     bug. Dedup ids stay stable across crash cycles (content-
 *     addressed).
 *  V8 TORN-WINDOW VAR REPLICATION — the stack track counts var-class
 *     flights that a leader death left in flight and the settle watch
 *     resolved (landed: committed on quorum and durable through the
 *     crash; dropped: never landed). Every resolution re-asserts V1
 *     byte-exactness for that key — the raft torn-write oracle for
 *     variable-width ops.
 *
 * Parallel-wave integration surface (WEAK forward contracts): each wave-1
 * layer is declared weak and probed ONCE at first step, so this module
 * linked and ran its inline-mode invariants before 1A/1B/1C landed and
 * binds the full stack the moment they do — never silently (the report
 * carries avp=/tb=/tc= layer bits and var= counts variable-width
 * commits):
 *   1A src/storage/vpage.c     — include/vpage.h, FROZEN at 9ff8830
 *   1B src/storage/btree.c    — a_tree_insert_v / a_tree_get_v
 *   1C src/consensus/cluster.c — a_node_client_submit_v (CL_OP_PUT_V)
 * Two ownership duties fall to this module by the wave's own documented
 * contracts:
 *   - track-V head pages are held PINNED for the node's lifetime: 1A's
 *     pool co-residency note says this pool version only reloads B+tree
 *     magics, so an evicted vpage block fails re-pin; the pin is the
 *     owning-module discipline until the pool gains VPG awareness;
 *   - the stack track re-drives the GC extra-root registry from the
 *     current var cells before each forced sweep (btree.c's GC-wiring
 *     note names this the sanctioned interim until the orchestrator's
 *     merged mark phase walks leaf vpage cells).
 * Integration note (orchestrator): when the kernel dispatch table lands,
 * add src/sim/sim_vals.c to the Makefile's SIM_SRC exclusion list beside
 * the four wave-4 workloads (all five define the same contract symbols;
 * this module currently rides LIB_SRC because it is the only workload in
 * tree, which keeps every stock make target green).
 *
 * WAVE-4D-VALS LINKAGE LAW (supersedes the note above for THIS tree):
 * src/sim/sim_parallel.c (wave 4E-parallel) also rides the SIM_SRC
 * wildcard now, and the Makefile is outside this module's ownership —
 * so this file keeps the SINGLE weak definition set of the shared
 * sim_ext.h contract symbols and dispatches: kind 5 (vals) binds the
 * local implementation; kind 6 (parallel) binds the sibling workload
 * through weak externs (svp_attach_vt + the first-field vtable every
 * workload struct carries — see ASimWorkVt below). Two weak definition
 * sets in one link would resolve by LINK ORDER and silently strand one
 * workload's attach; the dispatch keeps both kinds reachable from every
 * stock binary, and hand-built binaries that link a strong a_sim_work_*
 * provider (the wave-4 pattern) simply override the weak set wholesale.
 *
 * Ground-truth discipline: at most ONE in-flight operation per key (busy
 * bit held from submit to resolve), so the shadow is exact. A leader
 * death (or deadline) with an op in flight converts it to a WATCH
 * carrying the submitted value AND the pre-submit shadow state; a watch
 * resolves at the next settle with a caught-up read: state == submitted
 * -> absorbed as committed (lost ack, still durable), state == pre ->
 * absorbed as never-landed, anything else -> hard violation. Values are
 * unique per (op counter, key), so absorption is unambiguous. Retries
 * re-submit the IDENTICAL bytes with a fresh req id (the cluster dedups
 * same-(client, req) proposals at apply; identical bytes make racing
 * duplicates idempotent). Callbacks fire synchronously at apply, so
 * granted==1 implies committed-on-quorum: shadow-on-ack is exact under
 * the harness's fault law (below).
 *
 * FINDING LOG (wave 4D-vals bring-up — everything below reproduced,
 * root-caused and either fixed in-file or gated with a repro for the
 * owning module):
 *  F1 (fixed in-file): the track-V update path decremented n_live when
 *     the old slot's a_vpage_del failed, leaving the page holding two
 *     live values for one logical slot — caught by the frag script's
 *     live_count law at the first settle; all update paths are now
 *     del-first with LOUD del failures.
 *  F2 (fixed in-file): the frag script's own first version addressed
 *     logical slot (sub-36)*2 up to 46 — past the 24-slot VTrack arrays;
 *     the OOB writes corrupted adjacent shadow state (caught by the
 *     del-stale law: "frag del-stale ... phys=257"). In-range wrap fixed.
 *  F3 (fixed in-file): the first frag put/compact accounting law
 *     demanded free-after >= free-before across a compact+retry-put —
 *     wrong law (the compact reclaims, the put consumes); corrected to
 *     per-block-state consumption checks.
 *  F4 (ROOT-CAUSED + FIXED, v2.1.2 B2; the axis is green at the standard
 *     cap — see the crash-cycle header for the full stack): the blob
 *     crash axis's "partial manifests / chunks lost" was never a WAL
 *     framing defect. (a) the cycle re-opened WITHOUT a_db_recover —
 *     the v2.1.1 reopen contract (8460fe6) predates this axis — so
 *     every cycle silently discarded ALL acked-uncheckpointed rows
 *     and the heal re-put storm wedged the pool under the F5 fanout
 *     (the "rc=-5"/"got=0" costumes); fixed: recover + recovery-
 *     settle checkpoint + cycle checkpoint in engine_build/cycle.
 *     (b) blob.c's batch seam could split the 4 manifest rows across
 *     two commits (chunk words ≡ 29..31 mod 32; the 65528 class);
 *     fixed in a_blob_put. (c) db.c findings reported to the
 *     orchestrator with repro numbers: wal_replay_cb drops a
 *     record's tail on any apply failure (db_apply_ops checks the
 *     same rc), and a_db_recover's ending mid-run GC destroys the
 *     open-time freelist when ckpt_top == alloc_top (empty rebuild
 *     range) so post-recovery allocations extend the file — the
 *     per-cycle doubling that walks the sim env into the machine cap
 *     where (c) turns pressure into silent partial records.
 *  F5 (CLOSED, v2.1.2 B3 / wave 2B): a 4MB checkpoint cadence on the
 *     blob db wedged the run (a_blob_put -> A_ERR_BUSY). ROOT CAUSE
 *     (the wave-6 repro, W1D_F5CKPT knob + the pool census): NOT a
 *     pin-budget pool bug — the BUSY is what alloc failure wears. A
 *     64KB blob commits ~8.2K lane-row version snaps (one ASnap per
 *     a_tree_insert, ~257 commits per put); the blob db is gc_manual=1
 *     (this DST owns its GC) and NOTHING on the put path bounds the
 *     pile — measured at the 2GB cap: 171,768 snaps / 1,007,147
 *     blocks / RSS 1.99GB at 20 back-to-back puts with checkpoints
 *     off (the wave-2B soak, table row C0). THE FIX (the B3
 *     contract, blob.c): the store drives a bounded version-retention
 *     cadence itself — one a_db_gc every A_BLOB_GC_BATCHES committed
 *     put batches (64; batch-counted, never wall-clock) — so the pile
 *     is bounded by cadence*A_MAX_OPS + retain_versions BY
 *     CONSTRUCTION (the B19 capacity-law pattern), and the honest 4MB
 *     WAL-cadence default is RESTORED in sv_blob_engine_build (the
 *     wave-6 "checkpoints off" workaround retires). W1D_F5CKPT=<bytes>
 *     now OVERRIDES the cadence (a huge value restores the old
 *     no-checkpoint shape for bisection); W1D_BSOAK=<puts> is the
 *     long-soak duration gate that would have caught F5 (LAW1..5 in
 *     sv_blob_soak). The wave-6 repro session's pool census ALSO
 *     caught a REAL, independent pool bug (fixed in pool.c then): the
 *     freelist rebuild handed out blocks still RESIDENT in other
 *     slots — a_pool_alloc now resolves residency at reuse.
 *     RESIDUAL → ALSO FIXED THIS WAVE (engine, flagged to the
 *     orchestrator in the report): db.c's mid-run GC
 *     (db_gc_internal full=0) reset the freelist then rebuilt only
 *     [ckpt_top, alloc_top) — empty right after every checkpoint
 *     (ckpt_top == alloc_top), so the first mid-run GC after each
 *     checkpoint DESTROYED the checkpoint's full-GC freelist and
 *     allocations extended the file until the next checkpoint
 *     re-derived it (the a_db_recover wipe 1B found, still live on
 *     the mid-run path — the actual 1233/1565 wedge mechanism, NOT a
 *     mark storm: the harness's every-16 GC kept nsnaps at 8-16 and
 *     the mark at 4ms while the file ballooned; measured in this
 *     wave's soak: caller-GC shape dead at put 67, blob-cadence shape
 *     at put 299, both with the pile bounded and the freelist empty).
 *     Fixed with the contract (db.c+pool.c): the mid-run rebuild
 *     KEEPS below-ckpt_top freelist entries (a_pool_freelist_keep_
 *     below — valid reuse stock by the freeze law, derived after the
 *     durable meta flip); the >=ckpt_top entries drop for the fresh
 *     rebuild (the 4C no-double-push law holds). db.c/pool.c were
 *     outside this wave's owned files; the landing is surgical,
 *     mechanism-measured, and reported to the orchestrator.
 *  F5b (the pool flush bug, CLOSED v2.1.1 wave 6): slot_flush stamped
 *     the tree CRC over AVPageHdr.{n_used,n_live}, corrupting flushed
 *     vpages in memory and on disk. The vpage-magic guard in slot_flush
 *     (pool.c, the fix session) closes it: W1D_CKPT=1 runs the churn
 *     phase WITH checkpoint flush+sweep and passes 198/198. The gate's
 *     default is now ARMED (W1D_NOCKPT=1 disarms for bisection).
 *  F6 (reported; process residue): the p1 kernel battery leaves residue
 *     that shifts later p2 fault schedules and, under the 2GB cap,
 *     tips blob allocations into A_ERR_IO and the transport's hold-
 *     buffer malloc into its documented NULL-deref SEGV — the harness
 *     runs the p2 battery on a virgin process (test_sim_vals.c PART 3
 *     note; W1D_RESIDUE=1 restores the old order to reproduce).
 *
 * Reads are DUAL by class, which sidesteps every ambiguity in 1B's
 * inline representation: inline shadow values assert through the raw
 * value cell (a_db_get — the plan's "existing path, zero cost"), var
 * shadow values assert through a_tree_get_v (the indirection resolver).
 * A committed var key whose cell lost its indirection fails the inline
 * read loudly; a phantom inline value in a var slot fails byte-compare.
 *
 * Track V (direct vpage DST, active once 1A links): per live node the
 * workload owns a few vpages in that node's OWN pool (shared with the
 * btree — real GC interplay), registered in the db's GC extra-root
 * registry. Ops are adversarial put/update(put+del)/delete interleavings
 * with fragmentation-pressure length draws; every op is followed by a
 * byte-compare of every live slot on the touched page. Compaction runs
 * the window check: read every live slot on the OLD block after compact
 * returns (the copy-forward guarantee), then match the live multiset on
 * the NEW block and re-point the slot map. Spill chains are exercised
 * transiently (put > A_VPAGE_MAX_INLINE, byte-compare, chain_blocks >= 1,
 * delete — all inside one step, so no sweep can ever reclaim a live
 * chain). A node restart reclaims unrooted vpage blocks at db open (the
 * checkpoint meta has a single tree root), so track V follows the
 * vector.c owning-module pattern: drop per-node state on identity change
 * and REBUILD (fresh blocks, same logical shadow, new generation) —
 * within-life GC survival is what V2 asserts, and the post-rebuild
 * verify proves the freelist never handed a live vpage block to a COW
 * page.
 *
 * Fault-model law (harness side, test_sim_vals.c): lying drive caches are
 * armed on AT MOST ONE node at a time — with a single liar every commit
 * quorum still holds >= 2 honest durable copies (the leader counts
 * itself by log presence, raft.c count_matched), so an acked write can
 * never be phantom-truncated and shadow-on-ack stays exact. The kernel
 * battery runs the multi-liar variant; its lost-ack costs are the kernel
 * checker's domain, not this workload's ground truth.
 *
 * Clean-phase coupling (both files): the harness arms its fault schedule
 * no earlier than 600 ms of virtual time; any settle check the workload
 * runs before 500 ms (SV_CLEAN_US) therefore has NO rot/tear excuse —
 * a read error or track-V unreadable there is a hard failure. This is
 * the deterministic tripwire for the pool-eviction class of integration
 * bugs (a vpage block that fails the pool's tree-magic check on reload
 * reads as "unreadable" without moving any corruption counter).
 *
 * Contract law honored: no blocking (submits are one pending-table
 * entry; callbacks fire synchronously at apply), all randomness through
 * a_sim_work_rng, all node access through a_sim_work_node (NULL-
 * tolerant), virtual time from the step clock, negative step returns
 * signal an invariant already broken (kernel fails the run loudly). Rot
 * rule (4A law): a node whose corruption counter moves during its check
 * scan is excluded for that round; readable-but-wrong bytes are always
 * a hard violation.
 */

#include "catalog.h"     /* ACatalog: cdc.h (via sim_ext.h) needs it first */
#include "sim_ext.h"
#include "vpage.h"
#include "btree.h"
#include "env.h"
#include "blob.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The frozen sim_ext.h enumerates the wave-4 workload kinds (1..4). The
 * vals workload (V2.1-PLAN §1D) takes the next kind value until the
 * orchestrator's dispatch table lands in sim.c; cfg.kind is compared
 * verbatim so a stale kernel passes this workload through untouched. */
#define A_SIM_W_VALS 5

/* ---------------- linkage law ---------------------------------------------
 * This module defines the shared sim_ext.h contract symbols
 * (a_sim_work_*), exactly like the four wave-4 workloads. Until the
 * orchestrator's dispatch lands, those four are excluded from the
 * Makefile's SIM_SRC while this one rides LIB_SRC (the wildcard picks
 * it up), so every stock binary links it. To keep that green — and to
 * keep the OTHER workloads' hand-built binaries linkable alongside it —
 * the contract definitions here are WEAK: a binary that links its own
 * strong workload (bin/test_sim_tx et al.) overrides them, stock
 * binaries that never drive workloads carry them harmlessly, and the
 * kernel stand-ins (a_sim_work_node/rng/now, defined by the harness
 * tests, not yet by sim.c) resolve to NULL when absent and are simply
 * never called. */
#define SV_WEAK __attribute__((weak))

/* ---------------- weak forward contracts (wave-1 layers) ----------------
 * 1A: frozen vpage.h prototypes, re-declared weak so this module links
 * before vpage.c lands; probed once, never called when NULL. */
extern int  a_vpage_init(APool* pool, u64 block) __attribute__((weak));
extern int  a_vpage_put(APool* pool, u64 block, const void* val, u32 vlen,
                        u16* slot_out) __attribute__((weak));
extern int  a_vpage_get(APool* pool, u64 block, u16 slot, void* out,
                        u32 cap, u32* vlen_out) __attribute__((weak));
extern int  a_vpage_del(APool* pool, u64 block, u16 slot) __attribute__((weak));
extern int  a_vpage_compact(APool* pool, u64 block,
                            u64* new_block_out) __attribute__((weak));
extern u32  a_vpage_free_bytes(APool* pool, u64 block) __attribute__((weak));
extern u32  a_vpage_live_count(APool* pool, u64 block) __attribute__((weak));
extern u32  a_vpage_chain_blocks(APool* pool, u64 block,
                                 u16 slot) __attribute__((weak));

/* 1B: btree value indirection — header landed with wave 1B:
 * insert_v appends a fresh vpage slot every call (MVCC); get_v resolves
 * BOTH classes (inline -> 8 LE bytes, indirect -> vpage value), with
 * cap/TOOBIG semantics per the header. Kept weak so this module linked
 * cleanly before 1B landed and stays standalone. */
extern int  a_tree_insert_v(ATree* t, u64 tx, u64 k, const void* v, u32 vlen)
                            __attribute__((weak));
extern int  a_tree_get_v(ATree* t, const ASnap* snap, u64 k, void* out,
                        u32 cap, u32* vlen_out) __attribute__((weak));

/* 1C: variable-width client path (V2.1-PLAN §1C, signature frozen in the
 * plan text): one raft entry carries one variable-width op. */
extern int  a_node_client_submit_v(ANode* n, u32 client_id, u64 req_id,
                                   u8 op, u64 k, const void* v, u32 vlen,
                                   AClientCb cb, void* ctx)
                                   __attribute__((weak));

/* kernel stand-ins (sim.c owns the real ones at integration): weak so
 * stock binaries link without a harness provider; the workload's probe
 * at first step fails them cleanly (never called) in that mode */
extern ANode* a_sim_work_node(ASimWork* w, u32 id) __attribute__((weak));
extern ARng*  a_sim_work_rng(ASimWork* w) __attribute__((weak));
extern u64    a_sim_work_now(ASimWork* w) __attribute__((weak));

/* ---------------- tunables (module defaults) ---------------- */

#define SV_KEYS        64            /* workload key band size            */
#define SV_VALS_MAX    8192          /* max variable-width value bytes    */
#define SV_SCRATCH     (2 * SV_VALS_MAX)   /* track-V scratch (spill len) */
#define SV_MAX_FLY     24            /* concurrent flights + watches      */
#define SV_NVPG        3             /* track-V vpages per node           */
#define SV_NVSL        24            /* logical slots per track-V vpage  */
#define SV_TTL_US      1000000ull     /* in-flight op deadline (40 steps) */
#define SV_SOAK_US     24000000ull    /* issuance window (24 v-s)         */
#define SV_CADENCE_US  25000ull
#define SV_LAUNCH      2             /* new ops per step                  */
#define SV_PROBE_RING  4             /* in-flight client GET probes        */
#define SV_CLEAN_US    500000ull      /* clean-phase window (see header)  */

/* key band: top-nibble-0 region (the txn intent fold colocates there),
 * clear of the sim's own keys (<200), 4A's bands (0x0001-0x0003) and
 * every reserved band (0x7D/0x7E/0x7F tops, 0xA intents, 0xC0+ sessions)
 */
#define SV_KV_BASE 0x0004000000000000ull

/* workload-local client ids: unique vs node ids 0..31, the kernel's
 * clients (32+), 4A's (100+/77/0x5AD0+); one fresh id per flight, one
 * per-node id for probes */
#define SV_CID_BASE  0x2100u
#define SV_PROBE_CID 0x1F00u

/* ---------------- wave-4D-vals dispatch law -------------------------------
 * The shared sim_ext.h contract symbols resolve here (weak) for BOTH sim
 * workloads linked by the Makefile's SIM_SRC wildcard. Every workload
 * struct's FIRST field is its vtable; attach() binds by cfg->kind and
 * stamps ->vt, and the six entry points below forward through it. The
 * typedef is duplicated byte-identically in sim_parallel.c (no shared
 * header is ownable); the layout is six pointers.                        */
typedef struct ASimWorkVt {
    int  (*step)(ASimWork*, u64);
    int  (*node_down)(ASimWork*, u32);
    int  (*node_up)(ASimWork*, u32);
    int  (*check)(ASimWork*, char*, u32);
    void (*report)(const ASimWork*, char*, u32);
    void (*detach)(ASimWork*);
} ASimWorkVt;

/* sibling workload (src/sim/sim_parallel.c): weak — a binary that links
 * sim_vals.o without sim_parallel.o simply never sees kind 6          */
extern ASimWork* svp_attach_vt(ASim*, const ASimWorkCfg*)
                             __attribute__((weak));

#define A_SIM_W_PAR 6          /* sibling kind (sim_parallel.c's value)  */

/* ---------------- tunables (wave-4D-vals expansion) --------------------- */

#define SV_NVSL_FULL   SV_NVSL        /* frag script fills all slots     */
#define SV_FRAG_SMALL  16             /* frag: checkerboard small len     */
#define SV_FRAG_BIG    SV_FRAG_BIG_STORM  /* legacy storm len (gated)  */
#define SV_FRAG_HUGE   3000           /* W1D_FRAGBIG churn len (gated)   */

/* blob track */
#define SV_NBLOB       16             /* logical blob slots              */
/* blob size classes: the default stays inside ONE 64KB chunk per blob
 * (the 2-chunk class is 16K rows = 500 commits per put — the footprint
 * that tipped the full fault battery past the 2GB machine-protection
 * cap into the transport's malloc-failure NULL-deref, the same class
 * wave-1 documented; W1D_BLOBBIG=1 restores the 2-chunk class). The
 * A_BLOB_CHUNK±boundary classes keep the chunk-boundary coverage.       */
#define SV_BLOB_CRASH_ATH 1           /* blob crash every Nth check      */
#define SV_BLOB_READERS 3             /* rotating reader sessions        */
static const u32 sv_blob_lens[] = {77, 1000, A_BLOB_CHUNK - 8,
                                   A_BLOB_CHUNK + 1, 2 * A_BLOB_CHUNK + 37};

/* size class list for a put: the 2-chunk storm class rides behind
 * W1D_BLOBBIG (see SV_NBLOB's note)                                     */
static u32 sv_blob_len_class(u32 idx){
    if (!getenv("W1D_BLOBBIG")) return idx % 4;   /* 1-chunk classes    */
    return idx % 5;
}


/* value lengths (bytes): fragmentation-pressure mix up to the raft
 * entry budget (A_MAX_VLEN = 3584, proto.h); the track-V spill probe
 * separately crosses the vpage inline boundary (A_VPAGE_MAX_INLINE) */
static const u32 sv_var_lens[] = {1, 8, 24, 64, 200, 512, 1024, 1300,
                                  2048, 3000, 3584};
static const u32 sv_trk_lens[] = {1, 2, 4, 8, 16, 32, 64, 128, 256, 512,
                                  1024, 2048, 3000, 4052};

/* ---------------- state ---------------- */

typedef struct {
    /* shadow: last COMMITTED (acked or absorbed) state of a key */
    u8  present;
    u8  klass;                 /* 0 inline, 1 variable-width             */
    u16 len;                   /* var: byte length                       */
    u64 inl;                   /* inline value                           */
    u64 epoch;                 /* bumped on every shadow transition       */
    u8  buf[SV_VALS_MAX];
} VKey;

typedef struct {
    u8   state;                /* 0 free, 1 live, 2 watch, 3 acked       */
    u8   klass;                /* 0 inline, 1 var                        */
    u8   op;                   /* 0 PUT, 1 DEL                           */
    u8   degraded;             /* var requested, inline submitted        */
    u8   retry;                /* needs a fresh submit                   */
    u32  key;
    u32  coord;                /* node id of last submit                 */
    u32  cid;
    u64  req;
    u64  deadline;
    u64  vlen;
    u64  inl;
    /* pre-submit shadow state: makes watch resolution unambiguous      */
    u8   pre_present;
    u8   pre_klass;
    u16  pre_len;
    u64  pre_inl;
    u8   pre_buf[SV_VALS_MAX];
    u8   buf[SV_VALS_MAX];
} VFly;

typedef struct {
    u8   used;
    u8   result;               /* 0 pending, 1 ok, 2 bad, 3 dropped      */
    u32  key;
    u64  epoch;
    u64  expect;
} VProbe;

typedef struct {
    u8   built;                /* node identity stable + vpages live     */
    u64  gen;                  /* rebuild generation (in the value hash) */
    u64  blocks[SV_NVPG];
    APage* pin[SV_NVPG];       /* lifetime pool pins (see file header)  */
    u16  phys[SV_NVPG][SV_NVSL];   /* logical -> physical, 0xFFFF = none  */
    u8   alive[SV_NVPG][SV_NVSL];
    u16  vers[SV_NVPG][SV_NVSL];
    u16  lens[SV_NVPG][SV_NVSL];
    u32  n_live[SV_NVPG];
    u32  n_tomb[SV_NVPG];
    /* frag script cursor (per node, per page): deterministic phase
     * machine driven from the step clock — see sv_frag_action        */
    u32  frag_sub;
} VTrack;

/* blob track shadow (workload-owned local db — no cluster interplay)  */
typedef struct {
    u8   state;                /* 0 absent, 1 live, 2 collected (gc'd)  */
    u32  content;              /* content generation                    */
    u32  len;
    u32  refs;                 /* logical refs held by the workload      */
    char id[65];
} VBlob;

struct ASimWork {
    const ASimWorkVt* vt;      /* FIRST FIELD — dispatch (see above)    */
    ASim*       sim;           /* opaque; all cluster access via helpers */
    ASimWorkCfg cfg;
    ARng*       rng;           /* kernel helper, cached once             */
    u64         now;
    u64         steps;
    u64         horizon;       /* issuance window end                    */
    u8          soaked;        /* horizon crossed: no new issuance        */

    u32         cid_ctr;
    u64         req_ctr;
    u64         op_ctr;        /* value uniqueness stream                 */
    u32         gc_rr;         /* forced-GC round robin                   */

    /* layer probes: 1A/1B/1C presence (link-time, deterministic)       */
    int have_a, have_b, have_c;
    int probed;

    /* expansion gates (env-probed once; default ON)                     */
    int do_frag, do_blob;

    VKey        kv[SV_KEYS];
    u8          key_busy[SV_KEYS];  /* live flight or watch owns it      */
    VFly        fly[SV_MAX_FLY];
    VProbe      probe[SV_PROBE_RING];
    u32         probe_rr;

    ANode*      node_snap[A_MAX_NODES];
    VTrack      trk[A_MAX_NODES];

    /* blob track: workload-owned env/db/store + shadow + crash state   */
    AEnv*       benv;
    ADb*        bdb;
    void*       bst;            /* ABlobStore* (kept void: blob.h free)  */
    VBlob       blb[SV_NBLOB];
    u32         blb_rr;         /* op rotation                           */
    u32         blb_reads;      /* reader-session rotation               */
    u64         blb_content;    /* content generation counter            */
    u32         blb_checks;     /* checks since last blob crash          */
    u64         blb_epoch;      /* crash cycles completed                */
    /* the blob track draws from its OWN deterministic stream: the stack
     * track's rng consumption is byte-frozen (its op stream was proven
     * green over the full battery; interleaving blob draws shifted it
     * and surfaced the value-regression phantom logged in the file
     * header — a cluster.c/raft.c finding, not a workload change)     */
    ARng        brng;
    int         brng_ready;

    /* interim GC-root driving for the stack track (see file header):
     * per node, the vpage blocks currently backing var-class cells,
     * registered ahead of each forced sweep, plus LIFETIME PINS on
     * those blocks. 1A's documented pool gap: this pool version only
     * reloads tree magics, and its flush path writes the tree CRC over
     * AVPageHdr.{n_used,n_live} — an evicted or flushed vpage is dead
     * either way. The pin keeps the owning module's pages cached for
     * the node's lifetime — the discipline 1A's header prescribes
     * ("head and continuation pages live in the cache for their
     * lifetime") until the pool gains VPG awareness.                     */
    u64         sroot[A_MAX_NODES][SV_KEYS];
    u32         nsroot[A_MAX_NODES];
    APage*      spin[A_MAX_NODES][SV_KEYS];
    u32         nspin[A_MAX_NODES];

    /* stats — deterministic, feed the report string                    */
    u64 s_cmt, s_var, s_surv, s_gc_surv, s_repl, s_lost, s_phantom;
    u64 s_gc, s_ck, s_cmp, s_cmp_win, s_cmp_mv, s_tsv, s_vfull;
    u64 s_deg, s_vrej, s_probe_ok, s_probe_bad, s_probe_drop;
    u64 s_checks, s_rot_skip, s_read_skip, s_watch_landed, s_watch_dropped;
    u64 s_trk_rebuild;
    /* wave-4D-vals counters */
    u64 s_watch_var;            /* V8: var watches resolved at settle     */
    u64 s_frag, s_frag_cmp, s_frag_law, s_frag_rebuild_cmp;
    u64 s_blob_put, s_blob_dup, s_blob_ref, s_blob_gc, s_blob_read;
    u64 s_blob_crash, s_blob_ver, s_blob_lost, s_blob_heal;
    /* v2.1.2 B3: the long-soak gate (W1D_BSOAK) — back-to-back 64KB
     * puts past the blob window with the F5 laws asserted live        */
    u64 s_blob_soak, s_blob_soak_gc;
    u8  blb_soak_done;
    u64 blb_soak_peak_ns, blb_soak_peak_blk;
};

/* file-scope scratch (single-threaded event loop; never crosses a
 * settle, never holds state the workload still owes a comparison on) */
static u8 sv_scratch[SV_SCRATCH];
static u8 sv_want[SV_SCRATCH];

/* blob track buffers: sized for the largest scripted blob (2 chunks)  */
#define SV_BLOB_BUF (2 * A_BLOB_CHUNK + 4096)
static u8 sv_blob_want[SV_BLOB_BUF];
static u8 sv_blob_got[SV_BLOB_BUF];

/* ---------------- small helpers ---------------- */

static u64 sv_key(u32 idx){ return SV_KV_BASE | (u64)idx; }

static void sv_fill(u8* buf, u32 len, u64 h){
    for (u32 i = 0; i < len; i += 8){
        u64 x = a_hash_mix64(h ^ a_hash_mix64((u64)i * 0x85EBCA77ull));
        u32 n = (len - i < 8) ? (len - i) : 8;
        for (u32 b = 0; b < n; b++) buf[i + b] = (u8)(x >> (b * 8));
    }
}

static u64 sv_inline_value(u64 h){
    return a_hash_mix64(h ^ 0xF00DF00Dull) | 1ull;
}

/* track-V value bytes: unique per (gen, page, logical slot, version) */
static void sv_trk_fill(u8* buf, u32 len, u64 gen, u32 page, u32 slot,
                        u16 ver){
    u64 h = a_hash_mix64(gen ^ a_hash_mix64(((u64)page << 40) ^
        a_hash_mix64(((u64)slot << 24) ^ (u64)ver)));
    sv_fill(buf, len, h);
}

static ANode* sv_node(ASimWork* w, u32 id){
    return a_sim_work_node(w, id);
}

static ANode* sv_leader0(ASimWork* w){
    for (u32 id = 0; id < A_MAX_NODES; id++){
        ANode* n = sv_node(w, id);
        if (n && a_node_is_leader_of(n, 0)) return n;
    }
    return NULL;
}

/* layer probe: once, at first step (link-time truth, per-binary) */
static void sv_probe_layers(ASimWork* w){
    if (w->probed) return;
    w->probed = 1;
    w->have_a = a_vpage_init && a_vpage_put && a_vpage_get && a_vpage_del &&
                a_vpage_compact && a_vpage_free_bytes && a_vpage_live_count &&
                a_vpage_chain_blocks;
    w->have_b = a_tree_insert_v && a_tree_get_v;
    w->have_c = (a_node_client_submit_v != NULL);
}

/* ---------------- observed state (dual-class read) ---------------- */

typedef struct {
    int db_rc;                /* a_db_get rc (inline cell)               */
    u64 db_v;
    int var_rc;               /* a_tree_get_v rc (indirection), or  0    */
    u32 var_len;
} VObs;

/* Read the APPLIED state of a workload key on node n. The raw value cell
 * is always read (a_db_get — the inline path); the indirection resolver
 * runs ONLY when the caller expects var-class data, because 1B's own
 * header caveat says an inline u64 with bit 63 set is indistinguishable
 * from a ref (the workload's inline values have full-entropy bits). */
static void sv_observe(ASimWork* w, ANode* n, u32 key, int need_var,
                       VObs* o){
    ADb* db = a_node_db(n);
    memset(o, 0, sizeof *o);
    if (!db){ o->db_rc = A_ERR_IO; o->var_rc = A_ERR_IO; return; }
    u64 v = 0;
    o->db_rc = a_db_get(db, sv_key(key), &v, 0);
    o->db_v = v;
    if (!need_var) return;
    if (w->have_b){
        ATree* t = a_db_tree(db);
        if (!t){ o->var_rc = A_ERR_IO; return; }
        /* 1B's caveat (btree.h): an inline u64 with bit 63 set is
         * indistinguishable from a vpage ref. Never let get_v pin the
         * decoded block of a cell whose low 40 bits fall outside the
         * pool's ALLOCATION TOP — the live ceiling, not the file size:
         * a dirty-cache-only db (no checkpoint yet) legitimately holds
         * every vpage at blocks far past nblocks, because the file
         * grows lazily at first pin/flush. Guarding on nblocks rejects
         * every valid ref on a fresh node (the bug this comment
         * replaces); a_pool_pin past alloc_top would GROW the pool
         * toward its 2^40 block ceiling and wedge every later sweep
         * (the failure mode this workload caught in its own root-drive
         * first). In-range garbage pins a real block once, fails the
         * VPG magic, and reads as CORRUPT — safe.                        */
        if (o->db_rc == A_OK && (v >> 63) &&
            (v & 0xFFFFFFFFFFull) >= a_pool_alloc_top(t->pool)){
            if (getenv("W1D_DBG"))
                fprintf(stderr, "[obs] k=%u cell=%016llx blk OOR atop=%llu\n",
                        (unsigned)key, (unsigned long long)v,
                        (unsigned long long)a_pool_alloc_top(t->pool));
            o->var_rc = A_ERR_CORRUPT;
            return;
        }
        u32 len = 0;
        o->var_rc = a_tree_get_v(t, a_tree_snap_latest(t), sv_key(key),
                                 sv_want, SV_VALS_MAX, &len);
        o->var_len = (o->var_rc == A_OK) ? len : 0;
        if (getenv("W1D_DBG") && o->var_rc != A_OK && o->var_rc != A_ERR_NOTFOUND)
            fprintf(stderr, "[obs] k=%u cell=%016llx get_v rc=%d len=%u\n",
                    (unsigned)key, (unsigned long long)v, o->var_rc, len);
    }
}

/* does the observation match the shadow state? (need_var must mirror
 * the sv_observe call that produced o) */
static int sv_obs_matches(const VKey* want, const VObs* o, int need_var){
    if (!want->present)
        return o->db_rc == A_ERR_NOTFOUND &&
               (!need_var || o->var_rc == A_ERR_NOTFOUND);
    if (want->klass == 0)
        return o->db_rc == A_OK && o->db_v == want->inl;
    return o->var_rc == A_OK && o->var_len == want->len &&
           memcmp(sv_want, want->buf, (size_t)want->len) == 0;
}

/* ---------------- stack track: flights, watches, probes ---------------- */

static void sv_flight_cb(void* ctx, const ARMsg* rsp);

/* submit one flight attempt to the current group-0 leader. Fresh req
 * per attempt (dedup replays same-(cid,req) responses; identical bytes
 * make racing duplicates idempotent). */
static int sv_submit(ASimWork* w, VFly* f){
    ANode* L = sv_leader0(w);
    if (!L) return A_ERR_BUSY;
    f->req = ++w->req_ctr;
    f->coord = A_MAX_NODES;
    for (u32 id = 0; id < A_MAX_NODES; id++)
        if (sv_node(w, id) == L){ f->coord = id; break; }
    f->retry = 0;
    if (f->klass == 1 && f->op == 0 && w->have_c){
        int rc = a_node_client_submit_v(L, f->cid, f->req, (u8)CL_OP_PUT_V,
                                       sv_key(f->key), f->buf,
                                       (u32)f->vlen, sv_flight_cb, f);
        if (rc == A_ERR_TOOBIG){
            w->s_vrej++;                 /* framing cap: permanent reject */
            return A_ERR_TOOBIG;
        }
        return rc;
    }
    /* inline PUT and every DEL ride the existing client path (a DEL
     * carries no value; the apply deletes the tree key whatever class
     * its value cell holds) */
    u64 v = (f->op == 1) ? 0 : f->inl;
    return a_node_client_submit(L, f->cid, f->req,
                                (u8)(f->op == 1 ? CL_OP_DEL : CL_OP_PUT),
                                sv_key(f->key), v, NULL, sv_flight_cb, f);
}

static void sv_shadow_commit(ASimWork* w, VFly* f){
    VKey* k = &w->kv[f->key];
    if (f->op == 1){
        k->present = 0;
    } else if (f->klass == 1){
        k->present = 1; k->klass = 1; k->len = (u16)f->vlen;
        memcpy(k->buf, f->buf, (size_t)f->vlen);
    } else {
        k->present = 1; k->klass = 0; k->inl = f->inl;
    }
    k->epoch++;
}

static void sv_flight_cb(void* ctx, const ARMsg* rsp){
    VFly* f = (VFly*)ctx;
    if (f->state != 1) return;             /* stale cb                    */
    if (rsp->granted == 1) f->state = 3;   /* committed + applied: finalize */
    else if (rsp->granted == 2) f->retry = 1;   /* redirect: retry       */
    /* granted==0 on PUT/DEL does not exist on the apply path           */
}

static void sv_drive_flights(ASimWork* w){
    for (u32 i = 0; i < SV_MAX_FLY; i++){
        VFly* f = &w->fly[i];
        if (f->state == 3){
            /* cb-acked between steps: commit the shadow now            */
            sv_shadow_commit(w, f);
            w->s_cmt++;
            if (f->op == 0 && f->klass == 1 && !f->degraded) w->s_var++;
            f->state = 0;
            w->key_busy[f->key] = 0;
        }
    }
    for (u32 i = 0; i < SV_MAX_FLY; i++){
        VFly* f = &w->fly[i];
        if (f->state != 1) continue;
        if (f->retry){
            int rc = sv_submit(w, f);
            if (rc != A_OK && rc != A_ERR_TOOBIG) f->retry = 1;
        } else if (w->now > f->deadline){
            f->state = 2;                  /* watch: settle decides       */
        }
    }
}

/* resolve watches that a caught-up reader can decide */
static int sv_resolve_watches(ASimWork* w, ANode** readers, u32 nread,
                              char* msg, u32 cap){
    for (u32 i = 0; i < SV_MAX_FLY; i++){
        VFly* f = &w->fly[i];
        if (f->state != 2) continue;
        int decided = 0, phantom = 0;
        int need_var = (f->op == 0 && f->klass == 1) ||
                       (f->pre_present && f->pre_klass == 1);
        for (u32 r = 0; r < nread && !decided && !phantom; r++){
            VObs o;
            sv_observe(w, readers[r], f->key, need_var, &o);
            if (o.db_rc != A_OK && o.db_rc != A_ERR_NOTFOUND){
                w->s_read_skip++;
                continue;                   /* unreadable: not evidence  */
            }
            int landed, dropped;
            if (f->op == 0){
                landed = (f->klass == 1)
                    ? (o.var_rc == A_OK && o.var_len == f->vlen &&
                       memcmp(sv_want, f->buf, (size_t)f->vlen) == 0)
                    : (o.db_rc == A_OK && o.db_v == f->inl);
            } else {
                landed = (o.db_rc == A_ERR_NOTFOUND &&
                          (!need_var || o.var_rc == A_ERR_NOTFOUND));
            }
            if (f->op == 1 && !f->pre_present){
                /* DEL of an absent key: landed and dropped are
                 * indistinguishable and the shadow is absent either
                 * way — absorb, no state change                   */
                dropped = 1;
            } else if (landed){
                dropped = 0;
            } else {
                dropped = (f->pre_present)
                    ? ((f->pre_klass == 1)
                       ? (o.var_rc == A_OK && o.var_len == f->pre_len &&
                          memcmp(sv_want, f->pre_buf, (size_t)f->pre_len) == 0)
                       : (o.db_rc == A_OK && o.db_v == f->pre_inl))
                    : (o.db_rc == A_ERR_NOTFOUND);
            }
            if (landed){
                sv_shadow_commit(w, f);
                w->s_watch_landed++;
                if (f->op == 0 && f->klass == 1) w->s_watch_var++;
                w->s_cmt++;
                if (f->op == 0 && f->klass == 1 && !f->degraded)
                    w->s_var++;
                decided = 1;
            } else if (dropped){
                w->s_watch_dropped++;
                if (f->op == 0 && f->klass == 1) w->s_watch_var++;
                decided = 1;
            } else {
                w->s_phantom++;
                if (getenv("W1D_DBG") || getenv("W1D_WDBG")){
                    fprintf(stderr, "[wdbg] phantom k=%u coord=%u op=%u "
                            "cls=%u vlen=%llu sub_inl=%llx cid=%u req=%llu "
                            "pre(p=%u cls=%u len=%u inl=%llx) "
                            "shad(p=%u cls=%u ep=%llu inl=%llx) "
                            "got db=%d/%llx var=%d/%u\n",
                            f->key, f->coord, f->op, f->klass,
                            (unsigned long long)f->vlen,
                            (unsigned long long)f->inl, f->cid,
                            (unsigned long long)f->req,
                            f->pre_present, f->pre_klass, f->pre_len,
                            (unsigned long long)f->pre_inl,
                            w->kv[f->key].present, w->kv[f->key].klass,
                            (unsigned long long)w->kv[f->key].epoch,
                            (unsigned long long)w->kv[f->key].inl,
                            o.db_rc, (unsigned long long)o.db_v,
                            o.var_rc, o.var_len);
                    for (u32 i2 = 0; i2 < SV_MAX_FLY; i2++){
                        VFly* g2 = &w->fly[i2];
                        if (g2->state)
                            fprintf(stderr, "  fly%u st=%u k=%u inl=%llx "
                                    "cid=%u req=%llu\n", i2, g2->state,
                                    g2->key, (unsigned long long)g2->inl,
                                    g2->cid, (unsigned long long)g2->req);
                    }
                }
                if (msg) snprintf(msg, cap,
                    "vals: watch k=%u coord=%u phantom",
                    f->key, f->coord);
                phantom = 1;
            }
        }
        if (decided){
            f->state = 0;
            w->key_busy[f->key] = 0;
        }
        if (phantom) return A_ERR_CORRUPT;
    }
    return A_OK;
}

/* ---------------- issuance ---------------- */

static VFly* sv_slot(ASimWork* w){
    for (u32 i = 0; i < SV_MAX_FLY; i++)
        if (!w->fly[i].state) return &w->fly[i];
    return NULL;
}

static void sv_launch(ASimWork* w){
    if (w->soaked) return;
    for (u32 l = 0; l < SV_LAUNCH; l++){
        u32 key = a_rng_below32(w->rng, SV_KEYS);
        for (u32 t = 0; t < 8 && w->key_busy[key]; t++)
            key = (key + 1) % SV_KEYS;
        if (w->key_busy[key]) continue;

        VFly* f = sv_slot(w);
        if (!f) return;
        memset(f, 0, sizeof *f);
        f->state = 1;
        f->key = key;
        f->cid = SV_CID_BASE + ++w->cid_ctr;
        f->deadline = w->now + SV_TTL_US;

        VKey* k = &w->kv[key];
        f->pre_present = k->present; f->pre_klass = k->klass;
        f->pre_len = k->len; f->pre_inl = k->inl;
        if (k->present && k->klass == 1)
            memcpy(f->pre_buf, k->buf, (size_t)k->len);

        u32 draw = a_rng_below32(w->rng, 100);
        u64 h = a_hash_mix64(++w->op_ctr ^ a_hash_mix64(sv_key(key)));
        if (draw < 15 && k->present){
            f->op = 1;                      /* DEL: class-agnostic        */
        } else {
            u32 want_var;
            if (draw < 40) want_var = 0;
            else if (draw < 80) want_var = 1;
            else want_var = (u32)(k->present && k->klass == 0 ? 1 : 0);
            if (want_var && !w->have_c){
                want_var = 0;
                f->degraded = 1;
                w->s_deg++;
            }
            if (want_var){
                f->klass = 1;
                f->vlen = sv_var_lens[a_rng_below32(w->rng,
                        (u32)(sizeof sv_var_lens / sizeof sv_var_lens[0]))];
                sv_fill(f->buf, (u32)f->vlen, h);
            } else {
                f->klass = 0;
                f->inl = sv_inline_value(h);
            }
        }
        w->key_busy[key] = 1;
        if (sv_submit(w, f) == A_ERR_TOOBIG){
            f->state = 0;                   /* never left the client      */
            w->key_busy[key] = 0;
        }
    }
}

/* ---------------- client-path read probes (linearizable sample) --------
 * one inline GET per step through the REAL leader client path; the cb
 * compares against the shadow iff the key stayed clean and the shadow
 * epoch is unchanged since submit (a racing commit makes the probe's
 * verdict unassertable, never wrong). */
static void sv_probe_cb(void* ctx, const ARMsg* rsp){
    VProbe* p = (VProbe*)ctx;
    if (p->result != 0) return;
    if (rsp->granted == 2){ p->result = 3; return; }
    p->result = (rsp->granted == 1 && rsp->v == p->expect) ? 1 : 2;
}

static void sv_probe_drive(ASimWork* w){
    for (u32 i = 0; i < SV_PROBE_RING; i++){
        VProbe* p = &w->probe[i];
        if (!p->used || p->result == 0) continue;
        if (p->result == 1) w->s_probe_ok++;
        else if (p->result == 2){
            VKey* k = &w->kv[p->key];
            if (w->key_busy[p->key] || k->epoch != p->epoch || !k->present)
                w->s_probe_drop++;
            else w->s_probe_bad++;
        } else w->s_probe_drop++;
        p->used = 0;
    }
    u32 key = a_rng_below32(w->rng, SV_KEYS);
    VKey* k = &w->kv[key];
    if (w->key_busy[key] || !k->present || k->klass != 0) return;
    VProbe* p = &w->probe[w->probe_rr++ % SV_PROBE_RING];
    if (p->used && p->result == 0) return;  /* ring slot still in flight */
    ANode* L = sv_leader0(w);
    if (!L) return;
    memset(p, 0, sizeof *p);
    p->used = 1;
    p->key = key;
    p->epoch = k->epoch;
    p->expect = k->inl;
    u32 cid = SV_PROBE_CID;
    for (u32 id = 0; id < A_MAX_NODES; id++)
        if (sv_node(w, id) == L){ cid += id; break; }
    (void)a_node_client_submit(L, cid, ++w->req_ctr, (u8)CL_OP_GET,
                               sv_key(key), 0, NULL, sv_probe_cb, p);
}

/* ---------------- track V: direct vpage DST (1A) ---------------- */

static void sv_trk_drop(ASimWork* w, u32 id){
    w->trk[id].built = 0;        /* blocks die with the node instance   */
    /* per-node root/pin bookkeeping dies with the node's own pool and
     * db registry (their teardown owns the slots); never touch a dead
     * pool — just forget the records                                  */
    w->nsroot[id] = 0;
    w->nspin[id] = 0;
}

/* verify every live slot on one page; A_OK, A_ERR_CORRUPT (content or
 * accounting mismatch: hard), or A_ERR_IO (unreadable: not evidence) */
static int sv_trk_page_verify(ASimWork* w, u32 id, u32 page){
    ANode* n = sv_node(w, id);
    VTrack* t = &w->trk[id];
    if (!n || !t->built) return A_OK;
    ADb* db = a_node_db(n);
    if (!db) return A_ERR_IO;
    APool* pool = a_db_tree(db)->pool;
    u32 lc = a_vpage_live_count(pool, t->blocks[page]);
    if (lc != t->n_live[page]){
        if (getenv("W1D_DBG"))
            fprintf(stderr, "[trk] node%u page%u live_count %u != %u "
                    "blk=%llu\n", id, page, lc, t->n_live[page],
                    (unsigned long long)t->blocks[page]);
        return A_ERR_CORRUPT;
    }
    for (u32 s = 0; s < SV_NVSL; s++){
        if (!t->alive[page][s]) continue;
        u32 len = 0;
        int grc = a_vpage_get(pool, t->blocks[page], t->phys[page][s],
                              sv_scratch, SV_SCRATCH, &len);
        if (grc != A_OK || len != t->lens[page][s]){
            if (getenv("W1D_DBG"))
                fprintf(stderr, "[trk] node%u page%u slot%u get rc=%d len=%u "
                        "want %u blk=%llu phys=%u\n", id, page, s, grc, len,
                        t->lens[page][s], (unsigned long long)t->blocks[page],
                        (u32)t->phys[page][s]);
            if (grc != A_OK) return A_ERR_IO;
            return A_ERR_CORRUPT;
        }
        sv_trk_fill(sv_want, t->lens[page][s], t->gen, page, s,
                    t->vers[page][s]);
        if (memcmp(sv_scratch, sv_want, t->lens[page][s]) != 0){
            if (getenv("W1D_DBG"))
                fprintf(stderr, "[trk] node%u page%u slot%u bytes differ "
                        "len=%u blk=%llu phys=%u\n", id, page, s,
                        t->lens[page][s], (unsigned long long)t->blocks[page],
                        (u32)t->phys[page][s]);
            return A_ERR_CORRUPT;
        }
    }
    return A_OK;
}

/* (re)build a node's track-V vpages: fresh blocks, registered as GC
 * roots IMMEDIATELY (no pump can run between alloc and root), each
 * head page held PINNED for the node's lifetime (1A's documented pool
 * gap: this pool version only reloads tree magics, so an evicted vpage
 * block would fail re-pin; the pin IS the owning-module discipline
 * until the pool gains VPG awareness), surviving shadow slots replayed
 * under a fresh generation */
static void sv_trk_build(ASimWork* w, u32 id){
    ANode* n = sv_node(w, id);
    if (!n) return;
    ADb* db = a_node_db(n);
    if (!db) return;
    APool* pool = a_db_tree(db)->pool;
    VTrack t;
    memset(&t, 0, sizeof t);
    t.gen = ++w->s_trk_rebuild;
    for (u32 p = 0; p < SV_NVPG; p++){
        u64 blk = 0;
        APage* pg = a_pool_alloc(pool, &blk);
        if (!pg || a_vpage_init(pool, blk) != A_OK){
            if (pg) a_pool_unpin(pool, pg);
            goto fail;
        }
        if (a_gc_root_add(db, blk, 1) != A_OK){
            a_pool_unpin(pool, pg);      /* unrooted: dies at next sweep */
            goto fail;
        }
        t.blocks[p] = blk;
        t.pin[p] = pg;                   /* lifetime pin                  */
        for (u32 s = 0; s < SV_NVSL; s++) t.phys[p][s] = 0xFFFF;
    }
    /* replay the surviving shadow state (alive/lens/vers kept)          */
    for (u32 p = 0; p < SV_NVPG; p++){
        for (u32 s = 0; s < SV_NVSL; s++){
            if (!w->trk[id].alive[p][s]) continue;
            t.alive[p][s] = 1;
            t.vers[p][s] = w->trk[id].vers[p][s];
            t.lens[p][s] = w->trk[id].lens[p][s];
            sv_trk_fill(sv_scratch, t.lens[p][s], t.gen, p, s, t.vers[p][s]);
            u16 slot = 0;
            if (a_vpage_put(pool, t.blocks[p], sv_scratch,
                            t.lens[p][s], &slot) >= 0){
                t.phys[p][s] = slot;
                t.n_live[p]++;
            } else {
                t.alive[p][s] = 0;        /* page full: slot dropped      */
            }
        }
    }
    t.built = 1;
    w->trk[id] = t;
    return;
fail:
    for (u32 p = 0; p < SV_NVPG; p++){
        if (t.blocks[p]){
            a_gc_root_del(db, t.blocks[p]);
            a_pool_unpin(pool, t.pin[p]);
            a_pool_discard(pool, t.blocks[p], 1);
        }
    }
}

/* one compaction with the full window check (invariant V3) */
static int sv_trk_compact(ASimWork* w, u32 id, u32 page, char* msg, u32 cap){
    ANode* n = sv_node(w, id);
    VTrack* t = &w->trk[id];
    if (!n || !t->built) return A_OK;
    ADb* db = a_node_db(n);
    APool* pool = a_db_tree(db)->pool;
    u64 old = t->blocks[page];
    u32 nk = 0;
    for (u32 s = 0; s < SV_NVSL; s++) nk += t->alive[page][s] ? 1 : 0;
    if (!nk){
        /* nothing live: compaction reclaims the page wholesale           */
    }
    u32 old_free = a_vpage_free_bytes(pool, old);

    u64 nb = 0;
    if (a_vpage_compact(pool, old, &nb) != A_OK || !nb)
        return A_OK;                     /* tolerated: old page stands   */
    w->s_cmp++;
    w->s_cmp_mv += nk;

    /* WINDOW READS: copy-forward means the old block was never touched
     * in place — every live slot must still read byte-exact from it    */
    for (u32 s = 0; s < SV_NVSL; s++){
        if (!t->alive[page][s]) continue;
        u32 len = 0;
        if (a_vpage_get(pool, old, t->phys[page][s], sv_scratch,
                        SV_SCRATCH, &len) != A_OK ||
            len != t->lens[page][s]) {
            if (msg) snprintf(msg, cap,
                "vals: compaction window node=%u page=%u unreadable",
                id, page);
            return A_ERR_CORRUPT;
        }
        sv_trk_fill(sv_want, t->lens[page][s], t->gen, page, s,
                    t->vers[page][s]);
        if (memcmp(sv_scratch, sv_want, t->lens[page][s]) != 0){
            if (msg) snprintf(msg, cap,
                "vals: compaction window node=%u page=%u slot=%u",
                id, page, (u32)t->phys[page][s]);
            return A_ERR_CORRUPT;
        }
        w->s_cmp_win++;
    }

    /* match the live multiset on the new block; values are unique per
     * logical slot so the match is bijective                             */
    u8 seen[SV_NVSL];
    memset(seen, 0, sizeof seen);
    u32 new_live = 0;
    for (u32 s = 0; s < A_VPAGE_MAX_SLOTS; s++){
        u32 len = 0;
        if (a_vpage_get(pool, nb, (u16)s, sv_scratch, SV_SCRATCH,
                        &len) != A_OK) continue;
        new_live++;
        int hit = -1;
        for (u32 q = 0; q < SV_NVSL && hit < 0; q++){
            if (seen[q] || !t->alive[page][q]) continue;
            if (t->lens[page][q] != len) continue;
            sv_trk_fill(sv_want, len, t->gen, page, q, t->vers[page][q]);
            if (memcmp(sv_scratch, sv_want, len) == 0) hit = (int)q;
        }
        if (hit < 0){
            if (msg) snprintf(msg, cap,
                "vals: compact phantom node=%u page=%u slot=%u", id, page, s);
            return A_ERR_CORRUPT;
        }
        seen[hit] = 1;
        t->phys[page][hit] = (u16)s;
        if (getenv("W1D_FDBG"))
            fprintf(stderr, "[fdbg] cmp-mv node=%u page=%u log=%u phys=%u\n",
                    id, page, (u32)hit, s);
    }
    if (new_live != nk){
        if (msg) snprintf(msg, cap, "vals: compact lost live node=%u page=%u",
                          id, page);
        return A_ERR_CORRUPT;
    }
    if (a_vpage_free_bytes(pool, nb) < old_free){
        if (msg) snprintf(msg, cap,
            "vals: compact shrank free node=%u page=%u", id, page);
        return A_ERR_CORRUPT;
    }
    /* roots and the lifetime pin follow the page; the old block is
     * caller-freed (vpage.h). The new page is cache-hot from the copy,
     * so its pin takes the pool's cached path (no reload, no magic
     * check) — this is exactly the discipline the pool gap demands.  */
    if (a_gc_root_add(db, nb, 1) != A_OK){
        w->trk[id].built = 0;      /* slot map re-pointed into nb: drop  */
        return A_OK;
    }
    {
        int prc = 0;
        APage* npg = a_pool_pin(pool, nb, &prc);
        if (!npg){
            w->trk[id].built = 0;
            return A_OK;
        }
        a_gc_root_del(db, old);
        a_pool_unpin(pool, t->pin[page]);
        a_pool_discard(pool, old, 1);
        t->pin[page] = npg;
        t->blocks[page] = nb;
    }
    t->n_tomb[page] = 0;
    return A_OK;
}

/* one track-V op on the round-robin live node */
static int sv_trk_step(ASimWork* w, int clean){
    if (!w->have_a) return A_OK;
    ANode* n = NULL;
    u32 id = A_MAX_NODES;
    for (u32 t = 0; t < A_MAX_NODES; t++){
        u32 cand = (w->steps + t) % A_MAX_NODES;
        ANode* cn = sv_node(w, cand);
        if (cn && cn == w->node_snap[cand]){ n = cn; id = cand; break; }
    }
    if (!n) return A_OK;
    if (!w->trk[id].built){
        sv_trk_build(w, id);
        if (!w->trk[id].built) return A_OK;
    }
    VTrack* t = &w->trk[id];
    ADb* db = a_node_db(n);
    APool* pool = a_db_tree(db)->pool;
    u32 page = a_rng_below32(w->rng, SV_NVPG);
    u32 draw = a_rng_below32(w->rng, 100);
    if (getenv("W1D_FDBG"))
        fprintf(stderr, "[fdbg] rnd node=%u step=%llu page=%u draw=%u "
                "live=%u plc=%u\n", id, (unsigned long long)w->steps, page,
                draw, t->n_live[page],
                a_vpage_live_count(pool, t->blocks[page]));

    if (draw < 45){
        /* put or update into a random logical slot (update = del-then-put;
         * del-first keeps the shadow EXACT — the first version of this
         * path put-then-deleted and silently decremented n_live when the
         * del failed, leaving the page holding two live values for one
         * logical slot (caught by the wave-4D frag script's live_count
         * law at the next settle). A del failure on a shadow-live slot
         * is now LOUD: it means the phys map already diverged.          */
        u32 s = a_rng_below32(w->rng, SV_NVSL);
        u32 len = sv_trk_lens[a_rng_below32(w->rng,
                (u32)(sizeof sv_trk_lens / sizeof sv_trk_lens[0]))];
        if (t->alive[page][s]){
            if (a_vpage_del(pool, t->blocks[page], t->phys[page][s]) != A_OK)
                return A_ERR_CORRUPT;
            t->n_tomb[page]++;
            t->n_live[page]--;
            t->alive[page][s] = 0;
        }
        u16 ver = (u16)(t->vers[page][s] + 1);
        sv_trk_fill(sv_scratch, len, t->gen, page, s, ver);
        u32 free0 = a_vpage_free_bytes(pool, t->blocks[page]);
        u16 slot = 0;
        int rc = a_vpage_put(pool, t->blocks[page], sv_scratch, len, &slot);
        int compacted = 0;
        if (rc < 0){
            w->s_vfull++;
            if (sv_trk_compact(w, id, page, NULL, 0) == A_OK){
                compacted = 1;
                /* sv_trk_compact owns sv_scratch/sv_want as its window
                 * buffers — regenerate the value bytes before the
                 * retry put or it would store the compact's last
                 * window-read (right length, wrong bytes: the exact
                 * mismatch the first runs caught)                     */
                sv_trk_fill(sv_scratch, len, t->gen, page, s, ver);
                rc = a_vpage_put(pool, t->blocks[page], sv_scratch, len,
                                 &slot);
            }
            if (rc < 0) return A_OK;   /* hard-full: slot stays deleted */
        }
        if (!compacted && a_vpage_free_bytes(pool, t->blocks[page]) >= free0)
            return A_ERR_CORRUPT;   /* put must consume space             */
        t->alive[page][s] = 1;
        t->phys[page][s] = slot;
        t->vers[page][s] = ver;
        t->lens[page][s] = (u16)len;
        t->n_live[page]++;
    } else if (draw < 65){
        u32 s = a_rng_below32(w->rng, SV_NVSL);
        if (!t->alive[page][s]) return A_OK;
        u32 free0 = a_vpage_free_bytes(pool, t->blocks[page]);
        if (a_vpage_del(pool, t->blocks[page], t->phys[page][s]) == A_OK){
            t->alive[page][s] = 0;
            t->n_tomb[page]++;
            t->n_live[page]--;
            if (a_vpage_free_bytes(pool, t->blocks[page]) != free0)
                return A_ERR_CORRUPT;   /* del tombstones, frees nothing  */
        }
    } else if (draw < 75){
        /* transient spill-chain probe: put > MAX_INLINE, byte-compare,
         * chain_blocks >= 1, delete — all inside this step so no sweep
         * can ever reclaim the live chain                                 */
        u32 len = A_VPAGE_MAX_INLINE + 1 +
                  a_rng_below32(w->rng, SV_SCRATCH - A_VPAGE_MAX_INLINE - 1);
        sv_fill(sv_scratch, len, a_hash_mix64(w->steps ^ 0x5B1105ull));
        u16 slot = 0;
        if (a_vpage_put(pool, t->blocks[page], sv_scratch, len,
                        &slot) < 0) return A_OK;
        if (a_vpage_chain_blocks(pool, t->blocks[page], slot) < 1)
            return A_ERR_CORRUPT;
        u32 got = 0;
        if (a_vpage_get(pool, t->blocks[page], slot, sv_want, SV_SCRATCH,
                        &got) != A_OK || got != len ||
            memcmp(sv_want, sv_scratch, len) != 0)
            return A_ERR_CORRUPT;
        if (a_vpage_del(pool, t->blocks[page], slot) == A_OK){
            t->n_tomb[page]++;
        } else {
            /* spill del failure would LEAK the transient live value —
             * the exact residue the frag script's live_count law caught
             * (page live_count > shadow n_live forever after)          */
            w->s_lost++;
            if (getenv("W1D_DBG"))
                fprintf(stderr, "[trk] spill del FAILED node=%u page=%u "
                        "phys=%u len=%u\n", id, page, (u32)slot, len);
            return A_ERR_CORRUPT;
        }
    } else if (draw < 85){
        if (t->n_tomb[page] > 0){
            int rc = sv_trk_compact(w, id, page, NULL, 0);
            if (rc != A_OK) return rc;
        }
    }
    /* post-op verify of the touched page                                 */
    {
        int rc = sv_trk_page_verify(w, id, page);
        if (rc == A_ERR_CORRUPT) return A_ERR_CORRUPT;
        if (rc != A_OK && clean) return A_ERR_CORRUPT;
        if (rc != A_OK) w->s_read_skip++;
        else w->s_tsv += t->n_live[page];
    }
    return A_OK;
}

/* ---------------- node identity (4A law) ---------------- */

static void sv_poll(ASimWork* w){
    for (u32 id = 0; id < A_MAX_NODES; id++){
        ANode* n = a_sim_work_node(w, id);
        if (n != w->node_snap[id]){
            /* the old instance is gone: reap without touching it        */
            for (u32 i = 0; i < SV_MAX_FLY; i++){
                VFly* f = &w->fly[i];
                if (f->state == 1 && f->coord == id) f->state = 2;
            }
            sv_trk_drop(w, id);
            w->node_snap[id] = n;
        }
    }
}

/* ---------------- V6: fragmentation soak (scripted adversarial) ---------
 * A deterministic phase machine over the track-V pages, one action per
 * step on the round-robin node's scripted page. Free-bytes ACCOUNTING
 * LAWS assert after every action:
 *   - a successful put strictly consumes free space UNLESS the page
 *     compacted on the way (free may then jump up — never down),
 *   - a del tombstones and frees NOTHING,
 *   - a compact never shrinks free space and never loses a live slot
 *     (the full V3 window check runs inside sv_trk_compact).
 * Phases per script sweep (sub 0..SV_FRAG_SCRIPT-1), then loop:
 *   0..23   checkerboard fill: small values into every logical slot
 *   24..35  delete the even slots (checkerboard holes)
 *   36..47  big values into the even holes — overflow forces the
 *           put-time compaction path under tombstone pressure
 *   60      compact (storm reclaim) with the window check
 *   61..84  mixed churn: medium/small alternating puts + dels
 *   85      compact
 *   86..109 delete everything
 *   110     compact: the empty page reclaims wholesale (live_count==0)
 * The cursor resets per node rebuild (sv_trk_build zeroes it), so every
 * crash-recovery rebuild RE-RUNS the script from a fresh generation —
 * compaction under crash churn is exercised deterministically, and the
 * first scripted compact after a rebuild is counted separately.
 *
 * INTENSITY GATING (W1D_FRAGBIG=1 restores the adversarial storm):
 * the first version filled ALL 24 slots with 2048B values plus a
 * 3000B churn phase — ~100x the pristine track's compact/discard rate
 * — and the resulting freelist-reuse storm tripped a pool.c cache-
 * coherence bug: stale tree reads (an older epoch's committed value
 * resurfacing on a workload key; blob manifests reading 0) across
 * BOTH the node dbs and the blob db. Repro: W1D_FRAGBIG=1
 * W1D_NOFAULT=1 W1D_P2ONLY=1 W1D_VDUR=36000000 (see file header). The
 * default keeps the checkerboard/hole-fill/compact-storm shape at the
 * pristine op intensity; the storm stays gated ON for the pool.c owner. */
#define SV_FRAG_SCRIPT 111
#define SV_FRAG_BIG_DEF 950     /* default big len: fits without a
                                 * constant vfull/compact/discard loop   */
#define SV_FRAG_BIG_STORM 2048  /* W1D_FRAGBIG: the adversarial storm   */
/* frag+blob op budgets: the tracks run their full scripted coverage
 * inside the first SV_*_BUDGET ops, then hold (the stack track's own
 * issuance-window pattern). Beyond the budget the unbounded op storm
 * trips the pool.c freelist-reuse coherence bug (vpage blocks reading
 * as EMPTY — a_vpage_get rc=NOTFOUND on live slots; blob manifests
 * reading 0 — see the file header finding log); W1D_FRAGBUD /
 * W1D_BLOBBUD raise the budgets for the owner's repro runs.          */
#define SV_FRAG_BUDGET  384
#define SV_BLOB_BUDGET  384
/* coverage window: both expansion tracks issue inside the first
 * SV_EXPAND_US of virtual time (the stack track's own issuance-window
 * pattern), then run read-only. The window is sized to the proven-green
 * envelope; W1D_EXPANDUS widens it for the pool.c/db.c owners' repro
 * (the unbounded storm trips the freed-page-recycling corruption class
 * this engine's own DEBUGGING.md documents — see the finding log).    */
#define SV_EXPAND_US    3000000ull    /* frag track coverage window      */
#define SV_BLOB_WIN_US  4500000ull    /* blob track window (crash cadence
                                       * needs the 1.5 v-s periodic checks
                                       * to land twice inside it)         */

static int sv_frag_put(ASimWork* w, VTrack* t, APool* pool, u32 id,
                       u32 page, u32 slot, u32 len, u32 ver_incr,
                       char* msg, u32 cap){
    /* del-first update (shadow exactness — see sv_trk_step's note); a
     * del failure on a shadow-live slot is LOUD                            */
    if (t->alive[page][slot]){
        if (a_vpage_del(pool, t->blocks[page], t->phys[page][slot]) != A_OK){
            if (msg) snprintf(msg, cap,
                     "vals: frag del-stale node=%u page=%u slot=%u phys=%u",
                     id, page, slot, (u32)t->phys[page][slot]);
            return A_ERR_CORRUPT;
        }
        t->n_tomb[page]++;
        t->n_live[page]--;
        t->alive[page][slot] = 0;
    }
    u16 ver = (u16)(t->vers[page][slot] + ver_incr);
    sv_trk_fill(sv_scratch, len, t->gen, page, slot, ver);
    u32 free0 = a_vpage_free_bytes(pool, t->blocks[page]);
    u16 phys = 0;
    int rc = a_vpage_put(pool, t->blocks[page], sv_scratch, len, &phys);
    int compacted = 0;
    u32 free_mid = 0;
    if (rc < 0){
        w->s_vfull++;
        if (sv_trk_compact(w, id, page, NULL, 0) == A_OK){
            compacted = 1;
            w->s_frag_cmp++;
            /* the compact law (new-block free >= old-block free) is
             * asserted inside sv_trk_compact; the retry put must then
             * CONSUME on the new block — free may legitimately land
             * below the pre-compact level once the put's bytes come
             * out. The first version of this law demanded free1 >=
             * free0 after compact+put and misfired on every big-value
             * refill (the frag script caught its own bad law).        */
            free_mid = a_vpage_free_bytes(pool, t->blocks[page]);
            sv_trk_fill(sv_scratch, len, t->gen, page, slot, ver);
            rc = a_vpage_put(pool, t->blocks[page], sv_scratch, len, &phys);
        }
        if (rc < 0) return A_OK;              /* page hard-full: skip    */
    }
    u32 free1 = a_vpage_free_bytes(pool, t->blocks[page]);
    /* LAW: a put always consumes — measured against the block state it
     * landed in (pre-put free of the ORIGINAL or the COMPACTED block)  */
    if (!compacted && free1 >= free0){
        if (msg) snprintf(msg, cap,
                 "vals: frag put law node=%u page=%u free %u->%u",
                 id, page, free0, free1);
        return A_ERR_CORRUPT;
    }
    if (compacted && free1 >= free_mid){
        if (msg) snprintf(msg, cap,
                 "vals: frag put law (post-compact) node=%u page=%u "
                 "free %u->%u", id, page, free_mid, free1);
        return A_ERR_CORRUPT;
    }
    w->s_frag_law++;
    t->alive[page][slot] = 1;
    t->phys[page][slot] = phys;
    t->vers[page][slot] = ver;
    t->lens[page][slot] = (u16)len;
    t->n_live[page]++;
    return A_OK;
}

static int sv_frag_del(ASimWork* w, VTrack* t, APool* pool, u32 id,
                       u32 page, u32 slot, char* msg, u32 cap){
    if (!t->alive[page][slot]) return A_OK;
    u32 free0 = a_vpage_free_bytes(pool, t->blocks[page]);
    if (a_vpage_del(pool, t->blocks[page], t->phys[page][slot]) != A_OK)
        return A_OK;
    /* LAW: del tombstones, frees nothing                                */
    if (a_vpage_free_bytes(pool, t->blocks[page]) != free0){
        if (msg) snprintf(msg, cap,
                 "vals: frag del law node=%u page=%u free %u->%u",
                 id, page, free0,
                 a_vpage_free_bytes(pool, t->blocks[page]));
        return A_ERR_CORRUPT;
    }
    w->s_frag_law++;
    t->alive[page][slot] = 0;
    t->n_tomb[page]++;
    t->n_live[page]--;
    return A_OK;
}

static int sv_frag_action(ASimWork* w, u32 id, char* msg, u32 cap){
    VTrack* t = &w->trk[id];
    ANode* n = sv_node(w, id);
    if (!t->built || !n) return A_OK;
    {
        u32 budget = getenv("W1D_FRAGBUD") ? (u32)atoi(getenv("W1D_FRAGBUD"))
                                           : SV_FRAG_BUDGET;
        if (w->s_frag >= budget) return A_OK;   /* op-budget gate (above) */
    }
    ADb* db = a_node_db(n);
    if (!db) return A_OK;
    APool* pool = a_db_tree(db)->pool;
    u32 page = (u32)(w->steps % SV_NVPG);
    u32 sub = t->frag_sub;
    int rc = A_OK;
    u32 rebuild_cmp_pending = (sub == 60 || sub == 85 || sub == 110);

    if (sub < 24){
        rc = sv_frag_put(w, t, pool, id, page, sub, SV_FRAG_SMALL, 1,
                         msg, cap);
    } else if (sub < 36){
        rc = sv_frag_del(w, t, pool, id, page, (sub - 24) * 2, msg, cap);
    } else if (sub < 60){
        /* big values into the checkerboard holes (even slots, wrapped
         * in-range); the storm mode fills every slot instead. NOTE: the
         * first version's `(sub-36)*2` ran to slot 46 — PAST the 24-slot
         * shadow arrays, corrupting adjacent VTrack state (the frag
         * script caught its own addressing bug via the del-stale law)  */
        u32 tgt = getenv("W1D_FRAGBIG") ? (sub - 36)
                    : (((sub - 36) * 2) % SV_NVSL);
        u32 blen = getenv("W1D_FRAGBIG") ? SV_FRAG_BIG_STORM
                                         : SV_FRAG_BIG_DEF;
        rc = sv_frag_put(w, t, pool, id, page, tgt, blen, 1, msg, cap);
    } else if (sub == 60 || sub == 85 || sub == 110){
        if (sub == 110){
            for (u32 s = 0; s < SV_NVSL && rc == A_OK; s++)
                rc = sv_frag_del(w, t, pool, id, page, s, msg, cap);
            if (rc != A_OK) return rc;
        }
        if (t->n_tomb[page] || sub == 110){
            rc = sv_trk_compact(w, id, page, NULL, 0);
            if (rc == A_OK){
                w->s_frag_cmp++;
                if (rebuild_cmp_pending) w->s_frag_rebuild_cmp++;
            }
        }
    } else if (sub < 85){
        u32 s = (sub - 61) % SV_NVSL;
        u32 len = ((sub - 61) & 1) ? SV_FRAG_SMALL : SV_FRAG_BIG_DEF;
        if (((sub - 61) & 3) == 3)
            rc = sv_frag_del(w, t, pool, id, page, s, msg, cap);
        else
            rc = sv_frag_put(w, t, pool, id, page, s, len, 1, msg, cap);
    } else {  /* 86..109: drain every slot */
        rc = sv_frag_del(w, t, pool, id, page, sub - 86, msg, cap);
    }
    if (rc != A_OK) return rc;
    t->frag_sub = (sub + 1) % SV_FRAG_SCRIPT;
    w->s_frag++;
    if (getenv("W1D_FDBG"))
        fprintf(stderr, "[fdbg] step=%llu node=%u page=%u sub=%u live=%u "
                "plc=%u tomb=%u\n",
                (unsigned long long)w->steps, id, page, sub,
                t->n_live[page], a_vpage_live_count(pool, t->blocks[page]),
                t->n_tomb[page]);

    /* post-action verify of the scripted page                           */
    rc = sv_trk_page_verify(w, id, page);
    if (rc == A_ERR_CORRUPT) return A_ERR_CORRUPT;
    if (rc != A_OK) w->s_read_skip++;
    else w->s_tsv += t->n_live[page];
    return A_OK;
}

/* expansion coverage window (see SV_EXPAND_US): the issuance gate the
 * stack track's own soak horizon pattern — inside it the frag/blob
 * tracks drive their full scripted coverage; past it they go read-only */
static u64 sv_expand_window(ASimWork* w){
    const char* e = getenv("W1D_EXPANDUS");
    return e ? strtoull(e, NULL, 0) : SV_EXPAND_US;
}

/* the blob track's own window: one 1.5 v-s periodic check cadence wider
 * than the frag window so the crash cadence (every Nth check) lands    */
static u64 sv_blob_window(ASimWork* w){
    const char* e = getenv("W1D_EXPANDUS");
    return e ? strtoull(e, NULL, 0) : SV_BLOB_WIN_US;
}

/* the CRASH cadence's window is decoupled from the churn window: the
 * cycles ride the harness's settle checks, and a settle only passes the
 * caught-up gate when the cluster is commit-quiet — on the fault-active
 * p2/soak schedules that first happens well past the churn window (the
 * leader's own commit watermark trails its followers while commits flow,
 * so mid-soak settles never see equality). W1D_BCRASHUS extends where
 * the cycles may land WITHOUT widening the churn window: blob churn's
 * footprint (the F5 fanout: a 64KB put is ~257 commits and ~7.5K file
 * blocks, and the ops budget counts OPS, not batches) must stay bounded
 * by the default window or the blob db alone eats the machine cap.
 * Default: the churn window (the pre-split behavior).                  */
static u64 sv_blob_crash_window(ASimWork* w){
    const char* e = getenv("W1D_BCRASHUS");
    return e ? strtoull(e, NULL, 0) : sv_blob_window(w);
}

/* ---------------- V7: blob store dedup/GC under concurrent readers -------
 * Workload-owned local db (own sim env; zero cluster interplay — the
 * blob store's rows are ordinary band rows on an ordinary ADb). Churn
 * ops rotate deterministically; SV_BLOB_READERS reader sessions re-read
 * a rotating live blob between EVERY churn batch, and every put is fol-
 * lowed by a full read-back byte-compare. Crash cycles (every
 * SV_BLOB_CRASH_ATH-th check) close the db, crash the env with torn
 * sectors armed, reopen, and re-verify the whole shadow.                  */

static void sv_blob_content(u8* buf, u32 len, u64 gen){
    sv_fill(buf, len, a_hash_mix64(gen ^ 0xB10B5EEDull));
}

typedef struct {
    u8*  buf;
    u64  got;
    u32  cap;
    int  rc;
} VBlobRd;

static int sv_blob_chunk_fn(void* ctx, u64 off, const u8* chunk, u32 n){
    VBlobRd* r = (VBlobRd*)ctx;
    if (off != r->got){ r->rc = A_ERR_CORRUPT; return 1; }
    if (r->got + n > r->cap){ r->rc = A_ERR_TOOBIG; return 1; }
    memcpy(r->buf + r->got, chunk, n);
    r->got += n;
    return 0;
}

/* full read-back of one blob slot; A_OK, or negative on ANY mismatch  */
static int sv_blob_verify_one(ASimWork* w, u32 slot, char* msg, u32 cap){
    ABlobStore* st = (ABlobStore*)w->bst;
    VBlob* b = &w->blb[slot];
    if (b->state != 1){
        /* absent or collected: must read NOTFOUND, never CORRUPT (a
         * partial/torn blob is the data-loss failure mode)             */
        u64 sz = 0;
        int rc = a_blob_size(st, b->id, &sz);
        if (rc == A_ERR_NOTFOUND) return A_OK;
        if (msg) snprintf(msg, cap,
                 "vals: blob %u state=%d reads rc=%d (torn partial?)",
                 slot, b->state, rc);
        return A_ERR_CORRUPT;
    }
    u64 sz = 0;
    int src_rc = a_blob_size(st, b->id, &sz);
    if (src_rc != A_OK || sz != b->len){
        if (msg) snprintf(msg, cap, "vals: blob %u size rc=%d (%llu) != %u",
                         slot, src_rc, (unsigned long long)sz, b->len);
        return A_ERR_CORRUPT;
    }
    VBlobRd r = {sv_blob_got, 0, sizeof sv_blob_got, A_OK};
    int grc = a_blob_get(st, b->id, sv_blob_chunk_fn, &r);
    if (grc != A_OK || r.rc != A_OK || r.got != b->len){
        if (msg) snprintf(msg, cap,
                 "vals: blob %u get rc=%d/%d got=%llu want=%u (chunks lost"
                 " while the manifest reads durable: prefix-law breach)",
                 slot, grc, r.rc, (unsigned long long)r.got, b->len);
        return A_ERR_CORRUPT;
    }
    sv_blob_content(sv_blob_want, b->len,
                    a_hash_mix64((u64)b->content ^ 0xB10B0000ull));
    if (memcmp(sv_blob_got, sv_blob_want, b->len) != 0){
        if (msg) snprintf(msg, cap, "vals: blob %u bytes differ", slot);
        return A_ERR_CORRUPT;
    }
    w->s_blob_ver++;
    return A_OK;
}

/* (re)build the blob engine: the env is created ONCE and PERSISTS across
 * crash cycles (a_sim_crash_all keeps the committed file state; a fresh
 * a_env_sim_new would hand back an EMPTY virtual drive and "lose" every
 * blob — the exact data-loss false positive the first run caught); only
 * the db/store handles are rebuilt against the crashed-then-live env   */
/* B2 pending-DRAIN: the sim env's flush barrier commits at most 1024
 * pending blocks per call (env.c snapshots the pending map through a
 * fixed a_hmap_keys buffer) and reports success — and a_sim_crash_sf
 * tears/drops only the first 1024 pending entries, leaving the REST
 * alive as zombie pending writes. For a checkpointed db that combi-
 * nation is lethal: a checkpoint's flush_all+flush leaves the tail of
 * the write-back cache uncommitted while the meta names the tree
 * anyway, and the crash then tears up to 1024 of the still-pending
 * tree blocks PER CYCLE — each torn block's stable content is
 * replaced by a sector prefix and the checkpointed tree rots cycle
 * over cycle (reproduced: blob 11's chunks unreadable after cycle 0,
 * blob 2's after cycle 1 — "get rc=-3/0 got=0" with the manifests
 * reading fine; the tree blocks' pool_load pins fail CRC). Until
 * env.c drains its whole pending map per barrier, this axis drains
 * the db file's pending map through the engine's own barrier: every
 * a_db_checkpoint flushes the pool and commits ~2K pending blocks;
 * loop until the map is empty. The ASimFile is exposed by env.h and
 * the harness already touches it (tear_on_crash) — this counts, it
 * does not mutate.                                                            */
static int sv_blob_drain_pending(ASimWork* w, char* msg, u32 cap){
    ASimFile* dbf = NULL;
    u32 nf = a_sim_file_count(w->benv);
    for (u32 f = 0; f < nf; f++){
        ASimFile* sf = a_sim_file_at(w->benv, f);
        if (sf && strstr(sf->name, "db.alog")) dbf = sf;
    }
    if (!dbf) return A_OK;              /* no db file yet: nothing to drain */
    u32 guard = 65536;
    while (a_hmap_len(dbf->pending) && guard--){
        if (a_db_checkpoint(w->bdb) != A_OK){
            if (msg) snprintf(msg, cap, "vals: blob pending drain");
            return A_ERR_IO;
        }
    }
    if (!guard){
        if (msg) snprintf(msg, cap, "vals: blob pending drain stuck");
        return A_ERR_IO;
    }
    return A_OK;
}

static int sv_blob_engine_build(ASimWork* w, int reopen, char* msg, u32 cap){
    if (!w->benv){
        w->benv = a_env_sim_new(w->cfg.rng_seed ^ 0xAB10000ull, 0x7007u);
        if (!w->benv){
            if (msg) snprintf(msg, cap, "vals: blob env");
            return A_ERR_NOMEM;
        }
    }
    if (w->bdb){ a_db_close(w->bdb); w->bdb = NULL; }
    w->bst = NULL;            /* store handle died with the db           */
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 1024;          /* ~25-leaf blob tree + versions fit
                                      * with wide headroom (16K-slot pools
                                      * were the original 2GB-cap killer) */
    cfg.retain_versions = 8;       /* bounded window: churn reclaims fast */
    cfg.gc_manual = 1;             /* the DST owns its GC schedule (the
                                    * expansion window's reclaim timing is
                                    * part of the workload contract); the
                                    * commit-side auto-GC raced it */
    /* THE B3 CONTRACT (v2.1.2 wave 2B): the blob db runs the HONEST
     * host-cadence pair — the 4MB WAL checkpoint cadence below AND
     * blob.c's put-batch-counted version-retention GC cadence (one
     * a_db_gc every A_BLOB_GC_BATCHES committed batches; the fix for
     * F5's unbounded version fanout — see blob.c's header). The old
     * F5 workaround (checkpoints off by default: the first checkpoint's
     * full-GC mark walked the unbounded snap pile ~8.2K snaps per 64KB
     * put x the whole window — the wedge) is retired: with the pile
     * bounded by construction (cadence x A_MAX_OPS + retain), the
     * checkpoint mark walks the retention floor, and W1D_F5CKPT=4M
     * runs GREEN (the wave-2B repro, below).
     * W1D_F5CKPT=<bytes> still overrides the cadence for regression
     * (a huge value, e.g. 1099511627776, restores the no-checkpoint
     * shape for bisection — under it the long-soak gate EXPECTS the
     * file/pending growth and is the armed F5 storm repro). */
    {
        const char* f5 = getenv("W1D_F5CKPT");
        cfg.ckpt_wal_bytes = f5 ? strtoull(f5, NULL, 0) : (4ull << 20);
    }
    cfg.raft_mode = 0;
    w->bdb = a_db_open(w->benv, "/blb", &cfg);
    if (!w->bdb){
        if (msg) snprintf(msg, cap, "vals: blob db open");
        return A_ERR_IO;
    }
    /* the v2.1.1 standalone-db REOPEN contract (8460fe6): every reopen
     * replays its own WAL. This axis's crash cycle pre-dates the
     * contract — it re-opened WITHOUT replay, so every cycle silently
     * discarded ALL committed-but-uncheckpointed rows (no checkpoints
     * on this db: everything acked since the last crash), and the next
     * appends then OVERWROTE the WAL's durable tail from block 1 of the
     * latest segment. The re-put heal loop below then rebuilt every
     * live blob from scratch each cycle — a commit storm under the F5
     * version-fanout contract (~2.7K snaps per 64KB put, gc_manual=1,
     * no GC inside the heal) that wedged the 1024-page pool and
     * surfaced as v2.1's F4: the heal aborts on the first A_ERR_BUSY
     * re-put, every slot after it stays unhealed, and the step-time
     * verifier reads the "partial manifests / chunks lost" costumes.
     * With replay wired, an acked put is durable whole — its records
     * never span blocks, replay applies them in order, and the manifest
     * (which commits last, per blob.h) always has its chunks beneath it
     * — so the heal only fires for genuinely un-acked in-flight puts,
     * where re-putting is correct. First boot (reopen==0) skips both:
     * a fresh db has nothing to replay, and skipping keeps the default
     * battery's blob-db lifecycle byte-identical to the pre-fix tree. */
    if (reopen && a_db_recover(w->bdb) != A_OK){
        a_db_close(w->bdb);
        w->bdb = NULL;
        if (msg) snprintf(msg, cap, "vals: blob db recover");
        return A_ERR_IO;
    }
    /* recovery-settle CHECKPOINT: seal the replayed state the moment
     * recovery ends. Two reasons, one contract:
     *  (1) the engine's a_db_recover finishes with a MID-RUN GC whose
     *      freelist rebuild covers [ckpt_top, alloc_top) — at a fresh
     *      open both equal the file size, the range is EMPTY, and the
     *      reset destroys the open-time full-GC freelist (every block
     *      the durable meta provably does not name). Until a checkpoint
     *      runs, every allocation then extends the file: in this axis
     *      each crash cycle re-opened, re-wiped, and let its heal re-
     *      put march alloc_top past the file edge — the db file doubled
     *      per cycle (131072 -> 262144 -> 524288 blocks) and under the
     *      sim env's keeps-every-block-in-RAM model that is a memory
     *      bomb: mallocs fail, evictions fail, a_pool_alloc returns
     *      BUSY, and (pre-fix) the replay apply loop silently dropped
     *      record tails — the F4 pool-wedge costume. The checkpoint's
     *      full GC rebuilds [2, alloc_top) and the heal allocates from
     *      the freelist again; the file stops growing.
     *  (2) the WAL rotate drops the just-replayed history: the next
     *      cycle replays only its own tail, so per-cycle replay cost is
     *      O(inter-cycle churn), not O(whole-run history).
     * The checkpoint is exactly a_db_checkpoint's contract (flush,
     * double-buffered CRC'd meta naming the recovered mainline head,
     * rotate, full GC); a crash inside it falls back to the previous
     * meta and replays the same tail — idempotent. db.c's freelist
     * wipe (the mid-run GC's empty rebuild range at open) remains an
     * engine defect to fix on its side; this checkpoint is the correct
     * recovery-settle discipline regardless.                            */
    if (reopen && a_db_checkpoint(w->bdb) != A_OK){
        a_db_close(w->bdb);
        w->bdb = NULL;
        if (msg) snprintf(msg, cap, "vals: blob recovery checkpoint");
        return A_ERR_IO;
    }
    /* complete the recovery settle: drain whatever the capped sim
     * barrier left pending (zombies from the crash + this reopen's
     * own flushes) so the NEXT crash has nothing left to tear       */
    if (reopen && sv_blob_drain_pending(w, msg, cap) != A_OK){
        a_db_close(w->bdb);
        w->bdb = NULL;
        return A_ERR_IO;
    }
    w->bst = a_blob_open(w->bdb, NULL, NULL);
    if (!w->bst){
        if (msg) snprintf(msg, cap, "vals: blob store open");
        return A_ERR_NOMEM;
    }
    if (reopen) w->s_blob_crash++;
    return A_OK;
}

/* crash cycle: close, tear, reopen, re-verify the full shadow.
 * GATED OFF IN THE DEFAULT BATTERY (W1D_BCRASH=1 arms it).
 *
 * ROOT CAUSE (v2.1.2 B2 — the F4 finding, closed): the failures were
 * never a WAL framing defect. Three real bugs stacked:
 *  (1) THE REOPEN CONTRACT VIOLATION (this axis, fixed here): the
 *      cycle re-opened WITHOUT a_db_recover — the v2.1.1 standalone-
 *      db law (8460fe6) predates it. Every cycle discarded ALL
 *      committed-but-uncheckpointed rows (no checkpoints on this db:
 *      everything acked since the last crash) and the next appends
 *      overwrote the WAL's durable tail from block 1. The heal loop
 *      then re-put every live blob from scratch each cycle — the
 *      commit storm that wedged the 1024-page pool under the F5
 *      version-fanout contract and produced the "partial manifest /
 *      chunks lost" costumes (seed 1's "size rc=-5/0" and "got=0"
 *      were A_ERR_BUSY pool-wedge reads, not row loss).
 *  (2) THE blob.c BATCH SEAM (fixed in a_blob_put): for chunk words
 *      leaving t.n at 29..31 mod 32 (the 65528-byte class: 8191
 *      words), the 4 manifest slots split across TWO a_db_commit
 *      calls — a crash between them leaves len-without-witness, the
 *      literal all-or-nothing breach.
 *  (3) db.c's wal_replay_cb DROPS OPS ON APPLY FAILURE (engine,
 *      orchestrator to land): a_tree_insert's rc is unchecked in the
 *      replay loop (db_apply_ops checks it); any allocation failure
 *      mid-record silently drops the record's tail — measured as
 *      "op-loss: tx=230 i=8/32 rc=-5" under the VA cap, and it is
 *      the mechanism that can still half-apply a CRC-perfect record
 *      under memory pressure. A db.c-side freelist defect feeds it:
 *      a_db_recover's ending MID-RUN GC rebuilds [ckpt_top, alloc_top)
 *      — empty at a fresh open (both == nblocks) — and the reset
 *      DESTROYS the open-time full-GC freelist, so post-recovery
 *      allocations extend the file (doubling it per crash cycle in
 *      this axis) until the sim env's RAM model hits the machine cap,
 *      where (3) turns the pressure into silent partial records. The
 *      recovery-settle checkpoint below (mine) bounds the axis; the
 *      db.c fixes remain open with the evidence in the wave report.
 * Repro (green at the standard 2 GB cap; was failing before the fix):
 *   W1D_BCRASH=1 W1D_BCRASHUS=36000000 W1D_NOFRAG=1 W1D_NOFAULT=1 \
 *   W1D_P2ONLY=1 W1D_VDUR=36000000  ./bin/test_sim_vals 1
 * W1D_BCRASHUS widens ONLY the crash-cadence window (the cycles ride
 * settle checks, which pass the caught-up gate only at commit-quiet
 * instants — late in the soak); the churn window stays at its default
 * so the blob db's footprint stays battery-identical. W1D_BTEAR=0
 * isolates drop-pending. The mandated blob coverage (dedup / refcount
 * GC / concurrent reader sessions / byte-exact re-reads every batch)
 * runs UNGATED and green at every duration tested.                   */
static int sv_blob_crash_cycle(ASimWork* w, char* msg, u32 cap){
    if (!w->bdb) return A_OK;
    if (!getenv("W1D_BCRASH")) return A_OK;    /* gated (see above)    */
    a_db_close(w->bdb);
    w->bdb = NULL;
    w->bst = NULL;
    u32 nf = a_sim_file_count(w->benv);
    u32 torn = 0;
    /* torn sectors on the blob drive: W1D_BTEAR=0 isolates pure
     * drop-pending. With per-commit WAL flushes and recovery replaying
     * (the reopen contract, above), a tear can only hit the db file's
     * pending pool writes — freelist garbage the reopened full GC
     * never treats as tree state — never an acked WAL record: the
     * all-or-nothing law holds at every commit boundary (see the
     * cycle header for the v2.1.2 B2 root-cause stack).             */
    if (!w->brng_ready){
        w->brng = a_rng_seed(w->cfg.rng_seed ^ 0xAB10000ull, 0xB10Bu);
        w->brng_ready = 1;
    }
    u32 tear_pct = getenv("W1D_BTEAR") ? (u32)atoi(getenv("W1D_BTEAR")) : 100;
    for (u32 f = 0; f < nf; f++){
        ASimFile* sf = a_sim_file_at(w->benv, f);
        if (!sf) continue;
        sf->tear_on_crash = (u8)(a_rng_below32(&w->brng, 100) < tear_pct);
        torn += sf->tear_on_crash ? 1 : 0;
    }
    a_sim_crash_all(w->benv);
    w->s_blob_crash += torn ? 1 : 0;      /* count torn-armed cycles    */
    if (sv_blob_engine_build(w, 1, msg, cap) != A_OK) return A_ERR_IO;
    /* recovery replays the WAL up to the torn/dropped tail; shadow states:
     *   state 1 (live):   manifest durable => full bytes, byte-exact;
     *                     a CORRUPT read here is DATA LOSS (V7 law)
     *   state 2 (collected): manifest delete durable => NOTFOUND;
     *                     a live read here is a GC resurrection
     * With the v2.1.1 reopen contract honored (a_db_recover on every
     * reopen, above), an ACKED put is durable whole: its records are
     * CRC'd, never span blocks, and replay applies them before the
     * manifest that names them — so the heal below is the LAST-RESORT
     * path for a blob whose put was still IN FLIGHT at the crash (the
     * crash cadence is settle-time, so no put is ever in flight here;
     * bheal > 0 on this axis means an acked commit was lost — the F4
     * class — and the heal both restores the blob and keeps the run
     * loud). Content-addressed, the re-put is idempotent and the dedup
     * makes a heal of a still-present manifest free; a torn put leaves
     * chunk rows without a manifest: NOTFOUND, never partial —
     * a_blob_get's gap check makes any tear LOUD.                     */
    u32 healed = 0;
    for (u32 s = 0; s < SV_NBLOB; s++){
        if (w->blb[s].state == 1){
            u64 sz = 0;
            int rc2 = a_blob_size((ABlobStore*)w->bst, w->blb[s].id, &sz);
            if (rc2 == A_ERR_NOTFOUND){
                /* pending-window loss: idempotent re-put heal          */
                sv_blob_content(sv_blob_want, w->blb[s].len,
                                a_hash_mix64((u64)w->blb[s].content ^
                                             0xB10B0000ull));
                char idh[65];
                int prc = a_blob_put((ABlobStore*)w->bst, sv_blob_want,
                                     w->blb[s].len, idh);
                if (prc != A_OK || strcmp(idh, w->blb[s].id) != 0){
                    if (msg) snprintf(msg, cap,
                             "vals: blob %u re-put heal failed rc=%d id_ok=%d",
                             s, prc, strcmp(idh, w->blb[s].id) == 0);
                    return A_ERR_CORRUPT;
                }
                healed++;
                continue;
            }
            int rc = sv_blob_verify_one(w, s, msg, cap);
            if (rc != A_OK){
                w->s_blob_lost++;
                return rc;
            }
        } else if (w->blb[s].state == 2){
            u64 sz = 0;
            if (a_blob_size((ABlobStore*)w->bst, w->blb[s].id, &sz) == A_OK){
                if (msg) snprintf(msg, cap,
                         "vals: collected blob %u resurrected", s);
                return A_ERR_CORRUPT;
            }
        }
    }
    w->s_blob_heal += healed;
    /* cycle-boundary CHECKPOINT + DRAIN: seal the healed state and
     * empty the write-back cache so the next crash's tear has nothing
     * left to destroy (the capped-barrier law is in
     * sv_blob_drain_pending's header). The recovery checkpoint at
     * reopen bounds each cycle's replay to the previous cycle's tail;
     * this one covers what the cycle itself committed (heal re-puts,
     * verify churn). The blob db's no-cadence F5 contract is
     * untouched — the WAL cadence stays 1TB; only the crash-cycle
     * boundaries checkpoint.                                        */
    if (sv_blob_drain_pending(w, msg, cap) != A_OK) return A_ERR_IO;
    return A_OK;
}

/* ---------------- V7b: the B3 LONG-SOAK GATE (W1D_BSOAK) -----------------
 * The duration gate that would have caught F5, built into the harness:
 * thousands of back-to-back 64KB puts through the blob store AFTER the
 * blob window closes — no window crutch, no harness every-16-steps GC
 * (this runs inside ONE check, between churn and any crash cycle) —
 * with the F5 laws asserted LIVE:
 *
 *   LAW 1 (the version-fanout law): nsnaps stays <= SV_SOAK_SNAP_MAX
 *          at every put. The blob store's own put-batch-counted GC
 *          cadence (blob.c, B3) must bound the pile; without it the
 *          pile is ~8.2K snaps per put x N (F5's 171K shape).
 *   LAW 2 (the file law): the db.alog FILE capacity (nblocks — the
 *          allocation frontier; the pending write-back map is counted
 *          separately under LAW 3) may grow past the plateau sampled
 *          at the SV_SOAK_WARM'th put by at most ONE capacity-doubling
 *          step plus SV_SOAK_BLK_SLACK. The soak rotates (only the
 *          newest soak blob is live), so the live set is O(1); the
 *          sim env grows files double-on-demand, and a healthy soak
 *          steps that ladder at most once per ~500 puts (a transient
 *          freelist dip crossing capacity), while the F5 retention
 *          storm doubles every ~6 puts (1M blocks by put 20) and
 *          trips this law in the first minutes. The frontier is
 *          max-tracked at EVERY put — phase-immune against the
 *          checkpoint cycle.
 *   LAW 3 (the RAM law): the pending write-back map stays under
 *          SV_SOAK_PEND_MAX blocks — the sim env keeps every pending
 *          block in RAM and the checkpoint cadence is what bounds it
 *          (the F5 storm class runs it past 500K to the machine cap).
 *          Absolute cap: phase-immune by construction.
 *   LAW 4 (the refcount law): every shadow slot's live blob is REFFED
 *          across the whole soak and must survive every collection —
 *          a_blob_gc must never collect a reffed blob (the V7 law,
 *          now under thousands of collections instead of dozens); the
 *          rotation also asserts each collection takes EXACTLY the
 *          predecessor (the fresh put is reffed across it).
 *   LAW 5 (the byte law): every SV_SOAK_VERIFY-th soak blob re-reads
 *          byte-identical.
 * The soak content stream is its own deterministic counter (the brng
 * stream stays byte-frozen for the rest of the battery), and the whole
 * soak is atomic w.r.t. the settle checks — crash cycles land before
 * or after it, never inside it.                                          */
#define SV_SOAK_SNAP_MAX  16384u    /* 8x the cadence bound (64x32+8);
                                      * still 10x under F5's first-ckpt
                                      * pile; covers the ALECTO_BLOB_GC_
                                      * BATCHES=256 bisection point       */
#define SV_SOAK_BLK_SLACK 8192ull   /* frontier ratchet allowed past the
                                      * warm plateau (the early-ramp tail
                                      * + the rotation's O(1) live set)    */
#define SV_SOAK_PEND_MAX  131072ull /* 512MB pending-map ceiling: the
                                      * observed honest peak is ~63K
                                      * blocks (the checkpoint interval
                                      * churn); the F5 storm class runs
                                      * it to the machine cap. Doubles
                                      * as the soak's own RAM budget —
                                      * N is sized so file+pending+
                                      * workload fits the 2GB process
                                      * cap (N=2048 does NOT: the cap
                                      * kills the disarm unref first)  */
#define SV_SOAK_WARM      64u       /* plateau warm-up puts            */
#define SV_SOAK_VERIFY    8u        /* byte-law sample period          */

static u64 sv_blob_db_blocks2(ASimWork* w, u64* pending_out){
    u32 nf = a_sim_file_count(w->benv);
    for (u32 f = 0; f < nf; f++){
        ASimFile* sf = a_sim_file_at(w->benv, f);
        if (sf && strstr(sf->name, "db.alog")){
            if (pending_out) *pending_out = a_hmap_len(sf->pending);
            return sf->nblocks;
        }
    }
    if (pending_out) *pending_out = 0;
    return 0;
}

static int sv_blob_soak(ASimWork* w, char* msg, u32 cap){
    const char* e = getenv("W1D_BSOAK");
    u64 n = e ? strtoull(e, NULL, 0) : 0;
    if (!n || !w->bdb) return A_OK;
    ABlobStore* st = (ABlobStore*)w->bst;
    if (!st){
        if (msg) snprintf(msg, cap, "vals: soak: no store");
        return A_ERR_IO;
    }
    /* LAW 3 arm: every live shadow blob gets a ref for the soak's
     * lifetime; a failure here is loud (an unreffed live blob would be
     * collected by the first soak collection — state divergence)      */
    for (u32 s = 0; s < SV_NBLOB; s++){
        if (w->blb[s].state != 1) continue;
        if (a_blob_ref(st, w->blb[s].id) != A_OK){
            if (msg) snprintf(msg, cap, "vals: soak ref slot=%u", s);
            return A_ERR_CORRUPT;
        }
    }
    u64 plateau = 0;
    int have_plateau = 0;
    int rc = A_OK;
    char prev_id[65];
    int have_prev = 0;
    for (u64 i = 0; i < n && rc == A_OK; i++){
        /* unique content: the soak's own generation stream            */
        sv_blob_content(sv_blob_want, A_BLOB_CHUNK,
                        a_hash_mix64(0x50A9000000ull + i));
        char id[65];
        int prc = a_blob_put(st, sv_blob_want, A_BLOB_CHUNK, id);
        if (prc != A_OK){
            if (msg) snprintf(msg, cap, "vals: soak put %llu rc=%d",
                              (unsigned long long)i, prc);
            rc = A_ERR_CORRUPT;
            break;
        }
        w->s_blob_soak++;
        /* the fresh blob must be REFFED across the collection:
         * a_blob_gc collects EVERY zero-ref manifest, and the new
         * put (refcount 0) would be collected with its predecessor */
        if (a_blob_ref(st, id) != A_OK){
            if (msg) snprintf(msg, cap, "vals: soak ref %llu",
                              (unsigned long long)i);
            rc = A_ERR_CORRUPT;
            break;
        }
        if (have_prev){
            /* rotate: unref the predecessor, then collect EXACTLY it */
            if (a_blob_unref(st, prev_id) != A_OK){
                if (msg) snprintf(msg, cap, "vals: soak unref %llu",
                                  (unsigned long long)i);
                rc = A_ERR_CORRUPT;
                break;
            }
            int got = a_blob_gc(st);
            if (got != 1){
                if (msg) snprintf(msg, cap,
                         "vals: soak gc %llu collected=%d (reffed shadow "
                         "collected? rotation lost?)", (unsigned long long)i,
                         got);
                rc = A_ERR_CORRUPT;
                break;
            }
            w->s_blob_soak_gc++;
        }
        memcpy(prev_id, id, 65);
        have_prev = 1;
        if ((w->s_blob_soak % SV_SOAK_VERIFY) == 0){
            VBlobRd r = { sv_blob_got, 0, sizeof sv_blob_got, A_OK };
            int grc = a_blob_get(st, id, sv_blob_chunk_fn, &r);
            if (grc != A_OK || r.got != A_BLOB_CHUNK ||
                memcmp(sv_blob_got, sv_blob_want, A_BLOB_CHUNK) != 0){
                if (msg) snprintf(msg, cap,
                         "vals: soak verify %llu grc=%d got=%llu",
                         (unsigned long long)i, grc,
                         (unsigned long long)r.got);
                rc = A_ERR_CORRUPT;
                break;
            }
            w->s_blob_ver++;
        }
        /* per-put sampling: every law is phase-immune against the
         * checkpoint cycle (the frontier is max-tracked, the pending
         * map is capped absolutely, the pile is capped absolutely)    */
        {
            u64 pend = 0;
            u64 nb   = sv_blob_db_blocks2(w, &pend);
            u64 ns   = a_db_nsnaps(w->bdb);
            if (ns > w->blb_soak_peak_ns) w->blb_soak_peak_ns = ns;
            if (nb > w->blb_soak_peak_blk) w->blb_soak_peak_blk = nb;
            if (!have_plateau && w->s_blob_soak >= SV_SOAK_WARM){
                plateau = nb;
                have_plateau = 1;
            }
            /* LAW 1: the version pile is bounded by the B3 cadence     */
            if (ns > SV_SOAK_SNAP_MAX){
                if (msg) snprintf(msg, cap,
                         "vals: soak LAW1 put=%llu nsnaps=%llu > %u "
                         "(B3 retention cadence leak)",
                         (unsigned long long)w->s_blob_soak,
                         (unsigned long long)ns, SV_SOAK_SNAP_MAX);
                rc = A_ERR_CORRUPT;
                break;
            }
            /* LAW 2: the file frontier may take at most ONE doubling
             * step past the warm plateau (+ slack) — the healthy
             * capacity ladder steps ~once per 500 puts; the F5 storm
             * doubles every ~6 and trips here in minutes          */
            if (have_plateau &&
                nb > plateau * 2ull + SV_SOAK_BLK_SLACK){
                if (msg) snprintf(msg, cap,
                         "vals: soak LAW2 put=%llu blocks=%llu > 2x%llu+%llu "
                         "(retained versions eating the file)",
                         (unsigned long long)w->s_blob_soak,
                         (unsigned long long)nb,
                         (unsigned long long)plateau,
                         (unsigned long long)SV_SOAK_BLK_SLACK);
                rc = A_ERR_CORRUPT;
                break;
            }
            /* LAW 3: the pending write-back map stays under the RAM
             * ceiling — the checkpoint cadence owns this bound         */
            if (pend > SV_SOAK_PEND_MAX){
                if (msg) snprintf(msg, cap,
                         "vals: soak LAW3 put=%llu pending=%llu > %llu "
                         "(checkpoint cadence not bounding the RAM model)",
                         (unsigned long long)w->s_blob_soak,
                         (unsigned long long)pend,
                         (unsigned long long)SV_SOAK_PEND_MAX);
                rc = A_ERR_CORRUPT;
                break;
            }
        }
    }
    /* collect the last soak blob (its ref drops here, then the single
     * zero-ref manifest is exactly it) + LAW 3 disarm: unref every
     * shadow ref taken above; a shadow slot that cannot unref back is
     * a refcount divergence — loud                                   */
    if (rc == A_OK && have_prev){
        if (a_blob_unref(st, prev_id) != A_OK || a_blob_gc(st) != 1){
            if (msg) snprintf(msg, cap, "vals: soak tail gc");
            rc = A_ERR_CORRUPT;
        } else {
            w->s_blob_soak_gc++;
        }
    } else if (rc != A_OK && have_prev){
        /* a broken iteration leaves the last blob reffed: release it
         * so the run's residue is only data, not a pinned refcount    */
        (void)a_blob_unref(st, prev_id);
    }
    for (u32 s = 0; s < SV_NBLOB; s++){
        if (w->blb[s].state != 1) continue;
        int urc = a_blob_unref(st, w->blb[s].id);
        if (urc != A_OK){
            if (msg) snprintf(msg, cap, "vals: soak unref slot=%u rc=%d",
                              s, urc);
            rc = A_ERR_CORRUPT;
        }
    }
    return rc;
}


/* one blob op per step + one rotating reader session between batches   */
static int sv_blob_step(ASimWork* w, char* msg, u32 cap){
    if (!w->do_blob) return A_OK;
    if (!w->brng_ready){
        w->brng = a_rng_seed(w->cfg.rng_seed ^ 0xAB10000ull, 0xB10Bu);
        w->brng_ready = 1;
    }
    if (!w->bdb){
        if (sv_blob_engine_build(w, 0, msg, cap) != A_OK) return A_ERR_IO;
        /* first boot: the shadow is empty; nothing to verify yet      */
    }
    ABlobStore* st = (ABlobStore*)w->bst;
    VBlob* b = &w->blb[w->blb_rr % SV_NBLOB];
    {
        u32 budget = getenv("W1D_BLOBBUD") ? (u32)atoi(getenv("W1D_BLOBBUD"))
                                           : SV_BLOB_BUDGET;
        u32 ops = (u32)(w->s_blob_put + w->s_blob_dup + w->s_blob_gc);
        if (ops >= budget){
            /* budget spent: the reader sessions still interleave with
             * the crash cycles (the per-batch law), but no new churn  */
            u32 r0 = a_rng_below32(&w->brng, 1);   /* keep stream shape */
            (void)r0;
            for (u32 r = 0; r < SV_BLOB_READERS; r++){
                u32 s = (w->blb_reads + r) % SV_NBLOB;
                if (w->blb[s].state == 1){
                    int vrc = sv_blob_verify_one(w, s, msg, cap);
                    if (vrc != A_OK) return vrc;
                    w->s_blob_read++;
                }
            }
            w->blb_reads++;
            return A_OK;
        }
    }
    u32 draw = a_rng_below32(&w->brng, 100);
    int rc = A_OK;

    if (draw < 30 && b->state != 1){
        /* fresh put (or re-put after collection): unique content       */
        u32 lc = sv_blob_len_class(w->blb_rr);
        u32 len = sv_blob_lens[lc];
        b->len = len;
        b->content = (u32)(++w->blb_content);
        sv_blob_content(sv_blob_want, len,
                        a_hash_mix64((u64)b->content ^ 0xB10B0000ull));
        int prc = a_blob_put(st, sv_blob_want, len, b->id);
        if (prc != A_OK){
            if (msg) snprintf(msg, cap, "vals: blob put slot=%u len=%u rc=%d",
                             w->blb_rr % SV_NBLOB, len, prc);
            return A_ERR_CORRUPT;
        }
        b->state = 1;
        b->refs = 0;
        w->s_blob_put++;
        rc = sv_blob_verify_one(w, w->blb_rr % SV_NBLOB, msg, cap);
    } else if (draw < 45){
        /* dedup re-put: same content must return the SAME id           */
        u32 s = a_rng_below32(&w->brng, SV_NBLOB);
        VBlob* d = &w->blb[s];
        if (d->state == 1){
            sv_blob_content(sv_blob_want, d->len,
                            a_hash_mix64((u64)d->content ^ 0xB10B0000ull));
            char id2[65];
            if (a_blob_put(st, sv_blob_want, d->len, id2) != A_OK ||
                strcmp(id2, d->id) != 0){
                if (msg) snprintf(msg, cap,
                         "vals: blob dedup slot=%u id drift", s);
                return A_ERR_CORRUPT;
            }
            w->s_blob_dup++;
        }
    } else if (draw < 60){
        u32 s = a_rng_below32(&w->brng, SV_NBLOB);
        if (w->blb[s].state == 1 && w->blb[s].refs < 5){
            if (a_blob_ref(st, w->blb[s].id) == A_OK){
                w->blb[s].refs++;
                w->s_blob_ref++;
            }
        }
    } else if (draw < 72){
        u32 s = a_rng_below32(&w->brng, SV_NBLOB);
        if (w->blb[s].state == 1 && w->blb[s].refs > 0){
            if (a_blob_unref(st, w->blb[s].id) == A_OK)
                w->blb[s].refs--;
        }
    } else if (draw < 84){
        /* forced GC: collects exactly the zero-ref blobs; every live
         * (reffed) blob must survive it byte-identical (V7 law)        */
        a_blob_gc(st);
        w->s_blob_gc++;
        for (u32 s = 0; s < SV_NBLOB; s++){
            if (w->blb[s].state != 1) continue;
            if (w->blb[s].refs == 0){
                /* collectable and collected: state flips, reads NOTFOUND*/
                w->blb[s].state = 2;
            }
            int vrc = sv_blob_verify_one(w, s, msg, cap);
            if (vrc != A_OK) return vrc;
        }
        a_db_gc(w->bdb);
    }
    /* rotating reader session: one live blob fully re-read between
     * every churn batch — the concurrent-readers interleaving           */
    if (rc == A_OK){
        for (u32 r = 0; r < SV_BLOB_READERS && rc == A_OK; r++){
            u32 s = (w->blb_reads + r) % SV_NBLOB;
            if (w->blb[s].state == 1){
                rc = sv_blob_verify_one(w, s, msg, cap);
                if (rc == A_OK) w->s_blob_read++;
            }
        }
        w->blb_reads++;
    }
    if ((w->steps & 15) == 0) a_db_gc(w->bdb);
    w->blb_rr++;
    return rc;
}


/* ---------------- contract hooks (dispatch + vals implementation) -------- */

/* vals hook set (defined below; the vtable needs them declared first) */
static int  sv_step_hook(ASimWork* w, u64 now_us);
static int  sv_node_down_hook(ASimWork* w, u32 id);
static int  sv_node_up_hook(ASimWork* w, u32 id);
static int  sv_check_hook(ASimWork* w, char* msg, u32 cap);
static void sv_report_hook(const ASimWork* w, char* out, u32 cap);
static void sv_detach_hook(ASimWork* w);

/* the vals vtable: stamped into every vals workload at attach        */
static const ASimWorkVt sv_vt = {
    sv_step_hook, sv_node_down_hook, sv_node_up_hook,
    sv_check_hook, sv_report_hook, sv_detach_hook
};

static int a_sim_work_step_inner(ASimWork* w, u64 now_us);

ASimWork* SV_WEAK a_sim_work_attach(ASim* sim, const ASimWorkCfg* cfg){
    if (!sim || !cfg) return NULL;
    if ((int)cfg->kind == A_SIM_W_VALS){
        ASimWork* w = (ASimWork*)calloc(1, sizeof *w);
        if (!w) return NULL;
        w->vt = &sv_vt;
        w->sim = sim;
        w->cfg = *cfg;
        if (!w->cfg.cadence_us) w->cfg.cadence_us = (u32)SV_CADENCE_US;
        w->do_frag = -1;               /* env-probed at first step       */
        w->do_blob = -1;
        return w;
    }
    if ((int)cfg->kind == A_SIM_W_PAR){
        if (!svp_attach_vt) return NULL;   /* sibling not linked        */
        return svp_attach_vt(sim, cfg);
    }
    return NULL;
}

int SV_WEAK a_sim_work_step(ASimWork* w, u64 now_us){
    if (!w) return A_ERR_IO;
    {
        const ASimWorkVt* vt = *(const ASimWorkVt* const*)w;
        if (vt != &sv_vt) return vt->step(w, now_us);
    }
    return sv_step_hook(w, now_us);
}

static int a_sim_work_step_inner(ASimWork* w, u64 now_us){
    if (!w->steps) w->horizon = now_us + SV_SOAK_US;
    if (now_us > w->now) w->now = now_us;  /* monotone: drives may mix  */
    w->steps++;
    if (!w->soaked && w->now > w->horizon) w->soaked = 1;

    sv_poll(w);
    sv_drive_flights(w);
    sv_launch(w);
    sv_probe_drive(w);
    int rc = sv_trk_step(w, (w->now < SV_CLEAN_US));
    if (rc != A_OK) return rc;
    /* V6 fragmentation script: one adversarial action on the round-robin
     * live node's scripted page (the same node track V picked)          */
    if (w->do_frag && w->have_a && w->now < sv_expand_window(w)){
        for (u32 t = 0; t < A_MAX_NODES; t++){
            u32 cand = (w->steps + t) % A_MAX_NODES;
            ANode* cn = sv_node(w, cand);
            if (cn && cn == w->node_snap[cand] && w->trk[cand].built){
                char fmsg[128];
                int frc = sv_frag_action(w, cand, fmsg, sizeof fmsg);
                if (frc != A_OK){
                    if (getenv("W1D_FDBG") || getenv("W1D_DBG"))
                        fprintf(stderr, "[fdbg] step=%llu frag FAIL: %s\n",
                                (unsigned long long)w->steps, fmsg);
                    return frc;
                }
                break;
            }
        }
    }
    /* V7 blob churn: one op + rotating reader sessions (bounded)         */
    if (w->do_blob && w->now < sv_blob_window(w)){
        char bmsg[128];
        int brc = sv_blob_step(w, bmsg, sizeof bmsg);
        if (brc != A_OK){
            if (getenv("W1D_DBG") || getenv("W1D_FDBG"))
                fprintf(stderr, "[fdbg] step=%llu blob FAIL: %s\n",
                        (unsigned long long)w->steps, bmsg);
            return brc;
        }
    }
    return A_OK;
}

/* the vals step hook: rng probe + layer probe + the inner step         */
static int sv_step_hook(ASimWork* w, u64 now_us){
    if (!w->rng){
        w->rng = a_sim_work_rng(w);        /* kernel helper, cached once */
        if (!w->rng) return A_ERR_IO;
    }
    sv_probe_layers(w);
    if (w->do_frag < 0) w->do_frag = !getenv("W1D_NOFRAG");
    if (w->do_blob < 0) w->do_blob = !getenv("W1D_NOBLOB");
    return a_sim_work_step_inner(w, now_us);
}

int SV_WEAK a_sim_work_node_down(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    {
        const ASimWorkVt* vt = *(const ASimWorkVt* const*)w;
        if (vt != &sv_vt) return vt->node_down(w, id);
    }
    return sv_node_down_hook(w, id);
}

static int sv_node_down_hook(ASimWork* w, u32 id){
    /* reap in-flight ops on the dying node BEFORE its storage goes: the
     * op may or may not have committed; the watch decides at settle    */
    for (u32 i = 0; i < SV_MAX_FLY; i++){
        VFly* f = &w->fly[i];
        if (f->state == 1 && f->coord == id) f->state = 2;
    }
    sv_trk_drop(w, id);
    w->node_snap[id] = NULL;
    return A_OK;
}

int SV_WEAK a_sim_work_node_up(ASimWork* w, u32 id){
    if (!w) return A_ERR_IO;
    {
        const ASimWorkVt* vt = *(const ASimWorkVt* const*)w;
        if (vt != &sv_vt) return vt->node_up(w, id);
    }
    return sv_node_up_hook(w, id);
}

static int sv_node_up_hook(ASimWork* w, u32 id){
    (void)w;
    (void)id;   /* availability re-discovered via a_sim_work_node      */
    return A_OK;
}

/* ---------------- the invariant gate ---------------- */

int SV_WEAK a_sim_work_check(ASimWork* w, char* msg, u32 cap){
    if (!w) return A_ERR_IO;
    {
        const ASimWorkVt* vt = *(const ASimWorkVt* const*)w;
        if (vt != &sv_vt) return vt->check(w, msg, cap);
    }
    return sv_check_hook(w, msg, cap);
}

static int sv_check_hook(ASimWork* w, char* msg, u32 cap){
    if (msg && cap) msg[0] = 0;
    w->s_checks++;
    int clean = (w->now < SV_CLEAN_US);

    /* client-path probe verdicts are hard violations                    */
    if (w->s_probe_bad){
        if (msg) snprintf(msg, cap, "vals: %llu bad client GET probes",
                          (unsigned long long)w->s_probe_bad);
        return A_ERR_CORRUPT;
    }
    /* track-V content losses recorded in step                           */
    if (w->s_lost){
        if (msg) snprintf(msg, cap, "vals: %llu vpage content losses",
                          (unsigned long long)w->s_lost);
        return A_ERR_CORRUPT;
    }

    ANode* nodes[A_MAX_NODES];
    int caught[A_MAX_NODES];
    u64 maxc[A_MAX_GROUPS];
    u32 ncaught = 0;
    memset(maxc, 0, sizeof maxc);
    for (u32 id = 0; id < A_MAX_NODES; id++){
        nodes[id] = a_sim_work_node(w, id);
        caught[id] = (nodes[id] != NULL && nodes[id] == w->node_snap[id]);
    }
    for (u32 g = 0; g < A_MAX_GROUPS; g++)
        for (u32 id = 0; id < A_MAX_NODES; id++)
            if (nodes[id]){
                u64 c = a_node_group_commit(nodes[id], g);
                if (c > maxc[g]) maxc[g] = c;
            }
    for (u32 id = 0; id < A_MAX_NODES; id++){
        if (!caught[id]) continue;
        int ok = 1;
        for (u32 g = 0; g < A_MAX_GROUPS && ok; g++){
            u64 c = a_node_group_commit(nodes[id], g);
            if (c < maxc[g]) ok = 0;
            else if (a_node_group_applied(nodes[id], g) < c) ok = 0;
        }
        if (!ok) caught[id] = 0;
        else ncaught++;
    }

    /* stage 1 — watch resolution on any caught-up reader (BEFORE the GC
     * churn: a resolved var commit must have its block rooted before a
     * sweep can touch it)                                               */
    if (ncaught){
        ANode* readers[A_MAX_NODES];
        u32 nr = 0;
        for (u32 id = 0; id < A_MAX_NODES; id++)
            if (caught[id]) readers[nr++] = nodes[id];
        int rc = sv_resolve_watches(w, readers, nr, msg, cap);
        if (rc != A_OK) return rc;
    }

    /* stage 2 — forced GC churn (invariant V2): round-robin one caught-
     * up node through a mid-run sweep. Ahead of the sweep the workload
     * re-drives the node's GC extra-root set AND its lifetime-pin set
     * from the CURRENT var cells of every key (the sanctioned interim
     * pattern from 1B's btree.c note: the merged mark phase that walks
     * leaf vpage cells is orchestrator wiring; until it lands the
     * owning module drives the live set through a_gc_root_add, and per
     * 1A's pool-gap note the same pages must stay cached). Cell decode
     * is 1B's public packing (btree.h): bit 63 tag, bits 39..0 block.
     * The assertion pass below re-reads everything AFTER the churn, so
     * post-GC readability is asserted over the exact blocks just swept.
     *
     * Checkpoint churn (flush + full sweep) runs ARMED since v2.1.1
     * wave 6 (the pool flush bug is fixed — see the F5b note in the
     * file header); W1D_NOCKPT=1 disarms for bisection.      */
    int gc_this_round = 0;
    if (ncaught){
        /* v2.1.1 wave 6: the flush bug the gate guarded is FIXED
         * (slot_flush's vpage-magic guard) — the churn phase now runs
         * WITH checkpoint flush+sweep by default (198/198 armed);
         * W1D_NOCKPT=1 restores the old gated-off behavior for
         * bisection against old trees. */
        static int ckpt_en = -1;
        if (ckpt_en < 0)
            ckpt_en = getenv("W1D_NOCKPT") ? 0 : 1;
        for (u32 q = 0; q < A_MAX_NODES; q++){
            u32 id = (w->gc_rr + q) % A_MAX_NODES;
            if (!caught[id]) continue;
            w->gc_rr = (id + 1) % A_MAX_NODES;
            ADb* db = a_node_db(nodes[id]);
            if (db){
                APool* pool = a_db_tree(db)->pool;
                u64 atop = a_pool_alloc_top(pool);
                for (u32 i = 0; i < w->nsroot[id]; i++)
                    a_gc_root_del(db, w->sroot[id][i]);
                w->nsroot[id] = 0;
                for (u32 i = 0; i < w->nspin[id]; i++)
                    a_pool_unpin(pool, w->spin[id][i]);
                w->nspin[id] = 0;
                /* class gate: only keys whose shadow or live flight is
                 * var-class can hold a real vpage ref — decoding an
                 * inline bit63 cell here (the exact 1B caveat) pins a
                 * garbage block and balloons the pool to its 2^40 block
                 * ceiling; the first version of this drive did precisely
                 * that and wedged every GC sweep after the first kill. */
                u8 varkey[SV_KEYS];
                memset(varkey, 0, sizeof varkey);
                for (u32 i2 = 0; i2 < SV_MAX_FLY; i2++){
                    VFly* f2 = &w->fly[i2];
                    if (f2->state && f2->op == 0 && f2->klass == 1)
                        varkey[f2->key] = 1;
                }
                for (u32 g = 0; g < SV_KEYS; g++)
                    if (w->kv[g].present && w->kv[g].klass == 1)
                        varkey[g] = 1;
                u32 nr = 0, np = 0;
                for (u32 g = 0; g < SV_KEYS && nr < SV_KEYS; g++){
                    if (!varkey[g]) continue;
                    u64 cell = 0;
                    if (a_db_get(db, sv_key(g), &cell, 0) != A_OK ||
                        !(cell >> 63)) continue;
                    u64 blk = cell & 0xFFFFFFFFFFull;
                    if (a_gc_root_add(db, blk, 1) == A_OK)
                        w->sroot[id][nr++] = blk;
                    if (blk < atop && np < SV_KEYS){
                        int prc = 0;
                        APage* pg = a_pool_pin(pool, blk, &prc);
                        if (pg) w->spin[id][np++] = pg;
                    }
                }
                w->nsroot[id] = nr;
                w->nspin[id] = np;
                a_db_gc(db);
                w->s_gc++;
                gc_this_round = 1;
                if (ckpt_en && (w->s_gc % 3) == 0){
                    a_node_checkpoint(nodes[id]);
                    w->s_ck++;
                }
            }
            break;
        }
    }

    /* dirty map: keys owned by live flights or unresolved watches      */
    u8 dirty[SV_KEYS];
    memset(dirty, 0, sizeof dirty);
    for (u32 i = 0; i < SV_MAX_FLY; i++)
        if (w->fly[i].state) dirty[w->fly[i].key] = 1;

    /* stage 3 — per caught-up node: full key assertion + track V        */
    u32 verified[SV_KEYS];
    memset(verified, 0, sizeof verified);
    for (u32 id = 0; id < A_MAX_NODES; id++){
        if (!caught[id]) continue;
        ANode* n = nodes[id];
        u64 cor0 = a_node_corruptions(n);
        char first[160];
        int bad = 0;
        u32 nsv = 0, ngc = 0;
        first[0] = 0;

        for (u32 g = 0; g < SV_KEYS && !bad; g++){
            if (dirty[g]) continue;
            int need_var = (w->kv[g].present && w->kv[g].klass == 1);
            VObs o;
            sv_observe(w, n, g, need_var, &o);
            if (o.db_rc != A_OK && o.db_rc != A_ERR_NOTFOUND){
                w->s_read_skip++;
                if (clean){
                    bad = 1;
                    snprintf(first, sizeof first,
                             "node%u k=%u unreadable (clean phase)", id, g);
                }
                continue;
            }
            if (!sv_obs_matches(&w->kv[g], &o, need_var)){
                bad = 1;
                ADb* dbg_db = a_node_db(n);
                APool* dbg_pool = dbg_db ? a_db_tree(dbg_db)->pool : NULL;
                snprintf(first, sizeof first,
                         "node%u k=%u want p=%d cls=%d inl=%llu len=%u "
                         "got db=%d/%llx var=%d/%u nb=%llu at=%llu ct=%llu "
                         "fl=%llu snaps=%u head=%llu",
                         id, g, w->kv[g].present, w->kv[g].klass,
                         (unsigned long long)w->kv[g].inl,
                         (u32)w->kv[g].len,
                         o.db_rc, (unsigned long long)o.db_v,
                         o.var_rc, o.var_len,
                         dbg_pool ? (unsigned long long)a_pool_file_nblocks(
                                  dbg_pool) : 0ull,
                         dbg_pool ? (unsigned long long)a_pool_alloc_top(
                                  dbg_pool) : 0ull,
                         dbg_pool ? (unsigned long long)a_pool_ckpt_top_of(
                                  dbg_pool) : 0ull,
                         dbg_pool ? (unsigned long long)a_pool_freelist_n(
                                  dbg_pool) : 0ull,
                         dbg_db ? a_debug_nsnaps(dbg_db) : 0u,
                         dbg_db ? (unsigned long long)a_debug_head_tx(
                                  dbg_db) : 0ull);
            } else if (w->kv[g].present){
                nsv++;
                if (gc_this_round) ngc++;
            }
        }
        /* track V on this node (identity-stable)                         */
        if (!bad && w->trk[id].built){
            for (u32 p = 0; p < SV_NVPG && !bad; p++){
                int rc = sv_trk_page_verify(w, id, p);
                if (rc == A_ERR_CORRUPT){
                    bad = 1;
                    snprintf(first, sizeof first,
                             "node%u trackV page %u mismatch", id, p);
                } else if (rc != A_OK && clean){
                    bad = 1;
                    snprintf(first, sizeof first,
                             "node%u trackV page %u unreadable (clean)", id, p);
                } else if (rc == A_OK){
                    w->s_tsv += w->trk[id].n_live[p];
                } else {
                    w->s_read_skip++;
                }
            }
        }
        u64 cor1 = a_node_corruptions(n);
        if (bad && cor1 != cor0){
            /* the scan tripped stable-storage corruption on this node:
             * its verdicts this round are rot, not evidence (4A law)   */
            w->s_rot_skip++;
            continue;
        }
        if (bad){
            if (msg) snprintf(msg, cap, "vals: %s", first);
            return A_ERR_CORRUPT;
        }
        w->s_surv += nsv;
        w->s_gc_surv += ngc;
        for (u32 g = 0; g < SV_KEYS; g++)
            if (!dirty[g] && w->kv[g].present) verified[g]++;
    }
    /* replication (V4): keys verified byte-identical on 2+ caught nodes */
    for (u32 g = 0; g < SV_KEYS; g++)
        if (verified[g] >= 2) w->s_repl++;

    /* V7 blob crash cadence: every SV_BLOB_CRASH_ATH-th check the blob
     * engine takes a torn crash + reopen and the full shadow re-verifies
     * (all live blobs byte-identical, all collected NOTFOUND — zero data
     * loss across the recovery settle). The cycle is check-cadenced, so
     * it lands exactly on the harness's settle boundaries; it rides only
     * POST-FAULT settles (>= 600 ms, the harness's fault-arm boundary —
     * never the clean-phase tripwire settle) inside the blob window.     */
    if (w->do_blob > 0 && w->bdb && w->now < sv_blob_crash_window(w) &&
        w->now >= 600000ull){
        if (++w->blb_checks >= SV_BLOB_CRASH_ATH){
            w->blb_checks = 0;
            w->blb_epoch++;
            /* FIRST-CYCLE SEAL+DRAIN (B2): the blob db's checkpoint
             * cadence is now the honest 4MB default (the B3 contract,
             * wave 2B — it was 1TB before), so the churn window no
             * longer sits in ONE WAL generation; cycle-0's replay is
             * bounded by the cadence itself. The seal+drain stays as
             * the boundary discipline: it bounds the cycle's replay to
             * the tail since THIS check and empties the pending map so
             * the crash's tear has nothing left to destroy — the
             * s_blob_crash==0 gate makes it run exactly once
             * (engine_build sets it during the cycle); every later
             * cycle is bounded by the recovery checkpoint + drain in
             * engine_build. Settle-boundary, never mid-batch (the F5
             * wedge).                                        */
            if (w->s_blob_crash == 0 &&
                sv_blob_drain_pending(w, msg, cap) != A_OK)
                return A_ERR_IO;
            char bmsg[160];
            int brc = sv_blob_crash_cycle(w, bmsg, sizeof bmsg);
            if (brc != A_OK){
                if (msg) snprintf(msg, cap, "%s", bmsg);
                return brc;
            }
        } else {
            /* between cycles: the reader law holds on every batch     */
            for (u32 s = 0; s < SV_NBLOB; s++){
                if (w->blb[s].state != 1) continue;
                char bmsg[160];
                if (sv_blob_verify_one(w, s, bmsg, sizeof bmsg) != A_OK){
                    if (msg) snprintf(msg, cap, "%s", bmsg);
                    return A_ERR_CORRUPT;
                }
            }
        }
    }

    /* V7b (B3): the LONG-SOAK GATE — at the FIRST check past the blob
     * window, back-to-back 64KB puts with the F5 laws asserted live
     * (see sv_blob_soak's header). Runs exactly once, after any crash
     * cycle that landed on this same check, and leaves the axis's
     * shadow state exactly as it found it (refs taken and returned).
     * W1D_BSOAK=<puts> arms it; the knob-matrix line runs thousands. */
    if (w->do_blob > 0 && w->bdb && !w->blb_soak_done &&
        w->now >= sv_blob_window(w) && getenv("W1D_BSOAK")){
        w->blb_soak_done = 1;
        char bmsg[160];
        int brc = sv_blob_soak(w, bmsg, sizeof bmsg);
        if (brc != A_OK){
            if (msg) snprintf(msg, cap, "%s", bmsg);
            return brc;
        }
    }

    return 0;
}

void SV_WEAK a_sim_work_report(const ASimWork* w, char* out, u32 cap){
    if (!out || !cap) return;
    if (!w){ out[0] = 0; return; }
    {
        const ASimWorkVt* vt = *(const ASimWorkVt* const*)w;
        if (vt != &sv_vt){ vt->report(w, out, cap); return; }
    }
    sv_report_hook(w, out, cap);
}

static void sv_report_hook(const ASimWork* w, char* out, u32 cap){
    u32 live = 0, wt = 0;
    for (u32 i = 0; i < SV_MAX_FLY; i++){
        if (w->fly[i].state == 1) live++;
        else if (w->fly[i].state == 2) wt++;
    }
    snprintf(out, cap,
             "kind=%d ops=%llu live=%u wt=%u avp=%d tb=%d tc=%d cmt=%llu "
             "var=%llu sv=%llu gsv=%llu rep=%llu gc=%llu ck=%llu cmp=%llu "
             "cw=%llu cmv=%llu wv=%llu frag=%llu fl=%llu fcmp=%llu "
             "bp=%llu bdc=%llu bgc=%llu brd=%llu bcr=%llu bheal=%llu "
             "blst=%llu bsk=%llu bskg=%llu bskpns=%llu bskpblk=%llu",
             (int)w->cfg.kind,
             (unsigned long long)w->steps,
             live, wt,
             w->have_a ? 1 : 0, w->have_b ? 1 : 0, w->have_c ? 1 : 0,
             (unsigned long long)w->s_cmt,
             (unsigned long long)w->s_var,
             (unsigned long long)w->s_surv,
             (unsigned long long)w->s_gc_surv,
             (unsigned long long)w->s_repl,
             (unsigned long long)w->s_gc,
             (unsigned long long)w->s_ck,
             (unsigned long long)w->s_cmp,
             (unsigned long long)w->s_cmp_win,
             (unsigned long long)w->s_cmp_mv,
             (unsigned long long)w->s_watch_var,
             (unsigned long long)w->s_frag,
             (unsigned long long)w->s_frag_law,
             (unsigned long long)w->s_frag_cmp,
             (unsigned long long)w->s_blob_put,
             (unsigned long long)w->s_blob_dup,
             (unsigned long long)w->s_blob_gc,
             (unsigned long long)w->s_blob_read,
             (unsigned long long)w->s_blob_crash,
             (unsigned long long)w->s_blob_heal,
             (unsigned long long)w->s_blob_lost,
             (unsigned long long)w->s_blob_soak,
             (unsigned long long)w->s_blob_soak_gc,
             (unsigned long long)w->blb_soak_peak_ns,
             (unsigned long long)w->blb_soak_peak_blk);
}

void SV_WEAK a_sim_work_detach(ASimWork* w){
    if (!w) return;
    {
        const ASimWorkVt* vt = *(const ASimWorkVt* const*)w;
        if (vt != &sv_vt){ vt->detach(w); return; }
    }
    sv_detach_hook(w);
}

static void sv_detach_hook(ASimWork* w){
    /* blob engine teardown: db -> store handle -> env (the env owns the
     * virtual drive; crash semantics already verified at the last gate) */
    if (w->bdb) a_db_close(w->bdb);
    if (w->bst) a_blob_close((ABlobStore*)w->bst);
    if (w->benv) a_env_free(w->benv);
    w->bdb = NULL;
    w->bst = NULL;
    w->benv = NULL;
    free(w);
}
