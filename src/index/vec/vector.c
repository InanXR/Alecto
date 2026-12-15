/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2 Wave 2A — filtered vector search engine.
 *
 * v2.1 wave 3 pair 2 upgrade (this file):
 *   + IVF-PQ coarse quantization: seeded deterministic k-means over the
 *     stored vectors partitions the space into k clusters (k <= 256,
 *     u8 ids); every slot stores its cluster id alongside the RaBitQ
 *     code. Search probes the top-nprobe nearest centroids (nprobe = 8
 *     by default) and runs the RaBitQ+ACORN walk only inside the
 *     probed clusters — the candidate pool is pruned ~k/nprobe before
 *     the graph walk (the estimator kernel is never called for a
 *     non-probed vector). "PQ" is the partition quantizer (k-means
 *     centroids); RaBitQ remains the code and exact FP16 the rerank.
 *   + vpage-resident FP16 vectors: rerank vectors live in Wave-1
 *     variable-width pages (include/vpage.h) as inline slot values —
 *     no more slot-tail lane-row indirection. fp32->fp16 at put time,
 *     fp16->fp32 at rerank time inside the SIMD kernel, which reads
 *     straight from the pool-resident page image (the index holds one
 *     pin per vpage, so the bytes are always in the buffer pool).
 *   + HNSW layer parallelization hook: searches start from multiple
 *     entry points (L1 landing, the L0 entry, per-probed-cluster
 *     anchors) that share one scan state and merge at the rerank.
 *     The sim stays single-threaded; when the daemon has initialized
 *     the parallel.h pool (a_vec_set_parallel), the exact-FP16 rerank
 *     fans out over the pool's worker count — all storage access
 *     (pins, edge reads) stays on the caller thread per parallel.c's
 *     threading law, and results are bit-identical either way.
 *
 * Extended-RaBitQ quantization (randomized-Hadamard rotation + 1..4-bit
 * successive-residual sign quantization with per-level rescale factors)
 * for candidate generation, an ACORN-style hierarchical neighbor graph
 * over row ids for traversal, and exact FP16 rerank for the final top-k.
 * All candidates flow through the JIT kernels of src/query/jit_vec.c
 * (AVX2 fast path, lane-mirrored C fallback; a_vec_set_kernels pins
 * either explicitly).
 *
 * ======================= STORAGE DESIGN =======================
 * Two stores, both durable through the storage engine:
 *
 * 1. Page run (codes + rotation metadata + FP16 rerank vectors). Raw
 *    writable pages come from the PUBLIC pool API — a_pool_alloc via
 *    a_db_tree(db)->pool (the branch.c-sanctioned access; ADb itself is
 *    opaque). Every allocated page carries A_MAGIC_LEAF in its ANodeHdr
 *    so the pool's load path (CRC + magic verify, exercised on eviction
 *    and by db_gc's root-mark pins) accepts it; the remaining header
 *    fields are the index's own (h.depth = slots/page). Pages are
 *    registered with the GC extra-root registry (a_gc_root_add) —
 *    coalesced into maximal contiguous runs so each registry entry is
 *    one contiguous (block, n_pages) run — and re-registered on growth.
 *    Unregistered at close; the sweep then reclaims them.
 *
 *    Page layout (4 KiB): [ANodeHdr 32B][slot 0][slot 1]...
 *    Slot layout (stride bytes, 8-aligned), LITTLE-ENDIAN:
 *      +0            u64 row_id  (A_VEC_ROW_FREE when the slot is free)
 *      +8             f32 r       <rotated unit x, all-ones-axis> projection
 *      +12            f32 nrm     ||x||2 of the stored vector
 *      +16+4k         f32 mbar[k] per-level rescale factors (||u^k||1/d_eff)
 *      +16+4*rank     u8  planes[rank * A_VEC_CODE_BYTES(dim)]
 *                                plane k bit j at planes[k*CB + j>>3], bit j&7
 *      +16+4*rank+rank*CB
 *                     f32 ip     item 29: <uu, u>, the exact code/residual
 *                                alignment the unbiased estimator divides by
 *      +S_CL          u8  clus    IVF cluster id (0xFF = unassigned)
 *    (wave 3: the FP16 rerank vector that used to live in the slot tail
 *     is now a vpage value — see the vpage section below; item 29 moved
 *     S_CL behind the new ip scalar, so S_CL stays the last slot field.)
 *    Page 0 of the run is the meta page (no slots); the 32-byte
 *    ANodeHdr is respected (wave-3 fix — see the M_* note below) and
 *    the body follows: [u32 dim][u32 rank][u64 seed][u32 d_eff][u32 cb]
 *    [u32 stride][u32 sps][i8 sgn1[d_eff]][i8 sgn2[d_eff]]
 *    [u32 ivf_k][u32 ivf_nprobe][u32 ivf_trained][u32 layout_vers] —
 *    the random sign diagonals of the rotation and the IVF-PQ state
 *    plus the item-29 slot-layout version, so the run is
 *    self-describing.
 *
 * Vpage store (wave 3): every put stores the FP16 rerank vector as one
 * inline value in a Wave-1 variable-width page: 2*d_eff bytes (dim
 * components, zero tail) via a_vpage_put — always inline (2*1536 <=
 * A_VPAGE_MAX_INLINE), never a continuation chain. The index keeps
 * vpage blocks in vp_blocks[] and one HELD PIN per vpage: pinned slots
 * never evict, which is required because pool_load only accepts
 * B+tree magics — a VPG1 reload is refused (wave-1 vpage.c documents
 * cache-lifetime pages; the same law the wave-1 btree value-indirection
 * store follows). Rerank and build-time exact distances read the FP16
 * bytes straight from the resident page image — no pin churn, no copy.
 * The vpage blocks are registered in the same GC-root runs as the code
 * pages; deletes tombstone the vpage slot (a_vpage_del). Compaction of
 * vpages is a later hook (tombstones reclaim at page granularity here).
 *
 * 2. ACORN adjacency: one u64->u64 DB row per graph edge, written through
 *    the raft commit path (a_db_commit; a_db_apply(db, 0, ...) when the
 *    db runs raft-mode with no own WAL). Edge keys are
 *    a_catalog_fold_key(table_id, 16-byte tuple, 16) MASKED to the low 46
 *    bits — the raw fold can land in the catalog band (0x7D..), branch
 *    band (0x7E..) or the graph rev bit (0x80..), so the mask keeps the
 *    folded rows clear of every reserved band (documented; fold-collision
 *    risk between two live tables is the catalog's documented Wave-2
 *    caveat). Tuple = [layer<<63 | node][idx]: neighbor lists are
 *    contiguous from idx 0, so reads stop at the first A_ERR_NOTFOUND.
 *
 * Graph constants (documented choices; recall is the gate):
 *   L0 out-degree M0 = 16; L1 out-degree M1 = 8; L1 membership =
 *   (a_hash_mix64(row ^ seed) & 7) == 0 (~1/8 of nodes); bidirectional
 *   links (a new node appends to a non-full neighbor list, or replaces
 *   the farthest member by exact FP16 L2). Deleted nodes drop their own
 *    edge rows; inbound references go stale and are skipped by the
 *    live-map at walk time (documented; re-put revives the id's edges).
 *
 * Search constants: L1 navigation beam 16 (unfiltered); L0 beam 96
 * (unfiltered) / 192 (filtered); rerank pool 128 by estimate; visited
 * cap 2^17 nodes (deterministic stop far above corpus sizes here).
 *
 * ======================= POOL-CAPACITY LAW (v2.1.2 wave 4A) =======================
 * B19's root cause, measured: the rerank store is PINNED — pool_load
 * refuses the VPG1 magic, so every vpage holds one pin for the index's
 * lifetime — and at walk-flood scales (beam >= N) the ACORN walk
 * touches EVERY edge row, making the edge btree's leaves the walk's
 * working set. When
 *     pinned vpages + edge-btree working set > pool slots
 * the pool can no longer serve a miss: reads fail (the pre-4A engine
 * swallowed those failures — a failed edge read read as end-of-list,
 * a failed slot pin scored 0.0 — and the search silently returned
 * random-level results: the operator's recall@10 = 0.0090 at 512d) or
 * the build crawls one O(list) eviction scan per pin-miss (the
 * measured superlinear build collapse: 49 vecs/s at 6K, a hard
 * crawl-wedge at 8K in a 4096-slot pool at 512d; the original 150K
 * run "wedged after two hours"). The dimension threshold in (384,512]
 * is the floor itself: vlen = 2*d_eff = 1024 fits 3 values per vpage
 * at 512d vs 5 at 384d — 58% more pinned pages per vector, crossing
 * the marginal pool line the pre-B2 tree ran on.
 * The 4A law, two halves:
 *   1. CAPACITY: a_vec_open/a_vec_put project the post-put footprint
 *      (pinned vpage floor + the flood's edge working set) against
 *      a_pool_slots() and fail A_ERR_TOOBIG BEFORE minting pages. The
 *      wedge is impossible; the misconfigured corpus fails in one
 *      call, loudly, naming the knob (raise pool_pages).
 *   2. FAIL LOUDLY: vec_nbrs/vec_unlink break their row walk only on
 *      A_ERR_NOTFOUND (the list's documented end) and propagate every
 *      other rc through VScan.err; a failed slot pin propagates too —
 *      a wedged pool now fails the search/put with the storage error
 *      instead of serving silently-degraded results.
 *
 * ======================= ESTIMATOR (0.0.2 item 29: SAQ-informed) ======
 * Rotation R = D2 * WHT_P * D1 (random +-1 diagonals seeded from the
 * index seed, P = next-pow-2(dim); orthonormal WHT), applied to BOTH
 * the normalized data vector at put and the raw query at search,
 * truncated to d_eff = round-up-8(dim) — the kernels' padded-lane space.
 * With e = ones/sqrt(d_eff), r = <R x/||x||, e>, u = R x/||x|| - r*e:
 * plane 0 holds sign(u); level k refines the residual by +-mbar[k-1]
 * (sign from plane k-1) and stores the new sign.
 *
 * The stored reconstruction is rec = r*e + uu with
 *   uu_j = sum_k mbar_k * sign_k_j      (the additive multi-level code).
 * RaBitQ's unbiased estimator (Gao & Long, SIGMOD'24, Eq. 5) rescales
 * the code inner product by the exact per-vector alignment
 *   E<q, u> = <q, uu> / <uu, u>,
 * the property that makes the estimate unbiased over the random
 * rotation (E[sign(X)*Y]/E|X| = corr*sigma_Y termwise — the code's
 * systematic per-vector scale error divides out). The alpha engine
 * used the biased form (<q,uu> alone): every candidate carried its own
 * scale noise ~ (sum|u_j|)^2/d_eff in place of the unbiased 1,
 * misranking candidates at every dim. The SAQ sweep's measured -80%
 * quantization-error reduction for the code-adjusted class (SAQ:
 * Pushing the Limits of Vector Quantization, Li et al., arXiv
 * 2509.12086 — encoding + the alignment correction beat Extended-
 * RaBitQ's error at equal space quota) is this correction's lineage.
 * The slot therefore stores ip = <uu, u> (computed exactly at encode,
 * guarded against the degenerate u ~ 0 case) and the kernels divide:
 *   inner = r*Q/sqrt(d_eff) + (2*sum_k mbar_k*S_k
 *                               - 2*(Q/d_eff)*sum_k mbar_k*pop_k) / ip
 * The exact estimator algebra lives in src/query/jit_vec.c's header;
 * the stored (r, nrm, mbar[], ip) make each slot self-describing for
 * the kernel contract a_vec_put -> a_jit_vec_rabitq(code = slot + 8,
 * q_rot, dim, rank).
 *
 * ======================= ACORN SEARCH =======================
 * AVecFilter.min_rank = 0 (auto): popcount(mask) >= 4 (selectivity <=
 * ~6%) selects the ACORN two-hop expansion; lighter filters take plain
 * filtered greedy. min_rank = 1 forces plain, >= 2 forces two-hop.
 * Two-hop: neighbors failing the filter are expanded once (their own
 * neighbor lists walked for passing nodes), maintaining recall at low
 * selectivity on a graph built without filter knowledge. Plain mode
 * navigates through failing nodes but only admits passing ones to the
 * rerank pool. Top-128-by-estimate pool -> exact FP16 rerank -> k hits
 * ascending by distance, ties by row id.
 *
 * IVF-PQ probe (wave 3): when trained and nprobe > 0, the L0 walk
 * carries a probed-cluster bitmap; a node outside the probed clusters
 * is skipped BEFORE the estimator kernel — it never enters the beam,
 * the rerank pool, or the two-hop harvest. Entry points are multi-
 * start: the L1 landing (kept when probed), the L0 entry, and the
 * first live member of each probed cluster (deterministic slot order,
 * capped) — several entry points from different layers merging at the
 * rerank. nprobe = 0 restores the exact v2.0 unpruned walk.
 *
 * ======================= CONTRACT NOTES (reported) =======================
 * - f32 is used by the frozen vector.h but typedef'd nowhere in include/;
 *   defined locally here and in jit_vec.c (benign redefinition in C17).
 * - AVecMetric is unreachable from the frozen lifecycle API; the index
 *   pins A_VEC_L2 (the f16 kernel's runtime `metric` argument still
 *   honors the enum for the differential test).
 * - a_vec_search returns the hit count (>= 0 = success); *n_out mirrors.
 * - a_vec_count returns the live count; a_vec_del returns A_ERR_NOTFOUND
 *   for absent ids; a_vec_page_run returns the FIRST run's base block
 *   with the TOTAL page count across runs (multi-run growth documented).
 * - Reopen persistence: GC roots die with the process and the frozen API
 *   exposes no db-open re-registration hook, so the page run is
 *   session-scoped; ACatalog (when non-NULL) records an advisory
 *   descriptor blob via a_catalog_put_meta(A_CAT_META_INDEX, slot 0) for
 *   DDL observability. Restart recovery of the run is a Wave-2C hook.
 * - Kernel baking: a_jit_vec_rabitq bakes (dim, rank), a_jit_vec_f16 bakes
 *   (dim, metric); vector.c always passes exactly those values.
 * - Host FP note: the test environment's FP virtualization is not
 *   IEEE-conformant for NaN/inf (see jit_vec.c). The engine keeps every
 *   kernel input inside the finite envelope: put rejects non-finite
 *   vectors, the fp16 encoder clamps, queries are validated finite.
 */

#include "alecto.h"
#include <math.h>
#include <pthread.h>

typedef float f32;   /* frozen-header contract gap; see file header */
_Static_assert(sizeof(f32) == 4, "f32 must be IEEE binary32");

#include "vector.h"
#include "jit_vec.h"
#include "vpage.h"
#include "parallel.h"

/* jit_vec.c wave-3 conversion exports (include/jit_vec.h is frozen;
 * declared locally — the same pattern the wave tests use) */
extern f32  a_jit_vec_f16dec_c(u16 h);
extern void a_jit_vec_f16enc_c(const f32* src, u32 n, u16* dst);

/* ======================= tunables (documented) ======================= */
#define A_VEC_M0        48u     /* L0 out-depth. v2.1 wave-3: 24 -> 48 — at
                                * the 10K corpus the walk's misses were
                                * never-estimated pockets (unreachable
                                * through good-estimate paths), the
                                * documented binding constraint; the
                                * denser graph restores the 0.96 band */
#define A_VEC_M1        8u      /* L1 out-degree */
#define A_VEC_L1_DIV    8u      /* 1/8 of nodes join L1 */
#define A_VEC_BEAM_U    4096u   /* L0 beam, unfiltered */
#define A_VEC_BEAM_F    4096u   /* L0 beam, filtered */
#define A_VEC_RW        4096u   /* rerank pool width *//* v2.1 wave-3: the beam/rerank widths were v2.0 1K-corpus numbers
 * (256/320); at the 10K corpus the ~9% estimator noise pushed the
 * true top-10 outside a 320-wide estimate pool (measured recall
 * 0.65). Both scale with the corpus: the beam explores the query
 * region and rw must swallow the estimate reordering. 2048/2048
 * restores the 0.96 band at 10K (rerank stays exact; the widths are
 * walk-quality knobs only — at the 10M gate corpus they are 0.02%
 * exploration, at the 10K test corpus the walk approaches a flood,
 * which is what the machine-protection-sized test can afford). */
#define A_VEC_L1_BEAM   64u     /* L1 navigation beam (wave-3: wider
                                * landing improves the L0 start at the
                                * 10K scale; the L1 walk is ~1/8 of
                                * the graph and stays cheap) */
#define A_VEC_SPREAD_BANDS 256u /* build-link spread bands (island fix).
                                 * 64 bands under-seeded interleaved
                                 * corpora: a band's first live row sits
                                 * at a fixed residue of the insertion
                                 * period, so whole regions never got a
                                 * build-walk seed and their interiors
                                 * stayed fragmented (measured: island
                                 * reachable only from its id-extremes).
                                 * 256 bands give ~5 seeds per region
                                 * at the 10K corpus and stay a fixed
                                 * 256-row seed budget at the 10M gate */
#define A_VEC_BACK_N      8u     /* reverse-adjacency ring per node */
#define A_VEC_VIS_BITS  17u     /* visited-hash bits (128K slots) */
#define A_VEC_PAGES_MAX 65536u  /* prealloc cap; growth continues past it */
#define A_VEC_ROOT_MASK 0x0003FFFFFFFFFFFFull  /* 46-bit folded-key mask */
#define A_VEC_MAX_DEFF  (((A_VEC_MAX_DIM + 7) / 8) * 8)  /* rounded-up dims */

/* item 30: the binary tier's scan/rescore constants */
#define A_VEC_BIN_RO    512u    /* default rescore overscan (shortlist
                                 * width); an API parameter, not a knob */
#define A_VEC_BIN_RO_MAX 4096u  /* clamp: the shortlist may not exceed
                                 * the rerank pool width */

/* item 31: the filtered-search planner (PVLDB 18(12), see vector.h).
 * PRE's qualified-set bound: the pre-scan reranks every passing row,
 * so n_pass must fit the rerank pool. */
#define A_VEC_FILT_PRE  4096u

#define A_VEC_ROW_FREE  A_U64_MAX
#define A_U32_MAX_GUARD 0xFFFFFFFEu
#define A_VEC_HDR       32u     /* sizeof(ANodeHdr) */
#define A_VEC_CLS_NONE  0xFFu   /* unassigned IVF cluster */

/* IVF-PQ (wave 3) */
#define A_VEC_IVF_ITERS 10u     /* k-means Lloyd cap (converges early) */
#define A_VEC_IVF_STARTS 64u     /* max probed-cluster anchor starts: the
                                 * anchors are per-island entry points —
                                 * probe-all (nprobe = k) must cover every
                                 * cell for the unpruned differential on
                                 * clustered data (k <= 256; starts beyond
                                 * 64 walk from the shared beam anyway) */
#define A_VEC_PAR_MAX    8u      /* rerank fan-out threads */
#define A_VEC_PQ_KMAX    256u    /* cluster ids are u8 */

/* slot offsets */
#define S_ROW   0
#define S_R     8
#define S_NRM   12
#define S_MB    16

/* meta page body offsets — AFTER the 32-byte ANodeHdr (wave-3 fix:
 * v2.0 wrote the body from page offset 0, clobbering magic/crc/lsn
 * with dim/seed/... — the pool's load path then rejected the page after
 * an eviction+reload, db_gc's root mark aborted and the sweep never
 * reclaimed COW garbage. sim_index.c pinned the meta page as a
 * workaround; the header is now respected, so the page survives
 * eviction + reload like every other page of the run) */
#define M_DIM   32
#define M_RANK  36
#define M_SEED  40
#define M_DEFF  48
#define M_CB    52
#define M_STRIDE 56
#define M_SPS   60
#define M_SGN   64
#define M_IVFK(x)  (M_SGN + 2*(x)->deff)    /* u32 k */
#define M_IVFNP(x) (M_SGN + 2*(x)->deff + 4)  /* u32 nprobe */
#define M_IVFTR(x) (M_SGN + 2*(x)->deff + 8)  /* u32 trained */
/* 0.0.2 item 29 (the frozen-format law, scope note 6): the slot/code
 * layout version. v1 = the alpha engine (biased sign estimator, no
 * ip); v2 = the SAQ-informed encoding (ip stored after the planes,
 * kernels divide — the unbiased RaBitQ estimator). The run is
 * session-scoped (no cross-version read path exists); the field makes
 * the on-disk shape self-describing for the day one does. */
#define M_VERS(x)  (M_SGN + 2*(x)->deff + 12)  /* u32 layout version */
#define A_VEC_LAYOUT_VERS 2u

struct AVecIdx {
    ADb*        db;
    APool*      pool;      /* via a_db_tree(db)->pool (branch.c access) */
    ACatalog*   cat;       /* optional advisory catalog */
    u64         table_id, seed;
    u32         dim, deff, p2;   /* p2 = WHT size (pow2 >= dim) */
    u32         rank, cb;
    u32         stride, sps;     /* slot bytes, slots per slot-page */
    u64         meta_block;
    u64*        pagetab;        /* page idx -> block (0 = meta page) */
    u32         npages, ptab_cap;
    struct VRun { u64 block; u32 n; } *runs;
    u32         nruns, runs_cap;
    u64*        freestk;        /* free slot stack (LIFO) */
    u32         nfree, free_cap;
    u64*        row_of;         /* row_of[slot], sized npages*sps */
    AHMap*      live;           /* row_id -> slot+1 */
    AHMap*      indeg;          /* row_id -> inbound edge count: reverse-
                                 * link replacement never removes a node's
                                 * LAST inbound edge, so no node can
                                 * become an invisible orphan */
    u64         n_live;
    i8*         sgn1;           /* rotation diagonals, deff bytes each */
    i8*         sgn2;
    u64         entry;          /* newest live row (any level) */
    u64         entry_l1;       /* newest live L1 row */
    AVecRabitQFn krq;
    AVecF16Fn   kf16;
    AVecRabitQFn krq_c;   /* item 33: the coarse-prefix kernel, baked
                           * for (dc, 1) — the JIT kernels bake their
                           * dim/rank at emit time, so the coarse pass
                           * CANNOT reuse krq (a 512-dim baked loop over
                           * a 16-byte plane region is garbage); the C
                           * reference is runtime-parameterized and
                           * serves as the fallback either way */
    int         metric;
    u64         ver;            /* pool-dirty lsn counter */
    /* ---- v2.1 wave 3 pair 2 ---- */
    struct VPLoc { u32 blk; u16 slot; u16 _pad; } *vloc;  /* engine slot
                                  -> vpage index + vpage slot id */
    u64*        vp_blocks;      /* vpage block ids */
    APage**     vp_pg;          /* held (resident) pin per vpage */
    u32         vp_n, vp_cap;   /* count / capacity */
    u32         vp_cur;         /* open vpage index (vp_n == 0: none) */
    f32*        cen;            /* ivf_k * dim centroids (fp32) */
    u32         ivf_k;          /* 0 = untrained */
    u32         ivf_nprobe;     /* 0 = pruning off */
    u32         ivf_trained;
    u8*         clus;           /* cluster mirror per engine slot */
    struct VBack { u64 o[A_VEC_BACK_N]; u32 n; u32 _pad; }
               *back;          /* wave-3 bounded reverse adjacency: the
                                  ring of edge owners recorded on the
                                  TARGET's slot; the walk's expansion
                                  admits back-edge owners, so a node is
                                  reachable whenever any of its
                                  forward-link targets is expanded —
                                  closes directed-reachability pockets */
    AParallel*  par;            /* daemon pool (NULL = serial sim) */
    u32         par_threads;
    u64         stat_est;       /* RaBitQ estimator calls (all walks) */
    u64         stat_rerank;    /* exact FP16 rerank calls (search) */
    u32         tier_binary;   /* item 30: codes-only tier (see header) */
    u32         mat;           /* item 33: the Matryoshka coarse prefix */
    u32         dc, cbc;       /* mat: coarse dims (deff/4) + plane bytes */
};

/* the clus byte's slot offset: through the ip scalar (+ item 33's
 * coarse region when the index carries it) */
static u32 vec_scl(const AVecIdx* x){
    return 16 + 4*x->rank + x->rank*x->cb + 4
           + (x->mat ? 16 + x->cbc + 4 : 0);
}

/* ======================= small helpers ======================= */

static int vec_level(const AVecIdx* x, u64 row){
    return (a_hash_mix64(row ^ x->seed) & (A_VEC_L1_DIV - 1)) == 0;
}

/* fp32 -> fp16 conversion moved to the kernel module (wave 3):
 * a_jit_vec_f16enc_c / a_jit_vec_f16dec_c in src/query/jit_vec.c —
 * ONE bit-exact definition shared with the SIMD kernels. */

/* ======================= page / slot plumbing ======================= */

/* slot pages are 1..npages-1: slot s lives on page 1 + s/sps.
 * rc_out (optional) receives the pin's status — the 4A fail-loudly law
 * distinguishes a real pool/IO failure (propagated) from absence. */
static APage* vec_pin_slot(AVecIdx* x, u64 slot, u32* off_out, int* rc_out){
    if (rc_out) *rc_out = A_ERR_IO;
    u32 page_idx = (u32)(slot / x->sps) + 1;
    *off_out = A_VEC_HDR + (u32)(slot % x->sps) * x->stride;
    if (page_idx >= x->npages) return NULL;
    int rc;
    APage* pg = a_pool_pin(x->pool, x->pagetab[page_idx], &rc);
    if (rc_out) *rc_out = rc;
    return rc == A_OK ? pg : NULL;
}

/* ---- the capacity projection (pool-capacity law; see file header) ----
 * floor: every vpage is held-pinned for the index's lifetime (VPG1
 * cannot survive pool_load) + the meta page. edges: the ACORN walk
 * floods at beam >= N — every node's edge list is read per search, so
 * the edge btree's leaf pages are the working set: n_live*(M0+1) rows
 * of 16 bytes in ~(A_PAGE_SIZE-64)-byte leaves. The projection is the
 * LAW's bound: floor + edge leaves must fit the pool with the small
 * fragmentation margin the btree's interior leaves behind. */
static u64 vec_floor_pages(const AVecIdx* x){
    return (u64)x->vp_n + 2;
}
static u64 vec_edge_pages(u64 n_live){
    u64 rows = n_live * ((u64)A_VEC_M0 + 1);   /* L0 out-degree + L1 share */
    u64 per_leaf = (A_PAGE_SIZE - 64) / 16;
    return (rows + per_leaf - 1) / per_leaf;
}
/* item 30: the binary tier has no graph — the edge working set is a
 * scan of the code slot pages instead (counted by the caller's slot
 * pages, which are the scan's own pages — no separate projection). */
static u64 vec_edge_pages_bin(u64 n_live){
    (void)n_live;
    return 0;
}
/* the db's own resident baseline (wal/index/catalog meta) is not the
 * vector engine's to count — reserve it as a fixed margin */
#define A_VEC_POOL_MARGIN 64u
static int vec_capacity_ok(const AVecIdx* x){
    u32 slots = a_pool_slots(x->pool);
    if (!slots) return 1;                      /* accessor unavailable */
    u64 beam = (u64)A_VEC_BEAM_U + A_VEC_L1_BEAM;
    u64 walk_n = (u64)x->n_live + 1 < beam ? (u64)x->n_live + 1 : beam;
    return vec_floor_pages(x) +
           (x->tier_binary ? vec_edge_pages_bin(walk_n)
                           : vec_edge_pages(walk_n)) +
           A_VEC_POOL_MARGIN <= (u64)slots;
}

static int vec_grow_pagetab(AVecIdx* x){
    if (x->npages + 1 > x->ptab_cap){
        u32 nc = x->ptab_cap ? x->ptab_cap * 2 : 16;
        if (nc < x->npages + 1) nc = x->npages + 1;
        u64* pt = (u64*)realloc(x->pagetab, (size_t)nc * sizeof(u64));
        if (!pt) return A_ERR_NOMEM;
        x->pagetab = pt;
        u64* ro = (u64*)realloc(x->row_of, (size_t)nc * x->sps * sizeof(u64));
        if (!ro) return A_ERR_NOMEM;
        x->row_of = ro;
        struct VPLoc* vl = (struct VPLoc*)realloc(x->vloc,
                                (size_t)nc * x->sps * sizeof(struct VPLoc));
        if (!vl) return A_ERR_NOMEM;
        x->vloc = vl;
        u8* cl = (u8*)realloc(x->clus, (size_t)nc * x->sps);
        if (!cl) return A_ERR_NOMEM;
        x->clus = cl;
        struct VBack* bk = (struct VBack*)realloc(x->back,
                                (size_t)nc * x->sps * sizeof(struct VBack));
        if (!bk) return A_ERR_NOMEM;
        x->back = bk;
        x->ptab_cap = nc;
    }
    return A_OK;
}

static int vec_push_free(AVecIdx* x, u64 slot){
    if (x->nfree == x->free_cap){
        u32 nc = x->free_cap ? x->free_cap * 2 : 256;
        u64* p = (u64*)realloc(x->freestk, nc * sizeof(u64));
        if (!p) return A_ERR_NOMEM;
        x->freestk = p; x->free_cap = nc;
    }
    x->freestk[x->nfree++] = slot;
    return A_OK;
}

/* register/extend a GC-root run for an allocated index page (code slot
 * pages and vpages both route through here) */
static int vec_reg_block(AVecIdx* x, u64 block){
    if (x->nruns &&
        x->runs[x->nruns-1].block + x->runs[x->nruns-1].n == block){
        u64 base = x->runs[x->nruns-1].block;
        a_gc_root_del(x->db, base);
        x->runs[x->nruns-1].n++;
        if (a_gc_root_add(x->db, base, x->runs[x->nruns-1].n)!=A_OK)
            return A_ERR_NOMEM;
    } else {
        if (x->nruns == x->runs_cap){
            u32 nc = x->runs_cap ? x->runs_cap * 2 : 8;
            struct VRun* p = (struct VRun*)realloc(x->runs, nc * sizeof *x->runs);
            if (!p) return A_ERR_NOMEM;
            x->runs = p; x->runs_cap = nc;
        }
        x->runs[x->nruns].block = block;
        x->runs[x->nruns].n = 1;
        x->nruns++;
        if (a_gc_root_add(x->db, block, 1)!=A_OK) return A_ERR_NOMEM;
    }
    return A_OK;
}

/* allocate one fresh slot page; register/extend the GC-root run */
static int vec_new_slot_page(AVecIdx* x){
    if (vec_grow_pagetab(x)!=A_OK) return A_ERR_NOMEM;
    u64 block;
    APage* pg = a_pool_alloc(x->pool, &block);
    if (!pg) return A_ERR_NOMEM;
    pg->h.magic = A_MAGIC_LEAF;    /* pool loader compatibility */
    pg->h.n = 0;
    pg->h.flags = 0;
    pg->h.depth = x->sps;
    pg->h.lsn = 0;
    pg->h.next = 0;
    a_pool_dirty(x->pool, pg, ++x->ver);
    a_pool_unpin(x->pool, pg);
    if (vec_reg_block(x, block)!=A_OK) return A_ERR_NOMEM;

    u32 page_idx = x->npages;          /* meta is page 0; this is the next */
    x->pagetab[page_idx] = block;
    x->npages++;

    /* the page's slots join the free stack (descending push: pops take
     * the page's slot 0 first). The slot bodies are zeroed and each
     * S_ROW stamped A_VEC_ROW_FREE: the PAGE BYTES stay self-consistent
     * with the engine's row_of[] mirror — the scan paths (item 30's
     * binary tier + item 31's PRE) learned the hard way that a
     * never-put slot's stale bytes read as (row 0, zero code) and the
     * estimator scores it NaN (0*(0/0)); liveness is row_of[]'s truth
     * either way, but the pages must not lie. */
    u64 base = (u64)(page_idx - 1) * x->sps;
    for (u32 j = x->sps; j > 0; j--){
        if (vec_push_free(x, base + (j - 1))!=A_OK) return A_ERR_NOMEM;
        x->row_of[base + (j - 1)] = A_VEC_ROW_FREE;
        x->vloc[base + (j - 1)] = (struct VPLoc){ A_U32_MAX_GUARD, 0, 0 };
        x->clus[base + (j - 1)] = A_VEC_CLS_NONE;
        memset(&x->back[base + (j - 1)], 0, sizeof(struct VBack));
        {
            u8* sb = (u8*)(void*)pg + A_VEC_HDR +
                      (size_t)(j - 1) * x->stride;
            memset(sb, 0, x->stride);
            memcpy(sb + S_ROW, &(u64){ A_VEC_ROW_FREE }, 8);
        }
    }
    return A_OK;
}

/* ======================= vpage-resident FP16 (wave 3) ======================= */

/* open a fresh vpage and take the held pin that keeps it resident for
 * the index's lifetime (pool_load refuses VPG1 magics — see file hdr) */
static int vec_vp_new(AVecIdx* x){
    if (x->vp_n == x->vp_cap){
        u32 nc = x->vp_cap ? x->vp_cap * 2 : 8;
        u64* nb = (u64*)realloc(x->vp_blocks, nc * sizeof(u64));
        if (!nb) return A_ERR_NOMEM;
        x->vp_blocks = nb;
        APage** npg = (APage**)realloc(x->vp_pg, nc * sizeof(APage*));
        if (!npg) return A_ERR_NOMEM;
        x->vp_pg = npg;
        x->vp_cap = nc;
    }
    u64 block;
    APage* held = a_pool_alloc(x->pool, &block);
    if (!held) return A_ERR_NOMEM;
    /* a_vpage_init re-pins the same cached page, zeroes it, stamps the
     * vpage magic/CRC and marks it dirty; our alloc pin stays held */
    if (a_vpage_init(x->pool, block)!=A_OK){
        a_pool_unpin(x->pool, held);
        return A_ERR_IO;
    }
    if (vec_reg_block(x, block)!=A_OK){
        a_pool_unpin(x->pool, held);
        return A_ERR_NOMEM;
    }
    x->vp_blocks[x->vp_n] = block;
    x->vp_pg[x->vp_n] = held;
    x->vp_cur = x->vp_n;
    x->vp_n++;
    return A_OK;
}

/* store one FP16 rerank vector (2*d_eff bytes) as an inline vpage value;
 * rolls to a fresh vpage when the open one is full. NOTE: a_vpage_put
 * returns the NEW SLOT ID (>= 0) as its status — success is any
 * non-negative rc, errors are negative */
static int vec_f16_store(AVecIdx* x, u64 slot, const u16* f16){
    u32 vlen = 2 * x->deff;
    if (vlen > A_VPAGE_MAX_INLINE) return A_ERR_TOOBIG;
    for (;;){
        if (x->vp_n == 0 && vec_vp_new(x)!=A_OK) return A_ERR_NOMEM;
        u16 vs;
        int rc = a_vpage_put(x->pool, x->vp_blocks[x->vp_cur], f16, vlen, &vs);
        if (rc >= 0){
            x->vloc[slot] = (struct VPLoc){ x->vp_cur, vs, 0 };
            return A_OK;
        }
        if (rc != A_ERR_TOOBIG) return rc;
        if (vec_vp_new(x)!=A_OK) return A_ERR_NOMEM;   /* page full: roll */
    }
}

/* tombstone the vpage value of a freed engine slot */
static void vec_f16_drop(AVecIdx* x, u64 slot){
    if (x->vloc[slot].blk >= x->vp_n) return;
    (void)a_vpage_del(x->pool, x->vp_blocks[x->vloc[slot].blk],
                      x->vloc[slot].slot);
    x->vloc[slot] = (struct VPLoc){ A_U32_MAX_GUARD, 0, 0 };
}

/* the FP16 bytes of a stored vector, read straight from the resident
 * vpage image (no pin, no copy — the kernel decodes in-register) */
static const u8* vec_f16_at(const AVecIdx* x, u64 slot, u32* len_out){
    if (slot >= (u64)(x->npages - 1) * x->sps) return NULL;
    struct VPLoc lc = x->vloc[slot];
    if (lc.blk >= x->vp_n) return NULL;
    APage* pg = x->vp_pg[lc.blk];
    u16 off, len;
    memcpy(&off, pg->body + (size_t)lc.slot * A_VPAGE_SLOT, 2);
    memcpy(&len, pg->body + (size_t)lc.slot * A_VPAGE_SLOT + 2, 2);
    if (len == 0 || len == A_VPAGE_CONT) return NULL;   /* tombstone */
    if (len_out) *len_out = len;
    return (const u8*)(const void*)pg + off;
}

/* write the cluster byte into the slot (alongside the RaBitQ code);
 * the in-memory mirror is the hot-path read */
static void vec_clus_write(AVecIdx* x, u64 slot, u8 c){
    x->clus[slot] = c;
    u32 off;
    APage* pg = vec_pin_slot(x, slot, &off, NULL);
    if (!pg) return;                       /* mirror already updated */
    u32 scl = vec_scl(x);
    if (off + scl < A_PAGE_SIZE)
        ((u8*)(void*)pg)[off + scl] = c;
    a_pool_dirty(x->pool, pg, ++x->ver);
    a_pool_unpin(x->pool, pg);
}

/* ======================= commit batching ======================= */

typedef struct VOps { AWalOp op[A_MAX_OPS]; u32 n; } VOps;

static int vec_flush(AVecIdx* x, VOps* o){
    if (!o->n) return A_OK;
    int rc = a_db_commit(x->db, o->n, o->op, NULL);
    if (rc == A_ERR_IO)   /* raft-mode db (no own WAL): the caller's raft
                           * log owns durability; local version still bumps */
        rc = a_db_apply(x->db, 0, o->n, o->op);
    o->n = 0;
    return rc;
}

static int vec_op(AVecIdx* x, VOps* o, u8 op, u64 k, u64 v){
    if (o->n == A_MAX_OPS){
        int rc = vec_flush(x, o);
        if (rc != A_OK) return rc;
    }
    memset(&o->op[o->n], 0, sizeof(AWalOp));
    o->op[o->n].op = op;
    o->op[o->n].k = k;
    o->op[o->n].v = v;
    o->n++;
    return A_OK;
}

static u32 vec_indeg_get(AVecIdx* x, u64 row){
    u64 v = 0;
    (void)a_hmap_get(x->indeg, row, &v);
    return (u32)v;
}
static void vec_indeg_add(AVecIdx* x, u64 row, i32 d){
    u64 v = vec_indeg_get(x, row);
    if ((i64)v + d < 0) v = 0;
    else v = (u64)((i64)v + d);
    a_hmap_put(x->indeg, row, v);
}

/* wave-3 reverse adjacency: record that `owner` holds an edge into the
 * node at engine slot `slot` (bounded ring, overwrite-oldest). The
 * walk's expansion admits back-edge owners, making the graph
 * effectively undirected for reachability. */
static void vec_back_add(AVecIdx* x, u64 slot, u64 owner){
    struct VBack* b = &x->back[slot];
    b->o[b->n % A_VEC_BACK_N] = owner;
    b->n++;
}

/* ======================= edge rows ======================= */

static u64 vec_edge_key(AVecIdx* x, u32 layer, u64 node, u32 idx){
    u8 tk[16];
    a_put_le64(tk, ((u64)layer << 63) | node);
    a_put_le64(tk + 8, idx);
    return a_catalog_fold_key(x->table_id, tk, 16) & A_VEC_ROOT_MASK;
}

/* one node's neighbor list: rows are contiguous from idx 0, so the
 * first A_ERR_NOTFOUND ends the list. EVERY other rc (pool wedge, IO)
 * is a real failure: it lands in *err (sticky, first wins) and ends
 * the read — the 4A fail-loudly law. Pre-4A any failure read as
 * end-of-list and the graph silently fragmented (B19). */
static u32 vec_nbrs(AVecIdx* x, u32 layer, u64 node, u64* out, u32 cap,
                    int* err){
    u32 n = 0;
    u32 maxn = layer ? A_VEC_M1 : A_VEC_M0;
    for (u32 i = 0; i < maxn && n < cap; i++){
        u64 v;
        int rc = a_db_get(x->db, vec_edge_key(x, layer, node, i), &v, 0);
        if (rc == A_OK){
            if (v != node) out[n++] = v;
            continue;
        }
        if (rc != A_ERR_NOTFOUND && err && !*err) *err = rc;
        break;
    }
    return n;
}

/* ======================= rotation & quantization ======================= */

/* v (dim f32) -> out[deff]: out = D2 * WHT_P * D1 * v (zero padded) */
static void vec_rotate(AVecIdx* x, const f32* v, f32* out, f32* scratch){
    memset(scratch, 0, x->p2 * sizeof(f32));
    for (u32 i = 0; i < x->dim; i++)
        scratch[i] = x->sgn1[i] > 0 ? v[i] : -v[i];
    (void)a_jit_vec_wht(scratch, x->p2);   /* p2 is pow2 by construction */
    for (u32 i = 0; i < x->deff; i++)
        out[i] = x->sgn2[i] > 0 ? scratch[i] : -scratch[i];
}

/* quantize the rotated UNIT vector t into the code body. `code` points at
 * the slot's r field (slot + 8): r@0, nrm@4 (caller writes), mbar@8+4k,
 * planes@8+4*rank, ip@8+4*rank+rank*cb — the exact layout the kernels
 * read. Deterministic f32 scalar math; mirrors the estimator (see
 * jit_vec.c's header).
 *
 * 0.0.2 item 29 (SAQ-informed): ip = <uu, u> — the exact alignment of
 * the additive reconstruction uu = sum_k mbar_k*sign_k with the level-0
 * residual u, accumulated per level against the UNMODIFIED u (a copy
 * of the level-0 residual is kept; level k's running residual is u^k,
 * not u). The kernels divide the code inner product by ip (RaBitQ's
 * unbiased estimator; see the ESTIMATOR section). The degenerate
 * u ~ 0 (rotated vector parallel to the ones axis) leaves ip at 0:
 * guarded to 1.0 — the numerator is 0 there too, so the estimate
 * degenerates to the exact r*e component instead of a division by
 * zero (the finite-envelope law: no inf/NaN may reach the kernels). */
static void vec_quantize(AVecIdx* x, const f32* t, u8* code){
    u32 deff = x->deff, rank = x->rank, cb = x->cb;
    f32 inv_sq = 1.0f / sqrtf((f32)deff);
    f32 inv_d  = 1.0f / (f32)deff;
    f32 sum = 0.0f;
    for (u32 i = 0; i < deff; i++) sum += t[i];
    f32 r = sum * inv_sq;
    memcpy(code, &r, 4);                       /* r @ code+0 */

    f32 rr = r * inv_sq;                       /* r * e_i */
    f32 u[A_VEC_MAX_DEFF];
    f32 u0[A_VEC_MAX_DEFF];                    /* item 29: the level-0
                                                * residual, for ip */
    f32 abs_sum = 0.0f;
    for (u32 i = 0; i < deff; i++){
        f32 ui = t[i] - rr;
        u[i] = ui;
        u0[i] = ui;
        abs_sum += fabsf(ui);
    }
    f32 m = abs_sum * inv_d;                   /* mbar[0] */
    memcpy(code + 8, &m, 4);                   /* mbar @ code+8+4k */
    u8* planes = code + 8 + 4*rank;
    memset(planes, 0, rank * cb);
    for (u32 i = 0; i < deff; i++)
        if (u[i] >= 0.0f) planes[i >> 3] |= (u8)(1u << (i & 7));
    /* item 29: level 0's alignment term is exact by construction —
     * sum(sign(u)*u) = sum|u| = d_eff*mbar[0] */
    f32 ip_acc = m * abs_sum;
    for (u32 k = 1; k < rank; k++){
        f32 abs2 = 0.0f;
        for (u32 i = 0; i < deff; i++){
            u32 bit = (u32)(planes[(k-1)*cb + (i >> 3)] >> (i & 7)) & 1u;
            u[i] -= bit ? m : -m;
            abs2 += fabsf(u[i]);
        }
        m = abs2 * inv_d;                      /* mbar[k] */
        memcpy(code + 8 + 4*k, &m, 4);
        for (u32 i = 0; i < deff; i++)
            if (u[i] >= 0.0f) planes[k*cb + (i >> 3)] |= (u8)(1u << (i & 7));
        /* alignment of level k's signs with the level-0 residual */
        f32 dir = 0.0f;
        for (u32 i = 0; i < deff; i++){
            u32 bit = (u32)(planes[k*cb + (i >> 3)] >> (i & 7)) & 1u;
            dir += bit ? u0[i] : -u0[i];
        }
        ip_acc += m * dir;
    }
    /* the guard covers ip == 0 (u ~ 0: rotated vector parallel to the
     * ones axis — numerator is 0 there too) and any non-finite/negative
     * accident: 1.0 degenerates the division to the exact r*e part */
    if (!(ip_acc > 1e-30f)) ip_acc = 1.0f;
    memcpy(planes + rank * cb, &ip_acc, 4);    /* ip @ code+8+4*rank+rank*cb */

    /* ---- item 33: the Matryoshka coarse prefix (a self-contained
     * rank-1 code of the rotated unit vector's FIRST dc = deff/4
     * dims — the SAQ progressive-approximation property as storage).
     * Region layout = the RANK-1 KERNEL CONTRACT (dim = dc, rank = 1;
     * ip AFTER the planes — the item-29 layout):
     *   +0 r_c   +4 rho (the prefix norm — "the stored vector")
     *   +8 mbar_c   +12 planes_c (cbc bytes)   +12+cbc ip_c
     *   +16+cbc nrm (the FULL vector's norm — the scan's full-distance
     *   key needs it; the prefix code alone only knows rho).
     * Deterministic f32, same envelope guards. */
    if (x->mat){
        u32 dc = x->dc;
        u8* cr = planes + rank * cb + 4;      /* the coarse region base */
        f32 rho2 = 0.0f;
        for (u32 i = 0; i < dc; i++) rho2 += t[i] * t[i];
        f32 rho = sqrtf(rho2);
        if (!(rho > 1e-30f)) rho = 1.0f;      /* degenerate prefix */
        f32 inv_rho = 1.0f / rho;
        f32 r_c = 0.0f;
        for (u32 i = 0; i < dc; i++) r_c += t[i] * inv_rho;
        r_c *= 1.0f / sqrtf((f32)dc);
        memcpy(cr, &r_c, 4);
        memcpy(cr + 4, &rho, 4);
        f32 rr_c = r_c / sqrtf((f32)dc);
        f32 abs_c = 0.0f;
        for (u32 i = 0; i < dc; i++){
            f32 ui = t[i] * inv_rho - rr_c;
            abs_c += fabsf(ui);
            if (ui >= 0.0f) cr[12 + (i >> 3)] |= (u8)(1u << (i & 7));
        }
        f32 mb_c = abs_c / (f32)dc;
        memcpy(cr + 8, &mb_c, 4);
        f32 ip_c = mb_c * abs_c;              /* level-0-only alignment */
        if (!(ip_c > 1e-30f)) ip_c = 1.0f;
        memcpy(cr + 12 + x->cbc, &ip_c, 4);
        /* the full norm tail (the scan's key scalar): the caller has
         * already stored nrm at code+4 — copy it into the tail */
        f32 nrm_full;
        memcpy(&nrm_full, code + 4, 4);
        memcpy(cr + 16 + x->cbc, &nrm_full, 4);
    }
}

/* exact fp16-space L2 between two stored slots (build-time decisions);
 * the FP16 bytes come straight from the vpage images (wave 3). 4A: an
 * unreadable live slot is CORRUPT — the caller fails loudly (pre-4A it
 * scored 0.0 and quietly "won" every link decision). */
static int vec_dist_slots(AVecIdx* x, u64 sa, u64 sb, f32* out){
    f32 va[A_VEC_MAX_DEFF], vb[A_VEC_MAX_DEFF];
    const u8* fa = vec_f16_at(x, sa, NULL);
    const u8* fb = vec_f16_at(x, sb, NULL);
    if (!fa || !fb) return A_ERR_CORRUPT;
    for (u32 i = 0; i < x->dim; i++){
        u16 ha, hb;
        memcpy(&ha, fa + 2*i, 2);
        memcpy(&hb, fb + 2*i, 2);
        va[i] = a_jit_vec_f16dec_c(ha);
        vb[i] = a_jit_vec_f16dec_c(hb);
    }
    f32 acc = 0.0f;
    for (u32 i = 0; i < x->dim; i++){
        f32 d = va[i] - vb[i];
        acc += d * d;
    }
    *out = acc;
    return A_OK;
}

/* ======================= the greedy walk (shared) ======================= */

typedef struct VCand { f32 est; u64 row; u8 exp; } VCand;
typedef struct VRes  { f32 est; u64 row; } VRes;

typedef struct VScan {
    AVecIdx* x;
    const f32* qr;
    u64* vis;                    /* open addressing, row+1 keyed */
    u64 vmask;
    u32 nvis, vis_cap;
    VCand* cand; u32 ncand, beam;
    VRes* res;  u32 nres,  rw;
    int filtered, twohop;
    int err;                     /* 4A fail-loudly law: first storage
                                   * failure seen by the walk (sticky);
                                   * 0 = clean. Pre-4A the walk read a
                                   * failed edge row as end-of-list and
                                   * a failed pin as est 0.0 — B19's
                                   * silent random-recall class. */
    u64 mask, match;
    u64 skip;                    /* excluded row id (the inserting node) */
    const u8* ivf_bm;            /* wave 3: 32-byte probed-cluster bitmap,
                                  * NULL = no IVF pruning (build walks, L1
                                  * navigation, probe-disabled searches) */
} VScan;

static int vec_seen(VScan* s, u64 row){
    u64 i = a_hash_mix64(row) & s->vmask;
    while (s->vis[i]){
        if (s->vis[i] == row + 1) return 1;
        i = (i + 1) & s->vmask;
    }
    return 0;
}
static void vec_mark(VScan* s, u64 row){
    if (s->nvis >= s->vis_cap) return;    /* bounded, deterministic stop */
    u64 i = a_hash_mix64(row) & s->vmask;
    while (s->vis[i]) i = (i + 1) & s->vmask;
    s->vis[i] = row + 1;
    s->nvis++;
}

/* total order on candidates: est asc, row id asc */
static int vec_ord(f32 ea, u64 ra, f32 eb, u64 rb){
    if (ea != eb) return ea < eb;
    return ra < rb;
}

static void vec_cand_push(VScan* s, f32 est, u64 row){
    if (s->ncand < s->beam){
        s->cand[s->ncand++] = (VCand){ est, row, 0 };
        return;
    }
    /* full: evict the worst when the newcomer beats it */
    u32 w = 0;
    for (u32 i = 1; i < s->ncand; i++)
        if (vec_ord(s->cand[w].est, s->cand[w].row, s->cand[i].est, s->cand[i].row))
            w = i;                                   /* w = worst index */
    if (vec_ord(s->cand[w].est, s->cand[w].row, est, row)) return;
    s->cand[w] = (VCand){ est, row, 0 };
}

static void vec_res_push(VScan* s, f32 est, u64 row){
    if (s->nres < s->rw){
        s->res[s->nres++] = (VRes){ est, row };
        return;
    }
    u32 w = 0;
    for (u32 i = 1; i < s->nres; i++)
        if (vec_ord(s->res[w].est, s->res[w].row, s->res[i].est, s->res[i].row))
            w = i;
    if (vec_ord(s->res[w].est, s->res[w].row, est, row)) return;
    s->res[w] = (VRes){ est, row };
}

/* worst element of a full res pool, for the walk stop rule */
static VRes* vec_res_worst(VScan* s){
    u32 w = 0;
    for (u32 i = 1; i < s->nres; i++)
        if (vec_ord(s->res[w].est, s->res[w].row, s->res[i].est, s->res[i].row))
            w = i;
    return &s->res[w];
}

static int vec_pass(VScan* s, u64 row){
    return !s->filtered || ((row & s->mask) == s->match);
}

/* probed-cluster bitmap test */
static int vec_probed(const u8* bm, u8 c){
    return (u32)(bm[c >> 3] >> (c & 7)) & 1u;
}

/* estimate one live row's code. slotv = live-map value (slot + 1).
 * A failed slot pin is a storage failure (pool wedge / IO): it lands
 * in *err and scores 0.0 — the caller fails loudly, never silently. */
static f32 vec_est_slot(AVecIdx* x, const f32* qr, u64 slotv, int* err){
    u32 off;
    int rc = A_OK;
    APage* pg = vec_pin_slot(x, slotv - 1, &off, &rc);
    if (!pg){
        if (rc != A_ERR_NOTFOUND && err && !*err) *err = rc ? rc : A_ERR_IO;
        return 0.0f;
    }
    f32 e = x->krq((const u8*)pg + off + S_R, qr, x->dim, x->rank);
    a_pool_unpin(x->pool, pg);
    x->stat_est++;
    return e;
}

/* admit one node. ALL live nodes navigate (join the candidate beam —
 * ACORN traverses the full graph); only passing ones join the rerank
 * pool. Depth < A_VEC_HARVEST_DEPTH on a failing node also harvests its
 * own neighbor list (ACORN two-hop): every harvested neighbor joins the
 * beam (so the walk's frontier is never consumed by the harvest),
 * passing ones join the pool too, and the harvest recurses while the
 * node fails and depth remains.
 *
 * Wave 3: when the scan carries an IVF probe bitmap, a node outside the
 * probed clusters is skipped BEFORE the estimator kernel — the k/n
 * candidate-pool pruning; it never navigates, pools or harvests. */
#define A_VEC_HARVEST_DEPTH 2

static void vec_admit1(VScan* s, u64 row, int depth){
    if (row == s->skip) return;
    AVecIdx* x = s->x;
    u64 slotv;
    if (a_hmap_get(x->live, row, &slotv)!=A_OK) return;   /* not live */
    if (s->ivf_bm && !vec_probed(s->ivf_bm, x->clus[slotv - 1])) return;
    f32 est = vec_est_slot(x, s->qr, slotv, &s->err);
    if (vec_pass(s, row)){
        vec_cand_push(s, est, row);
        vec_res_push(s, est, row);
        if (s->err) return;               /* loud: stop admitting */
        return;
    }
    vec_cand_push(s, est, row);            /* failing: still navigates */
    if (s->err) return;
    if (depth >= A_VEC_HARVEST_DEPTH || !s->twohop) return;
    u64 nb[A_VEC_M0];
    u32 n = vec_nbrs(x, 0, row, nb, A_VEC_M0, &s->err);
    for (u32 i = 0; i < n; i++){
        u64 w = nb[i];
        if (w == s->skip) continue;
        if (vec_seen(s, w)) continue;
        vec_mark(s, w);
        vec_admit1(s, w, depth + 1);       /* beam (+ pool if passing) */
    }
}

static void vec_admit(VScan* s, u64 row){
    vec_admit1(s, row, 0);
}

/* best-first greedy walk from several starts over `layer` edges. The
 * starts share one visited set and beam; deterministic order. */
static void vec_walk(VScan* s, const u64* starts, u32 nstarts, u32 layer){
    for (u32 i = 0; i < nstarts; i++){
        if (starts[i] == A_VEC_ROW_FREE) continue;
        if (vec_seen(s, starts[i])) continue;
        vec_mark(s, starts[i]);
        vec_admit(s, starts[i]);
    }
    for (;;){
        if (s->err) break;                 /* 4A: loud, never silent */
        if (s->nvis >= s->vis_cap) break;
        u32 best = 0xFFFFFFFFu;
        for (u32 i = 0; i < s->ncand; i++){
            if (s->cand[i].exp) continue;
            if (best == 0xFFFFFFFFu ||
                vec_ord(s->cand[i].est, s->cand[i].row,
                        s->cand[best].est, s->cand[best].row))
                best = i;
        }
        if (best == 0xFFFFFFFFu) break;
        if (s->nres == s->rw){
            VRes* w = vec_res_worst(s);
            if (vec_ord(w->est, w->row, s->cand[best].est, s->cand[best].row))
                break;                    /* cannot improve a full pool */
        }
        s->cand[best].exp = 1;
        u64 c = s->cand[best].row;
        AVecIdx* x = s->x;
        u64 nb[A_VEC_M0];
        u32 n = vec_nbrs(x, layer, c, nb, A_VEC_M0, &s->err);
        if (s->err) break;
        for (u32 i = 0; i < n; i++){
            if (vec_seen(s, nb[i])) continue;
            vec_mark(s, nb[i]);
            vec_admit(s, nb[i]);
        }
        /* wave-3 reverse hop: admit the node's back-edge owners (the
         * bounded reverse-adjacency ring) — a node whose every in-edge
         * lives inside a directed pocket is still reachable through any
         * of its forward-link targets, which are exactly the nodes that
         * record it in their rings. One hmap get + <= A_VEC_BACK_N
         * admits per expansion. */
        {
            u64 cslotv;
            if (a_hmap_get(x->live, c, &cslotv)==A_OK){
                struct VBack* b = &x->back[cslotv - 1];
                u32 bn = b->n < A_VEC_BACK_N ? b->n : A_VEC_BACK_N;
                for (u32 i = 0; i < bn; i++){
                    u64 w = b->o[i];
                    if (w == A_VEC_ROW_FREE || vec_seen(s, w)) continue;
                    vec_mark(s, w);
                    vec_admit(s, w);
                }
            }
        }
    }
}

/* per-call scan scratch: one struct + one visited table (wsp — the WHT
 * scratch, p2 floats — is allocated separately by the owner since p2 can
 * exceed d_eff) */
typedef struct VScratch {
    VScan   s;
    u64*    vis;
    VCand   cand[A_VEC_BEAM_F + 8];
    VRes    res[A_VEC_RW + 8];
    f32     qr[A_VEC_MAX_DEFF];
} VScratch;

static VScratch* vec_scratch_new(AVecIdx* x){
    VScratch* sc = (VScratch*)malloc(sizeof(VScratch));
    if (!sc) return NULL;
    sc->vis = (u64*)calloc((size_t)1 << A_VEC_VIS_BITS, sizeof(u64));
    if (!sc->vis){ free(sc); return NULL; }
    sc->s.vis = sc->vis;
    sc->s.vmask = ((u64)1 << A_VEC_VIS_BITS) - 1;
    sc->s.vis_cap = ((u32)1 << A_VEC_VIS_BITS) - 4;
    sc->s.cand = sc->cand;
    sc->s.res = sc->res;
    sc->s.qr = sc->qr;
    sc->s.x = x;
    sc->s.err = 0;      /* 4A: scratch is malloc'd — the sticky walk error
                         * starts clean (vec_link reads it before any
                         * vec_build_topk reset on the corpus's first put) */
    return sc;
}

static void vec_scratch_free(VScratch* sc, f32* wsp){
    if (sc){ free(sc->vis); free(sc); }
    free(wsp);
}

/* ======================= lifecycle ======================= */

int a_vec_open(ADb* db, ACatalog* cat, u64 table_id, u32 dim,
               u32 rank_bits, u64 capacity_hint, u64 seed, AVecIdx** out){
    return a_vec_open2(db, cat, table_id, dim, rank_bits, capacity_hint,
                       seed, 0, out);
}

int a_vec_open2(ADb* db, ACatalog* cat, u64 table_id, u32 dim,
                u32 rank_bits, u64 capacity_hint, u64 seed, u32 flags,
                AVecIdx** out){
    if (!out) return A_ERR_CORRUPT;
    *out = NULL;
    if (!db) return A_ERR_IO;
    if (dim == 0 || dim > A_VEC_MAX_DIM) return A_ERR_CORRUPT;
    if (rank_bits < 1 || rank_bits > 4) return A_ERR_CORRUPT;
    if (table_id == 0 || table_id >= (1ull << 24)) return A_ERR_CORRUPT;
    if (flags & ~(A_VEC_OPEN_BINARY | A_VEC_OPEN_MATRYOSHKA))
        return A_ERR_CORRUPT;
    if (capacity_hint == 0) capacity_hint = 1;
    if (capacity_hint > (1ull << 32)) return A_ERR_TOOBIG;

    ATree* tree = a_db_tree(db);
    if (!tree || !tree->pool) return A_ERR_IO;

    AVecIdx* x = (AVecIdx*)calloc(1, sizeof(AVecIdx));
    if (!x) return A_ERR_NOMEM;
    x->db = db;
    x->pool = tree->pool;
    x->cat = cat;
    x->table_id = table_id;
    x->seed = seed;
    x->dim = dim;
    x->deff = (dim + 7) & ~7u;
    x->p2 = 1; while (x->p2 < dim) x->p2 <<= 1;
    x->rank = rank_bits;
    x->cb = ((dim + 63) / 64) * 8;
    x->tier_binary = (flags & A_VEC_OPEN_BINARY) ? 1 : 0;
    x->mat = (flags & A_VEC_OPEN_MATRYOSHKA) ? 1 : 0;
    if (x->mat){
        /* the 1/4-dim prefix must be SIMD-lane aligned: the coarse
         * kernel processes deff_c = round-up-8(dc) lanes and reads
         * q_rot's prefix directly — a padded gap would contaminate
         * the sign sums with the NEXT dims of the full rotation */
        if (x->deff % 32 != 0){
            free(x);
            return A_ERR_TOOBIG;
        }
        x->dc = x->deff / 4;
        x->cbc = ((x->dc + 63) / 64) * 8;
    }
    /* wave-3 slot layout + item 29's ip scalar + item 33's coarse
     * region: row, r, nrm, mbar[], planes[], ip, [coarse prefix:
     * r_c, rho, mbar_c, ip_c, planes_c, nrm], clus byte — the FP16
     * vector lives in a vpage slot, not the slot tail */
    u32 scl = 16 + 4*rank_bits + rank_bits*x->cb + 4
              + (x->mat ? 16 + x->cbc + 4 : 0);
    x->stride = (scl + 1 + 7) & ~7u;
    if (A_VEC_HDR + x->stride > A_PAGE_SIZE){ free(x); return A_ERR_TOOBIG; }
    x->sps = (A_PAGE_SIZE - A_VEC_HDR) / x->stride;
    if (x->sps == 0){ free(x); return A_ERR_TOOBIG; }
    x->vp_cur = 0;               /* no vpage yet (vp_n == 0) */
    x->par_threads = 1;          /* serial until a pool is wired in */

    /* 4A capacity law, open-time half: the capacity hint is the
     * caller's claimed corpus size, and the PINNED vpage floor that
     * corpus implies (every vpage holds a lifetime pin — pool_load
     * refuses VPG1; ~d_eff*2 bytes per vector, vlen+A_VPAGE_SLOT
     * bytes of page budget per value) must fit the pool's slots. A
     * corpus that cannot ever fit fails at OPEN, before a single page
     * is minted: the pre-4A engine accepted it and wedged/crawled
     * instead (the operator's 150K/512d run "wedged after two hours"). */
    {
        u32 slots = a_pool_slots(x->pool);
        if (slots){
            u32 vlen = 2 * x->deff;
            u64 vpc = (A_PAGE_SIZE - A_VPAGE_HDR) /
                      ((u64)vlen + A_VPAGE_SLOT);
            if (vpc == 0) vpc = 1;
            u64 floor = (capacity_hint + vpc - 1) / vpc + 2;
            if (floor > (u64)slots){ free(x); return A_ERR_TOOBIG; }
        }
    }

    x->sgn1 = (i8*)malloc(2 * x->deff);
    x->live = a_hmap_new(1024);
    x->indeg = a_hmap_new(1024);
    if (!x->sgn1 || !x->live || !x->indeg){
        free(x->sgn1); a_hmap_free(x->live); a_hmap_free(x->indeg); free(x);
        return A_ERR_NOMEM;
    }
    x->sgn2 = x->sgn1 + x->deff;
    ARng r = a_rng_seed(seed, 0xA1EC70ull);
    for (u32 i = 0; i < x->deff; i++){
        x->sgn1[i] = a_rng_below32(&r, 2) ? (i8)1 : (i8)-1;
        x->sgn2[i] = a_rng_below32(&r, 2) ? (i8)1 : (i8)-1;
    }

    /* page 0: the meta page (no slots) */
    x->runs = (struct VRun*)malloc(8 * sizeof(struct VRun));
    if (!x->runs){ a_vec_close(x); return A_ERR_NOMEM; }
    x->runs_cap = 8;
    if (vec_grow_pagetab(x)!=A_OK){ a_vec_close(x); return A_ERR_NOMEM; }
    {
        u64 block;
        APage* pg = a_pool_alloc(x->pool, &block);
        if (!pg){ a_vec_close(x); return A_ERR_NOMEM; }
        pg->h.magic = A_MAGIC_LEAF;
        pg->h.n = 0; pg->h.flags = 0; pg->h.depth = 0;
        pg->h.lsn = 0; pg->h.next = 0;
        u8* b = (u8*)pg;
        a_put_le32(b + M_DIM, dim);
        a_put_le32(b + M_RANK, rank_bits);
        a_put_le64(b + M_SEED, seed);
        a_put_le32(b + M_DEFF, x->deff);
        a_put_le32(b + M_CB, x->cb);
        a_put_le32(b + M_STRIDE, x->stride);
        a_put_le32(b + M_SPS, x->sps);
        memcpy(b + M_SGN, x->sgn1, 2 * x->deff);
        a_put_le32(b + M_IVFK(x), 0);            /* wave 3: untrained */
        a_put_le32(b + M_IVFNP(x), 0);
        a_put_le32(b + M_IVFTR(x), 0);
        a_put_le32(b + M_VERS(x), A_VEC_LAYOUT_VERS);  /* item 29 */
        a_pool_dirty(x->pool, pg, ++x->ver);
        a_pool_unpin(x->pool, pg);
        x->pagetab[0] = block;
        x->meta_block = block;
        x->npages = 1;
        if (a_gc_root_add(x->db, block, 1)!=A_OK){ a_vec_close(x); return A_ERR_NOMEM; }
        x->runs[0].block = block; x->runs[0].n = 1; x->nruns = 1;
    }

    /* preallocate slot pages for the capacity hint (bounded) */
    u64 want = (capacity_hint + x->sps - 1) / x->sps;
    if (want > A_VEC_PAGES_MAX) want = A_VEC_PAGES_MAX;
    for (u64 i = 0; i < want; i++){
        if (vec_new_slot_page(x)!=A_OK){ a_vec_close(x); return A_ERR_NOMEM; }
    }
    if (x->npages < 2 && vec_new_slot_page(x)!=A_OK){ a_vec_close(x); return A_ERR_NOMEM; }

    /* kernels: AVX2 JIT with the C fallback contract */
    x->metric = A_VEC_L2;
    if (a_jit_vec_rabitq(dim, rank_bits, &x->krq)!=A_OK || !x->krq)
        x->krq = a_jit_vec_rabitq_c;
    if (a_jit_vec_f16(dim, x->metric, &x->kf16)!=A_OK || !x->kf16)
        x->kf16 = a_jit_vec_f16_c;
    if (x->mat){
        /* the coarse-prefix kernel: baked for (dc, 1) — see the
         * struct comment for why krq cannot serve */
        if (a_jit_vec_rabitq(x->dc, 1, &x->krq_c)!=A_OK || !x->krq_c)
            x->krq_c = a_jit_vec_rabitq_c;
    }

    x->entry = A_VEC_ROW_FREE;
    x->entry_l1 = A_VEC_ROW_FREE;

    /* advisory catalog descriptor (best effort; DDL observability) */
    if (x->cat){
        u8 blob[64];
        u32 p = 0;
        a_put_le32(blob + p, 1);  p += 4;          /* format version */
        a_put_le32(blob + p, dim); p += 4;
        a_put_le32(blob + p, rank_bits); p += 4;
        a_put_le64(blob + p, seed); p += 8;
        a_put_le64(blob + p, x->meta_block); p += 8;
        a_put_le32(blob + p, x->npages); p += 4;
        a_put_le32(blob + p, x->nruns); p += 4;
        a_put_le64(blob + p, x->runs[0].block); p += 8;
        a_put_le64(blob + p, x->runs[0].n); p += 8;
        a_put_le32(blob + p, x->stride); p += 4;
        a_put_le32(blob + p, x->sps); p += 4;
        (void)a_catalog_put_meta(x->cat, table_id, A_CAT_META_INDEX, 0, blob, p);
    }

    *out = x;
    return A_OK;
}

void a_vec_close(AVecIdx* x){
    if (!x) return;
    for (u32 i = 0; i < x->nruns; i++)
        a_gc_root_del(x->db, x->runs[i].block);
    for (u32 i = 0; i < x->vp_n; i++)     /* release the held vpage pins */
        a_pool_unpin(x->pool, x->vp_pg[i]);
    a_hmap_free(x->live);
    a_hmap_free(x->indeg);
    free(x->sgn1);
    free(x->pagetab);
    free(x->runs);
    free(x->freestk);
    free(x->row_of);
    free(x->vloc);
    free(x->clus);
    free(x->back);
    free(x->vp_blocks);
    free(x->vp_pg);
    free(x->cen);
    free(x);
}

void a_vec_set_kernels(AVecIdx* x, AVecRabitQFn rq, AVecF16Fn f16){
    if (!x) return;
    if (rq) x->krq = rq;
    else if (a_jit_vec_rabitq(x->dim, x->rank, &x->krq)!=A_OK || !x->krq)
        x->krq = a_jit_vec_rabitq_c;
    /* item 33: the coarse kernel is engine-internal (baked for
     * (dc, 1)); a caller-supplied rq is baked for (dim, rank) and
     * must not serve the prefix pass. NULL re-resolves it the same
     * way open does. */
    if (x->mat &&
        (a_jit_vec_rabitq(x->dc, 1, &x->krq_c)!=A_OK || !x->krq_c))
        x->krq_c = a_jit_vec_rabitq_c;
    if (f16) x->kf16 = f16;
    else if (a_jit_vec_f16(x->dim, x->metric, &x->kf16)!=A_OK || !x->kf16)
        x->kf16 = a_jit_vec_f16_c;
}

u64 a_vec_page_run(AVecIdx* x, u32* n_pages_out){
    if (n_pages_out) *n_pages_out = 0;
    if (!x) return 0;
    u32 total = 0;
    for (u32 i = 0; i < x->nruns; i++) total += x->runs[i].n;
    if (n_pages_out) *n_pages_out = total;
    return x->nruns ? x->runs[0].block : 0;
}

/* item 29 diagnostics: the raw code + the rotation diagonals, so tests
 * can measure estimator error directly against the exact metric (the
 * biased-vs-unbiased comparison the SAQ-informed encoding claims). */
int a_vec_code_copy(AVecIdx* x, u64 row_id, u8* code_out, u32 cap,
                     i8* sgn1_out, i8* sgn2_out){
    if (!x) return A_ERR_IO;
    u32 clen = 12 + 4*x->rank + x->rank*x->cb;   /* r,nrm,mbar,planes,ip */
    if (code_out && cap < clen) return A_ERR_TOOBIG;
    u64 slotv;
    if (a_hmap_get(x->live, row_id, &slotv)!=A_OK) return A_ERR_NOTFOUND;
    if (code_out){
        u32 off;
        int rc = A_OK;
        APage* pg = vec_pin_slot(x, slotv - 1, &off, &rc);
        if (!pg) return rc ? rc : A_ERR_IO;
        memcpy(code_out, (const u8*)(const void*)pg + off + S_R, clen);
        a_pool_unpin(x->pool, pg);
    }
    if (sgn1_out) memcpy(sgn1_out, x->sgn1, x->deff);
    if (sgn2_out) memcpy(sgn2_out, x->sgn2, x->deff);
    return A_OK;
}

int a_vec_count(AVecIdx* x){
    return x ? (int)x->n_live : 0;
}

/* ======================= IVF-PQ coarse quantizer (wave 3) ======================= */

/* nearest trained centroid to v (dim f32) — ties to the lowest id */
static u8 vec_nearest_cen(AVecIdx* x, const f32* v){
    u32 best = 0;
    f32 bd = HUGE_VALF;
    for (u32 c = 0; c < x->ivf_k; c++){
        const f32* cc = x->cen + (size_t)c * x->dim;
        f32 acc = 0.0f;
        for (u32 i = 0; i < x->dim; i++){
            f32 d = v[i] - cc[i];
            acc += d * d;
        }
        if (acc < bd){ bd = acc; best = c; }
    }
    return (u8)best;
}

/* Train the coarse quantizer: seeded k-means (Lloyd, fixed iteration
 * cap with early convergence stop) over the FP16-decoded stored
 * vectors in engine-slot order; every live slot's cluster id is
 * written alongside its RaBitQ code and mirrored in x->clus.
 * Deterministic: the corpus and seed fix the point stream, the RNG
 * stream is seeded from the index seed, and every tie breaks low.
 * nprobe: probes per search (0 -> default 8); clamped to k. */
/* train the IVF coarse layer: gather every live stored vector (fp16
 * decoded exactly), then deterministic k-means — seeded distinct
 * picks from the index-seed-derived RNG stream, Lloyd iterations with
 * empty clusters reseeded from the farthest point, iteration-capped.
 * The trained centroids live in memory; every slot's cluster id is
 * stamped (vec_clus_write) so scans can pre-filter by probed
 * centroid. Same seed + same corpus => same partitioning, the
 * deterministic-simulation law for the vector engine. */
int a_vec_ivf_train(AVecIdx* x, u32 k, u32 nprobe){
    if (!x) return A_ERR_IO;
    if (k == 0) return A_ERR_CORRUPT;
    if (k > A_VEC_PQ_KMAX) return A_ERR_TOOBIG;
    if (x->npages < 2) return A_ERR_CORRUPT;
    u64 total = (u64)(x->npages - 1) * x->sps;
    u32 n = (u32)x->n_live;
    if (n == 0) return A_ERR_CORRUPT;
    u32 kk = k < n ? k : n;

    f32* pts = (f32*)malloc((size_t)n * x->dim * sizeof(f32));
    u64* sidx = (u64*)malloc((size_t)n * sizeof(u64));
    f32* cen = (f32*)calloc((size_t)kk * x->dim, sizeof(f32));
    f32* sum = (f32*)malloc((size_t)kk * x->dim * sizeof(f32));
    u32* cnt = (u32*)malloc((size_t)kk * sizeof(u32));
    u8* asn = (u8*)malloc(n);
    u8* taken = (u8*)calloc(n, 1);
    if (!pts || !sidx || !cen || !sum || !cnt || !asn || !taken){
        free(pts); free(sidx); free(cen); free(sum); free(cnt);
        free(asn); free(taken);
        return A_ERR_NOMEM;
    }

    /* gather the stored vectors (fp16 -> fp32, exact) in slot order */
    u32 m = 0;
    for (u64 s = 0; s < total; s++){
        if (x->row_of[s] == A_VEC_ROW_FREE) continue;
        const u8* f16 = vec_f16_at(x, s, NULL);
        if (!f16 || m >= n){
            free(pts); free(sidx); free(cen); free(sum); free(cnt);
            free(asn); free(taken);
            return A_ERR_CORRUPT;
        }
        f32* dst = pts + (size_t)m * x->dim;
        for (u32 i = 0; i < x->dim; i++){
            u16 h;
            memcpy(&h, f16 + 2*i, 2);
            dst[i] = a_jit_vec_f16dec_c(h);
        }
        sidx[m] = s;
        m++;
    }
    if (m != n){
        free(pts); free(sidx); free(cen); free(sum); free(cnt);
        free(asn); free(taken);
        return A_ERR_CORRUPT;
    }

    /* seeded init: k distinct picks from the index-seeded RNG stream,
     * stride-deduplicated; the corpus order is already RNG-shuffled */
    ARng r = a_rng_seed(x->seed ^ 0x11F5CA1Eull, 0x5CA1A7ull);
    for (u32 c = 0; c < kk; c++){
        u32 pick = a_rng_below32(&r, n);
        while (taken[pick]) pick = (pick + 1) % n;
        taken[pick] = 1;
        memcpy(cen + (size_t)c * x->dim, pts + (size_t)pick * x->dim,
               (size_t)x->dim * sizeof(f32));
    }
    free(taken);
    taken = NULL;

    /* Lloyd iterations: assignment -> mean update; empty clusters
     * reseed from the current farthest point (deterministic first) */
    memset(asn, A_VEC_CLS_NONE, n);
    u32 iters = 0;
    u32 moved = 1;
    while (moved && iters < A_VEC_IVF_ITERS){
        iters++;
        memset(sum, 0, (size_t)kk * x->dim * sizeof(f32));
        memset(cnt, 0, (size_t)kk * sizeof(u32));
        moved = 0;
        f32 far_d = -1.0f;
        u32 far_p = 0;
        for (u32 p = 0; p < n; p++){
            const f32* v = pts + (size_t)p * x->dim;
            u32 best = 0;
            f32 bd = HUGE_VALF;
            for (u32 c = 0; c < kk; c++){
                const f32* cc = cen + (size_t)c * x->dim;
                f32 acc = 0.0f;
                for (u32 i = 0; i < x->dim; i++){
                    f32 d = v[i] - cc[i];
                    acc += d * d;
                }
                if (acc < bd){ bd = acc; best = c; }
            }
            if (asn[p] != (u8)best){ asn[p] = (u8)best; moved = 1; }
            if (bd > far_d){ far_d = bd; far_p = p; }
            cnt[best]++;
            f32* sm = sum + (size_t)best * x->dim;
            for (u32 i = 0; i < x->dim; i++) sm[i] += v[i];
        }
        for (u32 c = 0; c < kk; c++){
            f32* cc = cen + (size_t)c * x->dim;
            if (cnt[c] == 0){
                if (far_d >= 0.0f){
                    memcpy(cc, pts + (size_t)far_p * x->dim,
                           (size_t)x->dim * sizeof(f32));
                }
                continue;
            }
            f32 inv = 1.0f / (f32)cnt[c];
            for (u32 i = 0; i < x->dim; i++)
                cc[i] = sum[(size_t)c * x->dim + i] * inv;
        }
    }

    /* commit: cluster ids into the slots (alongside the codes) */
    for (u32 p = 0; p < n; p++)
        vec_clus_write(x, sidx[p], asn[p]);

    free(x->cen);
    x->cen = cen;
    x->ivf_k = kk;
    x->ivf_trained = 1;
    x->ivf_nprobe = nprobe ? nprobe : 8;
    if (x->ivf_nprobe > kk) x->ivf_nprobe = kk;
    free(pts); free(sidx); free(sum); free(cnt); free(asn);

    /* self-description: the meta page records the quantizer state */
    {
        int rc;
        APage* pg = a_pool_pin(x->pool, x->meta_block, &rc);
        if (pg && rc == A_OK){
            u8* b = (u8*)pg;
            a_put_le32(b + M_IVFK(x), x->ivf_k);
            a_put_le32(b + M_IVFNP(x), x->ivf_nprobe);
            a_put_le32(b + M_IVFTR(x), x->ivf_trained);
            a_pool_dirty(x->pool, pg, ++x->ver);
            a_pool_unpin(x->pool, pg);
        }
    }
    return A_OK;
}

/* search-time probe width: nprobe = 0 disables pruning (the exact
 * v2.0 walk); values are clamped to k when trained */
int a_vec_ivf_probe(AVecIdx* x, u32 nprobe){
    if (!x) return A_ERR_IO;
    if (x->ivf_trained && nprobe > x->ivf_k) nprobe = x->ivf_k;
    x->ivf_nprobe = nprobe;
    return A_OK;
}

void a_vec_ivf_info(AVecIdx* x, u32* k_out, u32* nprobe_out, u32* trained_out){
    if (k_out) *k_out = x ? x->ivf_k : 0;
    if (nprobe_out) *nprobe_out = x ? x->ivf_nprobe : 0;
    if (trained_out) *trained_out = x ? x->ivf_trained : 0;
}

/* vpage residency diagnostics + locator for the public vpage API */
u32 a_vec_vpage_count(AVecIdx* x){ return x ? x->vp_n : 0; }

int a_vec_f16_loc(AVecIdx* x, u64 row_id, u64* block_out, u16* slot_out){
    if (!x || !block_out || !slot_out) return A_ERR_IO;
    u64 slotv;
    if (a_hmap_get(x->live, row_id, &slotv)!=A_OK) return A_ERR_NOTFOUND;
    u64 slot = slotv - 1;
    if (x->vloc[slot].blk >= x->vp_n) return A_ERR_NOTFOUND;
    *block_out = x->vp_blocks[x->vloc[slot].blk];
    *slot_out = x->vloc[slot].slot;
    return A_OK;
}

/* ---- HNSW layer parallelization hook (wave 3) ----
 * The greedy walks stay on the caller thread (pool.c/db.c are
 * single-threaded — parallel.c's law: workers never call storage);
 * when the daemon initializes the parallel.h pool, the exact-FP16
 * rerank over the pool-resident vpage images fans out across the
 * pool's worker count. Every candidate distance is a pure function of
 * immutable pinned bytes, so serial and fan-out results are
 * bit-identical — the sim never initializes the pool and stays
 * single-threaded. */
void a_vec_set_parallel(AVecIdx* x, AParallel* par){
    if (!x) return;
    x->par = par;
    x->par_threads = par ? a_parallel_workers(par) : 1;
    if (x->par_threads == 0) x->par_threads = 1;
}

u64 a_vec_stat_est(AVecIdx* x){ return x ? x->stat_est : 0; }
u64 a_vec_stat_rerank(AVecIdx* x){ return x ? x->stat_rerank : 0; }

/* diagnostics: inbound edge count of a row (graph health for tests) */
u32 a_vec_dbg_indeg(AVecIdx* x, u64 row){
    return (x && row != A_VEC_ROW_FREE) ? vec_indeg_get(x, row) : 0;
}
u64 a_vec_dbg_zero_inbound(AVecIdx* x){
    if (!x) return 0;
    u64 z = 0;
    for (u64 sl = 0; sl < (u64)(x->npages - 1) * x->sps; sl++)
        if (x->row_of[sl] != A_VEC_ROW_FREE &&
            vec_indeg_get(x, x->row_of[sl]) == 0) z++;
    return z;
}

/* ======================= puts / deletes ======================= */

static void vec_free_slot(AVecIdx* x, u64 slot, VOps* o){
    (void)o;
    vec_f16_drop(x, slot);            /* tombstone the vpage value */
    u32 off;
    APage* pg = vec_pin_slot(x, slot, &off, NULL);
    if (pg){
        u64 fr = A_VEC_ROW_FREE;
        memcpy((u8*)pg + off + S_ROW, &fr, 8);
        a_pool_dirty(x->pool, pg, ++x->ver);
        a_pool_unpin(x->pool, pg);
    }
    x->row_of[slot] = A_VEC_ROW_FREE;
    x->clus[slot] = A_VEC_CLS_NONE;
    memset(&x->back[slot], 0, sizeof(struct VBack));
    if (vec_push_free(x, slot)!=A_OK){}    /* stack growth failure is not
                                            * recoverable here; the slot is
                                            * tombstoned either way */
}

static int vec_unlink(AVecIdx* x, u64 row, VOps* o){
    for (u32 layer = 0; layer < 2; layer++){
        if (layer == 1 && !vec_level(x, row)) continue;
        u32 maxn = layer ? A_VEC_M1 : A_VEC_M0;
        for (u32 i = 0; i < maxn; i++){
            u64 k = vec_edge_key(x, layer, row, i);
            u64 v = 0;
            int grc = a_db_get(x->db, k, &v, 0);
            if (grc == A_ERR_NOTFOUND) break;   /* list end (documented) */
            if (grc != A_OK) return grc;         /* 4A: loud, never a
                                                  * silently-truncated
                                                  * unlink leaving ghost
                                                  * edges behind */
            vec_indeg_add(x, v, -1);        /* our outbound edge dies */
            int rc = vec_op(x, o, AWAL_DEL, k, 0);
            if (rc != A_OK) return rc;
        }
    }
    a_hmap_del(x->indeg, row);   /* stale inbound refs die with the row */
    return A_OK;
}

/* deterministic fallback entry: lowest live slot's row (skipping `skip`) */
static u64 vec_any_live(AVecIdx* x, u64 skip){
    for (u64 slot = 0; slot < (u64)(x->npages - 1) * x->sps; slot++){
        u64 row = x->row_of[slot];
        if (row != A_VEC_ROW_FREE && row != skip) return row;
    }
    return A_VEC_ROW_FREE;
}

/* build-time top-k by estimate, excluding `skip` (the inserting node).
 * Wave-3 island fix: the layer-0 walk is seeded with the entry PLUS
 * the deterministic live spread, so the greedy descent starts inside
 * the inserting node's own region and the estimate-ranked candidate
 * pool contains true region-mates (a single wrong-region entry has no
 * estimate-gradient path across regions). Layer 1 keeps the v2.0
 * single-start (spread rows are not L1 nodes). */
static u32 vec_spread_rows(AVecIdx* x, u32 n_want, u64 skip,
                           u64* arr, u32 have, u32 cap);
static u32 vec_build_topk(AVecIdx* x, const f32* qr, u64 start, u32 layer,
                           u32 k, u64 skip, VScratch* sc, u64* out){
    memset(sc->vis, 0, ((size_t)1 << A_VEC_VIS_BITS) * sizeof(u64));
    sc->s.nvis = 0; sc->s.ncand = 0; sc->s.nres = 0;
    sc->s.filtered = 0; sc->s.twohop = 0;
    sc->s.mask = 0; sc->s.match = 0;
    sc->s.skip = skip;
    sc->s.err = 0;
    sc->s.ivf_bm = NULL;              /* build walks are never pruned */
    /* ef_construction floor (wave 3): k*2 was the v2.0 number; 192
     * gives the link searches real long-range candidate coverage */
    sc->s.beam = k*2 < 192 ? 192 : k*2;
    if (sc->s.beam > A_VEC_BEAM_F) sc->s.beam = A_VEC_BEAM_F;
    sc->s.rw = k;
    sc->s.qr = qr;
    u64 starts[1 + A_VEC_SPREAD_BANDS + 1];
    u32 ns = 0;
    if (start != A_VEC_ROW_FREE) starts[ns++] = start;
    if (layer == 0)
        ns += vec_spread_rows(x, A_VEC_SPREAD_BANDS, skip, starts, ns,
                              1 + A_VEC_SPREAD_BANDS + 1);
    vec_walk(&sc->s, starts, ns, layer);
    if (sc->s.err) return 0;              /* 4A: the caller checks err */
    u32 n = sc->s.nres < k ? sc->s.nres : k;
    for (u32 i = 0; i < n; i++) out[i] = sc->res[i].row;
    return n;
}

/* wave-3 island fix: deterministic live spread — the first live row of
 * each of n_want equal slot bands. Round-robin/interleaved insertion
 * orders place different data regions in different bands, so the spread
 * touches every region; the exact-distance link selection then forms
 * intra-region edges the single-entry build walk cannot find (on
 * clustered data there is no estimate-gradient path from the entry's
 * island to the inserting node's island — without the spread, every
 * out-edge landed in the entry's island and the islands never became
 * internally connected; on unstructured data the spread candidates
 * simply lose the exact-distance sort and change nothing). */
static u32 vec_spread_rows(AVecIdx* x, u32 n_want, u64 skip,
                           u64* arr, u32 have, u32 cap){
    u64 total = (u64)(x->npages - 1) * x->sps;
    u32 n = 0;
    if (total == 0 || n_want == 0) return 0;
    for (u32 b = 0; b < n_want && have + n < cap; b++){
        u64 lo = (u64)b * total / n_want;
        u64 hi = (u64)(b + 1) * total / n_want;
        for (u64 sl = lo; sl < hi; sl++){
            u64 r = x->row_of[sl];
            if (r == A_VEC_ROW_FREE || r == skip) continue;
            u32 dup = 0;
            for (u32 i = 0; i < have + n; i++)
                if (arr[i] == r){ dup = 1; break; }
            if (!dup) arr[have + n++] = r;
            break;                      /* first live row of the band */
        }
    }
    return n;
}

/* link `row` (slot) into `layer` with reverse maintenance; deterministic */
static int vec_link(AVecIdx* x, VScratch* sc, const f32* qr, u64 row,
                    u64 slot, u64 start, u32 layer, u32 M, VOps* ops){
    u64 cand[A_VEC_M0 + A_VEC_SPREAD_BANDS];
    u32 cn = 0;
    if (start != A_VEC_ROW_FREE && x->n_live > 1)
        cn = vec_build_topk(x, qr, start, layer, M, row, sc, cand);
    if (sc->s.err) return sc->s.err;       /* 4A: loud build failure */
    /* merge the spread into the candidate union (wave-3 island fix) */
    cn += vec_spread_rows(x, A_VEC_SPREAD_BANDS, row, cand, cn,
                          A_VEC_M0 + A_VEC_SPREAD_BANDS);
    if (cn == 0) return A_OK;

    /* exact fp16 distance to each candidate (computed once); a live
     * candidate with unreadable bytes is corruption — loud (4A) */
    f32 d[A_VEC_M0 + A_VEC_SPREAD_BANDS];
    for (u32 i = 0; i < cn; i++){
        u64 slotv;
        if (a_hmap_get(x->live, cand[i], &slotv)!=A_OK){ d[i] = 0; continue; }
        int drc = vec_dist_slots(x, slot, slotv - 1, &d[i]);
        if (drc != A_OK) return drc;
    }
    /* selection sort by (dist asc, row asc): link the truly closest */
    for (u32 i = 0; i < cn; i++){
        u32 m = i;
        for (u32 j = i + 1; j < cn; j++)
            if (vec_ord(d[j], cand[j], d[m], cand[m])) m = j;
        u64 tr = cand[i]; cand[i] = cand[m]; cand[m] = tr;
        f32 td = d[i]; d[i] = d[m]; d[m] = td;
    }
    if (cn > M) cn = M;
    for (u32 i = 0; i < cn; i++){
        int rc = vec_op(x, ops, AWAL_PUT, vec_edge_key(x, layer, row, i), cand[i]);
        if (rc != A_OK) return rc;
        vec_indeg_add(x, cand[i], 1);    /* fwd edge row->cand[i] */
        u64 tsv;
        if (a_hmap_get(x->live, cand[i], &tsv)==A_OK)
            vec_back_add(x, tsv - 1, row);   /* cand[i]'s back-ring */
    }
    /* reverse links; a replacement never removes the farthest node's
     * LAST inbound edge (in-degree guard against walk-invisible orphans:
     * 6-7% of nodes churned to zero inbound and vanished from every
     * forward-list walk) — pick the farthest among safe slots instead */
    u32 backed = 0;                    /* reverse edges gained this put */
    for (u32 i = 0; i < cn; i++){
        u64 u = cand[i];
        u64 ulist[A_VEC_M0];
        u32 un = vec_nbrs(x, layer, u, ulist, A_VEC_M0, &sc->s.err);
        if (sc->s.err) return sc->s.err;
        u64 uslotv = 0;
        a_hmap_get(x->live, u, &uslotv);
        if (un < M){
            int rc = vec_op(x, ops, AWAL_PUT, vec_edge_key(x, layer, u, un), row);
            if (rc != A_OK) return rc;
            vec_indeg_add(x, row, 1);
            backed++;
            if (uslotv) vec_back_add(x, uslotv - 1, row);
        } else {
            u64 uslot = uslotv;
            /* farthest among slots whose target keeps another inbound */
            u32 wi = A_U32_MAX_GUARD;
            f32 wd = 0;
            u32 guard_hits = 0;
            for (u32 j = 0; j < un; j++){
                u64 sj = 0;
                a_hmap_get(x->live, ulist[j], &sj);
                f32 dj = 0.0f;
                if (sj){
                    int drc = vec_dist_slots(x, uslot - 1, sj - 1, &dj);
                    if (drc != A_OK) return drc;
                }
                if (dj <= wd) continue;
                if (vec_indeg_get(x, ulist[j]) <= 1){ guard_hits++; continue; }
                wd = dj; wi = j;
            }
            (void)guard_hits;
            f32 vd = 0.0f;
            if (uslot){
                int drc = vec_dist_slots(x, uslot - 1, slot, &vd);
                if (drc != A_OK) return drc;
            }
            if (wi != A_U32_MAX_GUARD && vd < wd){
                vec_indeg_add(x, ulist[wi], -1);
                int rc = vec_op(x, ops, AWAL_DEL, vec_edge_key(x, layer, u, wi), 0);
                if (rc != A_OK) return rc;
                rc = vec_op(x, ops, AWAL_PUT, vec_edge_key(x, layer, u, wi), row);
                if (rc != A_OK) return rc;
                vec_indeg_add(x, row, 1);
                backed++;
                if (uslot) vec_back_add(x, uslot - 1, row);
            }
        }
    }
    /* wave-3 pocket guard: every node must gain at least ONE inbound
     * edge. Measured on the clustered corpus: once every list is full
     * from birth, the guarded replace-farthest policy can refuse all 48
     * reverse placements (newcomer distances sit at the same scale as
     * the farthest existing entry), leaving a node with zero inbound
     * edges — invisible to ANY directed walk, whatever the entry points
     * (the unpruned probe-all differential missed ~8% of top-10 this
     * way). Force one: evict the farthest entry of the NEAREST target
     * unconditionally. Bounded churn (<= 1 forced edge per put), and
     * the evicted target keeps its own 48 out-edges. */
    if (cn > 0 && backed == 0){
        u32 bi = 0;
        for (u32 i = 1; i < cn; i++)
            if (vec_ord(d[i], cand[i], d[bi], cand[bi])) bi = i;
        u64 u = cand[bi];
        u64 ulist[A_VEC_M0];
        u32 un = vec_nbrs(x, layer, u, ulist, A_VEC_M0, &sc->s.err);
        if (sc->s.err) return sc->s.err;
        if (un > 0){
            u64 uslot = 0;
            a_hmap_get(x->live, u, &uslot);
            /* evict the farthest entry whose target keeps another
             * inbound (the same guard as the normal replace path: a
             * forced eviction must not orphan a node whose only inbound
             * is this slot — or the guard recreates the very pocket it
             * exists to close). Absolute-farthest fallback only when
             * every entry is indeg-1 (early corpus). */
            u32 wi = A_U32_MAX_GUARD, wany = 0;
            f32 wd = 0, wda = -1.0f;
            for (u32 j = 0; j < un; j++){
                u64 sj = 0;         /* 4A: was uninitialized — a stale
                                     * edge's not-live target left stack
                                     * garbage in sj and the (pre-4A)
                                     * silent 0.0 return absorbed it */
                a_hmap_get(x->live, ulist[j], &sj);
                f32 dj = 0.0f;
                if (sj){
                    int drc = vec_dist_slots(x, uslot - 1, sj - 1, &dj);
                    if (drc != A_OK) return drc;
                }
                if (dj > wda){ wda = dj; wany = j; }
                if (dj <= wd) continue;
                if (vec_indeg_get(x, ulist[j]) <= 1) continue;
                wd = dj; wi = j;
            }
            if (wi == A_U32_MAX_GUARD) wi = wany;
            vec_indeg_add(x, ulist[wi], -1);
            int rc = vec_op(x, ops, AWAL_DEL, vec_edge_key(x, layer, u, wi), 0);
            if (rc != A_OK) return rc;
            rc = vec_op(x, ops, AWAL_PUT, vec_edge_key(x, layer, u, wi), row);
            if (rc != A_OK) return rc;
            vec_indeg_add(x, row, 1);
            if (uslot) vec_back_add(x, uslot - 1, row);
        }
    }
    return A_OK;
}

int a_vec_put(AVecIdx* x, u64 row_id, const f32* v, u32 flags){
    if (!x || !v) return A_ERR_IO;
    if (row_id == A_VEC_ROW_FREE) return A_ERR_CORRUPT;
    for (u32 i = 0; i < x->dim; i++)
        if (!isfinite(v[i])) return A_ERR_CORRUPT;   /* finite envelope */

    /* 4A pool-capacity law (see file header): project the post-put
     * footprint — pinned vpage floor + the flood walk's edge working
     * set — against the pool's slot count BEFORE minting pages. A
     * corpus the pool cannot hold fails here, loudly, naming the knob
     * (raise pool_pages / lower N); pre-4A it wedged the pool and the
     * build crawled for hours or silently served random results. */
    if (!vec_capacity_ok(x)) return A_ERR_TOOBIG;

    /* re-put of a live row: unlink + free the old slot, then re-insert */
    VOps ops; ops.n = 0;
    u64 old_slotv;
    if (a_hmap_get(x->live, row_id, &old_slotv)==A_OK){
        int rc = vec_unlink(x, row_id, &ops);
        if (rc != A_OK) return rc;
        vec_free_slot(x, old_slotv - 1, &ops);
        a_hmap_del(x->live, row_id);
        x->n_live--;
    }

    /* stored vector (normalize flag) + norm */
    f32 nv[A_VEC_MAX_DEFF];
    f32 nrm = 0.0f;
    for (u32 i = 0; i < x->dim; i++) nrm += v[i]*v[i];
    nrm = sqrtf(nrm);
    if (!(nrm > 0.0f)) return A_ERR_CORRUPT;
    if (flags & A_VEC_PUT_NORMALIZE){
        f32 inv = 1.0f / nrm;
        for (u32 i = 0; i < x->dim; i++) nv[i] = v[i] * inv;
        nrm = 1.0f;
    } else {
        memcpy(nv, v, x->dim * sizeof(f32));
    }

    /* rotate + quantize. The CODE quantizes the rotated UNIT vector
     * (nv/||nv||): the kernel's estimator rescales by the stored nrm. */
    VScratch* sc = vec_scratch_new(x);
    f32* wsp = (f32*)malloc(x->p2 * sizeof(f32));
    if (!sc || !wsp){ vec_scratch_free(sc, wsp); return A_ERR_NOMEM; }
    {
        f32 unit[A_VEC_MAX_DEFF];
        f32 inv = 1.0f / nrm;
        for (u32 i = 0; i < x->dim; i++) unit[i] = nv[i] * inv;
        vec_rotate(x, unit, (f32*)sc->s.qr, wsp);
    }
    const f32* t = sc->s.qr;

    /* allocate + fill a slot */
    if (x->nfree == 0 && vec_new_slot_page(x)!=A_OK){
        vec_scratch_free(sc, wsp);
        return A_ERR_NOMEM;
    }
    u64 slot = x->freestk[--x->nfree];
    u32 scl = vec_scl(x);
    {
        u32 off;
        int prc = A_OK;
        APage* pg = vec_pin_slot(x, slot, &off, &prc);
        if (!pg){ vec_scratch_free(sc, wsp); return prc ? prc : A_ERR_IO; }
        u8* s = (u8*)pg + off;
        memset(s, 0, x->stride);
        memcpy(s + S_ROW, &row_id, 8);
        memcpy(s + S_NRM, &nrm, 4);
        vec_quantize(x, t, s + S_R);   /* code base = &r (slot + 8) */
        /* IVF cluster: nearest trained centroid, 0xFF when untrained */
        u8 cls = x->ivf_trained ? vec_nearest_cen(x, nv) : A_VEC_CLS_NONE;
        s[scl] = cls;
        a_pool_dirty(x->pool, pg, ++x->ver);
        a_pool_unpin(x->pool, pg);
        x->clus[slot] = cls;
    }
    /* FP16 rerank vector -> vpage slot (fp32->fp16 at put time; the
     * rerank kernel decodes straight from the resident page image).
     * item 30: skipped entirely in the binary tier — no vpage is ever
     * minted, the pinned-vpage floor stays zero. */
    if (!x->tier_binary){
        u16 f16[A_VEC_MAX_DEFF];
        a_jit_vec_f16enc_c(nv, x->dim, f16);
        for (u32 i = x->dim; i < x->deff; i++) f16[i] = 0;
        int rc2 = vec_f16_store(x, slot, f16);
        if (rc2 != A_OK){
            /* roll the engine slot back onto the free stack (LIFO keeps
             * the pop order deterministic: the failed slot goes back on
             * top and is simply reused by the next put) */
            x->row_of[slot] = A_VEC_ROW_FREE;
            x->clus[slot] = A_VEC_CLS_NONE;
            (void)vec_push_free(x, slot);
            vec_scratch_free(sc, wsp);
            return rc2;
        }
    }
    x->row_of[slot] = row_id;
    a_hmap_put(x->live, row_id, slot + 1);
    x->n_live++;

    /* item 30: the binary tier stores no FP16 rerank vector and builds
     * no graph — the scan search reads codes only, the rescore reads
     * the caller's vectors through the fetch hook. The entry points
     * stay free (nothing to navigate). */
    if (x->tier_binary){
        vec_scratch_free(sc, wsp);
        x->entry = A_VEC_ROW_FREE;
        return A_OK;
    }

    /* graph links (deterministic starts; the walk excludes the new row) */
    int rc;
    u64 start0 = (x->entry != row_id && x->entry != A_VEC_ROW_FREE &&
                  a_hmap_get(x->live, x->entry, NULL)==A_OK)
                 ? x->entry : vec_any_live(x, row_id);
    rc = vec_link(x, sc, t, row_id, slot, start0, 0, A_VEC_M0, &ops);
    if (rc == A_OK && vec_level(x, row_id)){
        u64 start1 = (x->entry_l1 != row_id && x->entry_l1 != A_VEC_ROW_FREE &&
                      a_hmap_get(x->live, x->entry_l1, NULL)==A_OK)
                     ? x->entry_l1 : A_VEC_ROW_FREE;
        if (start1 == A_VEC_ROW_FREE){
            /* any other live L1 node? deterministic scan */
            for (u64 sl = 0; sl < (u64)(x->npages - 1) * x->sps; sl++){
                u64 r2 = x->row_of[sl];
                if (r2 != A_VEC_ROW_FREE && r2 != row_id && vec_level(x, r2)){
                    start1 = r2;
                    break;
                }
            }
        }
        rc = vec_link(x, sc, t, row_id, slot, start1, 1, A_VEC_M1, &ops);
    }
    vec_scratch_free(sc, wsp);
    if (rc != A_OK) return rc;

    x->entry = row_id;
    if (vec_level(x, row_id)) x->entry_l1 = row_id;
    return vec_flush(x, &ops);
}

int a_vec_del(AVecIdx* x, u64 row_id){
    if (!x) return A_ERR_IO;
    u64 slotv;
    if (a_hmap_get(x->live, row_id, &slotv)!=A_OK) return A_ERR_NOTFOUND;
    VOps ops; ops.n = 0;
    int rc = vec_unlink(x, row_id, &ops);
    if (rc != A_OK) return rc;
    vec_free_slot(x, slotv - 1, &ops);
    a_hmap_del(x->live, row_id);
    x->n_live--;
    return vec_flush(x, &ops);
}

/* ======================= search ======================= */

/* rerank slice t of n candidates (stride nt); pure compute over the
 * resident FP16 bytes — every thread reads immutable pinned pages and
 * writes only its own rr[i].dist slots */
typedef struct VParJob {
    AVecF16Fn fn;
    const u8* const* ptr;
    const f32* q;
    u32 dim, n, nt, t;
    int metric;
    AVecHit* rr;
} VParJob;

static void vec_rr_slice(AVecF16Fn fn, const u8* const* ptr, const f32* q,
                         u32 dim, int metric, AVecHit* rr, u32 n, u32 nt, u32 t){
    for (u32 i = t; i < n; i += nt)
        if (ptr[i]) rr[i].dist = fn(ptr[i], q, dim, metric);
}

static void* vec_rr_th(void* arg){
    VParJob* j = (VParJob*)arg;
    vec_rr_slice(j->fn, j->ptr, j->q, j->dim, j->metric, j->rr, j->n, j->nt, j->t);
    return NULL;
}

/* item 31: the pure planner probe (the decision table, testable
 * without running a search). Mirrors a_vec_search's decision EXACTLY —
 * the two must not drift (the leg asserts equivalence across the
 * mask/n_live matrix). */
int a_vec_filter_plan(AVecIdx* x, const AVecFilter* flt,
                      u32* mode_out, u64* n_pass_est){
    if (mode_out) *mode_out = 0;
    if (n_pass_est) *n_pass_est = 0;
    if (!x) return A_ERR_IO;
    if (!flt || !flt->mask){
        if (mode_out) *mode_out = 0;   /* unfiltered: the inline walk */
        if (n_pass_est) *n_pass_est = x->n_live;
        return A_OK;
    }
    u32 pc = 0;
    for (u64 m = flt->mask; m; m >>= 1) pc += (u32)(m & 1u);
    u64 n_pass = x->n_live >> pc;
    if (n_pass < 1) n_pass = 1;
    if (n_pass_est) *n_pass_est = n_pass;
    if (mode_out){
        if (flt->min_rank == 0){
            if (n_pass <= A_VEC_FILT_PRE)      *mode_out = 1;
            else if (pc < 3)                   *mode_out = 2;
            else                               *mode_out = 0;
        }
        else *mode_out = 0;      /* the forced inline overrides */
    }
    return A_OK;
}

int a_vec_search(AVecIdx* x, const f32* q, u32 k,
                 const AVecFilter* flt, AVecHit* hits, u32* n_out){
    if (n_out) *n_out = 0;
    if (!x || !hits || !q) return A_ERR_IO;
    if (x->tier_binary) return A_ERR_BUSY;   /* item 30: the walk is the
                                              * wrong search for a codes-
                                              * only tier — the loud
                                              * refusal, never a silent
                                              * degradation (B19's law) */
    if (k == 0) return 0;
    for (u32 i = 0; i < x->dim; i++)
        if (!isfinite(q[i])) return A_ERR_CORRUPT;
    if (x->n_live == 0) return 0;

    VScratch* sc = vec_scratch_new(x);
    f32* wsp = (f32*)malloc(x->p2 * sizeof(f32));
    AVecHit* rr = (AVecHit*)malloc((A_VEC_RW + 8) * sizeof(AVecHit));
    if (!sc || !wsp || !rr){
        vec_scratch_free(sc, wsp); free(rr);
        return A_ERR_NOMEM;
    }
    memset(rr, 0, (A_VEC_RW + 8) * sizeof(AVecHit));
    for (u32 i = 0; i < A_VEC_RW + 8; i++){ rr[i].dist = HUGE_VALF; }
    VScan* s = &sc->s;

    /* rotate the query exactly as put rotates data */
    vec_rotate(x, q, (f32*)s->qr, wsp);

    /* ---- item 31: the filtered-search planner (PVLDB 18(12)) ----
     * mode: 0 = INLINE (the alpha engine's ACORN walk — plain or
     * two-hop), 1 = PRE (exhaustive estimate scan over the passing
     * rows + the exact rerank over all of them), 2 = POST (unfiltered
     * walk, pool widened to the survey's multiple-of-k, filter applied
     * to the rerank output). min_rank overrides preserved. */
    int filtered = 0, twohop = 0, mode = 0;
    u64 mask = 0, match = 0;
    u64 n_pass = 0;
    u32 fpc = 0;
    if (flt && flt->mask){
        filtered = 1;
        mask = flt->mask;
        match = flt->match;
        for (u64 m = mask; m; m >>= 1) fpc += (u32)(m & 1u);
        n_pass = x->n_live >> fpc;
        if (n_pass < 1) n_pass = 1;
        if (flt->min_rank == 0){
            if (n_pass <= A_VEC_FILT_PRE)      mode = 1;
            else if (fpc < 3)                   mode = 2;
            else { mode = 0; twohop = (fpc >= 4); }
        }
        else if (flt->min_rank == 1){ mode = 0; twohop = 0; }
        else                       { mode = 0; twohop = 1; }
    }

    if (mode == 1){
        /* PRE: the survey's "filter, then KNN on the result". Every
         * passing row enters the rerank pool (bounded by the planner's
         * n_pass <= 4096 guarantee) — the rerank over the full
         * qualified set makes filtered recall rerank-exact. No entry
         * points, no IVF pruning (exactness over the qualified set is
         * the mode's contract), no graph walk. */
        s->rw = A_VEC_RW;                   /* vec_res_push's bound */
        s->beam = 0;
        s->nres = 0;
        for (u32 page_idx = 1; page_idx < x->npages; page_idx++){
            int rc = A_OK;
            APage* pg = a_pool_pin(x->pool, x->pagetab[page_idx], &rc);
            if (!pg || rc != A_OK){
                vec_scratch_free(sc, wsp); free(rr);
                return rc ? rc : A_ERR_IO;
            }
            const u8* base = (const u8*)(const void*)pg;
            u32 nslots = x->sps;
            u64 first = (u64)(page_idx - 1) * x->sps;
            if (first + nslots > (u64)(x->npages - 1) * x->sps)
                nslots = (u32)((u64)(x->npages - 1) * x->sps - first);
            for (u32 j = 0; j < nslots; j++){
                u64 row = x->row_of[first + j];   /* the mirror is truth */
                if (row == A_VEC_ROW_FREE) continue;
                if (((row & mask) != match)) continue;
                f32 est = x->krq(base + A_VEC_HDR + (size_t)j*x->stride + S_R,
                                 (const f32*)s->qr, x->dim, x->rank);
                x->stat_est++;
                vec_res_push(s, est, row);
            }
            a_pool_unpin(x->pool, pg);
        }
        goto rerank_common;
    }

    u64 start;
    if (x->entry != A_VEC_ROW_FREE && a_hmap_get(x->live, x->entry, NULL)==A_OK)
        start = x->entry;
    else
        start = vec_any_live(x, A_VEC_ROW_FREE);
    if (start == A_VEC_ROW_FREE){
        vec_scratch_free(sc, wsp); free(rr);
        return 0;
    }

    /* IVF-PQ probe set (wave 3): the top-nprobe centroids by exact L2
     * to the raw query; a 32-byte bitmap gates the L0 walk */
    u8 ivf_bm[32];
    u32 n_probe = 0;
    int ivf_on = 0;
    memset(ivf_bm, 0, sizeof ivf_bm);
    if (x->ivf_trained && x->ivf_nprobe > 0){
        u32 kmax = x->ivf_k;
        u32 want = x->ivf_nprobe < kmax ? x->ivf_nprobe : kmax;
        u8 used[A_VEC_PQ_KMAX];
        memset(used, 0, sizeof used);
        for (u32 r = 0; r < want; r++){
            u32 best = 0;
            f32 bd = HUGE_VALF;
            for (u32 c = 0; c < kmax; c++){
                if (used[c]) continue;
                const f32* cc = x->cen + (size_t)c * x->dim;
                f32 acc = 0.0f;
                for (u32 i = 0; i < x->dim; i++){
                    f32 d = q[i] - cc[i];
                    acc += d * d;
                }
                if (acc < bd){ bd = acc; best = c; }
            }
            used[best] = 1;
            ivf_bm[best >> 3] |= (u8)(1u << (best & 7));
            n_probe++;
        }
        ivf_on = (n_probe > 0);
    }

    /* L1 navigation (unfiltered) toward the query region: needs a live L1
     * start — entry_l1 if live, else the lowest live L1 slot's row */
    if (x->n_live > 1){
        u64 l1 = A_VEC_ROW_FREE;
        if (x->entry_l1 != A_VEC_ROW_FREE &&
            a_hmap_get(x->live, x->entry_l1, NULL)==A_OK)
            l1 = x->entry_l1;
        else {
            for (u64 sl = 0; sl < (u64)(x->npages - 1) * x->sps; sl++){
                u64 r2 = x->row_of[sl];
                if (r2 != A_VEC_ROW_FREE && vec_level(x, r2)){ l1 = r2; break; }
            }
        }
        if (l1 != A_VEC_ROW_FREE){
            memset(s->vis, 0, ((size_t)1 << A_VEC_VIS_BITS) * sizeof(u64));
            s->nvis = 0; s->ncand = 0; s->nres = 0;
            s->filtered = 0; s->twohop = 0;
            s->skip = A_VEC_ROW_FREE;
            s->err = 0;
            s->ivf_bm = NULL;             /* coarse nav is never pruned */
            s->beam = A_VEC_L1_BEAM;
            s->rw = A_VEC_L1_BEAM;
            vec_walk(s, &l1, 1, 1);
            if (s->err){
                vec_scratch_free(sc, wsp); free(rr);
                return s->err;             /* 4A: loud, never silent */
            }
            if (s->nres){
                /* smallest-est L1 result becomes the L0 start */
                u32 bi = 0;
                for (u32 i = 1; i < s->nres; i++)
                    if (vec_ord(s->res[i].est, s->res[i].row,
                                s->res[bi].est, s->res[bi].row))
                        bi = i;
                start = s->res[bi].row;
            }
        }
    }

    /* L0 walk with the filter (+ IVF probe) policy */
    memset(s->vis, 0, ((size_t)1 << A_VEC_VIS_BITS) * sizeof(u64));
    s->nvis = 0; s->ncand = 0; s->nres = 0;
    s->filtered = filtered; s->twohop = twohop;
    s->mask = mask; s->match = match;
    s->skip = A_VEC_ROW_FREE;
    s->err = 0;
    s->ivf_bm = ivf_on ? ivf_bm : NULL;
    /* item 31 POST: the walk runs UNFILTERED (the filter applies to
     * the rerank output) at the engine's natural pool width — the
     * survey's "multiple of K" is a FLOOR (k/σ̂ = 40 at pc=1, k=10),
     * and narrowing the pool to it measured 0.85 recall (the estimate
     * noise needs the full-width pool the unfiltered search uses;
     * POST's real saving vs inline-plain is that its pool is not
     * selectivity-diluted: the est-top-4096 REGARDLESS, not the
     * est-top-4096-of-passing). */
    if (mode == 2){
        s->filtered = 0;
        s->twohop = 0;
        s->beam = A_VEC_BEAM_U;
        s->rw = A_VEC_RW;
        if (s->rw < k) s->rw = k;
    } else {
        s->beam = filtered ? A_VEC_BEAM_F : A_VEC_BEAM_U;
        s->rw = A_VEC_RW;
    }
    {
        /* multi-start, several entry points from different layers
         * merging at the rerank: the L1-derived landing, the first
         * live member of each probed cluster (IVF), and — for filtered
         * searches — up to 3 deterministic filter-PASSING anchors
         * (v2.0 behavior; under IVF only probed ones enter). */
        u64 starts[2 + A_VEC_IVF_STARTS + 3];
        memset(starts, 0, sizeof starts);
        u32 ns = 0;
        u64 s0 = start;
        if (ivf_on){
            u64 slotv;
            if (a_hmap_get(x->live, s0, &slotv)!=A_OK ||
                !vec_probed(ivf_bm, x->clus[slotv - 1])){
                /* landing outside the probed clusters: swap in the first
                 * live probed row (anchors below carry the real search) */
                s0 = A_VEC_ROW_FREE;
                for (u64 sl = 0; sl < (u64)(x->npages - 1) * x->sps; sl++){
                    if (x->row_of[sl] == A_VEC_ROW_FREE) continue;
                    if (vec_probed(ivf_bm, x->clus[sl])){
                        s0 = x->row_of[sl];
                        break;
                    }
                }
            }
        }
        if (s0 != A_VEC_ROW_FREE) starts[ns++] = s0;
        if (ivf_on){
            /* newest-member anchors: the MAX row id of each probed
             * cluster (HNSW's enter-from-the-newest convention — the
             * oldest cluster member predates its cluster's interior
             * and carries only cross-region edges, so the walk floods
             * a region only from a late, well-linked node) */
            u64 anchor[A_VEC_PQ_KMAX];
            u8 got[A_VEC_PQ_KMAX];
            u32 ngot = 0;
            memset(got, 0, sizeof got);
            for (u64 sl = 0; sl < (u64)(x->npages - 1) * x->sps; sl++){
                if (x->row_of[sl] == A_VEC_ROW_FREE) continue;
                u8 c = x->clus[sl];
                if (!vec_probed(ivf_bm, c)) continue;
                if (!got[c]){ got[c] = 1; anchor[c] = x->row_of[sl]; ngot++; }
                else if (x->row_of[sl] > anchor[c]) anchor[c] = x->row_of[sl];
            }
            for (u32 c = 0;
                 c < A_VEC_PQ_KMAX && ngot > 0 && ns < 2 + A_VEC_IVF_STARTS + 3;
                 c++){
                if (!got[c]) continue;
                ngot--;
                u32 dup = 0;
                for (u32 i = 0; i < ns; i++)
                    if (starts[i] == anchor[c]) dup = 1;
                if (!dup) starts[ns++] = anchor[c];
            }
        }
        if (filtered && s0 != A_VEC_ROW_FREE){
            for (u64 sl = 0;
                 sl < (u64)(x->npages - 1) * x->sps && ns < 2 + A_VEC_IVF_STARTS + 3;
                 sl++){
                u64 r2 = x->row_of[sl];
                if (r2 == A_VEC_ROW_FREE || r2 == s0) continue;
                if (((r2 & s->mask) != s->match)) continue;
                if (ivf_on && !vec_probed(ivf_bm, x->clus[sl])) continue;
                u32 dup = 0;
                for (u32 i = 0; i < ns; i++) if (starts[i] == r2) dup = 1;
                if (!dup) starts[ns++] = r2;
            }
        }
        vec_walk(s, starts, ns, 0);
    }
    if (s->err){
        vec_scratch_free(sc, wsp); free(rr);
        return s->err;                     /* 4A: a wedged pool fails the
                                           * search loudly — the silent
                                           * random-recall class (B19)
                                           * is structurally gone */
    }

rerank_common: ;      /* C17: a label must precede a statement, and the
                        * rerank block opens with declarations */
    /* exact FP16 rerank of the estimate pool — the FP16 bytes come
     * straight from the resident vpage images (wave 3). With a daemon
     * parallel.h pool wired in, the distance calls fan out over the
     * pool's workers; the caller thread keeps slice 0 so all storage
     * stays single-threaded, and every distance is a pure function of
     * immutable pinned bytes — bit-identical serial or fanned out. */
    u32 n = s->nres < A_VEC_RW ? s->nres : A_VEC_RW;
    const u8* f16p[A_VEC_RW + 8];
    u32 nok = 0;
    for (u32 i = 0; i < n; i++){
        rr[i].row_id = s->res[i].row;
        f16p[i] = NULL;
        u64 slotv;
        if (a_hmap_get(x->live, s->res[i].row, &slotv)==A_OK)
            f16p[i] = vec_f16_at(x, slotv - 1, NULL);
        if (f16p[i]) nok++;
    }
    if (nok < n){
        /* 4A: a rerank-pool row with unreadable FP16 bytes is
         * structural corruption — pre-4A it kept a HUGE_VALF distance
         * and could ride out the tail of a short result list */
        vec_scratch_free(sc, wsp); free(rr);
        return A_ERR_CORRUPT;
    }
    if (n > 0){
        u32 nt = 1;
        if (x->par_threads > 1 && n >= 32){
            nt = x->par_threads < A_VEC_PAR_MAX ? x->par_threads : A_VEC_PAR_MAX;
            if (nt > n) nt = n;
        }
        if (nt > 1){
            VParJob jb[A_VEC_PAR_MAX];
            pthread_t th[A_VEC_PAR_MAX];
            u32 started = 0;
            for (u32 t = 1; t < nt; t++){
                jb[t].fn = x->kf16; jb[t].ptr = f16p; jb[t].q = q;
                jb[t].dim = x->dim; jb[t].metric = x->metric;
                jb[t].n = n; jb[t].nt = nt; jb[t].t = t; jb[t].rr = rr;
                if (pthread_create(&th[t], NULL, vec_rr_th, &jb[t])==0)
                    started++;
                else
                    break;
            }
            nt = started + 1;              /* caller covers the rest */
            vec_rr_slice(x->kf16, f16p, q, x->dim, x->metric, rr, n, nt, 0);
            for (u32 t = 1; t <= started; t++) pthread_join(th[t], NULL);
        } else {
            vec_rr_slice(x->kf16, f16p, q, x->dim, x->metric, rr, n, 1, 0);
        }
        x->stat_rerank += nok;
    }
    /* deterministic sort: dist asc, ties by row id */
    for (u32 i = 1; i < n; i++){
        AVecHit h = rr[i];
        u32 j = i;
        while (j > 0 && (rr[j-1].dist > h.dist ||
                         (rr[j-1].dist == h.dist && rr[j-1].row_id > h.row_id))){
            rr[j] = rr[j-1];
            j--;
        }
        rr[j] = h;
    }
    /* item 31 POST: the filter applies to the rerank OUTPUT (the
     * survey's post-filtering) — the passing hits compact to the
     * front, top-k of them. Other modes emit the top-k directly. */
    u32 out = 0;
    u32 cap = n < k ? n : k;
    for (u32 i = 0; i < n && out < cap; i++){
        if (mode == 2 && ((rr[i].row_id & mask) != match)) continue;
        hits[out++] = rr[i];
    }
    if (n_out) *n_out = out;

    vec_scratch_free(sc, wsp);
    free(rr);
    return (int)out;
}

/* ============ item 30: the binary-quantization tier (0.0.2 W3/30) ============
 * Codes + scalars only — the 96%-memory class. See include/vector.h
 * for the lifecycle contract. The scan is page-wise (one pin per slot
 * page, all slots of the page scored from the resident image); the
 * bounded shortlist keeps the best `ro` by estimate (the vec_res_push
 * order: est asc, row asc); the rescore walks the shortlist in
 * estimate order, fetches the caller's exact vectors and keeps the k
 * best by exact f32 L2 (deterministic: dist asc, ties row asc). */
int a_vec_tier_binary(AVecIdx* x){
    if (!x) return A_ERR_IO;
    if (x->n_live){
        /* the slot layout is shared; retrofitting live vectors would
         * strand their vpages/edges — the tier is an open-time decision */
        return A_ERR_BUSY;
    }
    if (x->ivf_trained) return A_ERR_BUSY;
    x->tier_binary = 1;
    return A_OK;
}

u64 a_vec_binary_footprint(AVecIdx* x){
    if (!x) return 0;
    /* the honest measured number: the slot stride (row id + code
     * scalars + planes + clus + 8-alignment) — everything the tier
     * stores per vector. The code plane alone (rank*cb bytes) is the
     * headline 1/32-of-fp32 figure; this is the real one. */
    return x->tier_binary ? (u64)x->stride : 0;
}

/* exact f32 L2^2 (the rescore's scoring math; plain deterministic C —
 * the JIT kernels own the estimate/rerank hot paths, the rescore is
 * per-shortlist-candidate and exact by contract) */
static f32 vec_bin_l2(const f32* a, const f32* b, u32 dim){
    f32 acc = 0.0f;
    for (u32 i = 0; i < dim; i++){
        f32 d = a[i] - b[i];
        acc += d * d;
    }
    return acc;
}

/* ---- the binary-tier scan pool (items 30/33) ----
 * A bounded top-W keeper as a MIN-HEAP under vec_ord (the root is
 * the WORST kept element; a newcomer that beats the root replaces it
 * in O(log W)). The naive linear eviction was O(N*W) and dominated
 * the whole scan (measured: 4x the kernel cost); the cached-worst
 * variant still paid O(W) per REPLACE (~W*ln(N/W) replaces over the
 * scan). Because (score, row) is a TOTAL ORDER, the top-W set is
 * unique — the heap keeps exactly the same set the naive rule kept,
 * and the post-scan qsort emits the same order: bit-identical
 * results, O(N log W) work. */
typedef struct VBinPool {
    VRes* a;
    u32   n, cap;
} VBinPool;

static inline void vbin_push(VBinPool* p, f32 est, u64 row){
    VRes v = (VRes){ est, row };
    if (p->n < p->cap){
        u32 i = p->n++;
        while (i > 0){
            u32 par = (i - 1) >> 1;
            if (!vec_ord(p->a[par].est, p->a[par].row, v.est, v.row))
                break;                    /* parent worse-or-tie: heap ok */
            p->a[i] = p->a[par];          /* parent better: it sinks,
                                            v (worse) rises toward root */
            i = par;
        }
        p->a[i] = v;
        return;
    }
    VRes* r = &p->a[0];
    if (vec_ord(r->est, r->row, est, row)) return;  /* newcomer worse */
    r->est = est;                          /* replace the root */
    r->row = row;
    u32 i = 0;
    for (;;){
        u32 l = 2*i + 1, rgt = l + 1, m = i;
        if (l < p->n && vec_ord(p->a[m].est, p->a[m].row,
                                 p->a[l].est, p->a[l].row)) m = l;
        if (rgt < p->n && vec_ord(p->a[m].est, p->a[m].row,
                                   p->a[rgt].est, p->a[rgt].row)) m = rgt;
        if (m == i) break;
        VRes t = p->a[i]; p->a[i] = p->a[m]; p->a[m] = t;
        i = m;
    }
}

/* the pool's total order: est asc, row asc (rows unique in a pool) */
static int vbin_cmp(const void* pa, const void* pb){
    const VRes* a = (const VRes*)pa, *b = (const VRes*)pb;
    if (vec_ord(a->est, a->row, b->est, b->row)) return -1;
    if (vec_ord(b->est, b->row, a->est, a->row)) return 1;
    return 0;
}



int a_vec_search_binary(AVecIdx* x, const f32* q, u32 k, u32 overscan,
                         AVecFetchFn fetch, void* ctx,
                         AVecHit* hits, u32* n_out){
    if (n_out) *n_out = 0;
    if (!x || !q || !hits || !fetch) return A_ERR_IO;
    if (!x->tier_binary) return A_ERR_BUSY;
    if (k == 0) return 0;
    for (u32 i = 0; i < x->dim; i++)
        if (!isfinite(q[i])) return A_ERR_CORRUPT;
    if (x->n_live == 0) return 0;
    u32 ro = overscan ? overscan : A_VEC_BIN_RO;
    if (ro > A_VEC_BIN_RO_MAX) ro = A_VEC_BIN_RO_MAX;

    /* item 33: with the Matryoshka prefix the scan is two-stage — the
     * COARSE pass scores every live slot on its 1/4-dim prefix code
     * (a quarter of the kernel blocks, ~2.3x fewer code bytes) into a
     * 2*ro-wide key pool, the REFINE pass full-estimates only that
     * shortlist into the ro-wide pool, then the rescore. The coarse
     * key reconstructs the FULL-distance estimate from the prefix
     * estimate (the algebra in the comment above the scan loop). */
    u32 pool_cap = x->mat ? 2*ro : ro;
    if (pool_cap > A_VEC_BIN_RO_MAX*2) pool_cap = A_VEC_BIN_RO_MAX*2;

    /* rotate the query exactly as put rotates data */
    f32* wsp = (f32*)malloc(x->p2 * sizeof(f32));
    VRes* pbuf1 = (VRes*)malloc((pool_cap + 1) * sizeof(VRes));
    VRes* pbuf2 = NULL;
    if (x->mat){
        pbuf2 = (VRes*)malloc((ro + 1) * sizeof(VRes));
        if (!pbuf2){
            free(wsp); free(pbuf1);
            return A_ERR_NOMEM;
        }
    }
    f32* vbuf = (f32*)malloc((size_t)x->dim * sizeof(f32));
    if (!wsp || !pbuf1 || !vbuf){
        free(wsp); free(pbuf1); free(pbuf2); free(vbuf);
        return A_ERR_NOMEM;
    }
    VBinPool pool  = { pbuf1, 0, pool_cap };
    VBinPool pool2 = { pbuf2, 0, x->mat ? ro : 0 };
    f32 qr[A_VEC_MAX_DEFF];
    vec_rotate(x, q, qr, wsp);

    /* ---- the scan: every live slot, page-wise pins ----
     * score = the full-rank estimate (no prefix), or the coarse key
     * (prefix): key = nrm^2 - nrm*(D/dc)*(rho^2 - est_c) — the
     * prefix-space estimate est_c = rho^2 - 2*rho*inner_c rescaled by
     * the proportional-split expectation E[<q_p, t_p>] = (dc/D)*<q, t>
     * for the rotation, with the per-candidate rho^2 and nrm terms
     * carried exactly (a chi-square swing of ~0.03*nrm^2 at dc=128
     * that raw est_c ranking would leave as bias). */
    int err = 0;
    u64 nest = 0;
    /* the scan is split per tier (branch hoisted out of the per-slot
     * loop; the matryoshka branch's constants hoisted too — the coarse
     * pass's margin over the full scan is the item-33 gate). All x
     * invariants are hoisted to locals and the estimator counter is
     * accumulated locally: the kernel call is indirect, so the compiler
     * cannot assume x is unchanged across it and would otherwise reload
     * row_of/stride/npages and do a memory RMW per slot. */
    const u32 npages = x->npages;
    const u32 sps = x->sps;
    const u32 stride = x->stride;
    const u64* row_of = x->row_of;
    const u64* pagetab = x->pagetab;
    APool* poolp = x->pool;
    if (x->mat){
        const u32 dc = x->dc, rank = x->rank, cb = x->cb, cbc = x->cbc;
        const u32 coff = 8 + 4 * rank + rank * cb + 4;
        AVecRabitQFn kc = x->krq_c;
        const f32 scale = (f32)x->deff / (f32)dc;
        for (u32 page_idx = 1; page_idx < npages && !err; page_idx++){
            int rc = A_OK;
            APage* pg = a_pool_pin(poolp, pagetab[page_idx], &rc);
            if (!pg || rc != A_OK){ err = rc ? rc : A_ERR_IO; break; }
            const u8* base = (const u8*)(const void*)pg;
            u32 nslots = sps;
            u64 first = (u64)(page_idx - 1) * sps;
            if (first + nslots > (u64)(npages - 1) * sps)
                nslots = (u32)((u64)(npages - 1) * sps - first);
            for (u32 j = 0; j < nslots; j++){
                u64 row = row_of[first + j];
                if (row == A_VEC_ROW_FREE) continue;
                const u8* code = base + A_VEC_HDR + (size_t)j * stride + S_R;
                const u8* cr = code + coff;
                f32 est_c = kc(cr, qr, dc, 1);
                f32 rho, nrm_f;
                memcpy(&rho, cr + 4, 4);
                memcpy(&nrm_f, cr + 16 + cbc, 4);
                f32 score = nrm_f*nrm_f - nrm_f*scale*(rho*rho - est_c);
                nest++;
                vbin_push(&pool, score, row);
            }
            a_pool_unpin(poolp, pg);
        }
    } else {
        AVecRabitQFn kf = x->krq;
        const u32 dim = x->dim, rank = x->rank;
        for (u32 page_idx = 1; page_idx < npages && !err; page_idx++){
            int rc = A_OK;
            APage* pg = a_pool_pin(poolp, pagetab[page_idx], &rc);
            if (!pg || rc != A_OK){ err = rc ? rc : A_ERR_IO; break; }
            const u8* base = (const u8*)(const void*)pg;
            u32 nslots = sps;
            u64 first = (u64)(page_idx - 1) * sps;
            if (first + nslots > (u64)(npages - 1) * sps)
                nslots = (u32)((u64)(npages - 1) * sps - first);
            for (u32 j = 0; j < nslots; j++){
                u64 row = row_of[first + j];
                if (row == A_VEC_ROW_FREE) continue;
                const u8* code = base + A_VEC_HDR + (size_t)j * stride + S_R;
                f32 score = kf(code, qr, dim, rank);
                nest++;
                vbin_push(&pool, score, row);
            }
            a_pool_unpin(poolp, pg);
        }
    }
    x->stat_est += nest;

    free(wsp);
    if (err){ free(pbuf1); free(pbuf2); free(vbuf); return err; }

    /* deterministic pool order: score asc, row asc (rows unique in the
     * pool — a total order, so qsort is deterministic) */
    qsort(pool.a, pool.n, sizeof(VRes), vbin_cmp);

    /* ---- item 33 refine: full-rank estimates over the coarse
     * shortlist only ("refine on hit") — pool2 is ro wide. */
    if (x->mat){
        for (u32 i = 0; i < pool.n; i++){
            u64 slotv;
            if (a_hmap_get(x->live, pool.a[i].row, &slotv)!=A_OK){
                free(pbuf1); free(pbuf2); free(vbuf);
                return A_ERR_CORRUPT;   /* a live scan row must resolve */
            }
            u32 off;
            int rc2 = A_OK;
            APage* pg = vec_pin_slot(x, slotv - 1, &off, &rc2);
            if (!pg || rc2 != A_OK){
                free(pbuf1); free(pbuf2); free(vbuf);
                return rc2 ? rc2 : A_ERR_IO;
            }
            f32 est_f = x->krq((const u8*)pg + off + S_R, qr, x->dim, x->rank);
            a_pool_unpin(x->pool, pg);
            x->stat_est++;
            vbin_push(&pool2, est_f, pool.a[i].row);
        }
        qsort(pool2.a, pool2.n, sizeof(VRes), vbin_cmp);
        /* the rescore walks pool2 */
        VRes* tmp = pool.a;
        pool.a = pool2.a;
        pool.n = pool2.n;
        pool2.a = tmp;              /* freed below either way */
    }

    /* ---- the rescore: exact f32 L2 over the fetched shortlist ----
     * The WHOLE shortlist is rescored (the k-best evolves; stopping at
     * the first k fetched would just re-emit the estimate's own top-k
     * — the bug the probe caught: accuracy FELL as overscan rose). */
    u32 nh = 0;
    for (u32 i = 0; i < pool.n; i++){
        int frc = fetch(ctx, pool.a[i].row, vbuf);
        if (frc == A_ERR_NOTFOUND) continue;   /* dropped; walk on */
        if (frc != A_OK){
            free(pbuf1); free(pbuf2); free(vbuf); return frc;
        }
        f32 d = vec_bin_l2(vbuf, q, x->dim);
        x->stat_rerank++;
        /* insert into the k-best (dist asc, row asc) */
        u32 pos = nh;
        while (pos > 0 && (hits[pos-1].dist > d ||
                          (hits[pos-1].dist == d &&
                           hits[pos-1].row_id > pool.a[i].row))){
            if (pos < k) hits[pos] = hits[pos-1];
            pos--;
        }
        if (pos < k){
            hits[pos] = (AVecHit){ pool.a[i].row, d };
            if (nh < k) nh++;
        }
    }

    free(pbuf1);
    free(pbuf2);
    free(vbuf);
    if (n_out) *n_out = nh;
    return (int)nh;
}

/* ============ A19 (0.0.2 amendment): tombstone compaction ============
 * See include/vector.h for the churn cost analysis. Phase 1 rewrites
 * every live node's neighbor lists without dead targets (stale rows
 * deleted through the commit path); phase 2 rebuilds the vpage store
 * into fresh pages and releases the old ones. Transactional on phase
 * 2: new pages are minted and filled first, the swap is last. */
int a_vec_compact(AVecIdx* x, u64* dead_edges_out,
                  u32* vp_before_out, u32* vp_after_out){
    if (dead_edges_out) *dead_edges_out = 0;
    if (vp_before_out) *vp_before_out = 0;
    if (vp_after_out) *vp_after_out = 0;
    if (!x) return A_ERR_IO;
    u32 vp_before = x->vp_n;
    if (vp_before_out) *vp_before_out = vp_before;
    if (x->tier_binary){
        /* no vpages, no edges: the compaction is a no-op success */
        if (vp_after_out) *vp_after_out = x->vp_n;
        return A_OK;
    }

    /* ---- phase 1: the edge lists ---- */
    VOps ops; ops.n = 0;
    u64 dead_edges = 0;
    for (u64 slot = 0; slot < (u64)(x->npages - 1) * x->sps; slot++){
        u64 row = x->row_of[slot];
        if (row == A_VEC_ROW_FREE) continue;
        for (u32 layer = 0; layer < 2; layer++){
            if (layer == 1 && !vec_level(x, row)) continue;
            u32 maxn = layer ? A_VEC_M1 : A_VEC_M0;
            u64 keep[A_VEC_M0];
            u32 nkeep = 0;
            u32 old_n = 0;
            for (u32 i = 0; i < maxn; i++){
                u64 v = 0;
                u64 k = vec_edge_key(x, layer, row, i);
                int grc = a_db_get(x->db, k, &v, 0);
                if (grc == A_ERR_NOTFOUND) break;      /* list end */
                if (grc != A_OK){ vec_flush(x, &ops); return grc; }
                old_n = i + 1;
                if (v == row) continue;                /* self-loop: drop */
                u64 tv;
                if (a_hmap_get(x->live, v, &tv)==A_OK && v != A_VEC_ROW_FREE){
                    if (nkeep < A_VEC_M0) keep[nkeep++] = v;
                } else {
                    dead_edges++;
                }
            }
            /* rewrite only when the list actually shrank (the common
             * no-churn case: old_n == nkeep, zero ops) */
            if (nkeep == old_n) continue;
            for (u32 i = 0; i < nkeep; i++){
                int rc = vec_op(x, &ops, AWAL_PUT,
                                vec_edge_key(x, layer, row, i), keep[i]);
                if (rc != A_OK){ vec_flush(x, &ops); return rc; }
            }
            for (u32 i = nkeep; i < old_n; i++){
                int rc = vec_op(x, &ops, AWAL_DEL,
                                vec_edge_key(x, layer, row, i), 0);
                if (rc != A_OK){ vec_flush(x, &ops); return rc; }
            }
        }
    }
    int frc = vec_flush(x, &ops);
    if (frc != A_OK) return frc;
    /* back-rings rebuilt from the surviving edges only */
    {
        u64 total = (u64)(x->npages - 1) * x->sps;
        for (u64 s = 0; s < total; s++)
            if (x->row_of[s] != A_VEC_ROW_FREE)
                memset(&x->back[s], 0, sizeof(struct VBack));
        for (u64 s = 0; s < total; s++){
            u64 row = x->row_of[s];
            if (row == A_VEC_ROW_FREE) continue;
            for (u32 layer = 0; layer < 2; layer++){
                if (layer == 1 && !vec_level(x, row)) continue;
                u32 maxn = layer ? A_VEC_M1 : A_VEC_M0;
                for (u32 i = 0; i < maxn; i++){
                    u64 v = 0;
                    int grc = a_db_get(x->db, vec_edge_key(x, layer, row, i),
                                       &v, 0);
                    if (grc == A_ERR_NOTFOUND) break;
                    if (grc != A_OK) return grc;
                    u64 tv;
                    if (a_hmap_get(x->live, v, &tv)==A_OK)
                        vec_back_add(x, tv - 1, row);
                }
            }
        }
    }

    /* ---- phase 2: the vpage store ----
     * Mint every new page first, fill them, swap the arrays, THEN
     * unpin + unregister the old pages. Failure before the swap
     * leaves the index untouched (the new pages are freed). */
    u32 vlen = 2 * x->deff;
    if (vlen > A_VPAGE_MAX_INLINE) return A_ERR_TOOBIG;
    u64 total_slots = (u64)(x->npages - 1) * x->sps;
    u64 vpc = (A_PAGE_SIZE - A_VPAGE_HDR) / ((u64)vlen + A_VPAGE_SLOT);
    if (vpc == 0) vpc = 1;
    u64 live_n = x->n_live;
    if (live_n == 0){
        /* everything deleted: drop the whole vpage store */
        for (u32 i = 0; i < x->nruns; i++)
            a_gc_root_del(x->db, x->runs[i].block);
        /* unpin + forget the vpages; re-register meta + slot pages */
        for (u32 i = 0; i < x->vp_n; i++) a_pool_unpin(x->pool, x->vp_pg[i]);
        u32 old_vp_n = x->vp_n;
        x->vp_n = 0; x->vp_cur = 0;
        x->nruns = 0;
        if (a_gc_root_add(x->db, x->meta_block, 1)!=A_OK) return A_ERR_NOMEM;
        x->runs[0].block = x->meta_block; x->runs[0].n = 1; x->nruns = 1;
        for (u32 pi = 1; pi < x->npages; pi++)
            if (vec_reg_block(x, x->pagetab[pi])!=A_OK) return A_ERR_NOMEM;
        for (u64 s = 0; s < total_slots; s++)
            x->vloc[s] = (struct VPLoc){ A_U32_MAX_GUARD, 0, 0 };
        (void)old_vp_n;
        if (dead_edges_out) *dead_edges_out = dead_edges;
        if (vp_after_out) *vp_after_out = x->vp_n;
        return vec_flush(x, &ops);
    }
    u32 need_pages = (u32)((live_n + vpc - 1) / vpc);
    /* mint */
    u64* nb = (u64*)malloc((size_t)need_pages * sizeof(u64));
    APage** npg = (APage**)malloc((size_t)need_pages * sizeof(APage*));
    struct VPLoc* nloc = (struct VPLoc*)malloc((size_t)total_slots *
                                               sizeof(struct VPLoc));
    if (!nb || !npg || !nloc){
        free(nb); free(npg); free(nloc);
        return A_ERR_NOMEM;
    }
    u32 minted = 0;
    for (u32 i = 0; i < need_pages; i++){
        u32 saved_cur = x->vp_cur;
        if (vec_vp_new(x)!=A_OK){
            x->vp_cur = saved_cur;
            /* roll back the mints. ROLLBACK ROOT NOTE (documented):
             * the minted pages may have COALESCED into an existing GC
             * root run — a_gc_root_del keyed by their block would
             * unregister the whole run, so the rollback only unpins
             * and truncates; the coalesced registration keeps the
             * empty pages covered until close (a few pages on a rare
             * NOMEM path — correctness holds: pinned-ness, not
             * registration, is what pool_load needs). */
            for (u32 j = 0; j < minted; j++)
                a_pool_unpin(x->pool, npg[j]);
            x->vp_n -= minted;
            if (x->vp_n == 0) x->vp_cur = 0;
            else x->vp_cur = x->vp_n - 1;
            free(nb); free(npg); free(nloc);
            return A_ERR_NOMEM;
        }
        nb[minted] = x->vp_blocks[x->vp_n - 1];
        npg[minted] = x->vp_pg[x->vp_n - 1];
        minted++;
    }
    /* fill: read each live value from the OLD pages, write to the new */
    {
        u32 cur = 0;               /* open new-page index */
        u32 ok = 0;
        for (u64 s = 0; s < total_slots; s++){
            if (x->row_of[s] == A_VEC_ROW_FREE){
                nloc[s] = (struct VPLoc){ A_U32_MAX_GUARD, 0, 0 };
                continue;
            }
            struct VPLoc lc = x->vloc[s];
            const u8* src = NULL;
            if (lc.blk < x->vp_n && x->vp_n > 0 && lc.blk < vp_before){
                APage* pg = x->vp_pg[lc.blk];
                u16 off, len;
                memcpy(&off, pg->body + (size_t)lc.slot * A_VPAGE_SLOT, 2);
                memcpy(&len, pg->body + (size_t)lc.slot * A_VPAGE_SLOT + 2, 2);
                if (len != 0 && len != A_VPAGE_CONT)
                    src = (const u8*)(const void*)pg + off;
            }
            if (!src){              /* a live row with a dead vpage:
                                    * structural corruption — loud */
                for (u32 j = 0; j < minted; j++)
                    a_pool_unpin(x->pool, npg[j]);
                x->vp_n -= minted;
                x->vp_cur = x->vp_n ? x->vp_n - 1 : 0;
                free(nb); free(npg); free(nloc);
                return A_ERR_CORRUPT;
            }
            for (;;){
                u16 vs;
                int rc = a_vpage_put(x->pool, nb[cur], src, vlen, &vs);
                if (rc >= 0){
                    nloc[s] = (struct VPLoc){ cur, vs, 0 };
                    ok++;
                    break;
                }
                if (rc != A_ERR_TOOBIG){
                    for (u32 j = 0; j < minted; j++)
                        a_pool_unpin(x->pool, npg[j]);
                    x->vp_n -= minted;
                    x->vp_cur = x->vp_n ? x->vp_n - 1 : 0;
                    free(nb); free(npg); free(nloc);
                    return rc;
                }
                if (cur + 1 >= minted){
                    /* the page-count estimate was short (slot
                     * fragmentation) — mint one more and continue */
                    u32 saved_cur2 = x->vp_cur;
                    if (vec_vp_new(x)!=A_OK){
                        x->vp_cur = saved_cur2;
                        for (u32 j = 0; j < minted; j++)
                            a_pool_unpin(x->pool, npg[j]);
                        x->vp_n -= minted;
                        x->vp_cur = x->vp_n ? x->vp_n - 1 : 0;
                        free(nb); free(npg); free(nloc);
                        return A_ERR_NOMEM;
                    }
                    u64* nb2 = (u64*)realloc(nb, (size_t)(minted+1)*8);
                    APage** npg2 = (APage**)realloc(npg,
                                    (size_t)(minted+1)*sizeof(APage*));
                    if (!nb2 || !npg2){
                        free(nb2 ? nb2 : nb); free(npg2 ? npg2 : npg);
                        free(nloc);
                        return A_ERR_NOMEM;
                    }
                    nb = nb2; npg = npg2;
                    nb[minted] = x->vp_blocks[x->vp_n - 1];
                    npg[minted] = x->vp_pg[x->vp_n - 1];
                    minted++;
                }
                cur++;
            }
        }
        (void)ok;
    }
    /* swap: the index now owns the new pages */
    {
        u64* ob = x->vp_blocks;
        APage** opg = x->vp_pg;
        u32 on = vp_before;         /* the ORIGINAL window — the minted
                                     * pages sit at [vp_before..) in the
                                     * grown arrays and are owned by the
                                     * new window; only [0..vp_before)
                                     * get released */
        u32 ocap = x->vp_cap;
        /* replace the array window with the new pages: the new pages
         * occupy vp[0..minted); drop the old window (unpin below) */
        x->vp_blocks = nb;
        x->vp_pg = npg;
        x->vp_n = minted;
        x->vp_cap = minted;
        x->vp_cur = minted ? minted - 1 : 0;
        for (u64 s = 0; s < total_slots; s++)
            x->vloc[s] = nloc[s];
        /* roots: rebuild over meta + slot pages + the NEW vpages */
        for (u32 i = 0; i < x->nruns; i++)
            a_gc_root_del(x->db, x->runs[i].block);
        x->nruns = 0;
        if (a_gc_root_add(x->db, x->meta_block, 1)!=A_OK) return A_ERR_NOMEM;
        x->runs[0].block = x->meta_block; x->runs[0].n = 1; x->nruns = 1;
        for (u32 pi = 1; pi < x->npages; pi++)
            if (vec_reg_block(x, x->pagetab[pi])!=A_OK) return A_ERR_NOMEM;
        for (u32 i = 0; i < minted; i++)
            if (vec_reg_block(x, nb[i])!=A_OK) return A_ERR_NOMEM;
        /* release the old window: ONLY the original pages — the grown
         * arrays' tail (the minted pages) is unpinned by the new
         * window's ownership; double-unpinning would corrupt pins */
        u32 released = 0;
        for (u32 i = 0; i < on && i < vp_before; i++){
            a_pool_unpin(x->pool, opg[i]);
            released++;
        }
        (void)released;
        free(ob);
        free(opg);
        (void)ocap;
    }
    free(nloc);
    if (dead_edges_out) *dead_edges_out = dead_edges;
    if (vp_after_out) *vp_after_out = x->vp_n;
    return A_OK;
}

/* A19 diagnostic: edge rows whose target is dead (the churn bloat
 * measurement; O(live * M0) reads — tests/diagnostics only) */
u64 a_vec_dbg_stale_edges(AVecIdx* x){
    if (!x || x->tier_binary) return 0;
    u64 stale = 0;
    for (u64 slot = 0; slot < (u64)(x->npages - 1) * x->sps; slot++){
        u64 row = x->row_of[slot];
        if (row == A_VEC_ROW_FREE) continue;
        for (u32 layer = 0; layer < 2; layer++){
            if (layer == 1 && !vec_level(x, row)) continue;
            u32 maxn = layer ? A_VEC_M1 : A_VEC_M0;
            for (u32 i = 0; i < maxn; i++){
                u64 v = 0;
                int grc = a_db_get(x->db, vec_edge_key(x, layer, row, i),
                                   &v, 0);
                if (grc == A_ERR_NOTFOUND) break;
                if (grc != A_OK) break;         /* diagnostic: count only */
                if (a_hmap_get(x->live, v, NULL)!=A_OK) stale++;
            }
        }
    }
    return stale;
}

/* ============ alpha TTL mission: the sweeper's vector prune (reactive) ====
 * db.h's a_ttl_watch adapter — the sweeper calls a_vec_del for every
 * physically swept row of this table. Wire AFTER a_ttl_register (the
 * watch binds a REGISTERED table's id; A_ERR_NOTFOUND otherwise — the
 * registry is the single source of the band law). The prune is itself
 * idempotent (deleting an absent row id is a legal no-op), so a sweep
 * tear — row deleted, prune in flight — heals on the next tick. */
static int vec_ttl_del(void* h, u64 row_id){
    return a_vec_del((AVecIdx*)h, row_id);
}

int a_vec_ttl_watch(ADb* db, AVecIdx* x){
    if (!db || !x) return A_ERR_IO;
    return a_ttl_watch(db, x->table_id, x, vec_ttl_del);
}
