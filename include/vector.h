/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_VECTOR_H
#define A_VECTOR_H
#include "alecto.h"
#include "db.h"
#include "catalog.h"

/* Filtered vector search: Extended-RaBitQ quantization (SIGMOD 2025) +
   ACORN hierarchical graph (predicate-agnostic filtered search) with
   full-precision rerank, over pool-allocated pages registered in the
   GC extra-root registry. All state is per-table: the index owns a
   contiguous page run (a_gc_root_add) holding RaBitQ codes and
   rotation metadata, plus vpage-resident FP16 rerank vectors (each
   vpage is PINNED for the index's lifetime — pool_load refuses the
   VPG1 magic); the ACORN adjacency lives in plain DB rows keyed below
   every reserved band. Updates flow through the raft commit path so
   indexing is ACID + MVCC-versioned.

   v2.1.2 wave 4A contract notes (the B19 laws):
   - cat may be NULL: the catalog argument is ADVISORY ONLY (a DDL
     descriptor blob for observability, best effort). Search and insert
     behavior are identical with and without it — NULL is legal and
     nothing degrades; the fail-loudly question does not arise.
   - POOL CAPACITY: the pinned vpage floor plus the flood walk's
     edge-btree working set must fit the buffer pool. a_vec_open
     rejects a capacity hint whose vpage floor cannot ever fit
     (A_ERR_TOOBIG), and a_vec_put projects its post-put footprint and
     fails A_ERR_TOOBIG the same way. Raise pool_pages (or lower the
     corpus) — pre-4A the engine accepted these configs and wedged,
     crawled, or silently served degraded results (B19).
   - Storage failures during a search or a build walk propagate: a
     wedged pool fails the call with the storage error instead of
     silently returning random-level results. */

#define A_VEC_MAX_DIM     1536
#define A_VEC_CODE_BYTES(d)  (((d) + 63) / 64 * 8)   /* 1 bit per dim, padded */

typedef struct AVecIdx AVecIdx;    /* opaque index handle */

typedef enum { A_VEC_L2 = 0, A_VEC_COSINE, A_VEC_DOT } AVecMetric;

/* ---- index lifecycle ---- */
/* dim/rank/n: vector dim, RaBitQ code rank per vector (1..4 bits), capacity
 * hint (number of vectors); seed: deterministic rotation source (a_rng).
 * v2.1.2 4A: the hint is the caller's claimed corpus size — a hint whose
 * pinned vpage floor cannot fit the buffer pool fails A_ERR_TOOBIG here.
 * cat: ADVISORY ONLY (DDL descriptor); NULL is legal, nothing degrades. */
int  a_vec_open(ADb* db, ACatalog* cat, u64 table_id, u32 dim,
                u32 rank_bits, u64 capacity_hint, u64 seed, AVecIdx** out);
void a_vec_close(AVecIdx*);        /* unregisters GC roots */

/* ---- upserts (one vector per row id) ---- */
/* v: dim * f32, L2-normalized by the caller or normalized here (flag). */
int  a_vec_put(AVecIdx*, u64 row_id, const f32* v, u32 flags);
#define A_VEC_PUT_NORMALIZE 1
int  a_vec_del(AVecIdx*, u64 row_id);
int  a_vec_count(AVecIdx*);
/* alpha TTL mission (reactive-data): register this index as the prune
 * hook for its table on the db's TTL engine — the sweeper calls
 * a_vec_del per physically swept row. Wire after a_ttl_register. */
int  a_vec_ttl_watch(ADb*, AVecIdx*);

/* ---- queries ---- */
typedef struct AVecFilter {
    /* catalog-driven prefilter: row id must satisfy (id & mask) == match —
     * JIT-compiled RLS/token filters compose into mask/match at the SQL
     * layer (Wave 2D); ACORN's two-hop expansion handles selectivity <1%. */
    u64 mask, match;
    u32 min_rank;                 /* ACORN expansion control (0 = auto) */
    u32 pad;
} AVecFilter;

typedef struct AVecHit { u64 row_id; f32 dist; } AVecHit;

/* top-k filtered ANN search: returns hits found (bounded by k), sorted
 * by ascending rerank distance: the RETURN VALUE is the hit count
 * (>=0 = success, *n_out mirrors it; 0 hits = 0, NOT an error code) —
 * v2.1.2 correction of the stale "0 = success" line the gauntlet's
 * vec silent zero grew from. */
int  a_vec_search(AVecIdx*, const f32* q, u32 k,
                  const AVecFilter*, AVecHit* hits, u32* n_out);

/* ---- item 30 (0.0.2 W3/30): the binary-quantization tier ----
 * The 96%-memory class: a tier that stores ONLY the rank-bit RaBitQ
 * codes + their scalars — no FP16 rerank store (vpages), no ACORN
 * graph. ~1 bit per dim + 24B of scalars per vector (measured at 512d
 * rank 1: 96B/vec slot vs 2048B fp32 — the code plane alone is 64B =
 * exactly 1/32; the honest footprint with r/nrm/mbar/ip is reported
 * by a_vec_binary_footprint). Search is an exhaustive estimate scan
 * (the walk's beam semantics are meaningless without a graph) plus
 * RESCORING: the top-`overscan` candidates by estimate are re-scored
 * against the caller's exact vectors through the fetch callback — the
 * pgvector binary-index pattern (codes in the index, vectors in the
 * heap rows; the rescore reads only the shortlist).
 *
 * Lifecycle: a_vec_tier_binary MUST be called after a_vec_open and
 * before the first a_vec_put (A_ERR_BUSY otherwise; the open hint
 * should be modest — the open-time vpage-floor projection cannot know
 * the tier decision, the put-time projection can and is trivially
 * satisfied: no vpages, no edges). IVF training is rejected (it reads
 * the FP16 store; A_ERR_BUSY). a_vec_search on a binary tier fails
 * A_ERR_BUSY loudly — use a_vec_search_binary; silent degradation is
 * the B19 lesson. Deletes/re-puts work unchanged (the unlink walk
 * finds no edge rows). The est/rerank counters count scan estimates /
 * rescored fetches.
 *
 * overscan: the shortlist width the scan rescores (0 = the documented
 * default 512 — an audit-knobs-classified API parameter, not an env
 * knob). fetch: fills v_out with the row's dim f32 vector; A_ERR_NOTFOUND
 * drops the candidate (the shortlist walks on), anything else aborts. */
typedef int (*AVecFetchFn)(void* ctx, u64 row_id, f32* v_out);
int  a_vec_tier_binary(AVecIdx*);
int  a_vec_search_binary(AVecIdx*, const f32* q, u32 k, u32 overscan,
                         AVecFetchFn fetch, void* ctx,
                         AVecHit* hits, u32* n_out);
u64  a_vec_binary_footprint(AVecIdx*);   /* measured bytes/vector */


/* ---- JIT kernel contract (src/query/jit_vec.c implements; vector.c
 *      calls through these so the interpreter fallback stays testable) ----
 * rabitq_dist(code, q_rot, dim, rank): asymmetric distance estimate
 * f16_rerank(v, q, dim, metric): exact FP16 distance for rerank */
typedef f32 (*AVecRabitQFn)(const u8* code, const f32* q_rot, u32 dim, u32 rank);
typedef f32 (*AVecF16Fn)(const u8* f16_le, const f32* q, u32 dim, int metric);
void a_vec_set_kernels(AVecIdx*, AVecRabitQFn, AVecF16Fn);

/* diagnostics */
u64  a_vec_page_run(AVecIdx*, u32* n_pages_out);

/* ---- item 29 diagnostics (SAQ-informed encoding measurement) ----
 * Copy one row's RaBitQ code (the kernel-contract region: r, nrm,
 * mbar[rank], planes[rank*cb], ip — 8 + 4*rank + rank*cb + 4 bytes)
 * and/or the rotation's sign diagonals (d_eff bytes each). Either out
 * pointer may be NULL. cap = capacity of code_out; A_ERR_TOOBIG when
 * too small. These are diagnostics/observability surfaces: the layout
 * they expose is the documented kernel contract, frozen with the meta
 * page's layout_vers field. */
int  a_vec_code_copy(AVecIdx*, u64 row_id, u8* code_out, u32 cap,
                     i8* sgn1_out, i8* sgn2_out);

/* ---- item 31 (0.0.2 W3/31): the filtered-search planner ----
 * PVLDB 18(12) "Filtered Vector Search" (Chronis/Caminal/Papakonstantinou/
 * Özcan/Ailamaki) names three execution methods and the rule: the
 * optimal one depends on selectivity, k and data distribution. The
 * planner is deterministic from the filter's mask popcount:
 *   PRE   (filter, then exact over the qualified set — the survey's
 *         "preferred when the filter result is small"): an exhaustive
 *         estimate scan over PASSING rows + the standard exact-FP16
 *         rerank over all of them, when n_pass = n_live >> popcount
 *         fits the rerank pool (<= 4096). Recall is rerank-exact.
 *   POST  (ANN, then evaluate the filter — needs a multiple of k):
 *         the UNFILTERED walk with the pool widened to 4*k/estimate-
 *         selectivity, the filter applied to the rerank output; chosen
 *         for light filters (popcount < 3) whose qualified set exceeds
 *         the PRE bound.
 *   INLINE (filters evaluated during the index search — ACORN): the
 *         graph walk with plain/two-hop admission, the alpha engine's
 *         only mode; chosen for the hard middle band (selective filter
 *         on a corpus too big to pre-scan).
 * AVecFilter.min_rank keeps its override semantics: 1 forces the plain
 * inline walk (the v2.0 behavior), >= 2 forces ACORN two-hop — the
 * planner is the min_rank == 0 (auto) path only.
 *
 * a_vec_filter_plan exposes the decision (the pure planner probe):
 * mode_out 0 = inline (two-hop per the alpha rule), 1 = pre, 2 = post;
 * n_pass_est the qualified-set estimate. Deterministic: same index +
 * same filter => same plan, no data dependence (documented: mask-type
 * filters estimate selectivity as 2^-popcount; correlated
 * filter/embedding distributions can beat the estimate, the plan stays
 * correct either way — every mode's output honors the filter). */
int  a_vec_filter_plan(AVecIdx*, const AVecFilter*,
                       u32* mode_out, u64* n_pass_est);

/* ---- A19 (0.0.2 amendment): deletion tombstones + compaction ----
 * Deletes were already SOFT at the two layers that matter for
 * correctness (the vpage slot tombstones — a_vpage_del's zero-length
 * marker — and the live-map gate that makes stale inbound edge rows
 * inert at walk time). What churn COSTS without a compaction pass:
 *   - vpage pages only ever APPEND (a_vpage_put fills the open page;
 *     tombstoned slots in earlier pages are never reused), so the
 *     pinned-vpage floor grows monotonically — 50% churn roughly
 *     doubles it, and the 4A capacity law then rejects corpora the
 *     pool could hold: the hidden correctness hole after B19 closed.
 *   - stale inbound edge rows accumulate in the edge btree (skipped
 *     by the live map, so results stay correct, but the walk's real
 *     working set drifts above the capacity law's n_live-based
 *     projection — the wedge returns under churn).
 * a_vec_compact reclaims both: (1) every live node's neighbor lists
 * are rewritten without dead targets (the surplus edge rows deleted;
 * back-rings rebuilt clean; indeg needs no rebuild — it never counted
 * dead rows), (2) live FP16 values are copied into fresh vpages and
 * the old pages are unpinned + unregistered (the sweep reclaims them).
 * Transactional: the new vpages are fully minted and filled before the
 * index's arrays swap; on any failure the index is unchanged. Out
 * params optional: dead edge rows removed, vpage count before/after.
 * No-op success on the binary tier (no vpages, no edges).
 * a_vec_dbg_stale_edges counts edge rows whose target is dead (the
 * churn diagnostic; O(live * M0) — test/measurement use). */
int  a_vec_compact(AVecIdx*, u64* dead_edges_out,
                   u32* vp_before_out, u32* vp_after_out);
u64  a_vec_dbg_stale_edges(AVecIdx*);

/* ---- item 33 (0.0.2 W3/33): Matryoshka prefix storage ----
 * Every vector additionally stores a self-contained rank-1 code of
 * the FIRST 1/4 of its rotated dimensions (the prefix of the WHT
 * rotation is a uniform random projection — a valid lower-fidelity
 * code with its own r/mbar/ip scalars). The scan paths can then run
 * a COARSE PASS over the 1/4-dim codes (a quarter of the kernel
 * blocks and ~2.2x fewer code bytes) and REFINE only the promising
 * candidates with the full-rank code — the SAQ "progressive distance
 * approximation" property (arXiv 2509.12086) landed as storage.
 *
 * a_vec_open2 is the flagged lifecycle (a_vec_open == flags 0, byte
 * for byte): A_VEC_OPEN_BINARY selects the codes-only tier at open
 * (equivalent to a_vec_tier_binary, but decided where the slot
 * stride is); A_VEC_OPEN_MATRYOSHKA adds the coarse prefix region
 * to the slot (the binary tier + coarse scan is the intended
 * composition; a full-fp16 index with the flag also works — the
 * walk does not use the coarse pass, only the scans do).
 * Matryoshka requires dim rounded up to a multiple of 32 (the
 * 1/4-dim prefix must be SIMD-lane aligned); A_ERR_TOOBIG otherwise.
 * The catalog descriptor (a_vec_open's advisory band) is unchanged. */
#define A_VEC_OPEN_BINARY      1u
#define A_VEC_OPEN_MATRYOSHKA  2u
int  a_vec_open2(ADb* db, ACatalog* cat, u64 table_id, u32 dim,
                 u32 rank_bits, u64 capacity_hint, u64 seed, u32 flags,
                 AVecIdx** out);

#endif
