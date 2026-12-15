/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "pool.h"
#include "crypto.h"   /* w-sec 66: the AEAD + a_ct_zero */
#include "vpage.h"
#include "crc32c.h"
#include "slab.h"
#include <stdio.h>
#include <stdarg.h>
#include <fcntl.h>
#include <stdlib.h>
#include <execinfo.h>

/* ================= 0.0.2 W5 item 49: the ASan redzone layer ==============
 * Dev builds only — zero release bytes by construction (every macro
 * compiles to nothing outside ASan). Two annotations:
 *
 * (1) SLOT-RECYCLE POISONING. A slot's page memory is poisoned the
 *     moment the slot returns to the free list and unpoisoned at the
 *     handout — the invariant is `poisoned(pg) ⟺ slot on the free
 *     list`. A stale APage* held past a_pool_unpin (the use-after-
 *     recycle class) is a HARD ASan error instead of a silent read of
 *     a neighbor block's bytes. The JIT's documented masked-lane
 *     overread (up to 32B past a FULL leaf's vals) is untouched by
 *     construction: it stays inside the APage (the zone tail is
 *     >=32B — pool.h's _Static_assert), and the JIT only ever touches
 *     PINNED (listed, unpoisoned) pages.
 * (2) ARRAY-BOUNDARY GUARDS. The slots array is one allocation; ASan's
 *     allocator redzones its ends, but the interior is shared by all
 *     slots. Under ASan the allocation grows by a poisoned guard on
 *     each side (A_SLOT_GUARD bytes), so a wild slot index walking off
 *     the array's front or back hits poison immediately instead of
 *     walking heap metadata silently. The ghost/freelist/scratch
 *     allocations keep their allocator-native redzones — their push
 *     paths are bounds-checked and any overrun exits the allocation,
 *     which the allocator already guards.
 *
 * The pool_verify forensic (ALECTO_POOL_VERIFY) walks slot METADATA
 * only (list/prev/next/block) — never pg — so the poison law and the
 * verifier never collide. */
#if defined(__SANITIZE_ADDRESS__)
#  define A_POOL_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define A_POOL_ASAN 1
#  endif
#endif
#ifdef A_POOL_ASAN
extern void __asan_poison_memory_region(void const volatile*, size_t);
extern void __asan_unpoison_memory_region(void const volatile*, size_t);
#define A_POISON(pg)     __asan_poison_memory_region((pg), sizeof(APage))
#define A_UNPOISON(pg)   __asan_unpoison_memory_region((pg), sizeof(APage))
#define A_SLOT_GUARD     64u
#else
#define A_POISON(pg)     ((void)0)
#define A_UNPOISON(pg)   ((void)0)
#define A_SLOT_GUARD     0u
#endif



/* 2Q: A1in (new pages, FIFO), A1out (ghost of evicted new pages), Am (hot LRU).
 * A page touched twice gets promoted to Am — one-shot scans don't pollute.
 *
 * ================= v2.1 wave 2D: read-path tuning =================
 * (1) READ-AHEAD. a_pool_pin keeps a two-deep pin history; when the last
 *     two pin deltas are equal (stride 1 = the classic "sequential scan",
 *     larger equal strides = this engine's COW layout — see (4)) the next
 *     four blocks at that stride are prefetched. Real env: one
 *     POSIX_FADV_WILLNEED span — the kernel does the read-ahead
 *     asynchronously and the pool is not touched. Sim env: the env is
 *     synchronous by determinism law, so "background" degrades to a
 *     synchronous load-ahead into A1in (pool.c owns the cache; there is
 *     no second cache to warm). Prefetched pages enter A1in, NOT Am:
 *     Johnson & Shasha's prefetching rule — pages that enter the cache
 *     ahead of their reference must not be able to evict the hot set
 *     from Am, or a long scan prefetching 4-ahead simply marches Am
 *     off a cliff. They carry a `pre` tag; the first real pin clears
 *     it and counts a read-ahead hit (a_pool_stat_ra_*).
 * (2) GHOST SPLIT (kin). A1in's target `kin` divides the cache: A1in
 *     floats up to 2*kin before the pin-path trim recycles its oldest,
 *     so small kin both shrinks the one-shot pollution window AND (the
 *     dominant effect in this pool) grows Am = n - |A1in| — the hot set
 *     the ghost- promoted pages defend. Promoted here ONLY via ghost
 *     re-reference (an A1in hit does not promote — deviation from the
 *     paper, v1 behavior kept), so a smaller kin also shortens the
 *     evict-to-ghost-to-promote path hot pages must ride. kin is
 *     measured in tests/test_pool_perf.c (scan-heavy + point-lookup
 *     sweeps) and defaulted from the measurement below.
 * (3) KNOBS (naming law: ALECTO_<MODULE>_<KNOB>):
 *       ALECTO_POOL_READAHEAD  0/1   default 1
 *       ALECTO_POOL_KIN_FRAC   per-mille of mem_pages, default A_KIN_PERMILLE
 *       ALECTO_POOL_READAHEAD_DEPTH  blocks of lookahead, default A_RA_DEPTH
 *     (v2.1.1: depth was a hardcoded 4; it is a knob now so the re-tune
 *     sweep measures it without per-candidate engine edits.)
 *     All are read once at pool creation; the bench uses them to run
 *     the stock (v2.0) configuration and the tuned one from one binary.
 * (4) 16KB INTERNAL PAGES — NOT LANDED, WRITER-FROZEN. The plan (2D)
 *     asks for 4KB->16KB internal nodes (fanout ~3x, depth -1). That
 *     is a write-path change: pool.h froze at fb807f4 with A_MAX_KV
 *     254 and the fixed an_keys/an_vals split (keys at body[0], vals
 *     at body+254*8 — the 4KB page capacity IS A_MAX_KV), and btree.c
 *     insert/delete/COW is frozen this wave. The frozen writer can
 *     only produce 254-key/4KB internal nodes; a reader-side "occupy 4
 *     consecutive blocks" cannot raise fanout because no in-tree
 *     writer can fill a 16KB node, and the frozen header offers no
 *     layout to address one beyond key 254 (an_vals would overlap
 *     an_keys). Implementing pool-side extent machinery now would be
 *     dead code with a 4x internal-node footprint COST (3x fewer
 *     nodes is only true if nodes can hold 3x keys). Fanout stays 254
 *     this wave; the bench measures and reports the real fanout,
 *     internal-node page count and depth instead of the projected 3x.
 *     The pool API added here (prefetch) is the part of 2D the read
 *     path can actually own. */

#define A_KIN_PERMILLE 31u    /* measured n/32: scan-heavy hot p99 0.49us
                                * vs 2.5-2.7us at n/8..n/2, 37% fewer loads;
                                * point-lookup cost-free (see test_pool_perf
                                * 'kin' sweep table). v2.1.1 5B re-derived on
                                 * the HONEST counters: same optimum — scan
                                 * 5244 loads / 0.56us at n/32 vs 6951-8247 /
                                 * 2.4-3.0us at n/16..n/4, point flat (2278-
                                 * 2300 loads, p99 2.46-2.85us): no move. */

/* ================= ALPHA-PLAN B2: the kin auto-tune controller ===========
 * v2.1.2 measured kin = n/32 as the static optimum for THIS engine's
 * workloads (the sweep table above) — but the optimum is workload-
 * dependent: kin divides the cache between A1in (one-shot absorption,
 * which the sim read-ahead also feeds) and Am (the hot set the ghost
 * promotions defend). A workload whose hot set outgrows Am wants kin
 * SMALLER; one with short re-reference distances that die as ghosts
 * wants it LARGER. B2 closes the loop: a slow adaptive controller on
 * the measured DEMAND hit rate (the pin hit rate — the same family of
 * quantities sys.stats' pool_hit_rate_pct reports on; the controller
 * keeps its own exact counters in-pool so no render cadence perturbs
 * it).
 *
 * THE TUNING LAW (documented in full — hysteresis is mandatory):
 *   WINDOW   every A_AT_WINDOW (8192) demand pins is one sample.
 *            w_hr = window hits/pins in permille; EWMA <- (7*EWMA + w_hr)/8
 *            (alpha 1/8 per window — a slow controller by construction:
 *            one window of noise moves the EWMA by at most 1/8 of its
 *            distance from the running mean).
 *   INERT-WHEN-GOOD  while EWMA >= A_AT_TARGET (900 permille = the
 *            seq-scan pool gate) the controller does NOTHING. This is
 *            the anti-oscillation core: kin never moves while the hit
 *            rate is at or above target — a controller that keeps
 *            stepping around a good state is the bug B2 exists to
 *            prevent.
 *   PROBE    when EWMA < target and no probe is active and the cooldown
 *            is zero, the controller steps kin ONE step (n/64 pages,
 *            min 1) in the current direction — first direction is
 *            DOWN (shrink A1in, grow Am): the v2.1.2 sweep's measured
 *            gradient (hot-set starvation dominates in this engine;
 *            and promotion is ghost-driven, so a bigger Am is the main
 *            lever on re-reference hit rate). The probe records the
 *            window hit rate as its baseline and holds for one full
 *            window — kin never moves more than once per window.
 *   KEEP/REVERT  next window: if w_hr >= baseline - A_AT_DEADBAND
 *            (5 permille) the step is KEPT (new baseline, same
 *            direction armed for the next window — a chained hill-
 *            climb, one step per window); otherwise the step is
 *            REVERTED, the direction FLIPS, and A_AT_COOLDOWN (4)
 *            windows of enforced silence arm — the hysteresis: a
 *            losing direction is locked out long enough for the EWMA
 *            to absorb the regime before anything may probe again.
 *   BOUNDS   kin lives in [max(n/256,1), max(n/4,1)]: below n/256 A1in
 *            cannot absorb even the read-ahead's 4-deep bursts; above
 *            n/4 Am is starved below the v2.0 stock split the sweep
 *            measured against. At a bound the direction flips (or the
 *            probe ends if the EWMA recovered).
 *   OVERRIDE an explicit ALECTO_POOL_KIN_FRAC is an operator claim on
 *            kin — the controller stays permanently OFF (every existing
 *            kin-sweep arm in test_pool_perf relies on exactly this).
 *            ALECTO_POOL_AUTOTUNE=0 disarms; every adjustment is
 *            logged to stderr ("[pooltune] ..."), and the adjustment
 *            count is exported (a_pool_at_steps) for the metrics
 *            surface. Deterministic by construction: the controller is
 *            a pure function of the pin sequence.
 * /METRICS NAMES (the wire note, http.c's convention):
 *            alecto_pool_tune_steps_total (counter) = a_pool_at_steps;
 *            alecto_pool_kin_pages (gauge) = a_pool_get_kin;
 *            alecto_pool_kin_ewma_permille (gauge) = a_pool_kin_ewma. */
#define A_AT_WINDOW   8192u
#define A_AT_TARGET   900u    /* permille: the seq-gate floor (90%) */
#define A_AT_DEADBAND 5u      /* permille the kept step may regress */
#define A_AT_COOLDOWN 4u      /* windows locked out after a failed probe */

/* v2.1 2D read-ahead lookahead depth (blocks prefetched per stride fire).
 * v2.1.1 5B honest re-derivation (test_pool_perf 'verify' at depths
 * 1/2/4/8): differential held at every depth; hit rate 98.8 / 97.1 /
 * 96.2 / 92.7% — depth 8 degrades accounting and costs +21% sim loads
 * (33785 vs 27860), depths 1-2 shave 1.0-2.6 pts of waste but halve/
 * quarter the FADV overlap span (zero pool cost on the real env).
 * 4 keeps the designed span at 96.2% accounted: NO MOVE. */
#define A_RA_DEPTH 4u

#define NIL 0xFFFFFFFFu

typedef struct ASlot {
    APage pg;      /* embedded: slot_of() is pure pointer arithmetic */
    u64 block;
    u32 pins;
    u8  dirty;
    u8  list;      /* 0=free, 1=A1in, 2=Am */
    u8  pre;       /* v2.1: loaded by read-ahead, not yet pinned */
    u8  stale;     /* v2.1.1 F5: orphaned mid-read by block reuse;
                    * reclaimed at last unpin (O(1) flag — the first
                    * version hmap-probed every unpin and the cost
                    * drifted time-windowed workloads) */
    u32 prev, next;
    /* alpha-query-18 (the brokered half, landed): the JIT's vectorized
     * kernels load up to 32 bytes past a FULL leaf page's end (the
     * masked lanes; see jit.h's contract). APage is this struct's
     * first member and the slots array is contiguous, so the overread
     * lands HERE — in the slot's own metadata — and past the array at
     * the very last slot. The pad makes any 32-byte read past the page
     * stay inside the slot's own storage BY CONSTRUCTION: the masked
     * lanes are correct AND the memory they touch is owned.
     * v2.1.3 (alpha P3): the page buffer is now the EXPANDED page
     * (A_PAGE_EXP = 8160). The full-leaf contract holds for BOTH
     * forms by the same construction: a coded full leaf's vals end at
     * the buffer end and overread into this pad; a raw page's vals end
     * at 4096 and the overread lands inside the page buffer's own
     * unused tail — owned memory either way, never the neighbor's. */
    u8 jit_tail_pad[32];
} ASlot;
_Static_assert(offsetof(ASlot, pg)==0, "pg first");

/* 0.0.2 w-sec (item 66): the encryption engine's forward decls (the
 * bodies + the on-disk contract live at the file's end). */
static int enc_pack_tree(APage* img, u8* pt, size_t cap, size_t* pt_len,
                         u32* used_out);
static int enc_unpack_tree(const u8* pt, size_t pt_len, APage* img,
                           u32 src_magic);
static int enc_seal(APool* p, u64 block, u32 src_magic, const u8* pt,
                    size_t pt_len, u8* out4096);
static int enc_open(APool* p, u64 block, const u8* img4096, u8* pt,
                    size_t pt_cap, size_t* pt_len, u32* src_magic);

struct APool {
    AEnv* env; AFile* file;
    ASlot* slots; u32 nslots; u32 free_head;
#ifdef A_POOL_ASAN
    void* slots_raw;                 /* item 49: guarded allocation base */
#endif
    AHMap* by_block;            /* block -> slot idx+1 */
    u32 a1_head, a1_tail, a1_count;
    u32 am_head, am_tail;
    u64* ghost; u32 ghost_n, ghost_cap, ghost_pos;   /* ring */
    u64* freelist; u32 freelist_n, freelist_cap;
    u64 alloc_top;
    u64 ckpt_top;
    u32 kin;                   /* A1in target size */
    u64 evictions, loads;
    /* v2.1 2D: read-ahead */
    u64 last_pin, prev_pin;    /* two-deep pin history for stride detect */
    u64 ra_loads, ra_hits;     /* prefetch loads / prefetched-then-pinned */
    int ra_on;                 /* ALECTO_POOL_READAHEAD */
    u32  ra_depth;             /* ALECTO_POOL_READAHEAD_DEPTH (blocks) */
    /* v2.1 fix session: forensic chain verify (ALECTO_POOL_VERIFY = verify
     * calls per full structural walk; unset = off). The 200K desync
     * manifested as EVERY slot flagged A1in with no threading and no
     * free slots — flags without chains. The verify walks all three
     * structures at quiescent points, cross-checks them against the
     * flag census and hmap residency, and dumps the last 8 pool ops at
     * the first divergence. Zero cost when the env is unset. */
    u32 dbg_every, dbg_n, dbg_n2, dbg_i;
    char dbg_ops[64][56];
    /* ALPHA-PLAN B2: the kin auto-tune controller state (law block at
     * the top of this file). All window/step state is u32 permille or
     * page counts — the controller is a pure function of the pin
     * sequence, so sim runs stay deterministic. */
    u8   at_on;         /* controller armed (KIN_FRAC/AUTOTUNE=0 disarm) */
    u8   at_probe;      /* a probe step is being held for evaluation */
    i8   at_dir;        /* -1 = shrink A1in (first direction), +1 = grow */
    u32  at_cool;       /* windows of enforced silence left (hysteresis) */
    u32  at_pins, at_hits;   /* current window accumulators */
    u32  at_ewma;       /* EWMA of window hit rate, permille */
    u32  at_base;       /* the probe's baseline window hit rate */
    u32  at_from;       /* kin before the probe's latest step (revert) */
    u64  at_steps;      /* kin adjustments issued (a_pool_at_steps) */
    /* v2.1.3 (alpha P3): page coding. pgc_on is the WRITE-path arm
     * (ALECTO_POOL_COMPRESS at open, or an explicit claim); the READ
     * path decodes whenever the block image says ALC — the knob never
     * gates the decoder. pgc_scratch is the pool's one 4096-aligned
     * staging block: coded loads stage the image through it (decode
     * writes overlap the image inside the slot page), coded flushes
     * encode into it. One pool, one scratch — the engine is
     * single-threaded (the WAL/io_uring law). */
    u8   pgc_on;
    u8*  pgc_scratch;
    /* 0.0.2 w-sec (item 66): at-rest encryption state (pool.h's
     * AEncPageHdr block carries the on-disk contract). enc.armed = 0
     * (calloc'd default) = the byte-identical pre-item pool. The
     * seal/open paths and the packers live at the file's end.
     * enc_pt stages the packed plaintext; enc_blk is the sealed block
     * image file_write consumes (the seal stages the padded pt INSIDE
     * the output past the container, so the two must not alias). */
    APoolEnc enc;
    u8*  enc_pt;        /* the pt staging buffer (A_ENC_PT) */
    u8*  enc_blk;       /* the sealed block image (A_PAGE_SIZE) */
};

/* ================= TEMPORARY FORENSIC PROBE (β-3 item 53) =================
 * engine-58's next-wave work item, executed: WHO reads blocks that sit
 * in the freelist? (the masked-demand question — the punch's safety
 * depends on the answer). Armed ONLY under E58_PROBE2=1; zero
 * overhead when unset; REVERTED after the roll (the E58_PROBE
 * precedent). Counts and classifies every pool_load of a
 * freelist-resident block: DEMAND (pin path) vs PREFETCH
 * (a_pool_prefetch); backtraces the first 64 demand hits.          */
static struct AHMap* g_fl_map;      /* (pool ptr ^ block) -> 1 */
static int           g_fl_arm;
static unsigned long long g_fl_demand_hits, g_fl_pre_hits;
static int           g_fl_bt_left;
static int           g_in_prefetch;

static void fl_arm(void){
    const char* e = getenv("E58_PROBE2");
    if (e && *e && !g_fl_arm){
        g_fl_arm = 1;
        g_fl_map = a_hmap_new(1 << 16);
        g_fl_bt_left = 64;
        fprintf(stderr, "[e58probe] armed\n");
    }
}
static void fl_track_push(APool* p, u64 block){
    if (!g_fl_arm) return;
    (void)a_hmap_put(g_fl_map, (u64)(uintptr_t)p ^ block, 1);
}
static void fl_track_pop(APool* p, u64 block){
    if (!g_fl_arm) return;
    a_hmap_del(g_fl_map, (u64)(uintptr_t)p ^ block);
}
static void fl_check_read(APool* p, u64 block){
    if (!g_fl_arm) return;
    u64 v;
    if (a_hmap_get(g_fl_map, (u64)(uintptr_t)p ^ block, &v) != A_OK)
        return;
    if (g_in_prefetch){
        g_fl_pre_hits++;
        return;
    }
    g_fl_demand_hits++;
    if (g_fl_bt_left > 0){
        g_fl_bt_left--;
        fprintf(stderr, "[e58probe] DEMAND read of freelist block "
                "file=%s block=%llu (#%llu)\n", p->file->name,
                (unsigned long long)block,
                (unsigned long long)g_fl_demand_hits);
        void* bt[24]; int bn = backtrace(bt, 24);
        backtrace_symbols_fd(bt, bn, 2);
    }
}
/* ====================== end of the temporary probe ====================== */


static void list_unlink(APool* p, ASlot* s, u32 idx);
static void list_push(APool* p, u32 idx, int which, int tail);

static int page_crc_verify(APage* pg){
    u32 saved = pg->h.crc;
    pg->h.crc = 0;
    u32 c = a_crc32c(pg, A_PAGE_SIZE);
    pg->h.crc = saved;
    return c == saved;
}
static void page_crc_set(APage* pg){
    pg->h.crc = 0;
    pg->h.crc = a_crc32c(pg, A_PAGE_SIZE);
}

/* ============= 0.0.2 β-1 (plan item 5): the zone derive =============
 * THE SEAM'S population path (the struct is pool.h's; this fills it
 * for the forms that carry no zone on disk). LAZY: called once per
 * load/clone from an_zone() only — no existing path consults, so this
 * is dead cost until item 5's consumers arm (the scan-side filter and
 * Q-2's jit consults).
 *   leaf ALN/ALC: EXACT — one pass over the page's own rows.
 *   inner pages:  CONSERVATIVE full range — separators bound nothing
 *                 (the leftmost child extends below keys[0]; h.next's
 *                 subtree above keys[n-1]) and inner vals are child
 *                 pointers, not data. The AZN/AZC zone forms carry
 *                 real folded subtree zones on disk when item 5's
 *                 writer lands; until then may_hit on inners answers
 *                 "true" — the exact pre-feature descent.
 *   empty page:   {~0, 0, ~0, 0} — the empty encoding; may_hit false.
 * The result is deterministic (a pure function of the page bytes) and
 * never aliases the disk image (the RAM tail only). */
void a_page_zone_derive(APage* p){
    AZoneMap* z = &p->z;
    z->xver = 0;                    /* RAM-derived, not an on-disk block */
    z->xflags = 0;
    /* total guard: only tree pages have row arrays at an_keys/an_vals
     * (vpage-family bodies are slotted directories); anything else
     * answers the conservative full range and never prunes. */
    if (p->h.magic != A_MAGIC_LEAF && p->h.magic != A_MAGIC_INNER &&
        p->h.magic != A_MAGIC_CLEAF && p->h.magic != A_MAGIC_CINNER){
        z->kmin = 0; z->kmax = ~(u64)0;
        z->vmin = 0; z->vmax = ~(u64)0;
        p->zready = 1;
        return;
    }
    if (!an_is_leaf(p) || p->h.n == 0){
        z->kmin = 0; z->kmax = ~(u64)0;
        z->vmin = 0; z->vmax = ~(u64)0;
        if (p->h.n == 0 && an_is_leaf(p)){
            z->kmin = ~(u64)0; z->kmax = 0;   /* empty leaf: never hits */
            z->vmin = ~(u64)0; z->vmax = 0;
        }
        p->zready = 1;
        return;
    }
    u64* k = an_keys(p);
    u64* v = an_vals(p);
    z->kmin = k[0]; z->kmax = k[p->h.n - 1];
    z->vmin = v[0]; z->vmax = v[0];
    for (u32 i = 1; i < p->h.n; i++){
        if (v[i] < z->vmin) z->vmin = v[i];
        if (v[i] > z->vmax) z->vmax = v[i];
    }
    p->zready = 1;
}


APool* a_pool_new(AEnv* env, AFile* file, u32 mem_pages){
    static u64 g_pool_new_n;
    APool* p = (APool*)calloc(1,sizeof(APool));
    if (!p) return NULL;
    p->env=env; p->file=file;
    p->nslots = mem_pages;
    /* item 49: under ASan the slots array carries poisoned boundary
     * guards (see the redzone block above); the release build is the
     * untouched calloc. slots_raw keeps the allocation base for the
     * matching free — p->slots points INTO the allocation, past the
     * front guard. */
#ifdef A_POOL_ASAN
    {
        size_t span = (size_t)mem_pages * sizeof(ASlot);
        u8* raw = (u8*)malloc(A_SLOT_GUARD + span + A_SLOT_GUARD);
        if (!raw){ free(p); return NULL; }
        __asan_poison_memory_region(raw, A_SLOT_GUARD);
        __asan_poison_memory_region(raw + A_SLOT_GUARD + span, A_SLOT_GUARD);
        p->slots_raw = raw;
        p->slots = (ASlot*)(void*)(raw + A_SLOT_GUARD);
        memset(p->slots, 0, span);
    }
#else
    p->slots = (ASlot*)calloc(mem_pages, sizeof(ASlot));
#endif
    if (getenv("SIMWTCH"))
        fprintf(stderr, "[poolnew] n=%llu base=%p span=%llu file=%s\n",
            (unsigned long long)++g_pool_new_n, (void*)p->slots,
            (unsigned long long)((size_t)mem_pages*sizeof(ASlot)), file->name);
    if (!p->slots){ free(p); return NULL; }
    /* item 49: every slot starts on the free list — the poison law
     * (poisoned ⟺ free-listed) applies from birth. */
    for (u32 i=0;i<mem_pages;i++) A_POISON(&p->slots[i].pg);
    for (u32 i=0;i<mem_pages;i++){
        p->slots[i].prev = NIL; p->slots[i].next = NIL;
        if (i+1<mem_pages) p->slots[i].next = i+1;  /* freelist chain via next */
    }
    p->free_head = mem_pages ? 0 : NIL;
    p->by_block = a_hmap_new(mem_pages*2);
    /* v2.1 2D: ghost window widened from mem_pages/4 to mem_pages+16.
     * MEASURED (test_pool_perf 'kin', 256-page pool): with the 1/4-size
     * ring the window covered ~72 evictions while a hot leaf's expected
     * re-reference interval was ~126 gets — ghosts died before promotion,
     * Am starved, and the kin split could not differentiate at all
     * (demand loads flat at ~13.3k across kin=n/32..n/2). The ring is
     * the A1out stand-in feeding Am promotion; it must cover the full
     * re-reference horizon or the split below it is unreachable.
     * Cost: O(n) membership scan per miss — ~100ns per 256 entries,
     * noise next to the 10us load it precedes. */
    p->ghost_cap = mem_pages + 16;
    p->ghost = (u64*)calloc(p->ghost_cap, 8);
    p->freelist_cap = 4096;
    p->freelist = (u64*)calloc(p->freelist_cap, 8);
    p->kin = mem_pages/4 ? mem_pages/4 : 1;
    /* v2.1 2D: kin default is measured (test_pool_perf 'kin'); knobs let
     * the bench run the v2.0 stock split (per-mille 250) for A/B. */
    {
        u32 frac = A_KIN_PERMILLE;
        const char* e = getenv("ALECTO_POOL_KIN_FRAC");
        if (e){ long v = atol(e); if (v>0 && v<=1000) frac = (u32)v; }
        u32 kin = (u32)(((u64)mem_pages * frac) / 1000u);
        if (kin) p->kin = kin;
    }
    /* ALPHA-PLAN B2: the controller arms by default; an explicit
     * ALECTO_POOL_KIN_FRAC is an operator claim on kin (every kin-sweep
     * arm in test_pool_perf sets it — the sweep table must stay
     * measurement, not feedback) and ALECTO_POOL_AUTOTUNE=0 is the
     * bisection disarm. Read once per pool, same law as the knobs
     * above. EWMA starts at the optimistic prior (1000 permille): the
     * controller holds inert until ~8 windows of measured badness say
     * otherwise — a fresh pool never probes before it has data. */
    p->at_on = getenv("ALECTO_POOL_KIN_FRAC") ? 0 : 1;
    {
        const char* e = getenv("ALECTO_POOL_AUTOTUNE");
        if (e) p->at_on = atoi(e) ? 1 : 0;
    }
    p->at_ewma = 1000;
    p->at_dir  = -1;        /* first direction DOWN: the measured gradient */
    p->ra_on = 1;
    {
        const char* e = getenv("ALECTO_POOL_READAHEAD");
        if (e) p->ra_on = atoi(e) ? 1 : 0;
    }
    p->ra_depth = A_RA_DEPTH;
    {
        const char* e = getenv("ALECTO_POOL_READAHEAD_DEPTH");
        if (e){ long v = atol(e); if (v >= 0 && v <= 64) p->ra_depth = (u32)v; }
    }
    p->dbg_every = 0;
    {
        const char* e = getenv("ALECTO_POOL_VERIFY");
        if (e){ long v = atol(e); p->dbg_every = (v > 0) ? (u32)v : 512; }
    }
    p->alloc_top = 2;               /* blocks 0,1 are the meta slots */
    p->a1_head = p->a1_tail = NIL;
    p->am_head = p->am_tail = NIL;
    /* v2.1.3 (alpha P3): the page-coding arm. Read once per pool, the
     * same law as the knobs above. Default OFF: every existing image,
     * workload and battery runs the raw path byte-identically to v2.x;
     * the codec is armed explicitly (test_compress's default run, the
     * operator's corpora) and every binary still DECODES coded pages
     * regardless of this flag. */
    p->pgc_on = 0;
    {
        const char* e = getenv("ALECTO_POOL_COMPRESS");
        if (e) p->pgc_on = atoi(e) ? 1 : 0;
    }
    p->pgc_scratch = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!p->pgc_scratch){ a_pool_free(p); return NULL; }
    if (!p->by_block || !p->ghost || !p->freelist){ a_pool_free(p); return NULL; }
    return p;
}

void a_pool_free(APool* p){
    if (!p) return;
    if (g_fl_arm)                         /* e58probe: per-pool summary */
        fprintf(stderr, "[e58probe] pool teardown file=%s "
                "demand=%llu prefetch=%llu\n", p->file->name,
                g_fl_demand_hits, g_fl_pre_hits);
    free(p->pgc_scratch);
    /* the union (SEC-1 x H-2): the DEK scrubs before anything frees,
     * then the redzone-aware slot release (item 49's recycle-poison
     * law: every free-listed slot's pg is poisoned; the guards too). */
    free(p->enc_pt);
    free(p->enc_blk);
    a_ct_zero(&p->enc, sizeof p->enc);   /* the DEK never outlives the pool */
#ifdef A_POOL_ASAN
    {
        size_t span = (size_t)p->nslots * sizeof(ASlot);
        for (u32 i = 0; i < p->nslots; i++) A_UNPOISON(&p->slots[i].pg);
        __asan_unpoison_memory_region(p->slots_raw, A_SLOT_GUARD);
        __asan_unpoison_memory_region((u8*)p->slots_raw + A_SLOT_GUARD + span,
                                      A_SLOT_GUARD);
        free(p->slots_raw);
    }
#else
    free(p->slots);
#endif
    a_hmap_free(p->by_block); free(p->ghost); free(p->freelist); free(p);
}

int  a_pool_compress_armed(APool* p){ return p && p->pgc_on; }
void a_pool_compress_claim(APool* p, int on){ if (p) p->pgc_on = on ? 1 : 0; }

/* ===================== ALPHA-PLAN B2: the controller ==================== */

/* kin bounds: [n/256, n/4] (the law block). Degenerate tiny pools clamp
 * to a single point; every divisor is floored at 1. */
static u32 at_lo(APool* p){ u32 v = p->nslots/256; return v ? v : 1; }
static u32 at_hi(APool* p){ u32 v = p->nslots/4;   return v ? v : 1; }

/* one step of n/64 pages (min 1) in the armed direction. Returns 1 when
 * the step landed ON a bound (caller flips/rests — never ping-pong at
 * the wall). Logs every actual movement: "every adjustment logged" is
 * the B2 law. */
static int pool_at_move(APool* p){
    u32 lo = at_lo(p), hi = at_hi(p);
    if (lo > hi) hi = lo;
    u32 step = p->nslots/64 ? p->nslots/64 : 1;
    u32 old = p->kin;
    u32 nk;
    if (p->at_dir < 0) nk = (old <= lo || old - lo <= step) ? lo : old - step;
    else               nk = (old >= hi || hi - old <= step) ? hi : old + step;
    if (nk == old) return 0;
    p->kin = nk;
    p->at_steps++;
    fprintf(stderr, "[pooltune] kin %u -> %u (n=%u dir=%s ewma=%u permille)\n",
            old, nk, p->nslots, p->at_dir < 0 ? "down" : "up", p->at_ewma);
    return nk == (p->at_dir < 0 ? lo : hi);
}

/* window boundary: one sample every A_AT_WINDOW demand pins. The full
 * WINDOW/EWMA/INERT/PROBE/KEEP/REVERT/BOUNDS law is the block at the
 * top of this file; this is its mechanical statement. */
static void pool_at_window(APool* p){
    u32 w_hr = (u32)((u64)p->at_hits * 1000u / A_AT_WINDOW);
    p->at_pins = p->at_hits = 0;
    p->at_ewma = (7u*p->at_ewma + w_hr) / 8u;
    if (p->at_ewma >= A_AT_TARGET){
        /* INERT-WHEN-GOOD: kin never moves at/above target — the
         * anti-oscillation core. A probe whose step recovered the rate
         * ends KEPT (the step evidently helped; nothing chains from a
         * good state). */
        p->at_probe = 0;
        return;
    }
    if (p->at_probe){
        if (w_hr + A_AT_DEADBAND >= p->at_base){
            /* KEEP: chained hill-climb, one step per window */
            p->at_from = p->kin;
            if (pool_at_move(p)){
                p->at_dir = (i8)-p->at_dir;
                p->at_probe = 0;
                p->at_cool = A_AT_COOLDOWN;
            } else {
                p->at_base = w_hr;
            }
        } else {
            /* REVERT: restore the pre-step kin exactly (no drift), flip
             * the direction, lock out A_AT_COOLDOWN windows. */
            if (p->at_from != p->kin){
                u32 old = p->kin;
                p->kin = p->at_from;
                p->at_steps++;
                fprintf(stderr, "[pooltune] kin %u -> %u (revert: window "
                        "regressed past deadband, ewma=%u)\n",
                        old, p->kin, p->at_ewma);
            }
            p->at_dir = (i8)-p->at_dir;
            p->at_probe = 0;
            p->at_cool = A_AT_COOLDOWN;
        }
        return;
    }
    if (p->at_cool){ p->at_cool--; return; }
    /* PROBE: one step, held a full window for evaluation */
    p->at_from = p->kin;
    if (pool_at_move(p)){
        p->at_dir = (i8)-p->at_dir;
        p->at_cool = A_AT_COOLDOWN;
        return;
    }
    p->at_probe = 1;
    p->at_base = w_hr;
}

u64  a_pool_at_steps(APool* p){ return p ? p->at_steps : 0; }
u32  a_pool_kin_ewma(APool* p){ return p ? p->at_ewma : 0; }

static u32 slot_of(APool* p, APage* pg){
    return (u32)((ASlot*)(void*)pg - p->slots);
}

static void list_unlink(APool* p, ASlot* s, u32 idx){
    if (s->list==1){
        if (s->prev!=NIL) p->slots[s->prev].next = s->next; else p->a1_head = s->next;
        if (s->next!=NIL) p->slots[s->next].prev = s->prev; else p->a1_tail = s->prev;
        p->a1_count--;
    } else if (s->list==2){
        if (s->prev!=NIL) p->slots[s->prev].next = s->next; else p->am_head = s->next;
        if (s->next!=NIL) p->slots[s->next].prev = s->prev; else p->am_tail = s->prev;
    }
    s->prev = s->next = NIL;
    s->list = 0;
}

static void list_push(APool* p, u32 idx, int which, int tail){
    ASlot* s = &p->slots[idx];
    s->list = (u8)which;
    s->prev = s->next = NIL;
    if (which==1){
        /* v2.1 fix: the empty-list early return used to skip a1_count++.
         * Every empty->non-empty transition permanently understated the
         * count; after a full drain count wrapped to ~2^32, the
         * pin-path trim gate then fired on every miss and evicted A1in
         * down to nothing. Count must track the chain exactly. */
        if (p->a1_head==NIL){ p->a1_head=p->a1_tail=idx; p->a1_count++; return; }
        if (tail){ s->prev=p->a1_tail; p->slots[p->a1_tail].next=idx; p->a1_tail=idx; }
        else     { s->next=p->a1_head; p->slots[p->a1_head].prev=idx; p->a1_head=idx; }
        p->a1_count++;
    } else {
        if (p->am_head==NIL){ p->am_head=p->am_tail=idx; return; }
        if (tail){ s->prev=p->am_tail; p->slots[p->am_tail].next=idx; p->am_tail=idx; }
        else     { s->next=p->am_head; p->slots[p->am_head].prev=idx; p->am_head=idx; }
    }
}

/* ---- v2.1 fix session: forensic verify (ALECTO_POOL_VERIFY) ---- */

static void pool_note(APool* p, const char* fmt, ...){
    if (!p->dbg_every) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p->dbg_ops[p->dbg_i % 64], 56, fmt, ap);
    va_end(ap);
    p->dbg_i++;
}

static void pool_violation(APool* p, const char* where, const char* msg,
                           u32 a, u32 b, u32 c){
    fprintf(stderr, "[poolviolation] %s: %s (a=%u b=%u c=%u)\n"
            "  a1: head=%u tail=%u count=%u   am: head=%u tail=%u   "
            "kin=%u nslots=%u free_head=%u\n",
            where, msg, a, b, c, p->a1_head, p->a1_tail, p->a1_count,
            p->am_head, p->am_tail, p->kin, p->nslots, p->free_head);
    fprintf(stderr, "  last ops:");
    for (u32 i=0;i<64;i++){
        u32 j = (p->dbg_i + i) % 64;
        if (p->dbg_ops[j][0]) fprintf(stderr, " | %s", p->dbg_ops[j]);
    }
    fprintf(stderr, "\n");
    abort();
}

/* Structural invariant at quiescent points (pin entry/exit, evict/alloc/
 * discard entry): the A1in chain, the Am chain and the free chain
 * partition all nslots exactly once; back-links agree; a1_count equals
 * the chain length; every listed slot is hmap-resident at its own idx.
 * O(1) head/tail/count sanity on every call; full walk every
 * dbg_every calls. */
static void pool_verify(APool* p, const char* where){
    if (!p->dbg_every) return;
    if (p->a1_count > p->nslots)
        pool_violation(p, where, "a1_count exceeds nslots (underflow)",
                       p->a1_count, p->nslots, 0);
    if ((p->a1_head==NIL) != (p->a1_tail==NIL))
        pool_violation(p, where, "a1 head/tail disagree on emptiness",
                       p->a1_head, p->a1_tail, 0);
    if (p->a1_head!=NIL){
        ASlot* h = &p->slots[p->a1_head];
        ASlot* t = &p->slots[p->a1_tail];
        if (h->list!=1 || h->prev!=NIL)
            pool_violation(p, where, "a1_head not threaded as head",
                           p->a1_head, h->list, h->prev);
        if (t->list!=1 || t->next!=NIL)
            pool_violation(p, where, "a1_tail not threaded as tail",
                           p->a1_tail, t->list, t->next);
    }
    if ((p->am_head==NIL) != (p->am_tail==NIL))
        pool_violation(p, where, "am head/tail disagree on emptiness",
                       p->am_head, p->am_tail, 0);
    if (p->am_head!=NIL){
        ASlot* h = &p->slots[p->am_head];
        ASlot* t = &p->slots[p->am_tail];
        if (h->list!=2 || h->prev!=NIL)
            pool_violation(p, where, "am_head not threaded as head",
                           p->am_head, h->list, h->prev);
        if (t->list!=2 || t->next!=NIL)
            pool_violation(p, where, "am_tail not threaded as tail",
                           p->am_tail, t->list, t->next);
    }
    /* block-range census (fast path, every 64 calls): every LISTED slot's
     * block must be inside the allocation range. The 200K repro's slot
     * carried block=449202 — a row-domain value stamped into the slot
     * header, invisible to structural checks when it arrives hmap-
     * consistently. alloc_top only grows, so a listed block >= alloc_top
     * is a header stomp, caught within a few ops of the write. */
    if ((++p->dbg_n2 & 63) == 0){
        for (u32 i=0;i<p->nslots;i++){
            ASlot* s = &p->slots[i];
            if (s->list && s->block >= p->alloc_top)
                pool_violation(p, where, "listed slot block beyond alloc_top"
                               " (slot-header stomp)", i,
                               (u32)(s->block & 0xFFFFFFFFu),
                               (u32)(s->block >> 32));
        }
    }
    if (++p->dbg_n < p->dbg_every) return;
    p->dbg_n = 0;
    u32 n1=0, prev=NIL;
    for (u32 it=p->a1_head; it!=NIL; ){
        ASlot* s = &p->slots[it];
        if (s->list!=1)
            pool_violation(p, where, "a1 chain hits non-a1 slot", it, s->list, 0);
        if (s->prev!=prev)
            pool_violation(p, where, "a1 backlink broken", it, s->prev, prev);
        prev = it;
        if (++n1 > p->nslots)
            pool_violation(p, where, "a1 cycle", it, n1, 0);
        it = s->next;
    }
    if (n1 != p->a1_count)
        pool_violation(p, where, "a1_count desync (chain vs count)",
                       n1, p->a1_count, 0);
    u32 n2=0; prev=NIL;
    for (u32 it=p->am_head; it!=NIL; ){
        ASlot* s = &p->slots[it];
        if (s->list!=2)
            pool_violation(p, where, "am chain hits non-am slot", it, s->list, 0);
        if (s->prev!=prev)
            pool_violation(p, where, "am backlink broken", it, s->prev, prev);
        prev = it;
        if (++n2 > p->nslots)
            pool_violation(p, where, "am cycle", it, n2, 0);
        it = s->next;
    }
    u32 nf=0;
    for (u32 it=p->free_head; it!=NIL; ){
        ASlot* s = &p->slots[it];
        if (s->list)
            pool_violation(p, where, "free chain hits listed slot", it, s->list, 0);
        if (++nf > p->nslots)
            pool_violation(p, where, "free cycle", it, nf, 0);
        it = s->next;
    }
    if (n1+n2+nf != p->nslots)
        pool_violation(p, where, "structures do not partition slots",
                       n1+n2+nf, p->nslots, 0);
    for (u32 i=0;i<p->nslots;i++){
        ASlot* s = &p->slots[i];
        if (!s->list) continue;
        /* v2.1.1 F5: a PINNED listed slot may hold a stale copy of a
         * block that was reused under its reader (a_pool_alloc orphans
         * rather than skip — the skip path drained the freelist and
         * ballooned the file on pin-heavy workloads). The reader's slot
         * is private memory; it is reclaimed at last unpin. The law:
         * no UNPINNED orphans. */
        if (s->pins) continue;
        u64 v;
        if (a_hmap_get(p->by_block, s->block, &v)!=A_OK || (u32)(v-1)!=i)
            pool_violation(p, where, "listed slot not hmap-resident (orphan)",
                           i, (u32)s->block, (u32)(v ? v-1 : 0));
    }
}

static void ghost_push(APool* p, u64 block){
    p->ghost[p->ghost_pos % p->ghost_cap] = block;
    p->ghost_pos++;
    if (p->ghost_n < p->ghost_cap) p->ghost_n++;
}
static int ghost_has(APool* p, u64 block){
    u32 lim = p->ghost_n < p->ghost_cap ? p->ghost_n : p->ghost_cap;
    for (u32 i=0;i<lim;i++) if (p->ghost[i]==block) return 1;
    return 0;
}

static int slot_flush(APool* p, ASlot* s){
    if (!s->dirty) return A_OK;
    /* v2.1.3 (alpha P3): a CODED page flushes through the codec — the
     * expanded in-memory page becomes a 4096-byte block image in the
     * pool scratch, CRC stamped over the image, file_write from the
     * scratch. The slot's in-RAM page keeps the expanded form; only
     * h.crc is synced to the stamped image (hygiene — the load path
     * verifies the block's own bytes).
     * RAW tree pages and vpages keep the v2 path exactly:
     *   - vpages carry their own CRC over the full page (AVPageHdr.crc)
     *     and their header layout collides with the tree CRC field
     *     (offset 8-12 = AVPageHdr.{n_used,n_live}) — stamping the
     *     tree CRC here destroys every flushed vpage (1B/1D's finding).
     *     Skip the tree CRC for vpage-magic pages; a_vpage_init/
     *     mutation maintains theirs.
     *   - raw tree pages (and the vector index's ALN1-magic opaque
     *     pages, which are NOT codec-owned) write their first 4096
     *     bytes verbatim — byte-identical to v2.x.
     * ENCODE REFUSAL is loud, never a raw fallback: a pool-pinned page
     * that cannot encode means the growth law was bypassed or memory
     * tore — writing its bytes raw would put garbage on disk under a
     * magic no reader could distinguish. */
    const void* img;
    if (s->pg.h.magic == A_MAGIC_CLEAF || s->pg.h.magic == A_MAGIC_CINNER){
        u32 used = 0;
        if (a_pgc_encode(&s->pg, p->pgc_scratch, &used) != A_OK){
            fprintf(stderr, "[flush-code] file=%s block=%llu: encode refuses "
                    "(n=%u magic=%#x) — refusing to write\n",
                    p->file->name, (unsigned long long)s->block,
                    s->pg.h.n, s->pg.h.magic);
            return A_ERR_CORRUPT;
        }
        page_crc_set((APage*)(void*)p->pgc_scratch);
        s->pg.h.crc = ((APage*)(void*)p->pgc_scratch)->h.crc;
        img = p->pgc_scratch;
    } else {
        /* v2.1.3 (alpha P3): the tree-CRC skip now guards the WHOLE
         * vpage family — the 1B/1D finding fixed VPG1 heads but left
         * 'VPC1' continuation and TOAST-index pages stamped: page_crc_set
         * writes the tree CRC at offset 8, which is the continuation
         * header's next-block pointer — every flushed VPC1 page was
         * corrupted on disk AND invalidated against its own CRC at
         * offset 4. Production-reachable: checkpoint (flush_all) +
         * eviction + reload of any spilled-value chain. The cache-
         * lifetime law and the v2 load gap (VPC1 refused at pin)
         * masked it until test_compress's 48-page vpage-pressure
         * section forced a real evict+reload cycle through the now-
         * family-aware load gate. Both page families carry their own
         * CRC law (vpage.c) — the pool stamps neither. */
        if (s->pg.h.magic != A_VPAGE_MAGIC && s->pg.h.magic != A_VPAGE_CONT_MAGIC)
            page_crc_set(&s->pg);
        img = &s->pg;
    }
    /* 0.0.2 w-sec (item 66): an armed pool seals EVERY flushed block.
     * The image above (raw verbatim / coded through the codec scratch)
     * is the plaintext form; the packer builds the family pt and the
     * seal replaces the image with the container. The plaintext never
     * reaches file_write — the no-plaintext-on-disk law is structural.
     * The pack cannot repack (flush is not structural): a page whose
     * content exceeds the pt refuses LOUDLY (the growth/fit laws made
     * that unreachable; the refusal is the backstop). */
    if (p->enc.armed){
        u8* pt = p->enc_pt;
        size_t pt_len = 0;
        u32 cont_cap = a_vpage_cont_cap(p);
        int rc;
        u32 m = 0;
        memcpy(&m, img, 4);
        if (m == A_MAGIC_LEAF || m == A_MAGIC_INNER ||
            m == A_MAGIC_CLEAF || m == A_MAGIC_CINNER){
            u32 used = 0;
            rc = enc_pack_tree((APage*)(void*)img, pt, A_ENC_PT, &pt_len,
                               &used);
        } else if (m == A_VPAGE_MAGIC || m == A_VPAGE_CONT_MAGIC){
            rc = a_vpage_enc_pack((APage*)(void*)img, pt, A_ENC_PT,
                                   cont_cap, &pt_len);
        } else {
            fprintf(stderr, "[flush-enc] file=%s block=%llu: unknown "
                    "family magic=%#x — refusing to seal\n",
                    p->file->name, (unsigned long long)s->block, m);
            return A_ERR_CORRUPT;
        }
        if (rc == A_OK)
            rc = enc_seal(p, s->block, m, pt, pt_len, p->enc_blk);
        if (rc != A_OK){
            fprintf(stderr, "[flush-enc] file=%s block=%llu: pack/seal "
                    "refuses (rc=%d magic=%#x) — refusing to write\n",
                    p->file->name, (unsigned long long)s->block, rc, m);
            return rc;
        }
        img = p->enc_blk;
    }
    int spins = 0;
    while (s->block >= p->file->nblocks){
        if (++spins > 64){
            fprintf(stderr, "slot_flush spin: block=%llu nblocks=%llu\n",
                    (unsigned long long)s->block, (unsigned long long)p->file->nblocks);
            return A_ERR_IO;
        }
        if (p->env->file_grow(p->env, p->file, p->file->nblocks ? p->file->nblocks*2 : 8)!=A_OK) return A_ERR_IO;
    }
    if (p->env->file_write(p->env, p->file, s->block, img)!=A_OK){
        if (p->dbg_every)
            fprintf(stderr, "[flushfail-write] file=%s block=%llu nblocks=%llu\n",
                    p->file->name, (unsigned long long)s->block,
                    (unsigned long long)p->file->nblocks);
        return A_ERR_IO;
    }
    s->dirty = 0;
    return A_OK;
}

/* evict one clean unpinned page; prefer A1in oldest (a1_head), then Am LRU
 * tail. flushes dirty pages to their fresh blocks first (WAL-covered). */
static int pool_evict_one(APool* p){
    static const int order[2] = {1,2};
    pool_verify(p, "evict");
    for (int o=0;o<2;o++){
        u32 it;
        if (order[o]==1) it = p->a1_head;      /* A1in: oldest first (push at tail) */
        else             it = p->am_tail;      /* Am: least-recently-used */
        for (; it!=NIL; ){
            ASlot* s = &p->slots[it];
            u32 nxt = (order[o]==1) ? s->next : s->prev;
            if (s->pins==0){
                if (s->dirty && slot_flush(p,s)!=A_OK){
                    if (p->dbg_every)
                        fprintf(stderr, "[evict-flushfail] file=%s block=%llu\n",
                                p->file->name, (unsigned long long)s->block);
                    return A_ERR_IO;
                }
                u64 block = s->block;
                pool_note(p, "evict idx=%u b=%llu list=%u", it,
                          (unsigned long long)block, s->list);
                list_unlink(p, s, it);
                a_hmap_del(p->by_block, block);
                memset(&s->pg, 0, sizeof(APage));
                /* free slot: chain on free list */
                s->next = p->free_head; p->free_head = it; s->prev=NIL; s->list=0; s->block=0; s->pre=0; s->stale=0;
                A_POISON(&s->pg);     /* item 49: free-listed = poisoned */
                ghost_push(p, block);
                p->evictions++;
                return A_OK;
            }
            it = nxt;
        }
    }
    if (p->dbg_every){
        u32 np=0;
        for (u32 i=0;i<p->nslots;i++) if (p->slots[i].pins) np++;
        fprintf(stderr, "[evict-busy] file=%s nslots=%u pinned=%u a1h=%u "
                "amt=%u free=%u\n", p->file->name, p->nslots, np,
                p->a1_head, p->am_tail, p->free_head);
    }
    return A_ERR_BUSY;   /* everything pinned: caller under-sized the pool */
}

static APage* pool_load(APool* p, u64 block, u32* idx_out, int* rc){
    fl_check_read(p, block);            /* e58probe */
    /* v2.1 fix: a pin at a garbage block id (the chaos bit-flip class)
     * must not double nblocks up to the 2^40 ceiling to "cover" it —
     * the file, and every later alloc_top at open, ballooned, and each
     * recovery GC then swept [2, 2^40): the trillion-iteration wedge
     * the chaos battery hit. The honest garbage bound is 2^32 blocks
     * (16 TB): sim files open at nblocks=64 and grow LAZILY, so a
     * legitimate sparse block can sit far past the current counter and
     * must keep flowing through the doubling loop below (the first
     * version of this guard used nblocks*4 and refused exactly those). */
    if (block >= (1ull<<32)){
        if (p->dbg_every)
            fprintf(stderr, "[load-beyond-ceiling] file=%s block=%llu "
                    "(garbage block id)\n", p->file->name,
                    (unsigned long long)block);
        *rc = A_ERR_CORRUPT;
        return NULL;
    }
    if (p->free_head==NIL){
        /* v2.1 fix: propagate the real code — pool_evict_one's flush
         * failure is A_ERR_IO, and relabeling it A_ERR_BUSY here sent
         * two waves of debugging down the wrong path (the "2Q desync"
         * repro printed BUSY for what was an I/O fault). */
        int ev = pool_evict_one(p);
        if (ev!=A_OK){
            if (p->dbg_every)
                fprintf(stderr, "[load-evictfail] file=%s block=%llu ev=%d\n",
                        p->file->name, (unsigned long long)block, ev);
            *rc = ev;
            return NULL;
        }
    }
    u32 idx = p->free_head;
    ASlot* s = &p->slots[idx];
    p->free_head = s->next;
    s->pins=0; s->dirty=0; s->block=block; s->prev=s->next=NIL; s->list=0; s->pre=0; s->stale=0;
    A_UNPOISON(&s->pg);       /* item 49: handout — free-list law lifts */

    while (block >= p->file->nblocks){
        u64 nn = p->file->nblocks ? p->file->nblocks*2 : 64;
        if (nn <= p->file->nblocks || nn > (1ull<<40)){
            /* u64 doubling wraps past 2^63 and used to cycle here forever
             * on garbage block ids; a block this large is corruption. */
            *rc=A_ERR_IO; s->next=p->free_head; p->free_head=idx; A_POISON(&s->pg); return NULL;
        }
        if (p->env->file_grow(p->env, p->file, nn)!=A_OK){ *rc=A_ERR_IO; s->next=p->free_head; p->free_head=idx; A_POISON(&s->pg); return NULL; }
    }
    if (p->env->file_read(p->env, p->file, block, &s->pg)!=A_OK){
        pool_note(p, "load-io b=%llu", (unsigned long long)block);
        *rc=A_ERR_IO; s->next=p->free_head; p->free_head=idx; A_POISON(&s->pg); return NULL;
    }
    p->loads++;
    /* 0.0.2 w-sec (item 66): an armed pool decrypts EVERY block before
     * the family gates. The container magic dispatches; the unpackers
     * rebuild a CRC-STAMPED plaintext image into the slot page, so the
     * validation block below runs UNCHANGED over the reconstructed
     * bytes. A tag refusal is A_ERR_CORRUPT — the cataloged refusal
     * (corrupt-tag page -> loud, never a wrong read). A PLAINTEXT page
     * under an armed pool falls through to the family gates and fails
     * them (unknown magic) — equally loud (the fresh-file law made
     * the mix unreachable; the refusal is the backstop). */
    if (p->enc.armed){
        u32 m = 0;
        memcpy(&m, &s->pg, 4);
        if (m == A_MAGIC_ELEAF || m == A_MAGIC_EINNER ||
            m == A_MAGIC_ECLEAF || m == A_MAGIC_ECINNER ||
            m == A_MAGIC_EVHEAD || m == A_MAGIC_EVCONT){
            size_t pt_len = 0;
            u32 src_magic = 0;
            int erc = enc_open(p, block, (const u8*)&s->pg, p->enc_pt,
                               A_ENC_PT, &pt_len, &src_magic);
            if (erc != A_OK){
                pool_note(p, "enc-open b=%llu rc=%d",
                          (unsigned long long)block, erc);
                s->next=p->free_head; p->free_head=idx;
                memset(&s->pg,0,sizeof(APage));
                *rc = A_ERR_CORRUPT;
                return NULL;
            }
            if (src_magic == A_VPAGE_MAGIC || src_magic == A_VPAGE_CONT_MAGIC){
                u32 fam = (m == A_MAGIC_EVHEAD) ? A_MAGIC_EVHEAD
                                                : A_MAGIC_EVCONT;
                erc = a_vpage_enc_unpack(p->enc_pt, pt_len, &s->pg, fam);
            } else {
                erc = enc_unpack_tree(p->enc_pt, pt_len, &s->pg, src_magic);
            }
            if (erc != A_OK){
                pool_note(p, "enc-unpack b=%llu rc=%d",
                          (unsigned long long)block, erc);
                s->next=p->free_head; p->free_head=idx;
                memset(&s->pg,0,sizeof(APage));
                *rc = A_ERR_CORRUPT;
                return NULL;
            }
        }
    }
    /* v2.1.3 (alpha P3): the load magic check is THE compressed-page
     * branch — one test per PAGE, here at the block boundary, never
     * per key. Coded pages ('ALC1'/'ALC2') decode through the pool
     * scratch into the slot's expanded page; from this point the 2Q
     * machinery, the btree and every JIT kernel see only the plain
     * expanded layout (the decode is once per LOAD — a hot page pinned
     * a thousand times decodes once, on the cold read). Raw pages and
     * the old binary's refusal of ALC blocks keep the exact v2 bytes.
     *
     * THE LATENT V2 GAP, CLOSED HERE (first exposed by test_compress's
     * 48-page pool): vpage-family blocks ('VPG1' heads, 'VPC1'
     * continuations + TOAST chunks + digest-index pages) pin through
     * a_pool_pin — vpage.c's vp_pin/cont_pin — so a cache MISS loads
     * them HERE, but v2's check blessed only tree magics and verified
     * the TREE CRC at offset 8, which is the vpage header's
     * {n_used,n_live}: every post-eviction vpage pin was A_ERR_CORRUPT.
     * The standing batteries never evicted a vpage (their pools always
     * held the working set), and the TOAST digest-index reload gap was
     * documented as an acceptable loud reset — with the family
     * admitted the index survives eviction too, and the reset path
     * remains for real rot. The family carries its own CRC at offset
     * 4 over the full page plus the head's structural sanity grid —
     * exactly what a_vpage_page_valid certifies for the backup
     * copier: one certifier, no drift. */
    {
        u32 magic = s->pg.h.magic;
        int ok;
        if (magic == A_VPAGE_MAGIC || magic == A_VPAGE_CONT_MAGIC){
            ok = (a_vpage_page_valid(&s->pg) == 1);
        } else if (magic == A_MAGIC_LEAF || magic == A_MAGIC_INNER ||
                   magic == A_MAGIC_CLEAF || magic == A_MAGIC_CINNER){
            ok = page_crc_verify(&s->pg);
        } else {
            ok = 0;
        }
        if (!ok){
            pool_note(p, "load-corrupt b=%llu", (unsigned long long)block);
            s->next=p->free_head; p->free_head=idx; memset(&s->pg,0,sizeof(APage));
            A_POISON(&s->pg);      /* item 49: back to the free list */
            *rc = A_ERR_CORRUPT; return NULL;
        }
        if (magic==A_MAGIC_CLEAF || magic==A_MAGIC_CINNER){
            /* the image occupies the slot page's front 4096 bytes; decode
             * writes the expanded arrays over that region — stage through
             * the scratch first (src/dst never overlap). */
            memcpy(p->pgc_scratch, &s->pg, A_PAGE_SIZE);
            if (a_pgc_decode(p->pgc_scratch, &s->pg)!=A_OK){
                pool_note(p, "load-codecorrupt b=%llu", (unsigned long long)block);
                s->next=p->free_head; p->free_head=idx; memset(&s->pg,0,sizeof(APage));
                A_POISON(&s->pg);  /* item 49: back to the free list */
                *rc = A_ERR_CORRUPT; return NULL;
            }
        }
    }
    a_hmap_put(p->by_block, block, (u64)idx+1);
    *idx_out = idx;
    *rc = A_OK;
    return &s->pg;
}

/* ---------------- v2.1 2D: read-ahead ---------------- */

/* Prefetch is ADVISORY and side-effect-free: it never grows the file
 * (pool_load would), never fails loudly (dead-version and vpage blocks
 * fail the leaf/inner magic check — that is expected on a COW layout,
 * the target may simply not be a tree page), and never touches a page
 * the caller has pinned. Ceiling: blocks at or past alloc_top have
 * never been named by any allocation, and grown-but-unused tail blocks
 * read as zeros — both are refuse-on-load, so cut both off here. */
static u64 prefetch_ceiling(APool* p){
    u64 c = p->file->nblocks;
    if (p->alloc_top && p->alloc_top < c) c = p->alloc_top;
    return c;
}

void a_pool_prefetch(APool* p, u64 block, u32 n){
    if (!p->ra_on || !n) return;
    if (block >= (1ull<<40)) return;
    if (!p->env->is_sim){
        /* real env: kernel read-ahead over the span, nothing enters the
         * pool. file->impl holds (void*)(intptr_t)fd — dereference the
         * intptr, not the pointer (2B's finding: the old code read the
         * fd VALUE as an address = latent segfault). */
        int fd = (int)(intptr_t)p->file->impl;
        if (fd >= 0)
            (void)posix_fadvise(fd, (off_t)((off_t)block*(off_t)A_PAGE_SIZE),
                                (off_t)((off_t)n*(off_t)A_PAGE_SIZE),
                                POSIX_FADV_WILLNEED);
        p->ra_loads += n;   /* advisory count: spans handed to the kernel */
        return;
    }
    /* sim env: synchronous load-ahead into A1in (see file header (1)) */
    u64 ceilblk = prefetch_ceiling(p);
    for (u32 i=0; i<n; i++){
        u64 b = block + (u64)i;
        if (b >= ceilblk) break;
        u64 v;
        if (a_hmap_get(p->by_block, b, &v)==A_OK) continue;   /* resident */
        u32 idx; int rc;
        g_in_prefetch = 1;               /* e58probe */
        APage* pg = pool_load(p, b, &idx, &rc);
        g_in_prefetch = 0;                /* e58probe */
        if (!pg) continue;               /* not a tree page: skip quietly */
        p->slots[idx].pre = 1;
        list_push(p, idx, 1, 1);         /* A1in tail — never Am */
        pool_note(p, "prefetch b=%llu idx=%u", (unsigned long long)b, idx);
        p->ra_loads++;
    }
}

/* stride detector's fire: A_RA_DEPTH blocks of lookahead at the observed
 * stride. stride 1 is the spec'd case (one contiguous span); other strides
 * are the same rule on the COW layout this writer actually produces. */
static void readahead_fire(APool* p, u64 block, i64 stride){
    if (!p->ra_on || !p->ra_depth || !stride) return;
    if (stride == 1){ a_pool_prefetch(p, block+1, p->ra_depth); return; }
    for (u32 i=1;i<=p->ra_depth;i++){
        i64 t = (i64)block + (i64)i*stride;
        if (t <= 0 || (u64)t >= (1ull<<40)) continue;
        a_pool_prefetch(p, (u64)t, 1);
    }
}

void a_pool_set_readahead(APool* p, int on){ p->ra_on = on ? 1 : 0; }
/* ALPHA-PLAN B2: an explicit runtime kin claim disarms the controller —
 * the same operator-claim law as ALECTO_POOL_KIN_FRAC at open. */
void a_pool_set_kin(APool* p, u32 kin){
    if (!kin) return;
    p->kin = kin;
    p->at_on = 0;
}
u32  a_pool_get_kin(APool* p){ return p->kin; }
u64  a_pool_stat_ra_loads(APool* p){ return p->ra_loads; }
u64  a_pool_stat_ra_hits(APool* p){ return p->ra_hits; }

/* bench introspection: current list populations (debug only) */
void a_pool_debug_lists(APool* p, u32* a1in, u32* am, u32* free_slots){
    u32 a1=0, am_=0, fr=0, orphans=0;
    for (u32 i=0;i<p->nslots;i++){
        if (p->slots[i].list==1) a1++;
        else if (p->slots[i].list==2) am_++;
    }
    for (u32 i=p->free_head; i!=NIL; ){ fr++; i = p->slots[i].next; }
    /* orphans: listed slots whose block has no hmap entry — unreachable
     * cache entries that still occupy slots and still evict as Am/A1in
     * members. A healthy pool has zero. */
    for (u32 i=0;i<p->nslots;i++){
        if (p->slots[i].list && a_hmap_get(p->by_block, p->slots[i].block, NULL)!=A_OK)
            orphans++;
    }
    if (orphans)
        fprintf(stderr, "[pool] orphans=%u a1_count=%u (A1in=%u Am=%u free=%u)\n",
                orphans, p->a1_count, a1, am_, fr);
    *a1in = a1; *am = am_; *free_slots = fr;
}

APage* a_pool_pin(APool* p, u64 block, int* rc){
    u64 v;
    /* balloon guard: a pin for a block beyond the allocation ceiling
     * grows the file toward the 2^40 limit (1D's partition-window repro).
     * Values that name unallocated blocks are corrupt references, not
     * growth requests — refuse loudly. */
    if (block >= (1ull<<40)){ if (rc) *rc = A_ERR_CORRUPT; return NULL; }
    /* v2.1 2D: two-deep pin history. Two equal consecutive pin deltas
     * (stride 1 = sequential blocks; other repeats = the COW layout's
     * constant interleave) predict the next blocks. The history update
     * must precede the pin so the detector never sees itself. */
    i64 d1 = (i64)(block - p->last_pin);
    i64 d2 = (i64)(p->last_pin - p->prev_pin);
    i64 stride = (d1 && d1==d2) ? d1 : 0;
    p->prev_pin = p->last_pin;
    p->last_pin = block;
    if (a_hmap_get(p->by_block, block, &v)==A_OK){
        u32 idx = (u32)(v-1);
        ASlot* s = &p->slots[idx];
        pool_verify(p, "pin-hit");
        s->pins++;
        /* ALPHA-PLAN B2: demand-pin accounting — a resident pin is a
         * window hit. The window boundary runs before the return so
         * the controller samples every A_AT_WINDOW pins exactly. */
        if (p->at_on){
            p->at_pins++; p->at_hits++;
            if (p->at_pins >= A_AT_WINDOW) pool_at_window(p);
        }
        /* NOTE (v2.1 2D, measured): promote-on-A1in-hit (the 2Q paper's
         * rule) was tried here and REVERTED. It made the kin split
         * measurable on read benches, but it also promotes the GC/checkpoint
         * mark storms — every retained snapshot's walk re-pins the whole
         * live set — so writer workloads retained their garbage in Am and
         * build+GC I/O inflated 186x on the verify workload (87711 loads
         * vs 473). In THIS engine a pin is not a data access: mark_node,
         * WAL replay and recovery pin everything cold. Promotion stays
         * ghost-driven (evict -> ghost -> reload -> Am): a page must
         * survive A1in eviction AND be re-referenced to earn Am. The kin
         * split's measured behavior under that rule is in
         * test_pool_perf's 'kin' phase. */
        if (s->list==2) { /* LRU touch in Am */
            list_unlink(p, s, idx);
            list_push(p, idx, 2, 0);
        }
        if (s->pre){ s->pre = 0; p->ra_hits++; }   /* read-ahead hit */
        readahead_fire(p, block, stride);
        pool_verify(p, "pin-exit-hit");
        *rc = A_OK;
        return &s->pg;
    }
    int promote = ghost_has(p, block);
    pool_verify(p, "pin-entry-miss");
    /* ALPHA-PLAN B2: a demand miss — the window pins, but no hit. */
    if (p->at_on){
        p->at_pins++;
        if (p->at_pins >= A_AT_WINDOW) pool_at_window(p);
    }
    u32 idx;
    APage* pg = pool_load(p, block, &idx, rc);
    if (!pg) return NULL;
    ASlot* s = &p->slots[idx];
    s->pins++;
    if (promote){
        pool_note(p, "miss-promote b=%llu idx=%u",
                  (unsigned long long)block, idx);
        list_push(p, idx, 2, 0);
    } else {
        pool_note(p, "miss-a1 b=%llu idx=%u",
                  (unsigned long long)block, idx);
        list_push(p, idx, 1, 1);  /* A1in FIFO tail */
        if (p->a1_count > p->kin){
            /* recycle A1in head-oldest = we evict via tail; target: drop oldest
             * (a1_head is LRU end since we push at tail) */
            /* handled lazily on next load; keep sizes bounded softly here */
            /* v2.1 fix: a1_head==NIL with count>kin*2 is reachable when
             * the count lies (the old empty-push drift) — slots[NIL] is
             * a ~17TB wild read, and a false pins==0 would memset it.
             * Guard the chain before dereferencing its head. */
            if (p->a1_count > p->kin*2 && p->a1_head!=NIL && p->slots[p->a1_head].pins==0){
                u32 old = p->a1_head;
                ASlot* os = &p->slots[old];
                if (os->dirty && slot_flush(p,os)!=A_OK){ *rc=A_ERR_IO; s->pins--; return NULL; }
                u64 ob = os->block;
                pool_note(p, "trim-evict old=%u b=%llu", old,
                          (unsigned long long)ob);
                list_unlink(p, os, old);
                a_hmap_del(p->by_block, ob);
                memset(&os->pg,0,sizeof(APage));
                os->next = p->free_head; p->free_head = old; os->block=0; os->list=0; os->pre=0; os->stale=0;
                A_POISON(&os->pg);   /* item 49: free-listed = poisoned */
                ghost_push(p, ob);
                p->evictions++;
            }
        }
    }
    readahead_fire(p, block, stride);
    pool_verify(p, "pin-exit-miss");
    return pg;
}

u64 a_pool_block_alloc(APool* p){
    if (p->freelist_n){
        u64 b = p->freelist[--p->freelist_n];
        fl_track_pop(p, b);              /* e58probe */
        return b;
    }
    return p->alloc_top++;
}

/* v2.1.2 B3 (wave 2B; 1B's a_db_recover finding generalized to the
 * mid-run path): compact the freelist, keeping only entries BELOW
 * `floor`. db.c's mid-run GC calls this with floor = ckpt_top before
 * rebuilding the [ckpt_top, alloc_top) dead set: the below-checkpoint
 * entries were derived by the last FULL GC, which ran after the
 * durable meta flip — by the freeze law they are valid reuse stock
 * until the next checkpoint, and their liveness cannot change mid-run
 * (the mid-run sweep never frees below ckpt_top; an allocation pops
 * its entry). The old reset-and-rebuild destroyed them on every
 * mid-run GC: with ckpt_top == alloc_top right after each checkpoint
 * the rebuild range was EMPTY, so the first mid-run GC after every
 * checkpoint wiped the whole freelist and allocations extended the
 * file to the cap (the F5 harness wedge's mechanism; measured in the
 * wave-2B soak: 512K blocks / RSS 2GB at 67 puts under a 16-put GC
 * cadence + 4MB checkpoints). Entries >= floor are dropped here so
 * the rebuild re-derives them fresh — the 4C no-double-push law
 * holds for the range exactly as the old reset did. */
void a_pool_freelist_keep_below(APool* p, u64 floor){
    u32 w = 0;
    for (u32 i = 0; i < p->freelist_n; i++)
        if (p->freelist[i] < floor) p->freelist[w++] = p->freelist[i];
        else fl_track_pop(p, p->freelist[i]);   /* e58probe */
    p->freelist_n = w;
}

/* v2.1.2 (bug-hunt engine-47): the push returns int — a realloc failure
 * used to silently DROP the block id while its pages were already dead:
 * permanently unreferenced, never handed out again, the data file grew
 * by one block per dropped id with no error anywhere. Callers treat the
 * NOMEM as "skip recycling this pass" (the id stays unallocated;
 * alloc_top remains the honest frontier). */
int a_pool_block_push_free(APool* p, u64 block){
    fl_arm();                            /* e58probe */
    fl_track_push(p, block);             /* e58probe */
    if (p->freelist_n == p->freelist_cap){
        u64* nb = (u64*)realloc(p->freelist, p->freelist_cap*2*8);
        if (!nb) return A_ERR_NOMEM;
        p->freelist=nb; p->freelist_cap*=2;
    }
    p->freelist[p->freelist_n++] = block;
    return A_OK;
}

APage* a_pool_alloc(APool* p, u64* block_out){
    pool_verify(p, "alloc");
    if (p->free_head==NIL){
        if (pool_evict_one(p)!=A_OK) return NULL;
    }
    u32 idx = p->free_head;
    ASlot* s = &p->slots[idx];
    p->free_head = s->next;
    A_UNPOISON(&s->pg);       /* item 49: handout — free-list law lifts */
    memset(&s->pg, 0, sizeof(APage));
    s->pins=1; s->dirty=1; s->prev=s->next=NIL; s->list=0; s->pre=0; s->stale=0;
    /* v2.1.1 F5 fix (found by the census: 'listed slot not hmap-resident
     * (orphan)', slots 47+97 both holding block 44438): the freelist is
     * rebuilt from the DEAD set — but a dead block's cached copy may
     * still sit RESIDENT in another slot. Handing that block to a fresh
     * COW page overwrote the hmap entry and orphaned the stale slot,
     * which then (a) leaked pool state and (b) held PRE-overwrite bytes
     * under the block's new owner. Resolve residency AT THE POINT OF
     * REUSE — TAKE the block in every case (the first version skipped
     * pinned-resident entries, which drained the freelist and ballooned
     * the file on pin-heavy workloads: the dbsp soak grew +1.8GB VA):
     *   unpinned stale copy -> reclaim the slot now (drop the dead
     *     page — never flush dead bytes);
     *   pinned stale copy -> orphan it: the reader's slot page is
     *     PRIVATE memory and finishes its stale read unharmed; the
     *     hmap entry moves to the new owner; the slot is reclaimed at
     *     last unpin (a_pool_unpin). Pool slots are per-slot buffers —
     *     no shared mapping means no aliasing. */
    u64 block = a_pool_block_alloc(p);
    {
        u64 v = 0;
        if (a_hmap_get(p->by_block, block, &v)==A_OK){
            u32 other = (u32)(v-1);
            ASlot* o = &p->slots[other];
            a_hmap_del(p->by_block, block);   /* the block is ours now */
            if (o->pins){
                /* stale copy mid-read: leave the listed+pinned slot for
                 * the unpin reclaim; its page is the reader's private
                 * copy of a DEAD version */
                o->stale = 1;
                pool_note(p, "orphan-stale idx=%u b=%llu pins=%u", other,
                          (unsigned long long)block, o->pins);
            } else {
                pool_note(p, "reclaim-stale idx=%u b=%llu", other,
                          (unsigned long long)block);
                list_unlink(p, o, other);
                memset(&o->pg, 0, sizeof(APage));
                o->next = p->free_head; p->free_head = other;
                o->prev=NIL; o->list=0; o->block=0; o->pre=0;
                o->dirty=0; o->pins=0; o->stale=0;
                A_POISON(&o->pg);      /* item 49: free-listed = poisoned */
            }
        }
    }
    s->block = block;
    a_hmap_put(p->by_block, block, (u64)idx+1);
    list_push(p, idx, 1, 1);   /* A1in tail: visible to eviction once unpinned */
    pool_note(p, "alloc idx=%u b=%llu", idx, (unsigned long long)block);
    *block_out = block;
    return &s->pg;
}

void a_pool_unpin(APool* p, APage* pg){
    u32 idx = slot_of(p, pg);
    ASlot* s = &p->slots[idx];
    if (s->pins) s->pins--;
    /* v2.1.1 F5: the last pin of an ORPHANED stale slot (flagged by
     * a_pool_alloc when the block was reused mid-read) reclaims it —
     * the slot held a private copy of a dead version; nothing references
     * the block through it anymore. Drop the dead page: never flush
     * (the block's new owner owns its bytes now). O(1) flag check. */
    if (s->pins == 0 && s->stale){
        pool_note(p, "reclaim-orphan idx=%u b=%llu", idx,
                  (unsigned long long)s->block);
        list_unlink(p, s, idx);
        memset(&s->pg, 0, sizeof(APage));
        s->next = p->free_head; p->free_head = idx;
        s->prev=NIL; s->list=0; s->block=0; s->pre=0;
        s->dirty=0; s->pins=0; s->stale=0;
        A_POISON(&s->pg);          /* item 49: free-listed = poisoned */
    }
}

void a_pool_dirty(APool* p, APage* pg, u64 lsn){
    u32 idx = slot_of(p, pg);
    ASlot* s = &p->slots[idx];
    s->dirty = 1;
    if (lsn > pg->h.lsn) pg->h.lsn = lsn;
    if (g_needles_active()){
        /* forensic: the page content is final for this op — scan it. Any
         * needle first seen HERE was born by raw in-page mutation. */
        needles_scan("POOL-DIRTY", p->file->name, s->block, (const u8*)pg);
    }
}

u64 a_pool_block_of(APool* p, APage* pg){ return p->slots[slot_of(p,pg)].block; }

/* ============ 0.0.2 β-1 (item 9): pool 2.0's page modes ============
 * THE MODES, formalized (LeanStore's shape, single-threaded honest):
 *   EXCLUSIVE — the writer's mode: a_pool_alloc returns a page no one
 *     else can name (a fresh COW block); a_pool_dirty stamps it. The
 *     standing law since v2.0; named here so the contract has a name.
 *   SHARED — the reader's mode: a_pool_pin (+1 refcount, LRU touch,
 *     read-ahead fire). The standing read path.
 *   OPTIMISTIC — a_pool_peek: the resident page's pointer WITHOUT a
 *     pin. Valid under the single-threaded quiescent law: the pointer
 *     stays owned exactly until the caller's next pool call that can
 *     evict (pin/alloc/discard) — a_pool_epoch() names the version the
 *     caller peeked; a changed epoch means re-peek. Zero-cost scan
 *     consultations (zone checks, bloom-of-page probes) and the JIT's
 *     leaf re-reads are the consumers; a page not resident answers
 *     NULL (the caller falls back to pin). The epoch counter is the
 *     whole mechanism — no locks exist to elide in this engine, the
 *     discipline is the API contract. */
u64 a_pool_epoch(APool* p){ return p->loads + p->evictions; }
APage* a_pool_peek(APool* p, u64 block, int* rc){
    u64 v;
    if (a_hmap_get(p->by_block, block, &v)!=A_OK){
        if (rc) *rc = A_ERR_NOTFOUND;
        return NULL;
    }
    if (rc) *rc = A_OK;
    return &p->slots[(u32)(v-1)].pg;
}

int a_pool_flush_page(APool* p, APage* pg){
    u32 idx = slot_of(p, pg);
    return slot_flush(p, &p->slots[idx]);
}

u32 a_pool_dirty_count(APool* p){
    u32 n=0;
    for (u32 i=0;i<p->nslots;i++) if (p->slots[i].dirty) n++;
    return n;
}

int a_pool_flush_all(APool* p){
    for (u32 i=0;i<p->nslots;i++){
        if (p->slots[i].dirty && slot_flush(p, &p->slots[i])!=A_OK) return A_ERR_IO;
    }
    return A_OK;
}

/* A8: the block image exactly as the flush path would write it —
 * raw/vpage pages verbatim (the first 4096 RAM bytes ARE the disk
 * image), coded pages through the codec scratch + CRC stamp. The FPW
 * spike must capture the DISK bytes, never the expanded RAM form. */
int a_pool_page_image(APool* p, u64 block, void* out4096){
    int rc; APage* pg = a_pool_pin(p, block, &rc);
    if (!pg) return rc;
    /* 0.0.2 w-sec (item 66): the FPW spike's image is the DISK bytes —
     * an armed pool seals exactly as the flush would, so the repaired
     * block re-reads identically (the wctr differs — a fresh seal
     * takes a fresh counter, which is legal: the FPW image replaces
     * the block wholesale before any read). */
    if (p->enc.armed){
        u8 pt[A_ENC_PT];
        size_t pt_len = 0;
        u32 used = 0;
        int prc;
        if (pg->h.magic==A_MAGIC_CLEAF || pg->h.magic==A_MAGIC_CINNER){
            u32 used2 = 0;
            if (a_pgc_encode(pg, p->pgc_scratch, &used2)!=A_OK){
                a_pool_unpin(p, pg);
                return A_ERR_CORRUPT;
            }
            page_crc_set((APage*)(void*)p->pgc_scratch);
            prc = enc_pack_tree((APage*)(void*)p->pgc_scratch, pt,
                                 sizeof pt, &pt_len, &used);
        } else {
            prc = enc_pack_tree(pg, pt, sizeof pt, &pt_len, &used);
            if (prc != A_OK){
                prc = a_vpage_enc_pack(pg, pt, sizeof pt,
                                       a_vpage_cont_cap(p), &pt_len);
            }
        }
        (void)used;
        if (prc != A_OK){
            a_pool_unpin(p, pg);
            return A_ERR_CORRUPT;
        }
        prc = enc_seal(p, block, pg->h.magic, pt, pt_len, (u8*)out4096);
        a_pool_unpin(p, pg);
        return prc;
    }
    if (pg->h.magic==A_MAGIC_CLEAF || pg->h.magic==A_MAGIC_CINNER){
        u32 used = 0;
        if (a_pgc_encode(pg, p->pgc_scratch, &used)!=A_OK){
            a_pool_unpin(p, pg);
            return A_ERR_CORRUPT;
        }
        page_crc_set((APage*)(void*)p->pgc_scratch);
        memcpy(out4096, p->pgc_scratch, A_PAGE_SIZE);
    } else {
        memcpy(out4096, pg, A_PAGE_SIZE);
        /* THE FLUSH-LAW TWIN (the [3c] catch): a dirty page's h.crc is
         * 0 (or stale) until slot_flush stamps it — the spike runs
         * BEFORE the flush, so the image must carry the CRC the flush
         * WILL write, or every repaired page fails its own CRC law
         * with content-correct bytes (exactly what the torn-page gate
         * caught). Raw tree pages: stamp the copy, never the live
         * page (the flush owns the live stamp). Vpage family: their
         * own CRC law is already live in the bytes. */
        if (pg->h.magic==A_MAGIC_LEAF || pg->h.magic==A_MAGIC_INNER){
            APage* o = (APage*)out4096;
            o->h.crc = 0;
            o->h.crc = a_crc32c(o, A_PAGE_SIZE);
        }
    }
    a_pool_unpin(p, pg);
    return A_OK;
}

/* ============ 0.0.2 β-1 (A9→item 2): the paced page cleaner ============
 * Flush up to `want` dirty pages in eviction order (A1in head = the
 * oldest absorbed first, then Am's LRU tail), skipping pinned pages.
 * Dirty COW pages are WAL-covered the moment their committing record
 * is durable, so flushing early is ALWAYS safe — the goal is only to
 * spread the I/O so the checkpoint's final flush_all has no cliff to
 * fall off (InnoDB adaptive flushing / PG completion_target lineage).
 * Returns the number of pages actually flushed. */
u32 a_pool_flush_dirty_n(APool* p, u32 want){
    u32 did = 0;
    if (!want) return 0;
    for (u32 it = p->a1_head; it!=NIL && did<want; ){
        ASlot* s = &p->slots[it];
        u32 nxt = s->next;
        if (s->dirty && s->pins==0){
            if (slot_flush(p, s)!=A_OK) return did;
            did++;
        }
        it = nxt;
    }
    for (u32 it = p->am_tail; it!=NIL && did<want; ){
        ASlot* s = &p->slots[it];
        u32 prv = s->prev;
        if (s->dirty && s->pins==0){
            if (slot_flush(p, s)!=A_OK) return did;
            did++;
        }
        it = prv;
    }
    return did;
}

/* A8: the dirty block census — the FPW spike's set (blocks of pages
 * the checkpoint flush is about to write). Cap-bounded; returns the
 * count written (a larger dirty set than cap is the caller's loud
 * problem, never a silent truncation). */
u32 a_pool_dirty_blocks(APool* p, u64* out, u32 cap){
    u32 n = 0;
    for (u32 i=0;i<p->nslots && n<cap;i++)
        if (p->slots[i].dirty) out[n++] = p->slots[i].block;
    return n;
}

void a_pool_discard(APool* p, u64 block, int reclaim_block){
    pool_verify(p, "discard");
    u64 v;
    if (a_hmap_get(p->by_block, block, &v)!=A_OK) return;
    u32 idx = (u32)(v-1);
    ASlot* s = &p->slots[idx];
    pool_note(p, "discard b=%llu idx=%u pins=%u", (unsigned long long)block,
              idx, s->pins);
    if (s->pins){
        /* v2.1 fix: a pinned block is still being read through its
         * slot — freeing it would alias the pin-holder's page pointer
         * to the next reuse of this slot (the var-vpage cache-lifetime
         * law). Defer: the next GC (once unpinned) reclaims it. */
        return;
    }
    list_unlink(p, s, idx);
    a_hmap_del(p->by_block, block);
    memset(&s->pg, 0, sizeof(APage));
    s->dirty=0; s->pins=0; s->block=0; s->pre=0; s->stale=0;
    s->next = p->free_head; p->free_head = idx;
    A_POISON(&s->pg);              /* item 49: free-listed = poisoned */
    /* engine-47: a failed push leaks exactly this one dead id (bounded,
     * loud in pool_note above); the gc rebuild path handles the bulk. */
    if (reclaim_block) (void)a_pool_block_push_free(p, block);
}

void a_pool_reset_freelist(APool* p){ p->freelist_n = 0; }
void a_pool_set_ckpt_top(APool* p, u64 top){ p->ckpt_top = top; }
u64  a_pool_ckpt_top_of(APool* p){ return p->ckpt_top; }
u64  a_pool_alloc_top(APool* p){ return p->alloc_top; }
void a_pool_set_alloc_top(APool* p, u64 top){ if (top > p->alloc_top) p->alloc_top = top; }
u64  a_pool_freelist_n(APool* p){ return p->freelist_n; }
u32  a_pool_slots(APool* p){ return p ? p->nslots : 0; }
u64  a_pool_file_nblocks(APool* p){ return p->file->nblocks; }
u64  a_pool_stat_evict(APool* p){ return p->evictions; }
u64  a_pool_stat_load(APool* p){ return p->loads; }

void a_pool_gc_sweep(APool* p, AHMap* live){
    /* v2.1 fix: the GC discard pass iterates RESIDENT slots — O(nslots)
     * — instead of [2, alloc_top): after a file balloon alloc_top is
     * the 2^40 ceiling and the range walk is a trillion probes per open.
     * Same semantics: uncache every resident non-live block (the pins
     * guard inside a_pool_discard defers held pages). */
    for (u32 i = 0; i < p->nslots; i++){
        ASlot* s = &p->slots[i];
        if (s->list && a_hmap_get(live, s->block, NULL) != A_OK)
            a_pool_discard(p, s->block, 0);
    }
}

int a_pool_block_pinned(APool* p, u64 block){
    u64 v;
    if (a_hmap_get(p->by_block, block, &v)!=A_OK) return 0;   /* not resident */
    return p->slots[(u32)(v-1)].pins != 0;
}

/* v2.1.1 F5: is a dead block still CACHED in a slot? The freelist
 * rebuild must exclude these (a cached dead block handed to a fresh
 * COW page orphaned the stale slot — see a_pool_alloc's fix). */
int a_pool_block_resident(APool* p, u64 block){
    return a_hmap_get(p->by_block, block, NULL)==A_OK;
}

u32 a_pool_pinned(APool* p){
    u32 c=0;
    for (u32 i=0;i<p->nslots;i++) if (p->slots[i].pins) c++;
    return c;
}

/* ================= 0.0.2 w-sec (item 66): the encryption engine =================
 *
 * The on-disk contract is pool.h's AEncPageHdr block. This block is
 * the mechanism: per-family packers build the 4064-byte pt (the 16-byte
 * tree prefix / the vpage packers in vpage.c), the seal wraps it into
 * the 32-byte container + 4064-byte ct, and the open reverses it into
 * a CRC-STAMPED image the existing post-read validators bless as-is.
 *
 * NONCE LAW: nonce = LE32(block) || LE64(wctr), wctr = the pool's
 * global seal counter — every seal consumes exactly one, the value
 * rides the container, and (block, wctr) is unique for all time: the
 * counter is strictly monotonic and never resets (an armed pool's
 * first seal takes 1; disarm/rearm on the same file is refused by the
 * fresh-file law). The AAD binds the container's first 16 bytes
 * (magic, kver, wctr): a flipped kver or counter fails the tag before
 * any DEK lookup — tamper-evident metadata.
 *
 * FAIL-CLOSED: every open failure is A_ERR_CORRUPT (E0018's class —
 * the cataloged refusal, loud, never a wrong read). The DEK is held
 * in the pool struct and scrubbed at pool free. */

/* the family mapping: source magic -> encrypted-container magic */
static u32 enc_family_magic(u32 src){
    switch (src){
    case A_MAGIC_LEAF:   return A_MAGIC_ELEAF;
    case A_MAGIC_INNER:  return A_MAGIC_EINNER;
    case A_MAGIC_CLEAF:  return A_MAGIC_ECLEAF;
    case A_MAGIC_CINNER: return A_MAGIC_ECINNER;
    case A_VPAGE_MAGIC:  return A_MAGIC_EVHEAD;
    case A_VPAGE_CONT_MAGIC: return A_MAGIC_EVCONT;
    default: return 0;
    }
}
static u32 enc_family_src(u32 enc){
    switch (enc){
    case A_MAGIC_ELEAF:   return A_MAGIC_LEAF;
    case A_MAGIC_EINNER:  return A_MAGIC_INNER;
    case A_MAGIC_ECLEAF:  return A_MAGIC_CLEAF;
    case A_MAGIC_ECINNER: return A_MAGIC_CINNER;
    case A_MAGIC_EVHEAD:  return A_VPAGE_MAGIC;
    case A_MAGIC_EVCONT:  return A_VPAGE_CONT_MAGIC;
    default: return 0;
    }
}

/* pack a TREE page image (raw or coded — the image is the 4096 disk
 * form either way) into the pt: [n2][flags1][_p1][depth4][next8] then
 * the raw keys/vals (compact, n*16) or the coded methods+streams
 * (2+streams, zero-tail dropped). */
static int enc_pack_tree(APage* img, u8* pt, size_t cap, size_t* pt_len,
                         u32* used_out){
    u8* b = (u8*)(void*)img;
    size_t at = 0;
    if (at + 16 > cap) return A_ERR_TOOBIG;
    a_put_le16(pt + at, img->h.n);
    pt[at + 2] = (u8)img->h.flags;
    pt[at + 3] = img->h._p;
    a_put_le32(pt + at + 4, img->h.depth);
    a_put_le64(pt + at + 8, img->h.next);
    at += 16;
    if (img->h.magic == A_MAGIC_LEAF || img->h.magic == A_MAGIC_INNER){
        size_t kv = (size_t)img->h.n * 16u;
        if (at + kv > cap) return A_ERR_TOOBIG;
        /* raw geometry: keys at body[0], vals at body+2032 — copy compact */
        memcpy(pt + at, b + sizeof(ANodeHdr), (size_t)img->h.n * 8u);
        at += (size_t)img->h.n * 8u;
        memcpy(pt + at, b + sizeof(ANodeHdr) + A_RAW_VALS_OFF,
               (size_t)img->h.n * 8u);
        at += (size_t)img->h.n * 8u;
        *pt_len = at;
        *used_out = (u32)at;
        return A_OK;
    }
    /* coded: the methods+streams, zero tail dropped (the encoder
     * zero-pads; the reconstruct zero-fills). Stream length = the
     * codec's own used byte count, recovered from the methods (the
     * walk budget caps it). */
    {
        const u8* body = b + sizeof(ANodeHdr);
        /* the streams end where the zero padding begins; the encoder
         * guarantees the tail is zero, so scan back from the budget */
        size_t streams = 0;
        /* exact length: K/V methods are size-prefix-free, so replay the
         * codec's size logic: a_pgc_size over the EXPANDED page equals
         * 2+ks+vs — but the image here is the CODED form. Instead: the
         * caller (slot_flush) knows `used` from a_pgc_encode; for the
         * image path it re-derives. Simplest exact rule: the last
         * nonzero byte within [0, A_PGC_BODY) bounds the streams. */
        size_t lo = 0, hi = A_PGC_BODY;
        while (lo < hi && body[hi - 1] == 0) hi--;
        streams = hi;
        (void)streams;
        if (at + hi > cap) return A_ERR_TOOBIG;
        memcpy(pt + at, body, hi);
        at += hi;
        *pt_len = at;
        *used_out = (u32)at;
        return A_OK;
    }
}

/* rebuild a tree image from the pt; CRC stamped so the existing load
 * gates run unchanged. */
static int enc_unpack_tree(const u8* pt, size_t pt_len, APage* img,
                           u32 src_magic){
    u8* b = (u8*)(void*)img;
    size_t at = 0;
    memset(img, 0, A_PAGE_SIZE);
    if (pt_len < 16) return A_ERR_CORRUPT;
    img->h.magic = src_magic;
    img->h.n      = a_get_le16(pt + at);
    img->h.flags  = pt[at + 2];
    img->h._p     = pt[at + 3];
    img->h.depth  = a_get_le32(pt + at + 4);
    img->h.next   = a_get_le64(pt + at + 8);
    at += 16;
    if (img->h.n > A_MAX_KV_EXP) return A_ERR_CORRUPT;
    if (src_magic == A_MAGIC_LEAF || src_magic == A_MAGIC_INNER){
        if (pt_len < at + (size_t)img->h.n * 16u) return A_ERR_CORRUPT;
        if (img->h.n > A_MAX_KV) return A_ERR_CORRUPT;
        memcpy(b + sizeof(ANodeHdr), pt + at, (size_t)img->h.n * 8u);
        at += (size_t)img->h.n * 8u;
        memcpy(b + sizeof(ANodeHdr) + A_RAW_VALS_OFF, pt + at,
               (size_t)img->h.n * 8u);
        at += (size_t)img->h.n * 8u;
        page_crc_set(img);
        return A_OK;
    }
    /* coded: copy the streams back, zero-fill the tail */
    {
        size_t rest = pt_len - at;
        if (rest > A_PGC_BODY) return A_ERR_CORRUPT;
        memcpy(b + sizeof(ANodeHdr), pt + at, rest);
        page_crc_set(img);
        return A_OK;
    }
}

/* the seal: pt (pt_len <= A_ENC_PT bytes) -> the 4096 block image.
 * The head carries the pt length as u16 (beside a u16 key version) —
 * the open must know the ct span before any family unpacker could
 * derive it; the tag rides right after the ct, the tail zero-pads.
 * Variable pt: a half-full page pays half the cipher. */
static int enc_seal(APool* p, u64 block, u32 src_magic, const u8* pt,
                    size_t pt_len, u8* out4096){
    u8* b = out4096;
    u64 wctr = ++p->enc.wctr;
    u32 emagic = enc_family_magic(src_magic);
    u8 nonce[12], tag[16];
    if (!emagic || pt_len > A_ENC_PT || pt_len < 16) return A_ERR_TOOBIG;
    if (p->enc.kver > 0xFFFFu) return A_ERR_TOOBIG;
    a_put_le32(b, emagic);
    a_put_le16(b + 4, (u16)p->enc.kver);
    a_put_le16(b + 6, (u16)pt_len);
    a_put_le64(b + 8, wctr);
    a_put_le32(nonce, (u32)block);
    a_put_le64(nonce + 4, wctr);
    if (a_chacha20_poly1305_seal(p->enc.dek, nonce, b, 16,
                                 pt, pt_len, b + A_ENC_CTHDR, tag)
        != A_OK)
        return A_ERR_CORRUPT;
    memcpy(b + A_ENC_CTHDR + pt_len, tag, 16);
    memset(b + A_ENC_CTHDR + pt_len + 16, 0,
           A_PAGE_SIZE - A_ENC_CTHDR - pt_len - 16);
    return A_OK;
}

/* the open: a 4096 block image -> pt (pt_len) + the source magic. */
static int enc_open(APool* p, u64 block, const u8* img4096, u8* pt,
                    size_t pt_cap, size_t* pt_len, u32* src_magic){
    /* the pt lands in the caller's A_ENC_PT buffer (the pool's scratch) */
    u32 emagic, kver;
    u64 wctr;
    size_t ctlen;
    u8 nonce[12], tag[16];
    memcpy(&emagic, img4096, 4);
    *src_magic = enc_family_src(emagic);
    if (!*src_magic) return A_ERR_CORRUPT;
    kver  = a_get_le16(img4096 + 4);
    ctlen = a_get_le16(img4096 + 6);
    wctr  = a_get_le64(img4096 + 8);
    if (kver != p->enc.kver) return A_ERR_CORRUPT;
    if (ctlen < 16 || ctlen > A_ENC_PT) return A_ERR_CORRUPT;
    if (A_ENC_CTHDR + ctlen + 16 > A_PAGE_SIZE) return A_ERR_CORRUPT;
    memcpy(tag, img4096 + A_ENC_CTHDR + ctlen, 16);
    a_put_le32(nonce, (u32)block);
    a_put_le64(nonce + 4, wctr);
    if (pt_cap < ctlen) return A_ERR_TOOBIG;
    if (a_chacha20_poly1305_open(p->enc.dek, nonce, img4096, 16,
                                 img4096 + A_ENC_CTHDR, ctlen, tag,
                                 pt) != A_OK)
        return A_ERR_CORRUPT;
    *pt_len = ctlen;
    return A_OK;
}

/* ---- the sidecar: the KEK-wrapped DEK ('AEK1', the frozen format) ----
 *   [magic4 'AEK1'][version4 = 1][kver4][wrap_nonce12]
 *   [wrapped_dek 48 = ct32 + tag16]
 * The wrap key = HMAC-SHA256(KEK, "alecto-dek-wrap-v1") — a domain-
 * separated one-step KDF; the KEK itself never touches the DEK path. */
#define A_ENC_SIDE_VER 1u
static void dek_wrap_key(const u8 kek[32], u8 out[32]){
    a_hmac_sha256(kek, 32, "alecto-dek-wrap-v1", 18, out);
}

int a_pool_encrypt_store(APool* p, const u8 kek[32]){
    AFile f;
    u8 img[A_PAGE_SIZE];
    u8 wk[32], tag[16], nonce[12];
    int rc;
    if (!p->enc.armed) return A_ERR_BUSY;
    memset(&f, 0, sizeof f);
    memset(img, 0, sizeof img);
    if (p->env->file_open(p->env, &f, A_ENC_SIDECAR, 1) != A_OK)
        return A_ERR_IO;
    dek_wrap_key(kek, wk);
    memset(nonce, 0, sizeof nonce);
    rc = a_chacha20_poly1305_seal(wk, nonce, NULL, 0, p->enc.dek, 32,
                                  img + 24, tag);
    a_ct_zero(wk, sizeof wk);
    if (rc != A_OK){ p->env->file_close(p->env, &f); return A_ERR_CORRUPT; }
    memcpy(img + 24 + 32, tag, 16);
    a_put_le32(img, A_MAGIC('A','E','K','1'));
    a_put_le32(img + 4, A_ENC_SIDE_VER);
    a_put_le32(img + 8, p->enc.kver);
    memcpy(img + 12, nonce, 12);
    rc = p->env->file_write(p->env, &f, 0, img);
    p->env->file_flush(p->env, &f);
    p->env->file_close(p->env, &f);
    a_ct_zero(img, sizeof img);
    return rc;
}

int a_pool_encrypt_load(APool* p, const u8 kek[32]){
    AFile f;
    u8 img[A_PAGE_SIZE];
    u8 wk[32], dek[32];
    u32 magic, ver, kver;
    int rc;
    memset(&f, 0, sizeof f);
    if (p->env->file_open(p->env, &f, A_ENC_SIDECAR, 1) != A_OK)
        return A_ERR_NOTFOUND;
    rc = p->env->file_read(p->env, &f, 0, img);
    p->env->file_close(p->env, &f);
    if (rc != A_OK){ a_ct_zero(img, sizeof img); return A_ERR_IO; }
    memcpy(&magic, img, 4);
    if (!magic){
        /* an opened-but-empty file (the sim env opens-create): no
         * sidecar written yet — the honest NOTFOUND, not corruption */
        a_ct_zero(img, sizeof img); return A_ERR_NOTFOUND;
    }
    if (magic != A_MAGIC('A','E','K','1')){
        a_ct_zero(img, sizeof img); return A_ERR_CORRUPT;
    }
    ver  = a_get_le32(img + 4);
    kver = a_get_le32(img + 8);
    if (ver != A_ENC_SIDE_VER){
        a_ct_zero(img, sizeof img); return A_ERR_CORRUPT;
    }
    dek_wrap_key(kek, wk);
    rc = a_chacha20_poly1305_open(wk, img + 12, NULL, 0, img + 24, 32,
                                  img + 24 + 32, dek);
    a_ct_zero(wk, sizeof wk);
    a_ct_zero(img, sizeof img);
    if (rc != A_OK) return A_ERR_CORRUPT;   /* wrong KEK: loud, never wrong */
    memcpy(p->enc.dek, dek, 32);
    p->enc.kver = kver;
    p->enc.armed = 1;
    a_ct_zero(dek, sizeof dek);
    if (!p->enc_pt || !p->enc_blk){
        p->enc_pt  = (u8*)a_env_alloc2(p->env, A_ENC_PT);
        p->enc_blk = (u8*)a_env_alloc2(p->env, A_PAGE_SIZE);
    }
    return (p->enc_pt && p->enc_blk) ? A_OK : A_ERR_NOMEM;
}

int a_pool_kek_rotate(APool* p, const u8 old_kek[32], const u8 new_kek[32]){
    /* unwrap under old (arms with the unchanged DEK), re-wrap under
     * new: the DEK itself NEVER changes, ZERO page rewrites (the
     * envelope-only rotation law). */
    int rc = a_pool_encrypt_load(p, old_kek);
    if (rc != A_OK) return rc;
    return a_pool_encrypt_store(p, new_kek);
}

int a_pool_encrypt(APool* p, const u8 dek[32], u32 kver){
    if (p->enc.armed) return A_ERR_BUSY;
    if (p->file->alloc_top > 2 || p->file->nblocks > 64){
        /* the fresh-file law: arming a file that already holds data
         * blocks would leave a mixed plaintext/ciphertext file — a
         * leak by construction. Re-encrypt via backup/restore into a
         * fresh armed file. (A grown-but-empty sim file is legal.) */
        pool_note(p, "encrypt-arm refused: file has data");
        return A_ERR_BUSY;
    }
    if (!kver) kver = 1;
    memcpy(p->enc.dek, dek, 32);
    p->enc.kver = kver;
    p->enc.wctr = 0;
    p->enc.armed = 1;
    if (!p->enc_pt || !p->enc_blk){
        p->enc_pt  = (u8*)a_env_alloc2(p->env, A_ENC_PT);
        p->enc_blk = (u8*)a_env_alloc2(p->env, A_PAGE_SIZE);
    }
    return (p->enc_pt && p->enc_blk) ? A_OK : A_ERR_NOMEM;
}

int a_pool_enc_armed(APool* p){ return p->enc.armed; }
