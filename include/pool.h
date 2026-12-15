/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_POOL_H
#define A_POOL_H
#include "alecto.h"
#include "env.h"
#include "hmap.h"

/* 4 KB page manager with 2Q (Johnson & Shasha) replacement, over Direct I/O.
 * Pages are B+Tree nodes (see ANodeHdr). Clean pages load from the data file;
 * dirty COW pages are written to FRESH blocks (never overwritten), so a torn
 * write can never damage a live committed page.
 *
 * Layout of the data file:
 *   block 0,1 : double-buffered meta slots (db owns them)
 *   block 2.. : tree node blocks (append-only; reclaimed into the in-memory
 *               free list at checkpoints and recovery via mark-sweep)
 * Page CRC32C is computed on flush and verified on load — the silent-
 * corruption tripwire.
 *
 * ================== v2.1.3 (alpha P3): page coding ==================
 * Tree pages exist in TWO on-disk forms, both exactly one 4 KB block:
 *   RAW   (magic 'ALN1'/'ALN2', h._p==0): the frozen v2.0 layout —
 *         keys[0..n) at body[0], vals[0..n) at body+2032, n <= 254.
 *   CODED (magic 'ALC1'/'ALC2', h._p==1): the P3 codec (vpage.h/vpage.c)
 *         — delta-varint keys + per-page-method vals, n <= 508.
 * The DISK block is 4 KB in both forms; the RAM page is the EXPANDED
 * layout (below) so a coded page can hold 508 (k,v) pairs. THE
 * COMPATIBILITY CONTRACT (the frozen-format answer, verified against
 * this header's own bit layout):
 *   - h._p is a reserved byte no v2.x reader or writer touches — but
 *     "reserved-zero" is NOT reader-safe: an old binary IGNORES _p and
 *     would interpret a coded body as raw keys = silent garbage. That
 *     must be impossible, so the discriminator is the MAGIC PAIR: an
 *     old binary's pool_load magic check refuses ALC pages LOUDLY
 *     (A_ERR_CORRUPT) — never a wrong read.
 *   - Old IMAGES (all-raw) read unchanged by new binaries: the raw
 *     load path is byte-identical to v2.x (same CRC, same layout).
 *   - A new binary reads both forms forever; ALECTO_POOL_COMPRESS=0
 *     only stops NEW promotions (raw pages keep splitting at 254 —
 *     today's behavior exactly), it never disables the decoder.
 * Non-tree pages (vpages 'VPG1', the vector index's ALN1-magic opaque
 * pages) are NEVER transcoded by the pool: only ALC-magic pages are
 * codec-owned, and raw pages load/flush through the untouched v2 path. */

#define A_NFLAG_LEAF 1

#define A_MAGIC_LEAF  A_MAGIC('A','L','N','1')
#define A_MAGIC_INNER A_MAGIC('A','L','N','2')
/* P3: the coded tree-page magics (same leaf/internal split, codec body).
 * h._p carries the codec id (1) on these pages — informational; the
 * magic is the load-time discriminator (see the contract above). */
#define A_MAGIC_CLEAF  A_MAGIC('A','L','C','1')
#define A_MAGIC_CINNER A_MAGIC('A','L','C','2')

typedef struct ANodeHdr {
    u32 magic;     /* A_MAGIC('A','L','N','1') leaf, ('A','L','N','2') internal */
    u16 n;         /* number of keys */
    u8  flags;
    u8  _p;
    u32 crc;       /* CRC32C of the page with crc zeroed; set at flush */
    u32 depth;     /* meaningful on roots: subtree depth (leaf=1) */
    u64 lsn;       /* tx id that last modified */
    u64 next;      /* leaf: next-leaf block; internal: rightmost child */
} ANodeHdr;

#define A_MAX_KV 254u
/* P3: the expanded in-memory capacity. A coded page carries up to 508
 * pairs (2x254 — the body budget 8128B); the raw form stays capped at
 * 254 (the frozen writer law). A_MAX_KV remains the RAW split and the
 * split threshold's floor: a page always grows through 254 unchanged,
 * and only the codec's measured fit can carry it beyond. */
#define A_MAX_KV_EXP 508u
_Static_assert(sizeof(ANodeHdr)==32, "node header packing");

/* ========= 0.0.2 w-sec (item 66): THE PAGE-HEADER KEY-VERSION BIT =======
 * THE SEAM (the W-SEC partition's law): this bit lands FIRST and ALONE,
 * before any pool encryption integration — it is the page-side fact the
 * codec's POOL-LESS gates (a_pgc_fits/size/encode/promote — signatures
 * take only the page) must read to keep an encrypted pool's pages inside
 * their flushable budget. The container that consumes the budget (the
 * 32-byte plaintext header + 16-byte pt prefix + AEAD tag that land with
 * item 66's pool integration) carves its bytes out of the page body, so
 * an encrypted pool's pages must be sized for it from the first insert,
 * not discovered overflowing at flush (flush cannot split — the split is
 * a structural op that belongs to the insert path).
 *
 *   ANodeHdr._p bit 7 (A_P_ENCRYPTED): this page belongs to an
 *   encryption-armed pool. _p's low bits keep their existing meaning
 *   (the codec id on coded pages); the bit is pure addition — a legacy
 *   page (_p == 0 or 1, bit clear) reads identically under every
 *   existing law (byte-identity when encryption is off: the bit is
 *   only stamped by an encryption-armed pool, and no arming exists
 *   until item 66's API).
 *
 *   A_ENC_STREAMS: the encrypted-page codec budget — A_PGC_BODY minus
 *   the 16-byte plaintext prefix (n,flags,_p,depth,next) the encryption
 *   container's body carries ahead of the streams. The methods+streams
 *   of an encrypted coded page, and the compact key/val arrays of an
 *   encrypted raw page, must fit inside it.
 *
 *   A_ENC_RAW_FLOOR: the raw split floor for encrypted pages —
 *   (A_ENC_STREAMS-2)/16 = 252 keys, where v2's 254 needed the 32
 *   bytes the container+tag displace. pg_growth_split consults an_cap
 *   (below), which is the bit's reader in btree's growth gate: for
 *   bit-clear raw pages an_cap == A_MAX_KV == 254 — the v2 law,
 *   byte-identical, unchanged. */
#define A_P_ENCRYPTED   0x80u
/* the pool integration's final geometry: the pt is VARIABLE (up to
 * 4064 bytes — the container stores its length as u16 next to a u16
 * key version, so the open knows the ct span before any family
 * unpacker could derive it). Tree prefix 16 -> streams <= 4048;
 * raw-raw floor (4048-2)/16 = 252. Partial pages seal partial pts —
 * a half-full leaf pays half the cipher. */
#define A_ENC_PT        4064u
#define A_ENC_STREAMS   4048u
#define A_ENC_RAW_FLOOR 252u
_Static_assert((A_ENC_STREAMS - 2u) / 16u == A_ENC_RAW_FLOOR,
               "raw floor is the 2-method-byte adjusted stream budget");
/* the block law: the 16-byte container head + the pt + the 16-byte
 * tag = one 4096 block (A_ENC_CTHDR is defined with the container) */
_Static_assert(A_ENC_PT + 32u == A_PAGE_SIZE,
               "container head + pt + tag = one block");

/* The RAM page: header + the EXPANDED arrays (keys[0..507] then
 * vals[0..507]). The DISK block remains A_PAGE_SIZE (4096) — raw pages
 * are the first 4096 bytes (the v2 image, byte-identical), coded pages
 * are the codec's 4096-byte image of the same content. Slots therefore
 * double their page bytes (8160 vs 4096): RAM-per-pinned-page rises
 * 2x, RAM-per-KEY is flat — a slot now holds up to 2x rows (the honest
 * restatement of "2x more pages in the same RAM": the DISK density is
 * the win, see the P3 design note in the landing commit). */
#define A_PAGE_EXP (sizeof(ANodeHdr) + (size_t)A_MAX_KV_EXP*2u*8u)   /* 8160 */

/* ============= 0.0.2 β-1 (plan item 5): THE ZONE-MAP STRUCT =============
 * THE SEAM (docs/waves/beta1-S2-brief.md): this block lands FIRST,
 * ALONE, in S-2's first commit — Q-2's jit.c consumes it READ-ONLY
 * (the wave-partition contract; S-2 owns the page headers, Q-2 owns
 * the readers). Per-page min/max over BOTH columns, kept in the RAM
 * page tail below; the on-disk zone-block form (magics AZN1/AZN2 raw,
 * AZC1/AZC2 coded, xver-versioned per the frozen-format law) lands
 * with item 5's writer side.
 *
 * THE CONTRACT (semantic, versioned):
 *   kmin/kmax  the page's OWN key range: a leaf's rows [keys[0],
 *              keys[n-1]]; an AZN/AZC inner's subtree fold. For forms
 *              that carry no zone on disk (ALN/ALC) the derive is
 *              exact on leaves and CONSERVATIVE on inners ({0,~0}:
 *              separators bound nothing — the leftmost child extends
 *              below keys[0] and h.next's subtree above keys[n-1]).
 *   vmin/vmax  the page's value range, same law (inner ALN/ALC:
 *              conservative full range — child pointers are not data).
 *   EMPTY      kmin > kmax (and vmin > vmax) marks the empty page;
 *              an_zone_may_hit answers false for it.
 *   ONE-WAY    a zone NEVER under-estimates its range: inserts widen
 *              in place, deletes leave the old bound (stale-wide is
 *              correct — it only under-prunes); AZN writers recompute
 *              exactly at split/creation. A consult that answers
 *              "cannot match" is a PROOF the range is absent.
 *   LIFETIME   for zone-carrying (AZN/AZC) forms the block is the
 *              source of truth and xflags tracks staleness; for every
 *              other form the RAM tail is a derived cache (zready)
 *              recomputed at first consult after every load/clone. */
#define A_ZONEMAP_VER  1u            /* on-disk zone-block version */
#define A_ZF_VALID     0x0001u       /* zone block present & exact */
#define A_ZF_STALEW    0x0002u       /* widened-only since recompute */
typedef struct AZoneMap {
    u64 kmin, kmax;                  /* [kmin, kmax], kmin>kmax = empty */
    u64 vmin, vmax;                  /* [vmin, vmax], vmin>vmax = empty */
    u32 xver;                        /* A_ZONEMAP_VER on disk; 0 = RAM-derived */
    u32 xflags;                      /* A_ZF_* */
} AZoneMap;
_Static_assert(sizeof(AZoneMap)==40, "zone map packing");

typedef struct APage {
    ANodeHdr h;
    u8 body[A_PAGE_EXP - sizeof(ANodeHdr)];
    /* ---- 0.0.2 item 5: the RAM-only zone tail. NEVER on disk: raw
     * pages image the first A_PAGE_SIZE bytes, coded pages the codec's
     * 4096-byte block — the tail is cache, rebuilt on load/clone (the
     * *cl = *pg COW copies it with the page; every slot recycle
     * memsets it). The JIT overread contract (include/jit.h: up to 32
     * bytes past a FULL expanded leaf's vals, masked lanes) ends
     * inside this tail BY CONSTRUCTION — owned memory, both forms. */
    AZoneMap z;
    u8  zready;                       /* 0: derive at first consult */
    u8  _zpad[7];
} APage;
#define A_PAGE_RAM (A_PAGE_EXP + sizeof(AZoneMap) + 8u)
_Static_assert(sizeof(APage)==A_PAGE_RAM, "expanded page + zone tail");
_Static_assert(offsetof(APage,z)==A_PAGE_EXP, "zone tail follows the arrays");
_Static_assert(sizeof(APage)-A_PAGE_EXP>=32, "JIT overread stays in the zone tail");
/* the disk images are untouched by construction: every flush path
 * writes A_PAGE_SIZE bytes from the page base (raw verbatim, coded
 * through the codec scratch) — the tail never travels. */
_Static_assert(sizeof(APage) > A_PAGE_SIZE, "RAM page strictly bigger than block");

static inline u64* an_keys(APage* p){ return (u64*)(void*)p->body; }
/* vals offset is FORM-DEPENDENT — one branch per page-sized use, never
 * per key (the raw split is the frozen v2 layout so old disk bytes and
 * the vector index's ALN1-magic opaque pages load untouched):
 *   raw   page: keys[0..253] then vals[0..253]   (vals at body+2032)
 *   coded page: keys[0..507] then vals[0..507]   (vals at body+4064)
 * The JIT kernels take (keys, vals) POINTERS (jit.h ABI) — this branch
 * in the accessor IS the whole "compressed-page scan branch": kernels
 * never see coded bytes because the pool decodes on pin. */
#define A_RAW_VALS_OFF ((size_t)A_MAX_KV*8)
#define A_EXP_VALS_OFF ((size_t)A_MAX_KV_EXP*8)
static inline int an_is_coded(const APage* p){
    return p->h.magic==A_MAGIC_CLEAF || p->h.magic==A_MAGIC_CINNER;
}
static inline u64* an_vals(APage* p){
    return (u64*)(void*)(p->body + (an_is_coded(p) ? A_EXP_VALS_OFF
                                                   : A_RAW_VALS_OFF));
}
/* the page's live capacity: the split law's bound */
static inline u32 an_cap(APage* p){
    if (an_is_coded(p)) return A_MAX_KV_EXP;
    /* item 66's seam: an encrypted pool's raw pages cap at the
     * container-adjusted floor (see A_P_ENCRYPTED above); every
     * legacy page keeps the frozen v2 answer. */
    return (p->h._p & A_P_ENCRYPTED) ? A_ENC_RAW_FLOOR : A_MAX_KV;
}
static inline bool an_is_leaf(APage* p){ return (p->h.flags & A_NFLAG_LEAF)!=0; }

/* ---- 0.0.2 item 5 (the seam): zone accessors ----
 * an_zone: the page's zone map, TOTAL for every pinned page of every
 * form (leaf-exact for ALN/ALC, conservative for inners, exact for
 * the AZN/AZC zone forms when they land). Lazy derive: forms without
 * an on-disk zone pay one O(n) scan at FIRST consult after a
 * load/clone — zero cost on paths that never consult (every existing
 * battery until item 5's consumers arm). Single-threaded engine: the
 * derive is atomic with the consult by construction. */
void a_page_zone_derive(APage*);        /* pool.c: the O(n) leaf scan */
static inline AZoneMap* an_zone(APage* p){
    if (!p->zready) a_page_zone_derive(p);
    return &p->z;
}
static inline const AZoneMap* an_zone_c(const APage* p){
    /* const twin: never derives — callers holding a const page consult
     * only pages they know were zone-touched (an_zone) or accept the
     * un-derived conservative state (zready==0 => full range, below) */
    return &p->z;
}
/* the consult (Q-2's read-only surface): can a row with key in
 * [klo,khi] and value in [vlo,vhi] possibly live in this page?
 * False is a PROOF of absence (the one-way zone law); true is
 * "descend" (a stale-wide or conservative zone never lies). Full-
 * range bounds ([0,~0]) degenerate to "always true", so un-armed
 * callers see the exact pre-feature behavior. */
static inline bool an_zone_may_hit(const AZoneMap* z,
                                   u64 klo, u64 khi, u64 vlo, u64 vhi){
    if (z->kmin > z->kmax || z->vmin > z->vmax) return false;  /* empty */
    return z->kmax >= klo && z->kmin <= khi &&
           z->vmax >= vlo && z->vmin <= vhi;
}

/* meta slots (block 0/1 of data file) */
typedef struct AMeta {
    u32 magic;      /* A_MAGIC('A','M','E','T') */
    u32 crc;
    u64 gen;        /* generation counter, increments per checkpoint */
    u64 ckpt_tx;    /* committed tx covered by this checkpoint */
    u64 root;       /* root block */
    u32 depth;      /* root depth */
    u32 _pad;
} AMeta;
#define A_MAGIC_META A_MAGIC('A','M','E','T')
_Static_assert(sizeof(AMeta)<=A_PAGE_SIZE, "meta fits page");

typedef struct APool APool;

APool* a_pool_new(AEnv* env, AFile* file, u32 mem_pages);
void   a_pool_free(APool*);

/* fetch (or load) a block's page; verify CRC. pins++. */
APage* a_pool_pin(APool*, u64 block, int* rc);
/* allocate a fresh COW page: takes a block from the free list or appends.
 * Returns pinned dirty page. */
APage* a_pool_alloc(APool*, u64* block_out);
void   a_pool_unpin(APool*, APage*);
void   a_pool_dirty(APool*, APage*, u64 lsn);
u64    a_pool_block_of(APool*, APage*);

/* durability: write a dirty page (or all) to its block; caller flushes file */
int    a_pool_flush_page(APool*, APage*);
int    a_pool_flush_all(APool*);
u32    a_pool_dirty_count(APool*);
/* 0.0.2 β-1 (A9): paced dirty flushing — up to n pages in eviction
 * order (WAL-covered, always safe); returns the flushed count. */
u32    a_pool_flush_dirty_n(APool*, u32 n);
/* 0.0.2 β-1 (A8): the dirty block census for the FPW spike; returns
 * the count written (cap-bounded, never silently truncated). */
u32    a_pool_dirty_blocks(APool*, u64* out, u32 cap);
/* 0.0.2 β-1 (A8): the block's DISK image (raw verbatim, coded through
 * the codec) — the FPW spike's copy source. */
int    a_pool_page_image(APool*, u64 block, void* out4096);
/* ============ 0.0.2 β-1 (item 9): pool 2.0's page modes ============
 * EXCLUSIVE (a_pool_alloc + a_pool_dirty, the COW writer's standing
 * law), SHARED (a_pool_pin), and OPTIMISTIC: peek the RESIDENT page
 * without a pin — valid under the single-threaded quiescent law until
 * the caller's next pool call that can evict; a_pool_epoch() is the
 * validation handle (same epoch = same ownership). NULL + NOTFOUND
 * when the block is not resident (fall back to pin). */
APage* a_pool_peek(APool*, u64 block, int* rc);
u64    a_pool_epoch(APool*);

/* GC: drop a block's slot entirely (dead version), optionally reclaim block */
void   a_pool_discard(APool*, u64 block, int reclaim_block);
/* in-memory reusable block list (post-checkpoint GC'd blocks) */
/* v2.1.2 (engine-47): int return — NOMEM means the id was NOT pushed
 * (caller must not assume recycling happened). */
int    a_pool_block_push_free(APool*, u64 block);
u64    a_pool_block_alloc(APool*);            /* free-list first, then append */
int    a_pool_block_resident(APool*, u64 block); /* cached in a slot? (F5) */
void   a_pool_set_ckpt_top(APool*, u64 top);
u64    a_pool_ckpt_top_of(APool*);
u64    a_pool_alloc_top(APool*);
void   a_pool_set_alloc_top(APool*, u64 top);
u64    a_pool_freelist_n(APool*);
u32    a_pool_slots(APool*);              /* v2.1.2 wave 4A: slot count —
                                            * the vector index's capacity
                                            * law projects its pinned floor
                                            * against this (read-only) */

/* whole-file live-set mark/sweep support (checkpoint + recovery) */
void   a_pool_reset_freelist(APool*);
/* v2.1.2 B3: mid-run GC compaction — keep entries below floor (valid
 * below-checkpoint reuse stock; see pool.c), drop >= floor for the
 * caller's fresh rebuild (the 4C no-double-push law). */
void   a_pool_freelist_keep_below(APool*, u64 floor);
u64    a_pool_file_nblocks(APool*);

/* stats */
u64    a_pool_stat_evict(APool*);
u64    a_pool_stat_load(APool*);
/* v2.1.1 wave 4B: the read-ahead counters (defined since 2D but never
 * carried by a header — tests declared them ad-hoc; the sys.stats hit-
 * rate row needs them public. Declarations only; named in the 4B report) */
u64    a_pool_stat_ra_loads(APool*);
u64    a_pool_stat_ra_hits(APool*);
/* ALPHA-PLAN B2: the kin auto-tune controller. kin starts at the
 * measured v2.1.2 split (n/32) and steps within [n/256, n/4] from a
 * windowed EWMA of the demand hit rate — inert while >= 90%, one probe
 * step per window otherwise, revert+flip+cooldown on a regressing step
 * (the hysteresis). a_pool_at_steps counts every kin movement issued
 * (the metrics surface's adjustment count); a_pool_kin_ewma is the
 * controller's current EWMA in permille (its visible state). An
 * explicit kin claim (ALECTO_POOL_KIN_FRAC at open, a_pool_set_kin at
 * runtime) or ALECTO_POOL_AUTOTUNE=0 keeps the controller off. */
u64    a_pool_at_steps(APool*);
u32    a_pool_kin_ewma(APool*);
u32    a_pool_get_kin(APool*);
void   a_pool_set_kin(APool*, u32 kin);   /* operator claim: disarms B2 */
/* v2.1.1 wave 4B: the 2D read-ahead switch (pool.c; the catalog's sysview
 * store disables it — its COW + LIFO-freelist block pattern is a perfect
 * stride and drives the prefetcher at dead blocks. Declaration only.) */
void   a_pool_set_readahead(APool*, int on);
/* ======================= v2.1.3 (alpha P3): page coding ==============
 * ALECTO_POOL_COMPRESS (read once at pool creation, default 0) or an
 * explicit runtime claim arms the WRITE path: raw pages promote to the
 * coded form at the 254 floor when the measured codec size fits, and
 * coded pages keep growing to the measured budget (up to A_MAX_KV_EXP)
 * instead of splitting. The knob never gates the READ path — every
 * binary carrying the codec decodes coded pages regardless (a knob-off
 * pool opens a compressed database fine; its old coded pages stay
 * coded through COW clones, only NEW promotions stop). AXIS knob,
 * armed by test_compress's default run (the audit-knobs row). */
int    a_pool_compress_armed(APool*);
void   a_pool_compress_claim(APool*, int on);

/* ========= 0.0.2 w-sec (item 66): at-rest encryption (TDE-lite) ==========
 * ChaCha20-Poly1305 per page — one primitive for confidentiality AND
 * integrity (the AEAD tag replaces the page CRC's integrity role on
 * encrypted blocks; the CRC stays on every plaintext page untouched).
 * OPT-IN, default OFF: an unarmed pool is byte-identical to the
 * pre-item tree (every existing battery's numbers unchanged).
 *
 * THE ON-DISK CONTRACT (the frozen-format law; a NEW page family —
 * old binaries refuse the 'AE..' magics loudly, never a wrong read):
 *   an encrypted data block is a 16-byte plaintext head + ct + tag:
 *     [magic4: the encrypted-family magic, one per source family]
 *     [kver2:  the DEK version (>=1; rotation re-wraps, kver stable)]
 *     [ptlen2: the pt length — the open's ct span, u16]
 *     [wctr8:  the pool's global seal counter — nonce material; every
 *              seal consumes one, so (block, wctr) is never reused]
 *     [ct ptlen: AEAD of the page's plaintext packing — the pt is
 *              [16B tree / 12B vpage header prefix][content]; see
 *              pool.c's packers for the per-family prefix fields]
 *     [tag16:  Poly1305 over the ct; aad = the 16-byte head (binds
 *              kver, ptlen and wctr into the tag)]
 *     [zeropad: the block tail to 4096]
 *   nonce = LE32(block) || LE64(wctr): block from the read, wctr
 *          from the container — never reused under the counter law.
 *   ENVELOPE: the random per-file DEK is wrapped by the operator-held
 *          KEK in a sidecar file (env file space, magic 'AEK1') —
 *          KEK rotation re-wraps the DEK with ZERO page rewrites.
 *   PLAINTEXT BY the format's own law: the double-buffered meta
 *          slots (blocks 0/1, db.c's boot record — the BitLocker/
 *          LUKS header precedent) and the sidecar's own container
 *          bytes; every block >= 2 that the pool flushes is sealed.
 *   VECTORS: the AEAD construction is crypto.c's RFC-8439-verified
 *          primitive; the packing round-trip is proven bit-exact in
 *          test_tde against both families at every shape the
 *          growth/floor laws admit. */
#define A_MAGIC_ELEAF   A_MAGIC('A','E','L','1')   /* enc raw leaf */
#define A_MAGIC_EINNER  A_MAGIC('A','E','L','2')   /* enc raw inner */
#define A_MAGIC_ECLEAF  A_MAGIC('A','E','C','1')   /* enc coded leaf */
#define A_MAGIC_ECINNER A_MAGIC('A','E','C','2')   /* enc coded inner */
#define A_MAGIC_EVHEAD  A_MAGIC('A','E','V','1')   /* enc vpage head */
#define A_MAGIC_EVCONT  A_MAGIC('A','E','W','1')   /* enc vpage cont */
#define A_ENC_CTHDR     16u                        /* the container head */
#define A_ENC_SIDECAR   "crypt.aek"

typedef struct APoolEnc {
    int  armed;
    u32  kver;
    u64  wctr;                 /* the seal counter — one per seal */
    u8   dek[32];
} APoolEnc;

/* arm for WRITES with a caller-held DEK (the sim's determinism law:
 * tests pass their own; the daemon mints one from /dev/urandom and
 * stores it wrapped). Existing pages on the file are NOT rewritten —
 * arming a file that already has plaintext data blocks is refused
 * (A_ERR_BUSY): a mixed file would leak; re-encrypt via backup into a
 * fresh armed file. */
int    a_pool_encrypt(APool*, const u8 dek[32], u32 kver);
int    a_pool_enc_armed(APool*);
/* the sidecar: wrap the DEK under the KEK and persist (first create),
 * or load + unwrap (reopen). Wrong KEK = A_ERR_CORRUPT (the cataloged
 * refusal — E0018's class, loud, never a wrong read). */
int    a_pool_encrypt_store(APool*, const u8 kek[32]);
int    a_pool_encrypt_load(APool*, const u8 kek[32]);
/* KEK rotation: unwrap under old, re-wrap under new, rewrite the
 * sidecar — the DEK never changes, ZERO page rewrites. */
int    a_pool_kek_rotate(APool*, const u8 old_kek[32], const u8 new_kek[32]);
#endif
u32    a_pool_pinned(APool*);   /* debug: count pinned slots */
/* v2.1 fix: is this block resident AND pinned? The GC sweep must not
 * discard or recycle a pinned block — the pin-holder's page pointer
 * would alias a reused slot (the var-vpage cache-lifetime law). */
int a_pool_block_pinned(APool* p, u64 block);
/* v2.1 fix: GC discard pass over RESIDENT slots (O(nslots)) — the
 * [2, alloc_top) range walk is a trillion probes after a file balloon. */
void a_pool_gc_sweep(APool* p, AHMap* live);
