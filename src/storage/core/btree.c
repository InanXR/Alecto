/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "btree.h"
#include "env.h"
#include "vpage.h"
#include <execinfo.h>
#include <stdio.h>
#include <stdlib.h>

/* ================= v2.1: variable-width value indirection ================
 * Contract: include/vpage.h (frozen 9ff8830). Leaf value cells stay u64;
 * bit 63 tags an indirect reference to a vpage slot:
 *     bits 62..56  chain_flag:u7   — continuation-block count of the
 *                                    value's spill chain, clamped 127.
 *                                    Advisory only: reads never consult
 *                                    it; markers size the spill walk.
 *     bits 55..40  slot:u16        — vpage slot id
 *     bits 39..0   vpage_block:u40 — pool block of the holding vpage
 * Bit 63 clear is the original inline u64: a_tree_insert / a_tree_get /
 * a_tree_scan (SIMD) are untouched and byte-identical, zero cost.
 *
 * Leaf allocation head: leaf h.next is dead since the scan rewrite
 * ("no sibling pointers needed (COW shares them unsafely)") and is now
 * the leaf's vpage allocation head — the vpage new slots bump into.
 * Value cells are self-describing (block+slot), so readers never
 * consult the head; it exists for allocation and GC reach.
 *
 * COW discipline: vpage slots are APPEND-ONLY. Every insert_v — insert,
 * overwrite, whatever — puts a fresh slot; existing slots are never
 * rewritten, never compacted, never tombstoned by the tree, so every
 * retained snapshot reads its own bytes for the life of the version
 * chain. a_tree_delete removes only the leaf cell (btr_del_rec
 * untouched); the orphaned slot dies with the last snapshot that can
 * name it, and the vpage block is then swept like any dead page.
 *
 * GC wiring (ORCHESTRATOR — same pattern as branch.c's a_branch_gc_roots
 * note): vpages are pool blocks outside mark_node's walk. The merged
 * mark phase must, for every reachable leaf, walk the value cells: each
 * bit-63 cell marks av_blk(cell) plus every continuation block of the
 * slot's spill chain (vpage.c's chains are single-owner; its public API
 * exposes only the chain COUNT, so the walk wants a vpage.c helper —
 * the leaf h.next head alone is NOT sufficient: a filled head
 * superseded by a newer vpage stays reachable only through older
 * cells). Until that integration lands, tests/test_btree_vals.c drives
 * the identical live set through the sanctioned GC extra-root registry
 * (vpage.h: "the owning module ... registers and unregisters page
 * runs").
 *
 * a_vpage_del is NEVER called from the tree: vpage.c frees a spilled
 * chain at delete, while older snapshots may still hold cells naming
 * that chain — freeing under retained readers would break MVCC. The
 * tree deletes only the leaf cell (btr_del_rec); the orphaned slot and
 * its chain die with the last snapshot that can name them. */

#define AV_TAG     (1ull << 63)
#define AV_BLKMASK 0xFFFFFFFFFFull          /* 2^40-1 */

/* ============ 0.0.2 β-1 (item 6): the per-tree bloom ============
 * The one-way key-presence filter (the full law block is btree.h's):
 * inserts OR bits, deletes clear nothing, so bloom-absent is a proof
 * the key is in NO retained snapshot (a rebuilt-from-retained bloom
 * keeps exactly that property — a key absent after a rebuild is
 * absent from every live version too). 7 hashes, m sized to
 * ~9.6 bits/insert at the rebuild, saturation at m/2 set bits.
 * ALECTO_BTREE_BLOOM=1 arms at tree creation; default off is
 * byte-identity for every existing battery. Deterministic: fixed
 * constants, pure function of the insert history. */
#define A_BLOOM_K 7u
static void bloom_set_bits(ATree* t, u64 k){
    u64 h1 = k * 0x9E3779B97F4A7C15ull;
    h1 ^= h1 >> 32; h1 *= 0xFF51AFD7ED558CCDull; h1 ^= h1 >> 32;
    u64 h2 = k * 0xC2B2AE3D27D4EB4Full;
    h2 ^= h2 >> 29; h2 *= 0x165667B19E3779F9ull; h2 ^= h2 >> 32;
    if (!h2) h2 = 1;                     /* the stride must be odd-nonzero */
    u64 m = t->bl_m;
    u64* bits = t->bl_bits;
    for (u32 i = 0; i < A_BLOOM_K; i++){
        u64 pos = (h1 + (u64)i * h2) & (m - 1);
        u64 w = pos >> 6;
        u64 b = 1ull << (pos & 63);
        if (!(bits[w] & b)){ bits[w] |= b; t->bl_nset++; }
    }
    t->bl_nins++;
}
static int bloom_may(ATree* t, u64 k){
    if (!t->bl_bits) return 1;    /* the lazy filter never allocated:
                                    * nothing is provable — descend */
    u64 h1 = k * 0x9E3779B97F4A7C15ull;
    h1 ^= h1 >> 32; h1 *= 0xFF51AFD7ED558CCDull; h1 ^= h1 >> 32;
    u64 h2 = k * 0xC2B2AE3D27D4EB4Full;
    h2 ^= h2 >> 29; h2 *= 0x165667B19E3779F9ull; h2 ^= h2 >> 32;
    if (!h2) h2 = 1;
    u64 m = t->bl_m;
    const u64* bits = t->bl_bits;
    for (u32 i = 0; i < A_BLOOM_K; i++){
        u64 pos = (h1 + (u64)i * h2) & (m - 1);
        if (!((bits[pos >> 6] >> (pos & 63)) & 1)) return 0;
    }
    return 1;
}
/* the rebuild leaf callback: OR every retained key into the fresh
 * filter (the scan visits every leaf of every retained snapshot;
 * the one-way law's rebuilt form is proven at the law block) */
static int bloom_rebuild_cb(void* ctx, APage* leaf, u32 from, u32 to){
    ATree* t = (ATree*)ctx;
    u64* keys = an_keys(leaf);
    for (u32 i = from; i < to; i++) bloom_set_bits(t, keys[i]);
    return 0;
}
static void bloom_rebuild(ATree* t){
    /* size for ~10 bits per lifetime insert, floor 64Kbit, and grow
     * past the saturation that triggered us */
    u64 want = (t->bl_nins + 1) * 10u;
    if (want < (1u<<16)) want = 1u<<16;
    u64 m = 1u<<16;
    while (m < want) m <<= 1;
    u64* nb = (u64*)calloc((size_t)(m >> 6), 8);
    if (!nb) return;                      /* keep the old filter: a
                                           * stale-saturated bloom
                                           * only under-prunes */
    free(t->bl_bits);
    t->bl_bits = nb;
    t->bl_m = m;
    t->bl_nset = 0;
    t->bl_nins = 0;
    for (ASnap* s = t->snaps; s; s = s->next)
        (void)a_tree_scan(t, s, 0, ~(u64)0, bloom_rebuild_cb, t);
}
static void bloom_note_insert(ATree* t, u64 k){
    if (!t->bl_on) return;
    if (!t->bl_bits){
        t->bl_m = 1u<<16;
        t->bl_bits = (u64*)calloc((size_t)(t->bl_m >> 6), 8);
        if (!t->bl_bits){ t->bl_on = 0; return; }
    }
    bloom_set_bits(t, k);
    if (t->bl_nset > t->bl_m / 2) bloom_rebuild(t);
}

/* v2.1 2D: batch read-ahead primitive (defined in src/storage/pool.c).
 * pool.h froze at fb807f4, so the amendment's exports are declared at
 * their call sites until the header unfreezes — the same promoted-later
 * pattern the wave tests use. Read-path amendment only: nothing below
 * touches insert/delete/COW. */
void a_pool_prefetch(APool* p, u64 block, u32 n);

static inline u64 av_enc(u64 blk, u16 slot, u32 chain){
    return AV_TAG | ((u64)(chain & 0x7F) << 56) | ((u64)slot << 40)
         | (blk & AV_BLKMASK);
}
static inline int  av_is_ind(u64 cell){ return (int)(cell >> 63); }
static inline u64  av_blk(u64 cell){ return cell & AV_BLKMASK; }
static inline u32  av_slot(u64 cell){ return (u32)((cell >> 40) & 0xFFFF); }

/* key ops: an_find returns the first index i with keys[i] >= k (upper bound).
 * internal child i holds keys in [keys[i-1], keys[i]); child n (h.next) is
 * the rightmost (keys >= keys[n-1]). */

static inline u32 an_find(APage* p, u64 k){
    u32 lo=0, hi=p->h.n;
    u64* keys = an_keys(p);
    while (lo<hi){ u32 m=(lo+hi)/2; if (keys[m] < k) lo=m+1; else hi=m; }
    return lo;
}
/* upper bound: first i with keys[i] > k. Internal descent: child i covers
 * [keys[i-1], keys[i]), so a key EQUAL to a separator lives in child i+1. */
static inline u32 an_upper(APage* p, u64 k){
    u32 lo=0, hi=p->h.n;
    u64* keys = an_keys(p);
    while (lo<hi){ u32 m=(lo+hi)/2; if (keys[m] <= k) lo=m+1; else hi=m; }
    return lo;
}
static inline u64 inner_child(APage* p, u32 i){
    return (i==p->h.n) ? p->h.next : an_vals(p)[i];
}

/* ================= 0.0.2 β-1 (item 2): batched COW apply =================
 * RECOVERY 2.0's apply engine: one WAL record (up to A_MAX_OPS ops, one
 * tx) becomes ONE tree version — one snapshot, one cloned copy of
 * every path page the record touches. The per-op recursions below are
 * UNTOUCHED (the live commit path keeps its per-op MVCC granularity,
 * byte-identical); the batch threads a tiny clone cache through them
 * so the SECOND op that descends the same page mutates the page THIS
 * batch already cloned instead of cloning it again (the equal-tx law
 * makes same-tx intermediate versions invisible: only the batch's
 * final state can ever be read at tx, so collapsing them changes no
 * observable state — the B1 shape, one snapshot per record).
 *
 * SEMANTIC EQUIVALENCE (the proof the batteries hold):
 *  (1) per-key last-op reduce: ops on the same key inside one record
 *      collapse to the last (same-tx last-wins — db.c's coalescing
 *      law (1)); ops on DISTINCT keys commute in a B+Tree.
 *  (2) the snapshot installed per record carries the same tx the old
 *      per-op chain's front-most snap carried; snap_at(tx) returns it
 *      for every read AS OF tx or between tx and the next record —
 *      identical answers at every tx point the WAL can name.
 *  (3) replay and the live apply still consume the same WAL bytes;
 *      only recovered INTERNAL granularity changes (nsnaps, dead
 *      pages), which no read can observe.
 * The cache is a fixed open-addressed table (batch touches <= 32 ops
 * x <= tree-depth pages — a handful); zero allocations, and the
 * single-threaded engine needs no ownership games: cloned pages are
 * dirty pool pages pinned by the recursion for exactly its duration. */
#define A_BC_CAP 128u                      /* power of two */
typedef struct ABCache {
    u64 key[A_BC_CAP];                     /* ORIGINAL block */
    u64 val[A_BC_CAP];                     /* cloned block  */
    u32 n;
} ABCache;

static void bc_put(ABCache* c, u64 orig, u64 clone){
    if (c->n < A_BC_CAP){
        u32 i = (u32)(orig * 0x9E3779B1ull) & (A_BC_CAP - 1u);
        while (c->key[i]) i = (i + 1u) & (A_BC_CAP - 1u);
        c->key[i] = orig; c->val[i] = clone;
        c->n++;
    }
}
static int bc_get(const ABCache* c, u64 orig, u64* clone_out){
    if (!c->n) return 0;
    u32 i = (u32)(orig * 0x9E3779B1ull) & (A_BC_CAP - 1u);
    while (c->key[i]){
        if (c->key[i] == orig){ *clone_out = c->val[i]; return 1; }
        i = (i + 1u) & (A_BC_CAP - 1u);
    }
    return 0;
}

/* the shared clone step: consumes the ORIGINAL's pin, returns the page
 * to mutate (pinned) with its block id. `bc` NULL = the legacy
 * one-clone-per-call behavior, byte-identical.
 * THE OWNERSHIP LAW (the ASan catch, item 2): on the MISS path the
 * alloc runs BEFORE the unpin — pg's pin is what keeps its own slot
 * un-evictable, and evicting it mid-clone hands THE SAME slot back as
 * cl: the "copy" then self-copies freshly-memset zero bytes and the
 * caller mutates a zeroed page under a garbage-n header (the internal
 * split's (n-ci) underflow was the 4GB memmove ASan caught at the
 * slots-array boundary). The hit path unpins first — a_pool_pin on a
 * resident block never evicts, so no alloc can intervene there. */
static APage* btr_clone_or_hit(APool* pool, APage* pg, u64 blk, u64 tx,
                               ABCache* bc, u64* cb_out, int* rc_out){
    u64 hit = 0;
    if (bc && bc_get(bc, blk, &hit)){
        a_pool_unpin(pool, pg);                 /* the original: read-only use done */
        int prc; APage* cl = a_pool_pin(pool, hit, &prc);
        if (!cl){ *rc_out = prc; return NULL; }
        *cb_out = hit;
        *rc_out = A_OK;
        return cl;
    }
    u64 cb; APage* cl = a_pool_alloc(pool, &cb);   /* pg still pinned: its
                                                    * slot cannot become cl */
    if (!cl){ a_pool_unpin(pool, pg); *rc_out = A_ERR_BUSY; return NULL; }
    *cl = *pg;                                     /* clone: zone tail travels */
    a_pool_unpin(pool, pg);
    cl->h.lsn = tx; cl->h.crc = 0;
    if (bc) bc_put(bc, blk, cb);
    *cb_out = cb;
    *rc_out = A_OK;
    return cl;
}

/* ---------------- readers ---------------- */
int a_tree_get(ATree* t, const ASnap* s, u64 k, u64* v){
    /* 0.0.2 (item 6): the bloom consult — one-way absence is a proof
     * the key is in NO retained snapshot; the miss path returns
     * WITHOUT A SINGLE PIN (the gate: descent skipped). Present
     * answers fall through to the exact descent (1% FPR cost). */
    if (t->bl_on && !bloom_may(t, k)) return A_ERR_NOTFOUND;
    if (!s) return A_ERR_NOTFOUND;
    u64 blk = s->root; u32 depth = s->depth;
    while (depth){
        int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
        if (!pg) return rc;
        if (depth==1){
            u32 i = an_find(pg, k);
            int found = (i < pg->h.n) && (an_keys(pg)[i]==k);
            if (found && v) *v = an_vals(pg)[i];
            a_pool_unpin(t->pool, pg);
            return found ? A_OK : A_ERR_NOTFOUND;
        }
        u32 i = an_upper(pg, k);
        u64 nb = inner_child(pg, i);
        a_pool_unpin(t->pool, pg);
        blk = nb; depth--;
    }
    return A_ERR_NOTFOUND;
}

int a_tree_locate(ATree* t, const ASnap* s, u64 k, u64* blk_out, u32* slot_out, u64* ver_out){
    /* forensic twin of a_tree_get: reports WHERE the key lives (leaf block,
     * slot) and the page's lsn (the tx that last dirtied it). */
    if (!s) return A_ERR_NOTFOUND;
    u64 blk = s->root; u32 depth = s->depth;
    while (depth){
        int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
        if (!pg) return rc;
        if (depth==1){
            u32 i = an_find(pg, k);
            int found = (i < pg->h.n) && (an_keys(pg)[i]==k);
            if (found){
                if (blk_out) *blk_out = blk;
                if (slot_out) *slot_out = i;
                if (ver_out) *ver_out = pg->h.lsn;
            }
            a_pool_unpin(t->pool, pg);
            return found ? A_OK : A_ERR_NOTFOUND;
        }
        u32 i = an_upper(pg, k);
        u64 nb = inner_child(pg, i);
        a_pool_unpin(t->pool, pg);
        blk = nb; depth--;
    }
    return A_ERR_NOTFOUND;
}

int a_tree_scan(ATree* t, const ASnap* s, u64 lo, u64 hi, ALeafFn fn, void* ctx){
    if (!s) return A_OK;
    /* v2.1.2 (alpha-storage-25): the walked snapshot is PINNED for the
     * whole walk. The leaf callback is arbitrary caller code — an
     * upsert loop, a CDC sink, a per-row mutation — and a callback
     * that commits crosses db->tree->nsnaps >= db->gc_next, running
     * db_gc_internal, whose retention pass drops every UNPINNED snap
     * beyond the window: pre-fix it freed the very snap this scan is
     * walking and swept its pages into the freelist, where the same
     * callback's COW writes recycled them under the walk — the scan
     * then delivered another key's rows through stale stack entries
     * (the sessions module's B7 fix is this exact class; the raw scan
     * surface never got the pin). Balanced ++/-- on every exit path;
     * callers that already pin (sessions, the branch module's heads)
     * are unaffected. */
    ASnap* walked = (ASnap*)s;
    walked->pins++;
    /* Intersect-collect: visits exactly the leaves overlapping [lo,hi];
     * no sibling pointers needed (COW shares them unsafely).
     * The descent stack MUST be dynamic: a fixed 32-entry stack silently
     * dropped children past the 32nd on wide inner nodes (fanout can reach
     * A_MAX_KV), so a scan over a 63-child root returned only the 32
     * rightmost children's rows — 3C's blob store caught it as a 4132-of-
     * 8196 row drop with pure a_db_commit. Never silent again. */
    u32 cap = 64;
    u64* stack_blk = (u64*)malloc(cap * sizeof(u64));
    u32* stack_d   = (u32*)malloc(cap * sizeof(u32));
    u64* stack_lo  = (u64*)malloc(cap * sizeof(u64));
    u64* stack_hi  = (u64*)malloc(cap * sizeof(u64));
    if (!stack_blk || !stack_d || !stack_lo || !stack_hi){
        free(stack_blk); free(stack_d); free(stack_lo); free(stack_hi);
        walked->pins--;
        return A_ERR_NOMEM;
    }
    int sp=0;
    stack_blk[sp]=s->root; stack_d[sp]=s->depth; stack_lo[sp]=lo; stack_hi[sp]=hi; sp++;
    while (sp){
        u64 blk = stack_blk[--sp]; u32 d = stack_d[sp]; u64 clo = stack_lo[sp]; u64 chi = stack_hi[sp];
        int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
        if (!pg){ free(stack_blk); free(stack_d); free(stack_lo); free(stack_hi); walked->pins--; return rc; }
        if (d==1){
            u64* keys=an_keys(pg);
            u32 from = an_find(pg, clo);
            u32 to = from;
            while (to < pg->h.n && keys[to] <= chi) to++;
            if (to > from){
                if (fn && fn(ctx, pg, from, to)!=0){ a_pool_unpin(t->pool, pg); free(stack_blk); free(stack_d); free(stack_lo); free(stack_hi); walked->pins--; return A_OK; }
            }
            a_pool_unpin(t->pool, pg);
        } else {
            /* v2.1 2D: leaf/internal batch read. Children of one node are
             * laid out contiguously by sequential COW allocation wherever
             * the writer could append; warm up to 4 contiguous children
             * in one sweep so the pops below pin resident pages. Beyond
             * the window, the pool's stride detector (a_pool_pin) carries
             * the run. Children in scan order: vals[0..n-1], then the
             * rightmost child in h.next. */
            {
                u32 cnt = pg->h.n + 1;
                u64 run_start = 0, prev_c = 0; u32 run_len = 0;
                for (u32 ci = 0; ci < cnt; ci++){
                    u64 c = (ci < pg->h.n) ? an_vals(pg)[ci] : pg->h.next;
                    if (run_len && c == prev_c + 1){
                        run_len++;
                    } else {
                        if (run_len >= 2)
                            a_pool_prefetch(t->pool, run_start,
                                            run_len > 4 ? 4 : run_len);
                        run_start = c; run_len = 1;
                    }
                    prev_c = c;
                }
                if (run_len >= 2)
                    a_pool_prefetch(t->pool, run_start,
                                    run_len > 4 ? 4 : run_len);
            }
            /* push children right-to-left so scan runs left-to-right */
            u64* keys=an_keys(pg);
            /* rightmost child: [keys[n-1], +inf) */
            if (pg->h.n==0){
                /* degenerate internal with single child */
                u64 c = pg->h.next;
                a_pool_unpin(t->pool, pg);
                if (c){ stack_blk[sp]=c; stack_d[sp]=d-1; stack_lo[sp]=clo; stack_hi[sp]=chi; sp++; }
                continue;
            }
            if (chi >= keys[pg->h.n-1]){
                u64 c = pg->h.next;
                stack_blk[sp]=c; stack_d[sp]=d-1; stack_lo[sp]=keys[pg->h.n-1] > clo ? keys[pg->h.n-1] : clo; stack_hi[sp]=chi; sp++;
            }
            for (int i=(int)pg->h.n-1; i>=0; i--){
                u64 cstart = i>0 ? keys[i-1] : 0;
                u64 cend   = keys[i]-1;                 /* child i covers [keys[i-1], keys[i]) */
                if (cstart > chi) continue;
                if (cend < clo) continue;               /* note: cend may wrap if keys[i]==0 */
                u64 c = an_vals(pg)[i];
                u64 flo = cstart > clo ? cstart : clo;
                u64 fhi = cend < chi ? cend : chi;
                if ((u32)sp == cap){
                    cap *= 2;
                    u64* nb = (u64*)realloc(stack_blk, cap * sizeof(u64));
                    u32* nd = (u32*)realloc(stack_d,   cap * sizeof(u32));
                    u64* nl = (u64*)realloc(stack_lo,  cap * sizeof(u64));
                    u64* nh = (u64*)realloc(stack_hi,  cap * sizeof(u64));
                    if (!nb || !nd || !nl || !nh){
                        free(nb?nb:stack_blk); free(nd?nd:stack_d);
                        free(nl?nl:stack_lo); free(nh?nh:stack_hi);
                        a_pool_unpin(t->pool, pg);
                        walked->pins--;
                        return A_ERR_NOMEM;
                    }
                    stack_blk=nb; stack_d=nd; stack_lo=nl; stack_hi=nh;
                }
                stack_blk[sp]=c; stack_d[sp]=d-1; stack_lo[sp]=flo; stack_hi[sp]=fhi; sp++;
            }
            a_pool_unpin(t->pool, pg);
        }
    }
    free(stack_blk); free(stack_d); free(stack_lo); free(stack_hi);
    walked->pins--;
    return A_OK;
}

ASnap* a_tree_snap_latest(ATree* t){ return t->snaps; }


/* alpha (the read-path fixes): mainline-hint maintenance at install —
 * a mainline snap installed ahead of the hint refreshes it; band snaps
 * never displace it. Called AFTER the sorted insert. */
static void snap_hint_note(ATree* t, ASnap* s){
    if (s->tx < A_SNAP_BAND_FLOOR &&
        (!t->mainline_hint || s->tx >= t->mainline_hint->tx))
        t->mainline_hint = s;   /* >= : the equal-tx batch installs the
                                 * new snap FRONT-MOST (front-most-newest
                                 * law) — an equal-tx re-write IS a newer
                                 * mainline snap and must refresh */
}

ASnap* a_tree_snap_at(ATree* t, u64 tx){
    for (ASnap* s=t->snaps; s; s=s->next)
        if (s->tx <= tx) return s;
    return NULL;    /* older than retention */
}

ASnap* a_tree_snap_latest_mainline(ATree* t){
    if (t->mainline_hint) return t->mainline_hint;
    for (ASnap* s=t->snaps; s; s=s->next)
        if (s->tx < A_SNAP_BAND_FLOOR){ t->mainline_hint = s; return s; }
    return NULL;    /* no mainline snap (empty tree) */
}

/* ---------------- writers (COW) ---------------- */
typedef struct ASplit { int split; u64 sep; u64 right; } ASplit;

/* ================= v2.1.3 (alpha P3): the growth law =================
 * A page grows through A_MAX_KV exactly as v2.x did. At the 254 floor
 * (once per page-full) an armed pool may PROMOTE the page to the coded
 * form when the measured codec size fits (a_pgc_promote) — the page
 * then keeps accepting inserts while its coded form fits the block,
 * up to A_MAX_KV_EXP (the density catch-proof: 400+ keys per page on
 * the compressible corpora). A page that never fits stays raw and
 * splits at 254 — v2 behavior byte-for-byte (random keys keep the old
 * density, never worse: the codec is declined, not padded). Coded
 * pages split where the measured budget trips or the array fills; the
 * check IS the encoder's own measure (no drift). Both split halves
 * fit by construction (~half the streams each); the next insert's
 * gate re-checks regardless, so the law is self-healing.
 * Unarmed pools: raw pages split at 254 exactly as v2; an old coded
 * page (knob turned off mid-life) still grows to its measured budget —
 * the form is the page's own property, the knob only gates promotion. */
static int pg_growth_split(APool* pool, APage* pg){
    u32 n = pg->h.n;
    /* CODED pages re-measure on EVERY insert: the measured budget can
     * trip long before the array fills (clustered tails, big value
     * churn), and a page that outgrew its block must split NOW — at
     * flush time the encoder only knows how to refuse loudly, and a
     * routine insert must never stall on that refusal. The measure is
     * the same O(n) scan the insert's memmove already pays. */
    if (an_is_coded(pg)) return n >= A_MAX_KV_EXP || !a_pgc_fits(pg);
    /* 0.0.2 w-sec (item 66's seam): the raw floor is the PAGE's own
     * (an_cap reads the encrypted-pool bit — pool.h); every bit-clear
     * page answers A_MAX_KV, the frozen v2 law, byte-identical. */
    if (n < an_cap(pg)) return 0;                    /* v2 growth, unchanged */
    if (a_pool_compress_armed(pool) && a_pgc_promote(pg) == A_OK) return 0;
    return 1;
}

static int leaf_split(APool* pool, APage* cl, APage** right_out, u64* right_blk){
    u64 rb; APage* r = a_pool_alloc(pool, &rb);
    if (!r) return A_ERR_BUSY;
    /* v2.1.3 (P3): the halves inherit the page's form — a coded leaf
     * splits into coded leaves (each keeps its capacity; the magic must
     * be set before an_vals(r) resolves its expanded offset). */
    int coded = an_is_coded(cl);
    r->h.magic = coded ? A_MAGIC_CLEAF : A_MAGIC_LEAF;
    r->h._p = cl->h._p;
    r->h.flags = A_NFLAG_LEAF; r->h.crc=0; r->h.lsn=cl->h.lsn;
    /* v2.1: leaves repurpose h.next as the vpage allocation head — both
     * halves keep allocating into (and referencing) the same vpage. For
     * pure-inline trees cl->h.next is always 0, byte-identical to before. */
    r->h.next = cl->h.next;
    u32 n = cl->h.n;                     /* the gate's n: 254 raw, or the
                                          * coded page's measured budget */
    u32 m = n/2;                         /* left keeps [0,m), right [m,n) */
    r->h.n = (u16)(n-m);
    memcpy(an_keys(r), an_keys(cl)+m, (n-m)*8);
    memcpy(an_vals(r), an_vals(cl)+m, (n-m)*8);
    cl->h.n = (u16)m;
    *right_out = r; *right_blk = rb;
    return A_OK;
}

/* append v into the leaf's vpage head (a fresh vpage when the head is
 * full), return the indirect cell. On failure after a put the vpage may
 * hold an orphaned appended slot: COW-safe garbage — no cell references
 * it, its bytes disturb no retained slot, and the block sweeps once no
 * snapshot reaches it. */
static int leaf_vput(APool* pool, APage* cl, const void* v, u32 vlen, u64* cell_out){
    u16 slot;
    if (cl->h.next){
        int prc = a_vpage_put(pool, cl->h.next, v, vlen, &slot);
        if (prc >= 0){
            /* vpage.c contract: a successful put returns the slot id
             * (>= 0); *slot_out carries it either way */
            u32 chain = a_vpage_chain_blocks(pool, cl->h.next, slot);
            *cell_out = av_enc(cl->h.next, slot, chain);
            return A_OK;
        }
        /* TOOBIG (this head page is full for this size class), BUSY
         * (pool exhausted mid-chain) or NOMEM: a fresh vpage may still
         * take the value. CORRUPT/IO never improve with a new page —
         * propagate loudly. */
        if (prc != A_ERR_TOOBIG && prc != A_ERR_BUSY && prc != A_ERR_NOMEM)
            return prc;
    }
    u64 nb; APage* np = a_pool_alloc(pool, &nb);
    if (!np) return A_ERR_BUSY;
    a_pool_unpin(pool, np);
    int rc = a_vpage_init(pool, nb);
    if (rc) return rc;
    rc = a_vpage_put(pool, nb, v, vlen, &slot);
    if (rc < 0) return rc;   /* unstorable even in an empty vpage */
    cl->h.next = nb;          /* new allocation head */
    u32 chain = a_vpage_chain_blocks(pool, nb, slot);
    *cell_out = av_enc(nb, slot, chain);
    return A_OK;
}

/* COW recursion for variable-width inserts. Kept structurally separate
 * from btr_ins_rec so the inline hot path stays byte-identical; the
 * internal-node case is a faithful duplicate (same clone-on-child-
 * change, same split), differing only in the leaf base case. */
static int btr_ins_v_rec(APool* pool, u64 blk, u32 depth, u64 tx, u64 k,
                         const void* v, u32 vlen, u64* new_blk, ASplit* sp){
    int rc;
    APage* pg = a_pool_pin(pool, blk, &rc);
    if (!pg) return rc;

    if (depth==1){
        u64 cb; APage* cl = a_pool_alloc(pool, &cb);
        if (!cl){ a_pool_unpin(pool, pg); return A_ERR_BUSY; }
        *cl = *pg;                              /* clone */
        cl->h.lsn = tx; cl->h.crc = 0;
        a_pool_unpin(pool, pg);
        u64* keys=an_keys(cl); u64* vals=an_vals(cl);
        u32 i = an_find(cl, k);
        u64 cell;
        int prc = leaf_vput(pool, cl, v, vlen, &cell);
        if (prc){ a_pool_unpin(pool, cl); return prc; }
        if (i < cl->h.n && keys[i]==k){
            vals[i] = cell;                     /* overwrite: fresh slot */
            sp->split=0; *new_blk = cb;
            a_pool_dirty(pool, cl, tx);
            a_pool_unpin(pool, cl);
            return A_OK;
        }
        memmove(keys+i+1, keys+i, (cl->h.n-i)*8);
        memmove(vals+i+1, vals+i, (cl->h.n-i)*8);
        keys[i]=k; vals[i]=cell; cl->h.n++;
        sp->split=0; *new_blk = cb;
        if (pg_growth_split(pool, cl)){
            APage* r; u64 rb;
            if (leaf_split(pool, cl, &r, &rb)!=A_OK){ a_pool_unpin(pool, cl); return A_ERR_BUSY; }
            sp->split=1; sp->sep = an_keys(r)[0]; sp->right = rb;
            a_pool_unpin(pool, r);
        }
        a_pool_dirty(pool, cl, tx);
        a_pool_unpin(pool, cl);
        return A_OK;
    }

    /* internal: clone only if a child changed */
    u32 ci = an_upper(pg, k);
    u64 child = inner_child(pg, ci);
    u64 nchild; ASplit csp;
    int rc2 = btr_ins_v_rec(pool, child, depth-1, tx, k, v, vlen, &nchild, &csp);
    if (rc2){ a_pool_unpin(pool, pg); return rc2; }
    if (!csp.split && nchild==child){ a_pool_unpin(pool, pg); *new_blk=blk; sp->split=0; return A_OK; }

    u64 cb; APage* cl = a_pool_alloc(pool, &cb);
    if (!cl){ a_pool_unpin(pool, pg); return A_ERR_BUSY; }
    *cl = *pg; cl->h.lsn=tx; cl->h.crc=0;
    a_pool_unpin(pool, pg);
    a_pool_dirty(pool, cl, tx);

    if (ci==cl->h.n){
        /* rightmost child replaced */
        cl->h.next = nchild;
        if (csp.split){
            an_keys(cl)[cl->h.n]=csp.sep; an_vals(cl)[cl->h.n]=nchild; cl->h.n++;
            cl->h.next = csp.right;
        }
    } else {
        u64* keys=an_keys(cl); u64* ch=an_vals(cl);
        u32 n = cl->h.n;
        ch[ci] = nchild;
        if (csp.split){
            memmove(keys+ci+1, keys+ci, (n-ci)*8);
            keys[ci]=csp.sep;
            memmove(ch+ci+2, ch+ci+1, (n-ci-1)*8);
            ch[ci+1]=csp.right;
            cl->h.n++;
        }
    }
    sp->split=0; *new_blk = cb;
    if (pg_growth_split(pool, cl)){
        /* internal split: median key ascends */
        u32 n = cl->h.n;               /* == raw floor or the coded budget */
        u32 m = n/2;
        u64 rb; APage* r = a_pool_alloc(pool, &rb);
        if (!r){ a_pool_unpin(pool, cl); return A_ERR_BUSY; }
        r->h.magic = an_is_coded(cl) ? A_MAGIC_CINNER : A_MAGIC_INNER;
        r->h._p = cl->h._p; r->h.flags=0; r->h.crc=0; r->h.lsn=tx;
        sp->sep = an_keys(cl)[m];
        r->h.n = (u16)(n-m-1);
        memcpy(an_keys(r), an_keys(cl)+m+1, (n-m-1)*8);
        memcpy(an_vals(r), an_vals(cl)+m+1, (n-m-1)*8);
        r->h.next = cl->h.next;
        cl->h.n = (u16)m;
        cl->h.next = an_vals(cl)[m];
        sp->split=1; sp->right=rb;
        a_pool_dirty(pool, r, tx);
        a_pool_unpin(pool, r);
        a_pool_unpin(pool, cl);
        return A_OK;
    }
    a_pool_unpin(pool, cl);
    return A_OK;
}

int a_tree_get_v(ATree* t, const ASnap* s, u64 k, void* out, u32 cap, u32* vlen_out){
    if (t->bl_on && !bloom_may(t, k)) return A_ERR_NOTFOUND;   /* item 6 */
    if (!s) return A_ERR_NOTFOUND;
    u64 blk = s->root; u32 depth = s->depth;
    while (depth){
        int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
        if (!pg) return rc;
        if (depth==1){
            u32 i = an_find(pg, k);
            int found = (i < pg->h.n) && (an_keys(pg)[i]==k);
            if (!found){ a_pool_unpin(t->pool, pg); return A_ERR_NOTFOUND; }
            u64 cell = an_vals(pg)[i];
            a_pool_unpin(t->pool, pg);
            if (!av_is_ind(cell)){
                /* inline u64: the fixed-width value as 8 LE bytes.
                 * Probe convention matches the vpage layer: out==NULL
                 * or cap too small -> TOOBIG with *vlen_out set. */
                if (vlen_out) *vlen_out = 8;
                if (!out || cap < 8) return A_ERR_TOOBIG;
                memcpy(out, &cell, 8);
                return A_OK;
            }
            return a_vpage_get(t->pool, av_blk(cell), (u16)av_slot(cell),
                               out, cap, vlen_out);
        }
        u32 i = an_upper(pg, k);
        u64 nb = inner_child(pg, i);
        a_pool_unpin(t->pool, pg);
        blk = nb; depth--;
    }
    return A_ERR_NOTFOUND;
}

static int btr_ins_rec(APool* pool, u64 blk, u32 depth, u64 tx, u64 k, u64 v, u64* new_blk, ASplit* sp, ABCache* bc){
    int rc;
    APage* pg = a_pool_pin(pool, blk, &rc);
    if (!pg) return rc;

    if (depth==1){
        u64 cb; APage* cl = btr_clone_or_hit(pool, pg, blk, tx, bc, &cb, &rc);
        if (!cl) return rc;
        u64* keys=an_keys(cl); u64* vals=an_vals(cl);
        u32 i = an_find(cl, k);
        if (i < cl->h.n && keys[i]==k){
            vals[i] = v;
            sp->split=0; *new_blk = cb;
            a_pool_dirty(pool, cl, tx);
            a_pool_unpin(pool, cl);
            return A_OK;
        }
        memmove(keys+i+1, keys+i, (cl->h.n-i)*8);
        memmove(vals+i+1, vals+i, (cl->h.n-i)*8);
        keys[i]=k; vals[i]=v; cl->h.n++;
        sp->split=0; *new_blk = cb;
        if (pg_growth_split(pool, cl)){
            APage* r; u64 rb;
            if (leaf_split(pool, cl, &r, &rb)!=A_OK){ a_pool_unpin(pool, cl); return A_ERR_BUSY; }
            sp->split=1; sp->sep = an_keys(r)[0]; sp->right = rb;
            a_pool_unpin(pool, r);
        }
        a_pool_dirty(pool, cl, tx);
        a_pool_unpin(pool, cl);
        return A_OK;
    }

    /* internal: recurse first; clone only if a child changed */
    u32 ci = an_upper(pg, k);
    u64 child = inner_child(pg, ci);
    u64 nchild; ASplit csp;
    int rc2 = btr_ins_rec(pool, child, depth-1, tx, k, v, &nchild, &csp, bc);
    if (rc2){ a_pool_unpin(pool, pg); return rc2; }
    if (!csp.split && nchild==child){ a_pool_unpin(pool, pg); *new_blk=blk; sp->split=0; return A_OK; }

    u64 cb; APage* cl = btr_clone_or_hit(pool, pg, blk, tx, bc, &cb, &rc);
    if (!cl) return rc;
    a_pool_dirty(pool, cl, tx);

    if (ci==cl->h.n){
        /* rightmost child replaced */
        cl->h.next = nchild;
        if (csp.split){
            an_keys(cl)[cl->h.n]=csp.sep; an_vals(cl)[cl->h.n]=nchild; cl->h.n++;
            cl->h.next = csp.right;
        }
    } else {
        u64* keys=an_keys(cl); u64* ch=an_vals(cl);
        u32 n = cl->h.n;
        ch[ci] = nchild;
        if (csp.split){
            /* new child list: [.., old ci-1] + nchild + right + [old ci+1 .. old n]
             * old child n lives in h.next and stays there. */
            memmove(keys+ci+1, keys+ci, (n-ci)*8);
            keys[ci]=csp.sep;
            memmove(ch+ci+2, ch+ci+1, (n-ci-1)*8);
            ch[ci+1]=csp.right;
            cl->h.n++;
        }
    }
    sp->split=0; *new_blk = cb;
    if (pg_growth_split(pool, cl)){
        /* internal split: median key ascends */
        u32 n = cl->h.n;               /* == raw floor or the coded budget */
        u32 m = n/2;
        u64 rb; APage* r = a_pool_alloc(pool, &rb);
        if (!r){ a_pool_unpin(pool, cl); return A_ERR_BUSY; }
        r->h.magic = an_is_coded(cl) ? A_MAGIC_CINNER : A_MAGIC_INNER;
        r->h._p = cl->h._p; r->h.flags=0; r->h.crc=0; r->h.lsn=tx;
        sp->sep = an_keys(cl)[m];
        /* left: keys[0..m), children[0..m-1] + next=children[m]
           right: keys[m+1..n), children[m+1..n-1] + next = old next */
        r->h.n = (u16)(n-m-1);
        memcpy(an_keys(r), an_keys(cl)+m+1, (n-m-1)*8);
        memcpy(an_vals(r), an_vals(cl)+m+1, (n-m-1)*8);
        r->h.next = cl->h.next;
        cl->h.n = (u16)m;
        cl->h.next = an_vals(cl)[m];
        sp->split=1; sp->right=rb;
        a_pool_dirty(pool, r, tx);
        a_pool_unpin(pool, r);
        a_pool_unpin(pool, cl);
        return A_OK;
    }
    a_pool_unpin(pool, cl);
    return A_OK;
}

/* COW base for a new version at tx: the snap with the largest tx <= tx,
 * and among equals the most recently inserted (list order fronts newest).
 * With tx-sorted snap lists the list head is NOT the predecessor (a
 * snapshot install can insert high-tx snaps between live applies), and a
 * STRICTLY-older base would fork same-tx batches (user op + session row
 * apply at one tx). Equal-tx chaining keeps batches linear while installs
 * (tx above the live apply sequence) still base correctly. */
static ASnap* snap_pred(ATree* t, u64 tx){
    /* The list is tx-DESCENDING, so the FIRST entry with tx <= new is the
     * maximum tx <= new — and, within an equal-tx batch, the front-most
     * is the newest-created (op N's snap inserts in front of op N-1's).
     * Returning on first fit keeps this O(1) for monotonic writers;
     * the old full-list walk made every insert O(nsnap) (~38k retained
     * snaps between checkpoints => ~50us/insert, capping the whole
     * storage engine at ~20k writes/s regardless of I/O). */
    for (ASnap* s = t->snaps; s; s = s->next)
        if (s->tx <= tx) return s;
    return NULL;
}

int a_tree_insert(ATree* t, u64 tx, u64 k, u64 v, ASnap** out){
    if (a_needle_check("tree-insert", v))
        fprintf(stderr, "[needle]   k=%llu tx=%#llx\n",
            (unsigned long long)k, (unsigned long long)tx);
    ASnap* base = snap_pred(t, tx);
    if (!base) base = t->snaps;   /* first version ever */
    u64 new_root; ASplit sp;
    int rc = btr_ins_rec(t->pool, base->root, base->depth, tx, k, v, &new_root, &sp, NULL);
    if (rc) return rc;
    if (sp.split){
        u64 rb; APage* r = a_pool_alloc(t->pool, &rb);
        if (!r) return A_ERR_BUSY;
        r->h.magic=A_MAGIC_INNER; r->h.flags=0; r->h.crc=0; r->h.lsn=tx; r->h.depth=base->depth+1;
        r->h.n=1; an_keys(r)[0]=sp.sep; an_vals(r)[0]=new_root; r->h.next=sp.right;
        a_pool_dirty(t->pool, r, tx);
        a_pool_unpin(t->pool, r);
        new_root = rb;
    }
    ASnap* s = (ASnap*)malloc(sizeof(ASnap));
    if (!s) return A_ERR_NOMEM;
    s->tx=tx; s->root=new_root; s->depth = base->depth + (sp.split?1:0);
    s->pins=0;
    /* Sorted by tx DESCENDING: "latest" must be the highest tag, never the
     * most recent INSERTION. WAL replay re-applies old tags over durable
     * state that already holds newer writes; with insertion-order lists the
     * re-applied old write became the head snapshot and clobbered the newer
     * durable value on every restart. */
    ASnap* at = t->snaps;
    ASnap* prev = NULL;
    while (at && at->tx > tx){ prev = at; at = at->next; }
    s->prev = prev; s->next = at;
    if (at) at->prev = s;
    if (prev) prev->next = s; else t->snaps = s;
    t->nsnaps++; snap_hint_note(t, s);
    if (out) *out=s;
    bloom_note_insert(t, k);          /* item 6: the one-way filter feeds
                                       * on every landed insert */
    return A_OK;
}

int a_tree_insert_v(ATree* t, u64 tx, u64 k, const void* v, u32 vlen){
    if (!t || !v) return A_ERR_CORRUPT;
    if (vlen == 0) return A_ERR_TOOBIG;   /* len 0 is the vpage tombstone */
    ASnap* base = snap_pred(t, tx);
    if (!base) base = t->snaps;   /* first version ever */
    if (!base) return A_ERR_BUSY;
    u64 new_root; ASplit sp;
    int rc = btr_ins_v_rec(t->pool, base->root, base->depth, tx, k, v, vlen,
                           &new_root, &sp);
    if (rc) return rc;
    if (sp.split){
        u64 rb; APage* r = a_pool_alloc(t->pool, &rb);
        if (!r) return A_ERR_BUSY;
        r->h.magic=A_MAGIC_INNER; r->h.flags=0; r->h.crc=0; r->h.lsn=tx; r->h.depth=base->depth+1;
        r->h.n=1; an_keys(r)[0]=sp.sep; an_vals(r)[0]=new_root; r->h.next=sp.right;
        a_pool_dirty(t->pool, r, tx);
        a_pool_unpin(t->pool, r);
        new_root = rb;
    }
    ASnap* s = (ASnap*)malloc(sizeof(ASnap));
    if (!s) return A_ERR_NOMEM;
    s->tx=tx; s->root=new_root; s->depth = base->depth + (sp.split?1:0);
    s->pins=0;
    /* sorted by tx DESCENDING (rationale in a_tree_insert) */
    ASnap* at = t->snaps;
    ASnap* prev = NULL;
    while (at && at->tx > tx){ prev = at; at = at->next; }
    s->prev = prev; s->next = at;
    if (at) at->prev = s;
    if (prev) prev->next = s; else t->snaps = s;
    t->nsnaps++; snap_hint_note(t, s);
    return A_OK;
}

typedef struct ADelOut { u64 new_blk; int found; int changed; } ADelOut;
static int btr_del_rec(APool* pool, u64 blk, u32 depth, u64 tx, u64 k, ADelOut* o, ABCache* bc){
    int rc;
    APage* pg = a_pool_pin(pool, blk, &rc);
    if (!pg) return rc;
    if (depth==1){
        u32 i = an_find(pg, k);
        int found = (i<pg->h.n) && (an_keys(pg)[i]==k);
        if (!found){ a_pool_unpin(pool,pg); o->new_blk=blk; o->found=0; o->changed=0; return A_OK; }
        u64 cb; APage* cl = btr_clone_or_hit(pool, pg, blk, tx, bc, &cb, &rc);
        if (!cl) return rc;
        memmove(an_keys(cl)+i, an_keys(cl)+i+1, (cl->h.n-i-1)*8);
        memmove(an_vals(cl)+i, an_vals(cl)+i+1, (cl->h.n-i-1)*8);
        cl->h.n--;
        a_pool_dirty(pool, cl, tx);
        a_pool_unpin(pool, cl);
        o->new_blk=cb; o->found=1; o->changed=1;
        return A_OK;
    }
    u32 ci = an_upper(pg, k);
    u64 child = inner_child(pg, ci);
    ADelOut co;
    int rc2 = btr_del_rec(pool, child, depth-1, tx, k, &co, bc);
    if (rc2){ a_pool_unpin(pool,pg); return rc2; }
    if (!co.changed){ a_pool_unpin(pool,pg); o->new_blk=blk; o->found=co.found; o->changed=0; return A_OK; }
    u64 cb; APage* cl = btr_clone_or_hit(pool, pg, blk, tx, bc, &cb, &rc);
    if (!cl) return rc;
    a_pool_dirty(pool, cl, tx);
    if (ci==cl->h.n) cl->h.next = co.new_blk;
    else an_vals(cl)[ci] = co.new_blk;
    a_pool_unpin(pool, cl);
    o->new_blk=cb; o->found=co.found; o->changed=1;
    return A_OK;
}

int a_tree_delete(ATree* t, u64 tx, u64 k, int* found, ASnap** out){
    ASnap* base = snap_pred(t, tx);
    if (!base) base = t->snaps;   /* first version ever */
    ADelOut o;
    int rc = btr_del_rec(t->pool, base->root, base->depth, tx, k, &o, NULL);
    if (rc) return rc;
    if (found) *found = o.found;
    /* v2.1.2 (bug-hunt engine-45): a miss used to fall through and
     * install a brand-new snapshot at tx pointing at the UNCHANGED
     * root — one phantom version per no-op DEL (the most common client
     * shape), inflating nsnaps (which drives the GC cadence and the
     * retention window) and perturbing the equal-tx front-most-newest
     * chain. Nothing changed: no snapshot. Callers already hold
     * *found=0; branch.c's b_apply_diff tolerates a NULL out (its
     * `if (last)` guard) and b_del pre-verifies presence. */
    if (!o.found) return A_OK;
    u64 new_root = o.new_blk; u32 depth = base->depth;
    /* collapse empty roots */
    while (depth > 1){
        int rc2; APage* pg = a_pool_pin(t->pool, new_root, &rc2);
        if (!pg) return rc2;
        if (pg->h.n > 0){ a_pool_unpin(t->pool, pg); break; }
        u64 child = pg->h.next;
        a_pool_unpin(t->pool, pg);
        new_root = child; depth--;
    }
    ASnap* s = (ASnap*)malloc(sizeof(ASnap));
    if (!s) return A_ERR_NOMEM;
    s->tx=tx; s->root=new_root; s->depth=depth; s->pins=0;
    s->prev=NULL; s->next=NULL;
    {   /* sorted by tx DESCENDING (see a_tree_insert) */
        ASnap* at = t->snaps; ASnap* prev = NULL;
        while (at && at->tx > tx){ prev = at; at = at->next; }
        s->prev = prev; s->next = at;
        if (at) at->prev = s;
        if (prev) prev->next = s; else t->snaps = s;
    }
    t->nsnaps++; snap_hint_note(t, s);
    if (out) *out=s;
    return A_OK;
}

/* ================= 0.0.2 β-1 (item 2): the batch apply =================
 * One WAL record (<= A_MAX_OPS ops at one tx) -> ONE tree version.
 * Recovery 2.0's apply engine (the law block at the ABCache). The
 * per-key last-op reduce, then the reduced ops through the SAME COW
 * recursions with the clone cache: pages this batch already cloned are
 * mutated in place, splits ride the existing bottom-up machinery, ONE
 * snapshot installs at the end. Callers: db.c's wal_replay_cb only —
 * the live commit path keeps a_tree_insert/a_tree_delete per-op (its
 * MVCC granularity is the product surface; recovery's is an internal
 * detail no read can observe — proof (2) at the ABCache block). */
int a_tree_apply_batch(ATree* t, u64 tx, const AWalOp* ops, u32 n){
    if (!t || !ops || !n || n > A_MAX_OPS) return A_ERR_CORRUPT;
    /* reduce: per-key LAST op (stable order) */
    AWalOp red[A_MAX_OPS];
    u32 nr = 0;
    for (u32 i = 0; i < n; i++){
        if (ops[i].op == AWAL_NOOP) continue;
        u32 j = 0;
        while (j < nr && red[j].k != ops[i].k) j++;
        if (j < nr) red[j] = ops[i];           /* last-wins, in place */
        else red[nr++] = ops[i];
    }
    if (!nr) return A_OK;                      /* nothing changed: no
                                                * phantom snap (engine-45) */
    ASnap* base = snap_pred(t, tx);
    if (!base) base = t->snaps;
    if (!base) return A_ERR_BUSY;
    u64 root = base->root; u32 depth = base->depth;
    ABCache bc; memset(&bc, 0, sizeof bc);
    int any = 0;
    for (u32 i = 0; i < nr; i++){
        if (red[i].op == AWAL_PUT){
            u64 nroot; ASplit sp;
            int rc = btr_ins_rec(t->pool, root, depth, tx, red[i].k,
                                 red[i].v, &nroot, &sp, &bc);
            if (rc) return rc;
            any = 1;
            if (sp.split){
                u64 rb; APage* r = a_pool_alloc(t->pool, &rb);
                if (!r) return A_ERR_BUSY;
                r->h.magic=A_MAGIC_INNER; r->h.flags=0; r->h.crc=0;
                r->h.lsn=tx; r->h.depth=depth+1;
                r->h.n=1; an_keys(r)[0]=sp.sep; an_vals(r)[0]=nroot;
                r->h.next=sp.right;
                a_pool_dirty(t->pool, r, tx);
                a_pool_unpin(t->pool, r);
                nroot = rb; depth++;
            }
            root = nroot;
        } else if (red[i].op == AWAL_DEL){
            ADelOut o;
            int rc = btr_del_rec(t->pool, root, depth, tx, red[i].k, &o, &bc);
            if (rc) return rc;
            if (o.found) any = 1;
            if (o.changed) root = o.new_blk;
            while (depth > 1){                 /* collapse empty roots (the
                                                 * a_tree_delete law) */
                int rc2; APage* pg = a_pool_pin(t->pool, root, &rc2);
                if (!pg) return rc2;
                if (pg->h.n > 0){ a_pool_unpin(t->pool, pg); break; }
                u64 child = pg->h.next;
                a_pool_unpin(t->pool, pg);
                root = child; depth--;
            }
        } else {
            return A_ERR_CORRUPT;              /* foreign op byte */
        }
    }
    if (!any) return A_OK;                     /* all misses: no version */
    ASnap* s = (ASnap*)malloc(sizeof(ASnap));
    if (!s) return A_ERR_NOMEM;
    s->tx=tx; s->root=root; s->depth=depth; s->pins=0;
    /* sorted by tx DESCENDING (rationale in a_tree_insert) */
    ASnap* at = t->snaps;
    ASnap* prev = NULL;
    while (at && at->tx > tx){ prev = at; at = at->next; }
    s->prev = prev; s->next = at;
    if (at) at->prev = s;
    if (prev) prev->next = s; else t->snaps = s;
    t->nsnaps++; snap_hint_note(t, s);
    /* item 6: the batch feeds the bloom too (recovery's inserts are
     * lifetime inserts like any other) */
    for (u32 i = 0; i < nr; i++)
        if (red[i].op == AWAL_PUT) bloom_note_insert(t, red[i].k);
    return A_OK;
}

void a_tree_drop_snap(ATree* t, ASnap* s){
    if (getenv("CHQDBG")){
        void* bt[4]; int bn = backtrace(bt, 4);
        char** syms = backtrace_symbols(bt, bn);
        fprintf(stderr, "[snapdrop] tx=%#llx nsn=%u->%u caller=%s\n",
            (unsigned long long)s->tx, t->nsnaps, t->nsnaps-1,
            (bn>1 && syms) ? syms[1] : "?");
        free(syms);
    }
    if (s->prev) s->prev->next = s->next;
    if (s->next) s->next->prev = s->prev;
    if (t->snaps==s) t->snaps = s->next;
    if (t->mainline_hint==s) t->mainline_hint = NULL;  /* lazy re-derive */
    free(s);
    if (t->nsnaps) t->nsnaps--;
}

u64 a_tree_count(ATree* t, const ASnap* s){
    /* v2.1.2 (bug-hunt engine-11 / btree-count-01): the fixed 32-entry
     * stack silently SKIPPED children past the 32nd on wide inner nodes
     * (fanout reaches A_MAX_KV) — the exact class a_tree_scan's comment
     * documents and was made dynamic for: a root with >31 children
     * undercounted by whole subtrees and returned ~1/8 of the rows with
     * no error. Dynamic stack now; the two impossible-continue paths
     * (unreadable page, OOM) abort loudly — the fail-stop law: a count
     * that cannot be completed must never be returned as if it were
     * true (a partial count is the bug, not a degraded answer). */
    u64 n=0;
    u32 cap = 64;
    u64* stack_blk = (u64*)malloc(cap * sizeof(u64));
    u32* stack_d   = (u32*)malloc(cap * sizeof(u32));
    if (!stack_blk || !stack_d){
        free(stack_blk); free(stack_d);
        fprintf(stderr, "a_tree_count: OOM — aborting (fail-stop)\n");
        abort();
    }
    int sp=0;
    if (s){ stack_blk[sp]=s->root; stack_d[sp]=s->depth; sp++; }
    while (sp){
        u64 blk=stack_blk[--sp]; u32 d=stack_d[sp];
        int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
        if (!pg){
            free(stack_blk); free(stack_d);
            fprintf(stderr, "a_tree_count: unreadable page %llu (rc=%d) — "
                            "aborting (fail-stop)\n",
                    (unsigned long long)blk, rc);
            abort();
        }
        if (d==1) n += pg->h.n;
        else {
            if ((u64)sp + 1 + pg->h.n > cap){
                u32 nc = cap * 2;
                while ((u64)sp + 1 + pg->h.n > nc) nc *= 2;
                u64* nb = (u64*)realloc(stack_blk, (size_t)nc * sizeof(u64));
                u32* nd = (u32*)realloc(stack_d, (size_t)nc * sizeof(u32));
                if (!nb || !nd){
                    free(nb ? nb : stack_blk);
                    free(nd ? nd : stack_d);
                    fprintf(stderr, "a_tree_count: OOM — aborting (fail-stop)\n");
                    abort();
                }
                stack_blk = nb; stack_d = nd; cap = nc;
            }
            stack_blk[sp]=pg->h.next; stack_d[sp]=d-1; sp++;
            for (u32 i=0;i<pg->h.n;i++){ stack_blk[sp]=an_vals(pg)[i]; stack_d[sp]=d-1; sp++; }
        }
        a_pool_unpin(t->pool, pg);
    }
    free(stack_blk); free(stack_d);
    return n;
}

ATree* a_tree_new(APool* pool){
    ATree* t = (ATree*)calloc(1,sizeof(ATree));
    if (!t) return NULL;
    t->pool = pool;
    /* 0.0.2 (item 6): the bloom arm — read at tree creation; the
     * filter allocates lazily on the first insert. Default off =
     * byte-identity for every existing battery. */
    t->bl_on = 0;
    {
        const char* e = getenv("ALECTO_BTREE_BLOOM");
        if (e) t->bl_on = atoi(e) ? 1 : 0;
    }
    u64 rb; APage* r = a_pool_alloc(pool, &rb);
    if (!r){ free(t); return NULL; }
    r->h.magic=A_MAGIC_LEAF; r->h.flags=A_NFLAG_LEAF; r->h.n=0; r->h.depth=1; r->h.lsn=0; r->h.next=0;
    a_pool_dirty(pool, r, 0);
    a_pool_unpin(pool, r);
    ASnap* s = (ASnap*)calloc(1,sizeof(ASnap));
    if (!s){ free(t); return NULL; }
    s->tx=0; s->root=rb; s->depth=1;
    t->snaps=s; t->nsnaps=1;
    return t;
}

void a_tree_free(ATree* t){
    if (!t) return;
    while (t->snaps){ ASnap* s=t->snaps; t->snaps=s->next; free(s); }
    free(t->bl_bits);            /* item 6: the per-tree bloom */
    free(t);
}
void a_tree_bloom_arm(ATree* t, int on){
    if (!t) return;
    if (on && !t->bl_on){
        t->bl_on = 1;
        t->bl_bits = NULL; t->bl_m = 0; t->bl_nset = 0; t->bl_nins = 0;
        /* SOUNDNESS: arming a tree that already holds keys must FEED
         * them first — a fresh empty filter proves nothing about
         * pre-arm keys (every one would read absent). Seed the size
         * from the retained key mass (versions over-count; a bigger
         * filter is only fewer false positives) and rebuild, which
         * walks every retained snapshot and ORs every key. */
        u64 nk = 0;
        for (ASnap* s = t->snaps; s; s = s->next) nk += a_tree_count(t, s);
        t->bl_nins = nk;
        if (t->snaps) bloom_rebuild(t);
        return;
    }
    if (!on && t->bl_on){
        t->bl_on = 0;
        free(t->bl_bits);
        t->bl_bits = NULL; t->bl_m = 0; t->bl_nset = 0; t->bl_nins = 0;
    }
}
