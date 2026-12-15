/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto v2.1 wave 1B test battery: B+tree variable-width value
 * indirection over the vpage contract (include/vpage.h, frozen 9ff8830),
 * integrating 1B (btree.c indirection) against 1A (src/storage/vpage.c).
 *
 * Standalone main. Deterministic: every value derives from argv[1]
 * (default 42) via a_rng_seed/a_env_sim_new — no time(), no rand().
 * Exit 0 on pass; last line "test_btree_vals: N/N passed".
 *
 * Covers (wave 1B gate):
 *   - vpage contract smoke: the real vpage.c behind the tree (geometry,
 *     spill chains, probes, tombstones) as the tree exercises it
 *   - mixed inline + variable-width inserts on one tree; the inline
 *     SIMD scan path still sees every key/value
 *   - variable-width round-trips through pinned snapshots, including
 *     in-vpage max-inline, spill chains, length probes, same-tx batches
 *   - delete of a variable-width key (old snapshot keeps its bytes)
 *   - MVCC: vpage slots are append-only COW — every version gets its
 *     own slot and retained snapshots read their own bytes
 *   - GC survival: variable-width values readable after forced GC
 *
 * GC wiring: vpages live outside mark_node's walk (see the wiring note
 * in btree.c). Until the merged mark phase consults the tree, this test
 * drives the exact live set — every retained snapshot's reachable leaf
 * cells, their vpage blocks and spill chains — through the sanctioned
 * GC extra-root registry (vpage.h contract). The chain walk reads
 * vpage.c's documented continuation format directly because the frozen
 * API only exposes the chain COUNT; the orchestrator's merge should
 * replace it with a vpage.c-provided walker. */

#include "alecto.h"
#include "btree.h"
#include "vpage.h"
#include "pool.h"
#include "db.h"
#include "env.h"
#include "rng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static u64 g_seed = 42;

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } }while(0)
#define OK(name) do{ printf("ok  %s\n", name); g_pass++; return 0; }while(0)

/* the 63-bit indirect encoding, mirrored from btree.c for assertions */
#define ENC_IND    (1ull<<63)
#define ENC_BLOCK(c) ((c) & 0xFFFFFFFFFFull)
#define ENC_SLOT(c)  ((u16)(((c) >> 40) & 0xFFFF))
#define ENC_CHAIN(c) ((u32)(((c) >> 56) & 0x7F))

/* =====================================================================
 * frozen-layout readers (assertions + the GC collector); the on-disk
 * geometry is the vpage.h contract, the continuation format mirrors
 * src/storage/vpage.c's documented layout
 * ===================================================================== */
typedef struct RSlot { u16 off, len; } RSlot;

static AVPageHdr ref_hdr(const APage* pg){
    AVPageHdr h; memcpy(&h, pg, sizeof h); return h;
}
static RSlot ref_dir_at(const APage* pg, u32 i){
    RSlot s;
    memcpy(&s, (const u8*)pg + A_VPAGE_HDR + (size_t)i*A_VPAGE_SLOT, sizeof s);
    return s;
}
/* vpage.c continuation block: [magic 'VPC1'][crc][next:u64 @ +8][payload] */
static u64 ref_cont_next(const APage* cp){
    u64 n; memcpy(&n, (const u8*)cp + 8, 8); return n;
}

/* =====================================================================
 * test-side GC wiring (see file header)
 * ===================================================================== */
typedef struct VCollect { APool* pool; u64* blk; u32 n, cap; int walk_rc; } VCollect;

static void vc_push(VCollect* c, u64 b){
    for (u32 i = 0; i < c->n; i++)
        if (c->blk[i] == b) return;
    if (c->n < c->cap) c->blk[c->n++] = b;
}

/* collect one cell's vpage block and its continuation chain */
static int vc_cell(VCollect* c, u64 cell){
    u64 vb = ENC_BLOCK(cell);
    u16 vs = ENC_SLOT(cell);
    vc_push(c, vb);
    int rc; APage* vpg = a_pool_pin(c->pool, vb, &rc);
    if (!vpg) return rc;
    AVPageHdr h = ref_hdr(vpg);
    if (h.magic != A_VPAGE_MAGIC || vs >= h.n_used){
        a_pool_unpin(c->pool, vpg);
        return A_ERR_CORRUPT;
    }
    RSlot s = ref_dir_at(vpg, vs);
    u64 nb = 0;
    if (s.len == A_VPAGE_CONT) memcpy(&nb, (const u8*)vpg + s.off, 8);
    a_pool_unpin(c->pool, vpg);
    u32 guard = 0;
    while (nb){
        if (++guard > A_VPAGE_MAX_CHAIN) return A_ERR_CORRUPT;
        vc_push(c, nb);
        int rc2; APage* cp = a_pool_pin(c->pool, nb, &rc2);
        if (!cp) return rc2;
        u64 nxt = ref_cont_next(cp);
        a_pool_unpin(c->pool, cp);
        if (!nxt) break;
        nb = nxt;
    }
    return A_OK;
}

static int vc_leaf_cb(void* ctx, APage* leaf, u32 from, u32 to){
    (void)from; (void)to;   /* full-range scans: visit every cell */
    VCollect* c = (VCollect*)ctx;
    u64* vals = an_vals(leaf);
    for (u32 i = 0; i < leaf->h.n; i++){
        u64 cell = vals[i];
        if (!(cell >> 63)) continue;
        int rc = vc_cell(c, cell);
        if (rc){ c->walk_rc = rc; return 1; }
    }
    return 0;
}

/* live vpage blocks across EVERY retained snapshot (union): an
 * over-approximation is always safe — a registered but freshly dead
 * block only leaks until the next unregister. */
static u32 collect_live_vpages(ATree* t, u64* buf, u32 cap){
    VCollect c = { t->pool, buf, 0, cap, 0 };
    for (ASnap* s = t->snaps; s; s = s->next)
        a_tree_scan(t, s, 0, A_U64_MAX, vc_leaf_cb, &c);
    return c.n;
}

static void roots_add(ADb* db, const u64* b, u32 n){
    for (u32 i = 0; i < n; i++) a_gc_root_add(db, b[i], 1);
}
static void roots_del(ADb* db, const u64* b, u32 n){
    for (u32 i = 0; i < n; i++) a_gc_root_del(db, b[i]);
}

/* =====================================================================
 * harness
 * ===================================================================== */
typedef struct TDb { AEnv* env; ADb* db; ATree* t; } TDb;

static int tdb_open(TDb* td, const char* path, u64 stream, u32 retain){
    td->env = a_env_sim_new(g_seed, stream);
    if (!td->env) return -1;
    ADbCfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pool_pages = 4096;
    cfg.retain_versions = retain;
    cfg.ckpt_wal_bytes = 1ull << 40;
    td->db = a_db_open(td->env, path, &cfg);
    if (!td->db){ a_env_free(td->env); td->env = 0; return -1; }
    td->t = a_db_tree(td->db);
    return td->t ? 0 : -1;
}

static void tdb_close(TDb* td){
    if (td->db) a_db_close(td->db);
    if (td->env) a_env_free(td->env);
    td->db = 0; td->env = 0; td->t = 0;
}

static void gen_bytes(ARng* r, u8* buf, u32 n){
    for (u32 i = 0; i < n; i++) buf[i] = (u8)a_rng_below32(r, 256);
}

/* fresh empty vpage block, the same way the tree allocates one:
 * a_pool_alloc pins the page in the cache so vpage.c can pin it */
static int vpage_fresh(APool* pool, u64* blk_out){
    u64 b; APage* p = a_pool_alloc(pool, &b);
    if (!p) return A_ERR_BUSY;
    a_pool_unpin(pool, p);
    int rc = a_vpage_init(pool, b);
    if (rc) return rc;
    *blk_out = b;
    return A_OK;
}

/* =====================================================================
 * t_delete_noop (v2.1.2 backlog sweep, engine-45): a miss must not
 * mint a snapshot. a_tree_delete on an absent key used to install a
 * brand-new MVCC snapshot pointing at the unchanged root — one phantom
 * version per no-op DEL, inflating nsnaps (which drives the GC cadence
 * and the retention window) and perturbing the equal-tx chain. The
 * catalog repro: loop a_db_commit with a DEL of a missing key and watch
 * nsnaps grow by 1 per commit with zero data change.
 * ===================================================================== */
static int t_delete_noop(void){
    TDb td;
    CHECK(tdb_open(&td, "/btvnoop", 0x707B, 100) == 0, "open");

    int found = 0;
    ASnap* out = NULL;
    u64 nsnaps0 = td.t->nsnaps;
    CHECK(a_tree_insert(td.t, 100, 0xD00Dull, 0xFEEDull, NULL) == A_OK, "seed insert");
    u64 nsnaps1 = td.t->nsnaps;
    CHECK(nsnaps1 == nsnaps0 + 1, "insert mints exactly one snap");

    /* direct miss: rc A_OK, found 0, and NO new snapshot */
    CHECK(a_tree_delete(td.t, 101, 0xDEADull, &found, &out) == A_OK, "miss rc");
    CHECK(found == 0, "miss reports found=0");
    CHECK(out == NULL, "engine-45: miss mints no snapshot (out untouched)");
    CHECK(td.t->nsnaps == nsnaps1,
          "engine-45: nsnaps flat across a missed delete (%llu -> %llu)",
          (unsigned long long)nsnaps1, (unsigned long long)td.t->nsnaps);

    /* the client shape: a_db_commit of a DEL for a key that never
     * existed — the churn the catalog measured */
    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_DEL; op.k = 0xBEEFull; op.v = 0;
    u64 before = td.t->nsnaps;
    for (int i = 0; i < 64; i++){
        u64 tx = 0;
        CHECK(a_db_commit(td.db, 1, &op, &tx) == A_OK, "commit miss %d", i);
        CHECK(td.t->nsnaps == before,
              "engine-45: no-op DEL commit %d is churn-free (nsnaps %llu -> %llu)",
              i, (unsigned long long)before, (unsigned long long)td.t->nsnaps);
    }

    /* a REAL delete still mints its snapshot (found=1, +1 nsnaps) */
    found = 0; out = NULL;
    CHECK(a_tree_delete(td.t, 102, 0xD00Dull, &found, &out) == A_OK, "real del rc");
    CHECK(found == 1, "real delete found=1");
    CHECK(out != NULL && td.t->nsnaps == before + 1,
          "real delete mints exactly one snap");

    tdb_close(&td);
    return 0;
}

/* =====================================================================
 * t0: vpage contract smoke through the REAL src/storage/vpage.c — the
 * layer btree.c builds on; geometry per vpage.h + vpage.c's documented
 * spill format (all spilled bytes live in continuation blocks, 4080
 * payload bytes per block, chains capped at A_VPAGE_MAX_CHAIN)
 * ===================================================================== */
static int t_ref_vpage(void){
    TDb td;
    CHECK(tdb_open(&td, "/btv0", 0x707A, 100) == 0, "open");
    APool* pool = td.t->pool;

    u64 b1;
    CHECK(vpage_fresh(pool, &b1) == A_OK, "vpage init");
    CHECK(a_vpage_free_bytes(pool, b1) == A_PAGE_SIZE - A_VPAGE_HDR, "empty free");
    CHECK(a_vpage_live_count(pool, b1) == 0, "empty live");
    CHECK(a_vpage_put(pool, b1, "x", 0, 0) == A_ERR_TOOBIG, "vlen 0 rejected");

    /* in-page sizes: 1, 17, 300 (4052 would leave room for nothing
     * else — the max-inline boundary gets its own page below) */
    static const u32 L[] = { 1, 17, 300 };
    u8 buf[A_VPAGE_MAX_INLINE];
    u16 slot[3];
    for (u32 i = 0; i < 3; i++){
        ARng r = a_rng_seed(g_seed, 0xE0 + i);
        gen_bytes(&r, buf, L[i]);
        int prc = a_vpage_put(pool, b1, buf, L[i], &slot[i]);
        CHECK(prc >= 0, "put rc %d (slot id expected)", prc);
        CHECK((u32)prc == slot[i], "put rc == slot id");
        CHECK(a_vpage_free_bytes(pool, b1) < A_PAGE_SIZE - A_VPAGE_HDR,
              "free shrank");
    }
    for (u32 i = 0; i < 3; i++){
        ARng r = a_rng_seed(g_seed, 0xE0 + i);
        gen_bytes(&r, buf, L[i]);
        u8 back[A_VPAGE_MAX_INLINE];
        u32 got = 0;
        CHECK(a_vpage_get(pool, b1, slot[i], back, sizeof back, &got) == A_OK,
              "get %u", L[i]);
        CHECK(got == L[i] && memcmp(back, buf, L[i]) == 0, "roundtrip %u", L[i]);
        CHECK(a_vpage_chain_blocks(pool, b1, slot[i]) == 0, "inline chain 0");
    }

    /* length probe: cap too small reports TOOBIG with the real length */
    u32 probe = 0;
    CHECK(a_vpage_get(pool, b1, slot[0], 0, 0, &probe) == A_ERR_TOOBIG, "probe rc");
    CHECK(probe == L[0], "probe len");

    /* spilled values ride the A5 TOAST overflow (vpage.c): first
     * 2048 bytes inline in the vpage, tail chained — 4053 -> 1 tail
     * block, 9000 -> 2, 40000 -> 10 (4080 payload each) */
    static const u32 S[] = { A_VPAGE_MAX_INLINE + 1, 9000, 40000 };
    static const u32 SP[] = { 1, 2, 10 };
    for (u32 i = 0; i < 3; i++){
        u8* big = (u8*)malloc(S[i]);
        u8* back = (u8*)malloc(S[i]);
        CHECK(big && back, "spill buffers %u", S[i]);
        ARng r = a_rng_seed(g_seed, 0xF0 + i);
        gen_bytes(&r, big, S[i]);
        /* one TOAST slot per head page (2100 of 4064 usable bytes):
         * each spill rotates to its own allocation head, exactly the
         * leaf_vput discipline a full vpage triggers in the tree */
        u64 sb;
        CHECK(vpage_fresh(pool, &sb) == A_OK, "spill head %u", i);
        u16 sslot;
        int prc = a_vpage_put(pool, sb, big, S[i], &sslot);
        CHECK(prc >= 0, "spill put %u rc %d", S[i], prc);
        u32 got = 0;
        CHECK(a_vpage_get(pool, sb, sslot, back, S[i], &got) == A_OK,
              "spill get %u", S[i]);
        CHECK(got == S[i] && memcmp(back, big, S[i]) == 0, "spill roundtrip %u", S[i]);
        CHECK(a_vpage_chain_blocks(pool, sb, sslot) == SP[i], "spill chain %u",
              S[i]);
        u32 plen = 0;
        CHECK(a_vpage_get(pool, sb, sslot, 0, 0, &plen) == A_ERR_TOOBIG,
              "spill probe rc");
        CHECK(plen == S[i], "spill probe len");
        free(big); free(back);
    }

    /* value cap: one byte past the overflow ceiling is refused before
     * allocating (vpage.c: 256 tail blocks x 4080 bytes + 2048 inline) */
    u32 over = (u32)A_VPAGE_MAX_CHAIN * 4080u + A_VPAGE_TOAST_INLINE + 1u;
    u8* huge = (u8*)malloc((size_t)over);
    CHECK(huge != 0, "huge buffer");
    memset(huge, 0x7C, (size_t)over);
    u16 hslot;
    CHECK(a_vpage_put(pool, b1, huge, over, &hslot) == A_ERR_TOOBIG,
          "chain cap enforced");
    CHECK(a_vpage_live_count(pool, b1) == 3, "b1 holds the 3 inline puts");
    free(huge);

    /* the exact inline maximum on a fresh page (leaves 8 free bytes) */
    {
        u64 b2;
        CHECK(vpage_fresh(pool, &b2) == A_OK, "second vpage");
        u8 maxbuf[A_VPAGE_MAX_INLINE];
        ARng r = a_rng_seed(g_seed, 0xE9);
        gen_bytes(&r, maxbuf, sizeof maxbuf);
        u16 mslot;
        int prc = a_vpage_put(pool, b2, maxbuf, sizeof maxbuf, &mslot);
        CHECK(prc >= 0, "max-inline put rc %d", prc);
        u8 back[A_VPAGE_MAX_INLINE]; u32 got = 0;
        CHECK(a_vpage_get(pool, b2, mslot, back, sizeof back, &got) == A_OK,
              "max-inline get");
        CHECK(got == A_VPAGE_MAX_INLINE && memcmp(back, maxbuf, got) == 0,
              "max-inline bytes");
        CHECK(a_vpage_chain_blocks(pool, b2, mslot) == 0, "max-inline chain 0");
        CHECK(a_vpage_live_count(pool, b2) == 1, "second live count");
    }

    /* tombstone semantics (the tree never calls del — COW: retained
     * snapshots keep their slots — but the frozen contract promises
     * NOTFOUND after it) */
    CHECK(a_vpage_del(pool, b1, slot[0]) == A_OK, "del");
    u8 back[8];
    u32 got = 0;
    CHECK(a_vpage_get(pool, b1, slot[0], back, sizeof back, &got)
          == A_ERR_NOTFOUND, "tombstone read");
    CHECK(a_vpage_live_count(pool, b1) == 2, "live count after del (3 inline - 1)");
    CHECK(a_vpage_get(pool, b1, 9999, back, sizeof back, &got) == A_ERR_NOTFOUND,
          "slot oob");

    tdb_close(&td);
    OK("vpage_contract_smoke");
}

/* =====================================================================
 * t1: mixed inline + variable-width on one tree; SIMD scans intact
 * ===================================================================== */
typedef struct ScanCtx {
    u64 inline_sum; u32 inline_n; u32 var_n; const u64* want; u32 want_n;
} ScanCtx;

static int mixed_leaf_cb(void* ctx, APage* leaf, u32 from, u32 to){
    ScanCtx* c = (ScanCtx*)ctx;
    u64* keys = an_keys(leaf); u64* vals = an_vals(leaf);
    for (u32 i = from; i < to && i < leaf->h.n; i++){
        if (vals[i] & ENC_IND) c->var_n++;
        else { c->inline_n++; c->inline_sum += vals[i]; }
        u64 k = keys[i];
        int known = 0;
        for (u32 j = 0; j < c->want_n; j++)
            if (c->want[j] == k){ known = 1; break; }
        if (!known) return 1;   /* unknown key in the scan: abort loudly */
    }
    return 0;
}

static int t_mixed(void){
    TDb td;
    CHECK(tdb_open(&td, "/btv1", 0xA11C, 1000) == 0, "open");

    enum { NPAIR = 100 };
    u8* pay = (u8*)malloc(NPAIR * 256);
    u32 paylen[NPAIR];
    CHECK(pay != 0, "payload arena");
    ARng r = a_rng_seed(g_seed, 0xA1);

    u64 tx = 0;
    for (u32 i = 0; i < NPAIR; i++){
        /* even key: the fixed-width path (bit 63 clear values) */
        tx++;
        CHECK(a_tree_insert(td.t, tx, (u64)2*i, (u64)i*7+1, 0) == A_OK,
              "inline insert %u", i);
        /* odd key: variable width */
        tx++;
        paylen[i] = 1 + (i % 200);
        gen_bytes(&r, pay + (size_t)i*256, paylen[i]);
        CHECK(a_tree_insert_v(td.t, tx, (u64)2*i+1, pay + (size_t)i*256,
                              paylen[i]) == A_OK, "var insert %u", i);
    }

    ASnap* snap = a_tree_snap_latest(td.t);
    CHECK(snap != 0 && snap->tx == tx, "latest snap");

    /* inline reads: the untouched fixed-width reader */
    for (u32 i = 0; i < NPAIR; i++){
        u64 v = 0;
        CHECK(a_tree_get(td.t, snap, (u64)2*i, &v) == A_OK, "get inline %u", i);
        CHECK(v == (u64)i*7+1, "inline value %u", i);
    }
    /* variable-width reads */
    for (u32 i = 0; i < NPAIR; i++){
        u8 back[256]; u32 got = 0;
        CHECK(a_tree_get_v(td.t, snap, (u64)2*i+1, back, sizeof back, &got) == A_OK,
              "get_v var %u", i);
        CHECK(got == paylen[i] && memcmp(back, pay + (size_t)i*256, got) == 0,
              "var value %u", i);
    }
    /* get_v on an inline cell: the u64 as 8 LE bytes */
    {
        u8 back[8]; u32 got = 0;
        CHECK(a_tree_get_v(td.t, snap, 0, back, sizeof back, &got) == A_OK,
              "get_v inline");
        CHECK(got == 8, "inline get_v len");
        u64 back64; memcpy(&back64, back, 8);
        CHECK(back64 == 1, "inline get_v bytes");
    }
    /* the fixed-width reader still sees the raw encoding cell */
    {
        u64 cell = 0;
        CHECK(a_tree_get(td.t, snap, 1, &cell) == A_OK, "get on var key");
        CHECK((cell & ENC_IND) != 0, "cell is tagged");
        CHECK(ENC_SLOT(cell) == 0, "first var insert took slot 0");
    }
    /* missing keys */
    {
        u64 v = 0; u8 back[8]; u32 got = 0;
        CHECK(a_tree_get(td.t, snap, 100000, &v) == A_ERR_NOTFOUND, "missing get");
        CHECK(a_tree_get_v(td.t, snap, 100000, back, sizeof back, &got)
              == A_ERR_NOTFOUND, "missing get_v");
    }
    /* SIMD scan over everything: every key known, all inline cells
     * carrying their u64s, var cells tagged */
    {
        u64 want[2*NPAIR];
        for (u32 i = 0; i < 2*NPAIR; i++) want[i] = i;
        ScanCtx c; memset(&c, 0, sizeof c);
        c.want = want; c.want_n = 2*NPAIR;
        CHECK(a_tree_scan(td.t, snap, 0, A_U64_MAX, mixed_leaf_cb, &c) == A_OK,
              "full scan rc");
        CHECK(c.inline_n == NPAIR, "scan inline count %u", c.inline_n);
        CHECK(c.var_n == NPAIR, "scan var count %u", c.var_n);
        u64 sum = 0;
        for (u32 i = 0; i < NPAIR; i++) sum += (u64)i*7+1;
        CHECK(c.inline_sum == sum, "scan inline sum %llu",
              (unsigned long long)c.inline_sum);
    }
    /* narrow-range scan visits exactly [7,23] */
    {
        u64 want[] = { 7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23 };
        ScanCtx c; memset(&c, 0, sizeof c);
        c.want = want; c.want_n = 17;
        CHECK(a_tree_scan(td.t, snap, 7, 23, mixed_leaf_cb, &c) == A_OK,
              "range scan rc");
        CHECK(c.inline_n + c.var_n == 17, "range scan keys %u",
              c.inline_n + c.var_n);
    }
    CHECK(a_tree_count(td.t, snap) == 2*NPAIR, "count");

    /* time travel: a mid-tx snapshot sees the prefix only. var key
     * 2i+1 lands at tx 2i+2, so tx=100 has var keys up to k=99. */
    {
        ASnap* mid = a_tree_snap_at(td.t, 100);
        CHECK(mid != 0, "mid snap");
        u8 back[256]; u32 got = 0;
        CHECK(a_tree_get_v(td.t, mid, 99, back, sizeof back, &got) == A_OK,
              "mid var read");
        CHECK(memcmp(back, pay + (size_t)49*256, paylen[49]) == 0, "mid var bytes");
        CHECK(a_tree_get_v(td.t, mid, 181, back, sizeof back, &got)
              == A_ERR_NOTFOUND, "mid future key absent");
        CHECK(a_tree_count(td.t, mid) == 100, "mid count %llu",
              (unsigned long long)a_tree_count(td.t, mid));
    }

    free(pay);
    tdb_close(&td);
    OK("mixed_inline_var");
}

/* =====================================================================
 * t2: variable-width round-trips through snapshots (sizes, spills,
 * length probes, same-tx batches)
 * ===================================================================== */
static int t_snapshots(void){
    TDb td;
    CHECK(tdb_open(&td, "/btv2", 0xB2B2, 500) == 0, "open");

    static const u32 L[] = { 1, 7, 64, 300, A_VPAGE_MAX_INLINE,
                             A_VPAGE_MAX_INLINE + 1, 9000, 40000 };
    enum { NL = 8, BIG = 40000 };
    u8* pay = (u8*)malloc((size_t)NL * BIG);
    CHECK(pay != 0, "payload arena");
    ARng r = a_rng_seed(g_seed, 0xB2);
    for (u32 i = 0; i < NL; i++)
        gen_bytes(&r, pay + (size_t)i*BIG, L[i]);

    for (u32 i = 0; i < NL; i++)
        CHECK(a_tree_insert_v(td.t, 10+i, 100+i, pay + (size_t)i*BIG, L[i]) == A_OK,
              "insert %u", L[i]);
    ASnap* sa = a_tree_snap_latest(td.t);
    CHECK(sa != 0, "snap A");
    sa->pins++;

    /* phase B: overwrite k=103 (COW: snap A keeps its bytes), add one */
    u8 over[333]; gen_bytes(&r, over, sizeof over);
    CHECK(a_tree_insert_v(td.t, 100, 103, over, sizeof over) == A_OK, "overwrite");
    CHECK(a_tree_insert_v(td.t, 101, 555, over, sizeof over) == A_OK, "new key");
    ASnap* sb = a_tree_snap_latest(td.t);
    CHECK(sb != 0, "snap B");
    sb->pins++;

    u8* back = (u8*)malloc(BIG);
    CHECK(back != 0, "read buffer");

    /* snap A: the original bytes for every size */
    for (u32 i = 0; i < NL; i++){
        u32 got = 0;
        CHECK(a_tree_get_v(td.t, sa, 100+i, back, BIG, &got) == A_OK, "A get %u", i);
        CHECK(got == L[i] && memcmp(back, pay + (size_t)i*BIG, got) == 0,
              "A bytes %u (len %u want %u)", i, got, L[i]);
    }
    CHECK(a_tree_get_v(td.t, sa, 555, back, BIG, 0) == A_ERR_NOTFOUND,
          "A future key");

    /* snap B: overwrite visible, everything else stable */
    for (u32 i = 0; i < NL; i++){
        if (100+i == 103) continue;
        u32 got = 0;
        CHECK(a_tree_get_v(td.t, sb, 100+i, back, BIG, &got) == A_OK, "B get %u", i);
        CHECK(got == L[i] && memcmp(back, pay + (size_t)i*BIG, got) == 0,
              "B bytes %u", i);
    }
    {
        u32 got = 0;
        CHECK(a_tree_get_v(td.t, sb, 103, back, BIG, &got) == A_OK, "B over get");
        CHECK(got == 333 && memcmp(back, over, 333) == 0, "B over bytes");
        CHECK(a_tree_get_v(td.t, sb, 555, back, BIG, &got) == A_OK, "B new get");
        CHECK(got == 333 && memcmp(back, over, 333) == 0, "B new bytes");
    }

    /* length probe protocol: cap=0 learns, short cap TOOBIG, exact OK.
     * Key 103 was overwritten in phase B: expect the NEW bytes there. */
    for (u32 i = 0; i < NL; i++){
        int overw = (100+i == 103);
        u32 want = overw ? 333 : L[i];
        const u8* wsrc = overw ? over : pay + (size_t)i*BIG;
        u32 plen = 0;
        CHECK(a_tree_get_v(td.t, sb, 100+i, 0, 0, &plen) == A_ERR_TOOBIG,
              "probe %u", i);
        CHECK(plen == want, "probe len %u (%u want %u)", i, plen, want);
        CHECK(a_tree_get_v(td.t, sb, 100+i, back, plen - 1, &plen) == A_ERR_TOOBIG,
              "short cap %u", i);
        CHECK(plen == want, "short cap keeps len %u", i);
        CHECK(a_tree_get_v(td.t, sb, 100+i, back, plen, &plen) == A_OK,
              "exact %u", i);
        CHECK(memcmp(back, wsrc, want) == 0, "exact bytes %u", i);
    }

    /* same-tx batch: two inserts at one tx chain into one snapshot */
    u8 b1[40], b2[90];
    gen_bytes(&r, b1, sizeof b1); gen_bytes(&r, b2, sizeof b2);
    CHECK(a_tree_insert_v(td.t, 300, 600, b1, sizeof b1) == A_OK, "batch op 1");
    CHECK(a_tree_insert_v(td.t, 300, 601, b2, sizeof b2) == A_OK, "batch op 2");
    {
        ASnap* sc = a_tree_snap_at(td.t, 300);
        CHECK(sc && sc->tx == 300, "batch snap");
        u32 got = 0;
        CHECK(a_tree_get_v(td.t, sc, 600, back, BIG, &got) == A_OK, "batch 1");
        CHECK(got == 40 && memcmp(back, b1, 40) == 0, "batch 1 bytes");
        CHECK(a_tree_get_v(td.t, sc, 601, back, BIG, &got) == A_OK, "batch 2");
        CHECK(got == 90 && memcmp(back, b2, 90) == 0, "batch 2 bytes");
        /* 8 seeded keys (103 overwritten in place) + 555 + 600 + 601 */
        CHECK(a_tree_count(td.t, sc) == 11, "batch count %llu",
              (unsigned long long)a_tree_count(td.t, sc));
    }

    free(back); free(pay);
    tdb_close(&td);
    OK("snapshot_roundtrip");
}

/* =====================================================================
 * t3: delete of a variable-width key (COW: old snapshot keeps bytes)
 * ===================================================================== */
static int t_delete(void){
    TDb td;
    CHECK(tdb_open(&td, "/btv3", 0xC3C3, 500) == 0, "open");

    u8 pay[100]; u8 over[60];
    ARng r = a_rng_seed(g_seed, 0xC3);
    gen_bytes(&r, pay, sizeof pay);
    gen_bytes(&r, over, sizeof over);

    CHECK(a_tree_insert_v(td.t, 5, 77, pay, sizeof pay) == A_OK, "insert var");
    ASnap* sa = a_tree_snap_latest(td.t);
    CHECK(sa != 0, "snap A");
    sa->pins++;

    int found = 0;
    CHECK(a_tree_delete(td.t, 6, 77, &found, 0) == A_OK, "delete rc");
    CHECK(found == 1, "delete found");
    ASnap* sb = a_tree_snap_latest(td.t);
    CHECK(sb != 0, "snap B");

    u8 back[100]; u32 got = 0;
    CHECK(a_tree_get_v(td.t, sb, 77, back, sizeof back, &got) == A_ERR_NOTFOUND,
          "deleted in new snap");
    {
        u64 v = 0;
        CHECK(a_tree_get(td.t, sb, 77, &v) == A_ERR_NOTFOUND,
              "deleted in fixed-width reader too");
    }
    CHECK(a_tree_get_v(td.t, sa, 77, back, sizeof back, &got) == A_OK,
          "old snap still has key");
    CHECK(got == 100 && memcmp(back, pay, 100) == 0, "old snap bytes intact");
    CHECK(a_tree_count(td.t, sb) == 0, "count after delete %llu",
          (unsigned long long)a_tree_count(td.t, sb));

    /* re-insert reads fresh bytes; the old snapshot is untouched */
    CHECK(a_tree_insert_v(td.t, 7, 77, over, sizeof over) == A_OK, "re-insert");
    ASnap* sc = a_tree_snap_latest(td.t);
    CHECK(sc != 0, "snap C");
    CHECK(a_tree_get_v(td.t, sc, 77, back, sizeof back, &got) == A_OK, "new read");
    CHECK(got == 60 && memcmp(back, over, 60) == 0, "new bytes");
    CHECK(a_tree_get_v(td.t, sa, 77, back, sizeof back, &got) == A_OK, "A again");
    CHECK(got == 100 && memcmp(back, pay, 100) == 0, "A bytes again");

    tdb_close(&td);
    OK("delete_var");
}

/* =====================================================================
 * t4: MVCC COW — every version gets its own slot; retained snapshots
 * read their own bytes; slot bytes are never mutated in place
 * ===================================================================== */
static int t_mvcc_cow(void){
    TDb td;
    CHECK(tdb_open(&td, "/btv4", 0xD4D4, 500) == 0, "open");
    APool* pool = td.t->pool;

    u8 a[100], b[120], d[50];
    memset(a, 'A', sizeof a);
    memset(b, 'B', sizeof b);
    memset(d, 'D', sizeof d);

    CHECK(a_tree_insert_v(td.t, 10, 500, a, sizeof a) == A_OK, "v1");
    ASnap* sa = a_tree_snap_latest(td.t);
    CHECK(sa != 0, "snap A");
    sa->pins++;

    u64 cella = 0;
    CHECK(a_tree_get(td.t, sa, 500, &cella) == A_OK, "cell A");
    CHECK((cella & ENC_IND) != 0, "cell A tagged");
    u64 blka = ENC_BLOCK(cella); u16 slta = ENC_SLOT(cella);
    CHECK(ENC_CHAIN(cella) == 0, "100B value: inline in the vpage");

    /* save slot A's directory entry and bytes straight off the vpage */
    RSlot save_dir; u8 save_bytes[100];
    {
        int rc; APage* vp = a_pool_pin(pool, blka, &rc);
        CHECK(vp != 0, "pin vpage A");
        AVPageHdr h = ref_hdr(vp);
        CHECK(h.magic == A_VPAGE_MAGIC, "vpage magic");
        save_dir = ref_dir_at(vp, slta);
        CHECK(save_dir.len == 100, "slot A len %u", save_dir.len);
        memcpy(save_bytes, (const u8*)vp + save_dir.off, 100);
        a_pool_unpin(pool, vp);
    }

    CHECK(a_tree_insert_v(td.t, 11, 500, b, sizeof b) == A_OK, "v2");
    ASnap* sb = a_tree_snap_latest(td.t);
    CHECK(sb != 0, "snap B");
    sb->pins++;

    u64 cellb = 0;
    CHECK(a_tree_get(td.t, sb, 500, &cellb) == A_OK, "cell B");
    CHECK((cellb & ENC_IND) != 0, "cell B tagged");
    CHECK(ENC_SLOT(cellb) != slta, "v2 took a FRESH slot (%u vs %u)",
          ENC_SLOT(cellb), slta);

    /* slot A untouched: directory entry and bytes identical after v2 */
    {
        int rc; APage* vp = a_pool_pin(pool, blka, &rc);
        CHECK(vp != 0, "repin vpage A");
        RSlot now = ref_dir_at(vp, slta);
        CHECK(now.off == save_dir.off && now.len == save_dir.len,
              "slot A dir untouched");
        CHECK(memcmp((const u8*)vp + now.off, save_bytes, 100) == 0,
              "slot A BYTES untouched — no in-place mutation");
        a_pool_unpin(pool, vp);
    }

    u8 back[130]; u32 got = 0;
    CHECK(a_tree_get_v(td.t, sa, 500, back, sizeof back, &got) == A_OK, "A read");
    CHECK(got == 100 && memcmp(back, a, 100) == 0, "A bytes");
    CHECK(a_tree_get_v(td.t, sb, 500, back, sizeof back, &got) == A_OK, "B read");
    CHECK(got == 120 && memcmp(back, b, 120) == 0, "B bytes");

    /* an inline overwrite of the same key: three classes, three snaps */
    CHECK(a_tree_insert(td.t, 12, 500, 0xC0FFEE73ull, 0) == A_OK, "inline over");
    ASnap* sc = a_tree_snap_latest(td.t);
    CHECK(sc != 0, "snap C");
    sc->pins++;
    got = 0;
    CHECK(a_tree_get_v(td.t, sc, 500, back, sizeof back, &got) == A_OK, "C read");
    CHECK(got == 8, "C inline len");
    u64 cv; memcpy(&cv, back, 8);
    CHECK(cv == 0xC0FFEE73ull, "C inline bytes");
    CHECK(a_tree_get_v(td.t, sa, 500, back, sizeof back, &got) == A_OK,
          "A after C");
    CHECK(got == 100 && memcmp(back, a, 100) == 0, "A survives inline overwrite");
    CHECK(a_tree_get_v(td.t, sb, 500, back, sizeof back, &got) == A_OK,
          "B after C");
    CHECK(got == 120 && memcmp(back, b, 120) == 0, "B survives inline overwrite");

    /* back to variable width from inline */
    CHECK(a_tree_insert_v(td.t, 13, 500, d, sizeof d) == A_OK, "v4");
    ASnap* sd = a_tree_snap_latest(td.t);
    CHECK(sd != 0, "snap D");
    CHECK(a_tree_get_v(td.t, sd, 500, back, sizeof back, &got) == A_OK, "D read");
    CHECK(got == 50 && memcmp(back, d, 50) == 0, "D bytes");
    CHECK(a_tree_get_v(td.t, sc, 500, back, sizeof back, &got) == A_OK,
          "C after D");
    CHECK(got == 8, "C survives var overwrite");

    /* the leaf carries its vpage allocation head in h.next */
    {
        u64 lblk; u32 lslot;
        CHECK(a_tree_locate(td.t, sd, 500, &lblk, &lslot, 0) == A_OK, "locate");
        int rc; APage* lp = a_pool_pin(pool, lblk, &rc);
        CHECK(lp != 0, "pin leaf");
        CHECK(lp->h.next != 0, "leaf vpage head present");
        a_pool_unpin(pool, lp);
    }

    tdb_close(&td);
    OK("mvcc_cow");
}

/* =====================================================================
 * t5: GC survival — values readable after forced GC, two rounds
 * ===================================================================== */
enum { GCV_N = 150, GCV_BIG = 30, GCI_N = 200, GCV_STRIDE = 16384 };

/* expect all GCV_N values to read back byte-exact through snap s */
static int gcv_expect(ATree* t, ASnap* s, const u8* arena, const u32* lens,
                     const u64* keys, const char* what){
    for (u32 i = 0; i < GCV_N; i++){
        u8 back[GCV_STRIDE]; u32 got = 0;
        int rc = a_tree_get_v(t, s, keys[i], back, sizeof back, &got);
        CHECK(rc == A_OK, "%s: key %llu get_v rc=%d", what,
              (unsigned long long)keys[i], rc);
        CHECK(got == lens[i] && memcmp(back, arena + (size_t)i*GCV_STRIDE, got) == 0,
              "%s: key %llu bytes (got %u want %u)", what,
              (unsigned long long)keys[i], got, lens[i]);
    }
    return 0;
}

static int t_gc(void){
    TDb td;
    CHECK(tdb_open(&td, "/btv5", 0xE5E5, 64) == 0, "open");
    ATree* t = td.t;

    /* two expectation arenas: orig (what pinned snapshots must read)
     * and cur (what the newest head reads after overwrites) */
    u8* orig = (u8*)malloc((size_t)GCV_N * GCV_STRIDE);
    u8* cur  = (u8*)malloc((size_t)GCV_N * GCV_STRIDE);
    u32* olens = (u32*)malloc(GCV_N * sizeof(u32));
    u32* clens = (u32*)malloc(GCV_N * sizeof(u32));
    u64* keys  = (u64*)malloc(GCV_N * sizeof(u64));
    u64* ikeys = (u64*)malloc(GCI_N * sizeof(u64));
    CHECK(orig && cur && olens && clens && keys && ikeys, "arenas");
    ARng r = a_rng_seed(g_seed, 0xE5);
    for (u32 i = 0; i < GCV_N; i++){
        keys[i] = 1000 + i;
        olens[i] = (i < GCV_BIG) ? 5000 + (i * 137) % 4000 : 64 + i % 192;
        gen_bytes(&r, orig + (size_t)i*GCV_STRIDE, olens[i]);
    }
    memcpy(cur, orig, (size_t)GCV_N * GCV_STRIDE);
    memcpy(clens, olens, GCV_N * sizeof(u32));
    for (u32 i = 0; i < GCI_N; i++) ikeys[i] = 5000 + i;

    u64 tx = 0;
    for (u32 i = 0; i < GCV_N; i++){
        tx++;
        CHECK(a_tree_insert_v(t, tx, keys[i], orig + (size_t)i*GCV_STRIDE,
                              olens[i]) == A_OK, "seed var %u", i);
    }
    for (u32 i = 0; i < GCI_N; i++){
        tx++;
        CHECK(a_tree_insert(t, tx, ikeys[i], (u64)i*11+3, 0) == A_OK,
              "seed inl %u", i);
    }
    ASnap* smid = a_tree_snap_at(t, GCV_N);
    CHECK(smid != 0, "mid snap");
    smid->pins++;
    ASnap* slast = a_tree_snap_latest(t);
    CHECK(slast != 0 && slast->tx == tx, "last snap");
    slast->pins++;

    /* wiring: the exact live set the merged mark derives (btree.c note) */
    u64 roots[1024];
    u32 nroots = collect_live_vpages(t, roots, 1024);
    CHECK(nroots > 0, "collected live vpages");
    roots_add(td.db, roots, nroots);

    /* forced GC round 1: the mid-run mark/sweep (drop beyond retention,
     * mark from every retained snapshot + the registered vpage roots,
     * discard non-live, rebuild the freelist). NOTE: a_db_checkpoint is
     * deliberately NOT used here: its flush_all stamps the pool CRC at
     * page offset 8..12 (ANodeHdr.crc), which ALIASES
     * AVPageHdr.{n_used,n_live} and destroys every dirty vpage header —
     * the vpage.c x pool.c flush-CRC aliasing bug is wave-1A/2D's known
     * gap ("pool magic/CRC awareness for VPG pages is a later wave",
     * vpage.c header) and is flagged in the 1B report. The mid-run GC
     * exercises the full mark/discard/freelist machinery without the
     * flush path. */
    u64 cor0 = a_db_corruptions(td.db);
    u64 fl0 = a_db_freelist_n(td.db);
    a_db_gc(td.db);
    CHECK(a_db_corruptions(td.db) == cor0, "no new corruptions");
    u64 fl1 = a_db_freelist_n(td.db);
    CHECK(fl1 > fl0, "sweep ran: freelist %llu -> %llu",
          (unsigned long long)fl0, (unsigned long long)fl1);

    CHECK(gcv_expect(t, slast, orig, olens, keys, "post-gc1") == 0,
          "post-gc1 var values");
    for (u32 i = 0; i < GCI_N; i++){
        u64 v = 0;
        CHECK(a_tree_get(t, slast, ikeys[i], &v) == A_OK, "post-gc1 inline %u", i);
        CHECK(v == (u64)i*11+3, "post-gc1 inline value %u", i);
    }
    CHECK(a_tree_count(t, slast) == GCV_N + GCI_N, "post-gc1 count");
    CHECK(gcv_expect(t, smid, orig, olens, keys, "post-gc1-mid") == 0,
          "post-gc1 mid values");
    /* the mid snapshot predates the inline keys */
    CHECK(a_tree_count(t, smid) == GCV_N, "mid count %llu",
          (unsigned long long)a_tree_count(t, smid));

    /* post-GC writes: allocations now pop the rebuilt freelist */
    u8 fresh[700]; gen_bytes(&r, fresh, sizeof fresh);
    for (u32 i = 0; i < 30; i++){
        tx++;
        CHECK(a_tree_insert_v(t, tx, 9000+i, fresh, 100 + i) == A_OK,
              "post-gc var %u", i);
        CHECK(a_tree_insert(t, tx, 9100+i, (u64)i+1, 0) == A_OK,
              "post-gc inl %u", i);
    }
    /* overwrite 20 existing keys with new payloads (fresh slots) */
    for (u32 i = 0; i < 20; i++){
        tx++;
        u32 nl = 200 + i;
        gen_bytes(&r, cur + (size_t)i*GCV_STRIDE, nl);
        clens[i] = nl;
        CHECK(a_tree_insert_v(t, tx, keys[i], cur + (size_t)i*GCV_STRIDE, nl)
              == A_OK, "overwrite %u", i);
    }
    ASnap* snew = a_tree_snap_latest(t);
    CHECK(snew != 0, "snap new");
    snew->pins++;

    CHECK(gcv_expect(t, snew, cur, clens, keys, "post-more-writes") == 0,
          "post-more-writes values");
    for (u32 i = 0; i < 30; i++){
        u8 back[256]; u32 got = 0;
        CHECK(a_tree_get_v(t, snew, 9000+i, back, sizeof back, &got) == A_OK,
              "new key %u", i);
        CHECK(got == 100 + (u32)i && memcmp(back, fresh, got) == 0,
              "new key bytes %u", i);
    }
    /* pinned snapshots still read the ORIGINAL bytes after overwrites */
    CHECK(gcv_expect(t, smid, orig, olens, keys, "mid-after-overwrites") == 0,
          "mid after overwrites");
    CHECK(gcv_expect(t, slast, orig, olens, keys, "last-after-overwrites") == 0,
          "last after overwrites");

    /* forced GC round 2: sweep again after re-registering the set */
    roots_del(td.db, roots, nroots);
    u64 roots2[1024];
    u32 nroots2 = collect_live_vpages(t, roots2, 1024);
    CHECK(nroots2 > 0, "recollected live vpages %u", nroots2);
    roots_add(td.db, roots2, nroots2);
    a_db_gc(td.db);
    CHECK(a_db_corruptions(td.db) == cor0, "no new corruptions round 2");
    CHECK(gcv_expect(t, snew, cur, clens, keys, "post-gc2") == 0,
          "post-gc2 values");
    CHECK(gcv_expect(t, smid, orig, olens, keys, "post-gc2-mid") == 0,
          "post-gc2 mid values");
    CHECK(gcv_expect(t, slast, orig, olens, keys, "post-gc2-last") == 0,
          "post-gc2 last values");
    roots_del(td.db, roots2, nroots2);

    free(ikeys); free(keys); free(clens); free(olens); free(cur); free(orig);
    tdb_close(&td);
    OK("gc_survival");
}

/* ===================================================================== */

/* =====================================================================
 * alpha-storage-25: a COMMITTING scan callback must not lose the
 * walked snapshot. The leaf callback is caller code; one commit per
 * row crosses nsnaps >= gc_next and runs the retention GC inside the
 * walk — pre-fix the unpinned walked snap was freed and its pages
 * swept into the freelist, where the callback's own COW commits
 * recycled them under the walk (foreign rows / corrupt pins from the
 * stale descent stack). The scan must deliver the model exactly.
 * ===================================================================== */

#define SCN_N 300

typedef struct SCtx {
    ADb*  db;
    u64   walked_tx;
    u8    seen[SCN_N + 1];
    u32   nrows;
    u32   ncommits;
    int   bad;
} SCtx;

static int scan_commit_row(void* ctx, u64 k, u64 v){
    SCtx* m = (SCtx*)ctx;
    if (k < 1 || k > SCN_N){ m->bad |= 1; return 0; }   /* foreign row */
    if (v != k * 10){ m->bad |= 2; return 0; }           /* recycled bytes */
    if (m->seen[k]){ m->bad |= 4; return 0; }            /* duplicate */
    m->seen[k] = 1;
    m->nrows++;
    /* one out-of-model-range commit per row: crosses the gc_next
     * threshold and runs the auto-GC retention pass mid-walk */
    AWalOp op; memset(&op, 0, sizeof op);
    op.op = AWAL_PUT;
    op.k  = 0xF000000000000000ull + (u64)m->ncommits;
    op.v  = 1;
    u64 tx;
    if (a_db_commit(m->db, 1, &op, &tx) != A_OK){ m->bad |= 8; return 0; }
    if (tx <= m->walked_tx) m->bad |= 8;                 /* tx must advance */
    m->ncommits++;
    return 0;
}

static int t_scan_commit_cb(void){
    TDb td;
    /* retain=2 + the default gc_next re-arm: the FIRST callback commit
     * already runs the retention GC mid-walk */
    CHECK(tdb_open(&td, "/btv7", 0xE7E7, 2) == 0, "open");
    /* the model: keys 1..300 at k*10, in <=32-op commits */
    for (u32 base = 0; base < SCN_N; base += 32){
        AWalOp ops[32]; memset(ops, 0, sizeof ops);
        u32 n = 0;
        for (u64 k = base + 1; k <= base + 32 && k <= SCN_N; k++){
            ops[n].op = AWAL_PUT; ops[n].k = k; ops[n].v = k * 10; n++;
        }
        u64 tx;
        CHECK(a_db_commit(td.db, n, ops, &tx) == A_OK, "model commit %u", base);
    }
    SCtx m; memset(&m, 0, sizeof m);
    m.db = td.db;
    m.walked_tx = a_db_latest_tx(td.db);
    /* resolve a NON-head snap (asof = the last model commit): the
     * walked snap is never the retention-protected list front once the
     * callbacks start committing */
    CHECK(a_db_scan(td.db, 1, SCN_N, m.walked_tx,
                     scan_commit_row, &m) == A_OK, "scan rc");
    CHECK(m.nrows == SCN_N, "walk delivered every row exactly once (%u)",
          m.nrows);
    CHECK(m.bad == 0, "model violated (bad=%d rows=%u commits=%u)",
          m.bad, m.nrows, m.ncommits);
    CHECK(m.ncommits == SCN_N, "every row committed once (%u)", m.ncommits);
    /* post-walk: the walked state still reads its own bytes */
    for (u64 k = 1; k <= SCN_N; k += 37){
        u64 v = 0;
        CHECK(a_db_get(td.db, k, &v, m.walked_tx) == A_OK && v == k * 10,
              "asof read after the walk (k=%llu)", (unsigned long long)k);
    }
    tdb_close(&td);
    OK("scan over a committing callback: the snap survives the walk");
}

static int t_bloom_gate(void){
    /* ============ 0.0.2 β-1 (item 6): the bloom gate ============
     * The plan's gate: miss-path reads skip the B+Tree descent >=
     * 60%. Measured on a COLD pool (fresh pools over the same
     * populated file): the control arm's miss-path gets descend and
     * load every leaf once; the armed arm's bloom-absent gets pin
     * NOTHING. Skip rate = 1 - armed_loads/control_loads. Correctness
     * law asserted with it: every PRESENT key still reads exact
     * (the arm seeded the retained keys; the 1% FPR falls through to
     * the descent), and knob-off is the control byte-for-byte. */
    const char* dirs[2] = { "/bt-bloom-ctl", "/bt-bloom-on" };
    u64 loads[2] = {0,0};
    u64 bad = 0;
    for (int arm = 0; arm < 2; arm++){
        if (arm) setenv("ALECTO_BTREE_BLOOM","1",1);
        else     setenv("ALECTO_BTREE_BLOOM","0",1);
        AEnv* e = a_env_sim_new(g_seed + (u64)arm, 0xBL);
        ADbCfg cfg; memset(&cfg, 0, sizeof cfg);
        cfg.pool_pages = 64;               /* COLD: the tree overflows it */
        cfg.retain_versions = 4;
        cfg.ckpt_wal_bytes = 1ull<<40;
        ADb* db = a_db_open(e, dirs[arm], &cfg);
        if (!db){ a_env_free(e); return 1; }
        /* populate: 4000 sequential keys through the commit path, then
         * CHECKPOINT so the reopen seeds from the durable tree (the
         * sim fs persists across close — the same env serves both
         * opens; the reopen's fresh pool is the cold measurement) */
        AWalOp ops[A_MAX_OPS];
        /* populate the EVEN keys 2..4000 — the miss path probes the
         * interleaved ODD keys, so the descents touch EVERY leaf of
         * the tree (a one-sided absent range maps to a single leaf
         * and measures nothing) */
        for (u64 base = 2; base <= 4000; base += 2*A_MAX_OPS){
            u32 n = 0;
            while (n < A_MAX_OPS && base + 2*n <= 4000){
                memset(&ops[n], 0, sizeof ops[n]);
                ops[n].op = AWAL_PUT; ops[n].k = base + 2*n; ops[n].v = base + 2*n;
                n++;
            }
            u64 tx;
            if (a_db_commit(db, n, ops, &tx)!=A_OK){ a_db_close(db); a_env_free(e); return 1; }
        }
        if (a_db_checkpoint(db)!=A_OK){ a_db_close(db); a_env_free(e); return 1; }
        a_db_close(db);
        /* the cold reopen: a 16-slot pool — SMALLER than the ~24-page
         * tree, so the control arm's descents thrash it (real miss-path
         * loads) while the armed arm's bloom-absent gets pin nothing */
        ADbCfg cfg2 = cfg;
        cfg2.pool_pages = 16;
        ADb* db2 = a_db_open(e, dirs[arm], &cfg2);
        if (!db2){ a_env_free(e); return 1; }
        if (a_db_recover(db2)!=A_OK){ a_db_close(db2); a_env_free(e); return 1; }
        APool* pool = a_db_tree(db2)->pool;
        u64 l0 = a_pool_stat_load(pool);
        u64 miss = 0;
        for (u64 k = 1; k <= 4001; k += 2){
            u64 v;
            if (a_db_get(db2, k, &v, 0)==A_OK) bad++;    /* absent ODD keys
                                                          * must NOT hit */
            miss++;
        }
        loads[arm] = a_pool_stat_load(pool) - l0;
        /* correctness: every PRESENT (even) key reads exact on both
         * arms — the armed bloom's seed + feed keep them true */
        for (u64 k = 2; k <= 4000; k += 2){
            u64 v;
            if (a_db_get(db2, k, &v, 0)!=A_OK || v != k) bad++;
        }
        printf("   arm %d: %llu miss-path gets, loads=%llu\n",
               arm, (unsigned long long)miss, (unsigned long long)loads[arm]);
        a_db_close(db2);
        a_sim_fs_destroy(e);
        a_env_free(e);
    }
    unsetenv("ALECTO_BTREE_BLOOM");
    double skip = loads[0] ? 1.0 - (double)loads[1]/(double)loads[0] : 0;
    printf("   descent skip: %.1f%% (armed loads %llu vs control %llu)\n",
           skip*100.0, (unsigned long long)loads[1], (unsigned long long)loads[0]);
    if (bad){ printf("   FAIL: %llu wrong answers\n", (unsigned long long)bad); return 1; }
    if (!(skip >= 0.60)){ printf("   FAIL: skip < 60%%\n"); return 1; }
    return 0;
}

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 10);

    typedef int (*TFn)(void);
    static const struct { const char* name; TFn fn; } T[] = {
        { "vpage_contract_smoke", t_ref_vpage },
        { "delete_noop_churn",   t_delete_noop },
        { "mixed_inline_var",    t_mixed },
        { "snapshot_roundtrip",  t_snapshots },
        { "delete_var",          t_delete },
        { "mvcc_cow",            t_mvcc_cow },
        { "gc_survival",         t_gc },
        { "scan_commit_cb",      t_scan_commit_cb },
        { "bloom_gate",          t_bloom_gate },
    };
    const int total = (int)(sizeof T / sizeof T[0]);
    int failed = 0;
    for (int i = 0; i < total; i++){
        printf("== %s\n", T[i].name);
        if (T[i].fn()) failed++;
        else printf("-- %s passed\n", T[i].name);
    }
    printf("test_btree_vals: %d/%d passed\n", total - failed, total);
    return failed ? 1 : 0;
}
