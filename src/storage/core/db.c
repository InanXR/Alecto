/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "db.h"
#include "vpage.h"
#include <time.h>
#include "probe.h"
#include "crc32c.h"
#include <sys/stat.h>   /* mkdir: standalone db dirs on real envs */

typedef struct AGcRoot AGcRoot;   /* GC extra-root registry (defined below) */

/* 0.0.2 β-1 (item 11): the group-commit autopilot's window + the
 * commit-start clock (the law block at a_db_commit's tail) */
#define A_AP_WINDOW 512u
static u64 g_commit_t0_us;

struct ADb {
    AEnv* env;
    char  dir[240];
    ADbCfg cfg;
    AFile dfile;        /* data file: meta slots 0/1, tree blocks from 2 */
    APool* pool;
    ATree* tree;
    AWal*  wal;         /* NULL in raft mode */
    u64  meta_gen;
    u64  ckpt_tx;
    u64  last_tx;
    u64  ver_seq;      /* local monotonic MVCC version (raft mode) */
    AGcRoot* gc_roots; /* module-owned page runs (vector/fts/graph) */
    u64  wal_bytes_at_ckpt;
    u64  corruptions;
    /* ---- 0.0.2 β-1 (item 2): recovery 2.0 state ---- */
    u8   replay_gc;      /* set DURING the replay cadence GC: defer the
                          * freelist rebuild (the [ckpt_top, alloc_top)
                          * range walk grows with alloc_top over a long
                          * tail — one rebuild at the recovery-end full
                          * GC covers it) */
    u8   recover_ckpt;   /* checkpoint at recovery end (snapshot
                          * checkpoints: bounds the NEXT tail; the
                          * restore path opts out — its image must not
                          * be mutated, backup.h's law) */
    u8   fpw;           /* A8: full-page-writes at checkpoint (the
                          * torn-page frames; ALECTO_DB_FPW, default
                          * off — byte-identity for every existing
                          * battery) */
    u8   cleaner_on;    /* A9: the paced dirty-flush page cleaner */
    u64  ckpt_budget;  /* A9: cfg->ckpt_wal_bytes captured (avoid div0) */
    /* ---- 0.0.2 β-1 (item 11): the group-commit autopilot ---- */
    u8   autopilot;     /* 1 = group_ops adapts (no explicit claim) */
    u32  ap_count;      /* commits left in the adjustment window */
    u64  ap_flush_us;   /* EWMA of the durability barrier's cost */
    u64  ap_gap_us;     /* EWMA of the inter-commit arrival gap */
    u64  ap_last_us;    /* the previous commit's completion time */
    u64  gc_next;        /* v2.1: next commit-side auto-GC threshold;
                          * backs off exponentially while snapshots are
                          * pinned (or the mark aborts) so the trigger
                          * cannot storm every commit */
    u8   meta_slot;      /* slot holding current gen */
    /* ---- ALPHA-PLAN B1: the group-commit batch ---- */
    u32  group_ops;      /* max ops per a_db_commit (knob, [32,128]) */
    u8   coalesce;       /* within-batch PUT-run coalescing on/off */
    /* ---- ALPHA-PLAN A2: the maintenance tick cadence ---- */
    u64  gc_ticks;       /* a_db_maintenance_tick calls */
    u64  gc_runs;        /* ticks that actually ran the incremental GC */
    /* ---- alpha TTL mission: the expiry engine (db.h's law block) ---- */
    /* the prune-hook slot count: ONE PER INDEX KIND (a table can carry
     * vector AND fts — the hybrid law; the single-slot watch let an fts
     * registration overwrite the vector's — the prune test caught it) */
#define A_TTL_WATCH_MAX 2u
    struct {
        u64  band;        /* a_sql_band(table_id) — the row-key prefix  */
        u64  tid16;       /* table_id & 0xFFFF — the side-key salt      */
        u32  ttl;         /* the table default (a_ttl_put ttl==0)      */
        u32  _pad;
        /* the prune hooks: ONE SLOT PER INDEX KIND (a table can carry
         * vector AND fts — the hybrid law); a_ttl_watch appends, the
         * sweeper fires every slot in order */
        void* watch[A_TTL_WATCH_MAX];
        int (*watch_del[A_TTL_WATCH_MAX])(void*, u64);
    } ttl_tab[16];
    u32  ttl_n;          /* registered TTL tables (0 = the filter is a
                          * no-op — every existing battery) */
    u64  ttl_clock;      /* the VIRTUAL clock (ttl_virtual) / unused    */
    u8   ttl_virtual;    /* 1 = ttl_clock pinned (tests); else realtime */
    u64  ttl_swept;      /* cumulative physically-swept rows           */
    u64  ttl_sweep_fails;/* sweep batches refused; the next tick retry  */
    void (*ttl_sink)(void* sink_ctx, u8 wal_op, u64 k, u64 v);
    void* ttl_sink_ctx;  /* raft-mode replicated deletes (catalog.c's
                          * a_node_client_submit adapter); NULL = the
                          * standalone in-db commit path only          */
    /* ---- alpha triggers mission: the commit hook (db.h's law) ---- */
    ADbTrigHook trig_fn;
    void* trig_ctx;
};

/* ===================== ALPHA-PLAN B1: group commit ======================
 * The v2.1.2 commit shape was one WAL record + one flush barrier per
 * a_db_commit call, and every caller chunked at A_MAX_OPS=32 — the
 * README's "32 ops/flush". On fsync-expensive storage that is 32 ops
 * per fdatasync, and the barrier dominates: this host's SMR spinner
 * (ST1000LM035) measured ~10 durable flushes/s under sustained load —
 * 326 durable writes/s at 32 ops/flush (the baseline table in the
 * landing commit). B1 grows the GROUP (the flush unit) to a knob:
 * a_db_commit accepts up to db->group_ops ops (ALECTO_WAL_GROUP_OPS,
 * clamp [A_MAX_OPS, A_WAL_GROUP_MAX=128], default measured below) and
 * amortizes ONE durability barrier over the whole group.
 *
 * THE SHAPE: ops beyond the WAL record cap (A_MAX_OPS — a FORMAT
 * constant shared with raft entries, unchanged) ride MULTIPLE records
 * under ONE tx id, then one a_wal_flush. The WAL format is untouched:
 * every record is still a <=32-op CRC-framed record; replay applies
 * them in order at the same tx and btree.c's equal-tx chaining
 * (snap_pred: "within an equal-tx batch, the front-most snap is the
 * newest-created") folds the chunk sequence into exactly the snapshot
 * chain one monolithic apply would produce.
 *
 * THE ATOMICITY LAW (scope note 1, binding — v2.1.2 B2's crown jewel):
 * the BATCH is the atomicity unit. The caller is acked (A_OK) only
 * after the single barrier covers every record of the group, so an
 * acked batch always replays whole. A crash or flush failure mid-group
 * leaves an unacked prefix that may legally replay (the engine-15
 * discipline: a gap in the tx sequence is legal, a duplicate is not —
 * the id is BURNED on any failure after the first staged record so a
 * retry can never manufacture a second record set under the same tx).
 * ACROSS-BATCH coalescing is FORBIDDEN: every a_db_commit is its own
 * group with its own barrier; nothing from an acked batch is ever
 * deferred, merged or dropped into a later one.
 *
 * WITHIN-BATCH COALESCING (scope note 1): a maximal run of >= 2
 * CONSECUTIVE AWAL_PUT ops with the same key inside ONE batch
 * collapses to the run's last op (last-wins). Proofs:
 *  (1) FINAL STATE: PUT k=a; PUT k=b applied at one tx leaves k=b
 *      either way — the run's earlier writes are overwritten inside
 *      the same atomic unit; no reader can observe between them (the
 *      batch commits as one).
 *  (2) AS OF: a_tree_snap_at returns the newest-created snapshot at
 *      or below tx — the last op of the batch's tx — so AS OF <tx>
 *      reads k=b with or without the intermediate versions. The
 *      dropped intermediate snapshots were same-tx shadows, visible
 *      to nothing but the retention count, which only shrinks.
 *  (3) REPLAY: the WAL holds the coalesced op list; replay and the
 *      live apply run the identical list, so recovered state and live
 *      state converge exactly as before (db_apply_ops and
 *      wal_replay_cb consume the same bytes).
 *  (4) SCOPE: DEL and NOOP runs are never touched (a DEL of a
 *      just-PUT key has observable found-flag semantics in callers,
 *      and NOOP is the v2.1.1 replay-compat marker); only
 *      PUT-after-PUT on one key, the exact shape scope note 1 names.
 * The pre-coalescing double-replay probe (test_wal_perf [4]) proves
 * (1)-(3) mechanically: the same op stream with and without a run
 * lands byte-equal trees, and the coalesced WAL replays the run once.
 * ALECTO_WAL_COALESCE=0 is the bisection disarm. */
#define A_WAL_GROUP_MAX   128u
#define A_WAL_GROUP_DEF   128u    /* the measured winner on THIS host:
                                  * tmpfs 96.5K->97K/s (flat, barrier
                                  * cheap), SMR 326->1,254/s at 4x fewer
                                  * barriers — the fsync-bound disk owns
                                  * the vote; the landing commit carries
                                  * the full 32/64/128 table. The SMR
                                  * caveat: on SMR media bigger flushes
                                  * are strictly better while the
                                  * barrier costs ~90ms; on flash/tmpfs
                                  * the curve is flat and any value
                                  * >=64 saturates the apply path. */

/* run-length coalescer: returns the effective op count, writes the
 * surviving ops to out (caller-sized n_ops). */
static u32 db_coalesce_batch(u32 n, const AWalOp* ops, AWalOp* out){
    u32 w = 0, i = 0;
    while (i < n){
        if (ops[i].op == AWAL_PUT){
            u32 j = i;
            while (j + 1 < n && ops[j+1].op == AWAL_PUT &&
                   ops[j+1].k == ops[i].k)
                j++;                      /* the maximal consecutive run */
            out[w++] = ops[j];            /* last op: last-wins */
            i = j + 1;
        } else {
            out[w++] = ops[i++];
        }
    }
    return w;
}

/* ---------- meta slots ---------- */
/* A8: AMeta._pad bit 0 = the checkpoint that wrote this meta armed the
 * FPW spike; a 0.0.2 reader runs the repair pass before the open-GC.
 * Old readers CRC the whole struct (recomputed — compatible) and
 * ignore _pad exactly as before. */
#define A_META_FPW 1u
static int meta_read(ADb* db, u32 slot, AMeta* m){
    u8* buf = (u8*)a_env_alloc2(db->env, A_PAGE_SIZE);
    if (!buf) return A_ERR_NOMEM;
    int rc = db->env->file_read(db->env, &db->dfile, slot, buf);
    if (rc==A_OK){
        AMeta tmp; memcpy(&tmp, buf, sizeof tmp);
        u32 crc = tmp.crc; tmp.crc = 0;
        if (tmp.magic==A_MAGIC_META && a_crc32c(&tmp,sizeof tmp)==crc){
            *m = tmp;
        } else rc = A_ERR_CORRUPT;
    }
    free(buf);
    return rc;
}
static int meta_write(ADb* db, u32 slot, u64 gen, u64 ckpt_tx, u64 root, u32 depth){
    AMeta m; memset(&m,0,sizeof m);
    m.magic=A_MAGIC_META; m.gen=gen; m.ckpt_tx=ckpt_tx; m.root=root; m.depth=depth;
    m._pad = db->fpw ? A_META_FPW : 0;             /* A8: the format bit */
    m.crc = a_crc32c(&m, sizeof m);
    u8* buf = (u8*)a_env_alloc2(db->env, A_PAGE_SIZE);
    if (!buf) return A_ERR_NOMEM;
    memset(buf,0,A_PAGE_SIZE);
    memcpy(buf,&m,sizeof m);
    int rc = db->env->file_write(db->env, &db->dfile, slot, buf);
    if (rc==A_OK) rc = db->env->file_flush(db->env, &db->dfile);
    free(buf);
    return rc;
}

/* ---------- mark/sweep GC over the block range ---------- */
typedef struct MarkCtx { AHMap* live; } MarkCtx;

/* ---- GC extra-root registry (v2) ----
 * Modules that own pool-allocated pages outside the btree (vector index
 * pages, inverted-index blocks, graph overlays) register their roots
 * here; the mark phase walks them exactly like snapshot roots. A root is
 * (block, n_pages): a CONTIGUOUS run of raw pages — the module owns the
 * layout and re-registers on growth. Unregister at module close or the
 * sweep reclaims live pages (loud corruption, never silent: see
 * DEBUGGING.md "GC liveness proof"). */
struct AGcRoot {
    u64      block;
    u32      n_pages;
    AGcRoot* next;
};

int  a_gc_root_add(ADb* db, u64 block, u32 n_pages);
int  a_gc_root_del(ADb* db, u64 block);
/* enumerate: cb returns 0 to continue, nonzero stops the walk */
int  a_gc_roots(ADb* db, int (*cb)(void*, u64 block, u32 n_pages), void* ctx);

static int g_mark_failed;   /* mark hit an unreadable/garbage page: the
                              * sweep must be aborted, or freed-live pages
                              * leak other keys' values into this tree */

/* vpage cell decode — the frozen bit-63 locator layout (btree.c's av_*
 * mirrors; the encoding contract is vpage.c's) */
static inline u64 db_av_blk(u64 cell){ return cell & 0xFFFFFFFFFFull; }
static inline u32 db_av_slot(u64 cell){ return (u32)((cell >> 40) & 0xFFFF); }

static void mark_node(APool* pool, AHMap* live, u64 blk, u32 depth){
    /* iterative mark; skips already-marked shared subtrees.
     * The stack MUST be dynamic: a fixed 64-entry stack silently dropped
     * children of wide inner nodes (~250 fanout), the sweep then freed LIVE
     * pages, and recycled blocks corrupted old snapshots — intermittent,
     * tree-width-dependent divergence. */
    u64* stack_blk = (u64*)malloc(64*sizeof(u64));
    u32* stack_d = (u32*)malloc(64*sizeof(u32));
    size_t cap = 64; int sp = 0;
    /* v2.1.2 (bug-hunt engine-37): the allocation-failure path just
     * returned — the snapshot contributed NOTHING to the live set and
     * db_gc_internal still swept with the incomplete mark: the sweep
     * freed LIVE pages and handed them to fresh COW writes (the exact
     * amplification the guarded paths below document). Same abort law
     * as every other mark failure: g_mark_failed, sweep nothing. */
    if (!stack_blk || !stack_d){
        free(stack_blk); free(stack_d);
        g_mark_failed = 1;
        return;
    }
    if (depth==0){ free(stack_blk); free(stack_d); return; }
    stack_blk[sp]=blk; stack_d[sp]=depth; sp++;
    static u64 mk_pops = 0;
    while (sp){
        u64 b=stack_blk[--sp]; u32 d=stack_d[sp];
        if (a_debug && (++mk_pops & 0x3FFFF)==0)
            fprintf(stderr, "[mark] pops=%llu blk=%llu d=%u sp=%d cap=%zu live=%zu\n",
                (unsigned long long)mk_pops, (unsigned long long)b, d, sp, cap,
                (size_t)0);
        if (b >= (1ull<<40)){
            g_mark_failed = 1;   /* garbage child pointer: corruption */
            continue;
        }
        if (a_hmap_get(live, b, NULL)==A_OK) continue;   /* shared & marked */
        /* v2.1.2 (bug-hunt BUG-U7): the mark's live-set insert can
         * fail under OOM — the hmap grows by doubling and the realloc
         * is the failure point. Ignoring it marked NOTHING for this
         * subtree while the walk continued: the sweep then freed LIVE
         * blocks (unmarked = dead). The same abort law as an
         * unreadable page: fail the mark, sweep nothing. */
        if (a_hmap_put(live, b, 1)!=A_OK){ g_mark_failed = 1; }
        int rc; APage* pg = a_pool_pin(pool, b, &rc);
        if (!pg){
            /* An unreadable page inside a RETAINED snapshot's tree must
             * abort the GC: skipping it unmarks its whole subtree, the
             * sweep frees LIVE pages, and reallocation leaks other keys'
             * values into this key's storage — a single bitflip amplified
             * into cluster-wide corruption. */
            g_mark_failed = 1;
            continue;
        }
        if (d==1 && pg->h.next){
            /* v2.1 fix for the var-vpage GC gap: a live leaf's bit-63
             * cells name vpage head blocks (+ their continuation
             * chains) — the sweep must never free them. Unreadable at
             * any link fails the whole mark (sweep nothing).
             *
             * The h.next gate is the encoding contract: leaf_vput sets
             * h.next to the vpage allocation head on the first indirect
             * value, and clone/split carry it — a leaf with bit-63
             * cells ALWAYS has h.next != 0. Plain-u64 trees (the blob
             * store's chunk rows carry ARBITRARY content words — bit 63
             * is just content) always have h.next == 0, and reading
             * their values as locators chased garbage heads into mark
             * aborts: every GC after the first bit-63 chunk word
             * failed, reclaim stopped, and the DST's block budget
             * collapsed under it. */
            for (u32 i = 0; i < pg->h.n; i++){
                u64 cell = an_vals(pg)[i];
                if (cell >> 63){
                    if (!a_vpage_mark(pool, live, db_av_blk(cell),
                                      (u16)db_av_slot(cell))){
                        g_mark_failed = 1;
                    }
                }
            }
        }
        if (d>1){
            size_t need = (size_t)sp + 1 + pg->h.n;
            if (need > cap){
                size_t nc = cap;
                while (nc < need) nc *= 2;
                u64* nb = (u64*)realloc(stack_blk, nc*sizeof(u64));
                u32* nd = (u32*)realloc(stack_d, nc*sizeof(u32));
                if (nb) stack_blk = nb;
                if (nd) stack_d = nd;
                if (nb && nd) cap = nc;
                /* on oom the cap stays: pushes below are guarded by sp<cap */
                need = cap;
            }
            if ((size_t)sp < cap){ stack_blk[sp]=pg->h.next; stack_d[sp]=d-1; sp++; }
            for (u32 i=0;i<pg->h.n && (size_t)sp<cap;i++){ stack_blk[sp]=an_vals(pg)[i]; stack_d[sp]=d-1; sp++; }
        }
        a_pool_unpin(pool, pg);
    }
    free(stack_blk); free(stack_d);
}

static void sweep_cb(void* ctx, u64 key, u64 val){
    (void)key; (void)val;
    ADb* db = (ADb*)ctx;
    (void)db;
}

/* full=1 (checkpoint/recovery): reclaim any non-live block in [2, top).
 * full=0 (mid-run): only reclaim non-live blocks >= ckpt_top — blocks the
 * durable checkpoint may still reference are frozen until the next
 * checkpoint flips a new meta. */
static void db_gc_internal(ADb* db, int full){
    struct timespec g0, g1;
    if (getenv("SIMPROG")) clock_gettime(CLOCK_MONOTONIC, &g0);
    /* 1. drop old unpinned snapshots beyond retention */
    u32 kept = 0;
    ASnap* s = db->tree->snaps;
    while (s){
        ASnap* next = s->next;
        /* Branch-band snaps (tx >= 0x8000..., include/branch.h) are pinned
         * by branch.c and managed by branch lifetime — they must not
         * consume mainline retention slots (63 branches x 2 pins would
         * starve a retain_versions=32 mainline window to zero). */
        if (s->tx >= 0x8000000000000000ull){ s = next; continue; }
        /* v2.1.2 (engine-50): a pinned snapshot is kept unconditionally
         * (the drop path requires pins==0) but must NOT consume the
         * mainline retention budget — pinned snaps used to starve a
         * retain_versions window and drop the unpinned mainline early. */
        if (s->pins){ s = next; continue; }
        /* v2.1.2 (engine-12): the mainline floor — the head snap (the
         * list is tx-DESCENDING, so the head IS the latest) survives
         * even at retain_versions==0: dropping the last snapshot left
         * the next write a NULL base (the btree writers' snap_pred
         * guard falls back to t->snaps == NULL). */
        if (s == db->tree->snaps){ kept++; s = next; continue; }
        if (kept >= db->cfg.retain_versions) a_tree_drop_snap(db->tree, s);
        else kept++;
        s = next;
    }
    /* 2. mark: blocks reachable from every retained snapshot */
    if (getenv("SIMPROG")){
        clock_gettime(CLOCK_MONOTONIC, &g1);
        fprintf(stderr, "[gc] phase1(retain) took %lld us, snaps now=%u\n",
            (long long)((g1.tv_sec-g0.tv_sec)*1000000 + (g1.tv_nsec-g0.tv_nsec)/1000),
            db->tree->nsnaps);
        g0 = g1;
    }
    AHMap* live = a_hmap_new(1024);
    if (!live) return;
    g_mark_failed = 0;
    for (ASnap* s2 = db->tree->snaps; s2; s2 = s2->next)
        mark_node(db->pool, live, s2->root, s2->depth);
    for (AGcRoot* r = db->gc_roots; r; r = r->next){
        for (u32 i = 0; i < r->n_pages; i++){
            u64 b = r->block + i;
            if (b >= (1ull<<40)){ g_mark_failed = 1; continue; }
            if (a_hmap_get(live, b, NULL)==A_OK) continue;
            /* v2.1.2 (bug-hunt BUG-U7): the mark's live-set insert can
         * fail under OOM — the hmap grows by doubling and the realloc
         * is the failure point. Ignoring it marked NOTHING for this
         * subtree while the walk continued: the sweep then freed LIVE
         * blocks (unmarked = dead). The same abort law as an
         * unreadable page: fail the mark, sweep nothing. */
        if (a_hmap_put(live, b, 1)!=A_OK){ g_mark_failed = 1; }
            int rc; (void)rc;
            APage* pg = a_pool_pin(db->pool, b, &rc);
            if (!pg){ g_mark_failed = 1; continue; }
            a_pool_unpin(db->pool, pg);
        }
    }
    if (g_mark_failed){
        /* cannot prove anything unreachable: sweep nothing, reclaim nothing */
        a_hmap_free(live);
        db->corruptions++;
        if (getenv("SIMPROG"))
            fprintf(stderr, "[gc] mark hit unreadable pages: sweep aborted\n");
        return;
    }
    /* 3. sweep */
    if (getenv("SIMPROG")){
        clock_gettime(CLOCK_MONOTONIC, &g1);
        fprintf(stderr, "[gc] phase2(mark) took %lld us, top=%llu\n",
            (long long)((g1.tv_sec-g0.tv_sec)*1000000 + (g1.tv_nsec-g0.tv_nsec)/1000),
            (unsigned long long)a_pool_alloc_top(db->pool));
        g0 = g1;
    }
    u64 top = a_pool_alloc_top(db->pool);
    u64 lo_blk = full ? 2 : 0;
    if (!full){
        u64 kt = a_pool_ckpt_top_of(db->pool);
        lo_blk = kt;
    }
    /* v2.1 fix: the discard pass walks RESIDENT slots — O(pool pages) —
     * never the [2, alloc_top) block range (a ballooned file's ceiling
     * is 2^40 and the range walk wedged every open for hours). */
    a_pool_gc_sweep(db->pool, live);
    /* ALWAYS reset before re-pushing: mid-run GCs without the reset pushed
     * the same dead block on every sweep — freelist grew 476→952→1428 per
     * no-op GC (4C's repro) and a_pool_alloc handed one block to two COW
     * pages. Rebuild from the current dead set each time.
     * v2.1.2 B3 (wave 2B): the MID-RUN path keeps the below-ckpt_top
     * entries instead of resetting them — they were derived by the last
     * FULL GC, which ran after the durable meta flip, so by the freeze
     * law they are valid reuse stock until the next checkpoint (their
     * liveness cannot change mid-run: the sweep never frees below
     * ckpt_top and an allocation pops its own entry). The old reset
     * destroyed them on every mid-run GC, and with ckpt_top ==
     * alloc_top right after each checkpoint the first mid-run GC wiped
     * the whole freelist — allocations then extended the file until
     * the next checkpoint re-derived it (1B's a_db_recover wipe, still
     * live on this path; measured in the wave-2B soak: 512K blocks /
     * RSS at cap under a mid-run GC cadence + 4MB checkpoints, the
     * F5 harness wedge's mechanism). Entries >= ckpt_top are dropped
     * here and re-derived by the rebuild below: the 4C no-double-push
     * law holds for the range exactly as the reset did. */
    if (full){
        a_pool_reset_freelist(db->pool);
    } else {
        a_pool_freelist_keep_below(db->pool, lo_blk);
    }
    /* v2.1 fix: bound the freelist rebuild by the live set. The
     * enumeration is only meaningful for a SANE alloc_top (the real
     * allocation frontier); a ballooned ceiling (bit-flip class, or a
     * file written before the load-ceiling fix) makes it a trillion
     * probes. Legit churn stays far under the bound; a poisoned file
     * skips recycling and allocation bumps alloc_top — the poisoned
     * node then fails loudly at its next write, which is the correct
     * outcome for a corrupted block frontier. */
    /* v2.1 fix (round 2): bound the rebuild by the 2^32 garbage ceiling
     * — the same honest bound as the pool's load guard. The first
     * version of this gate used 256*live+64K and TRIPPED on legitimate
     * churn (the DST: top=173,815 with live=412 — fault-injection churn
     * walks hundreds of thousands of blocks with a tiny live set);
     * after the reset the freelist stayed EMPTY, allocations bumped
     * alloc_top forever, and the DST's block budget collapsed. Any
     * real frontier is far under 2^32 (the load guard now prevents
     * counter ballooning past it); 2^32-and-beyond is corruption, and
     * the empty freelist it leaves is the honest answer there. */
    if (top < (1ull<<32)){
        /* 0.0.2 (item 2): the replay cadence GC defers the freelist
         * rebuild — during a long tail's replay alloc_top grows
         * linearly and the per-cadence range walk is O(tail²/cadence);
         * the recovery-end full GC rebuilds once over the final range.
         * The B3 keep_below stock is empty during replay by
         * construction (nothing pushes until a rebuild runs), so
         * deferral loses nothing there. */
        int rec_ok = 1;
        if (!db->replay_gc){
        for (u64 b=lo_blk;b<top;b++)
            if (a_hmap_get(live, b, NULL)!=A_OK
                && !a_pool_block_pinned(db->pool, b)){
                /* v2.1.2 (engine-47): a failed push means the freelist
                 * cannot grow this pass — stop recycling (leave the rest
                 * unallocated) instead of silently dropping dead ids. */
                if (a_pool_block_push_free(db->pool, b)!=A_OK){ rec_ok = 0; break; }
            }
        }
        if (!rec_ok){
            /* half-list is worse than none — but a mid-run failure must
             * still not destroy the below-ckpt_top stock (B3): compact
             * instead of reset there (the full path has no stock to
             * keep — its range covers everything). */
            if (full) a_pool_reset_freelist(db->pool);
            else a_pool_freelist_keep_below(db->pool, lo_blk);
        }
    } else if (getenv("SIMWTCH")){
        fprintf(stderr, "[gc] freelist rebuild skipped: top=%llu "
                        "(corrupted alloc_top)\n",
                        (unsigned long long)top);
    }
    (void)sweep_cb;
    a_hmap_free(live);
    if (getenv("SIMPROG")){
        clock_gettime(CLOCK_MONOTONIC, &g1);
        fprintf(stderr, "[gc] phase3(sweep) took %lld us top=%llu\n",
            (long long)((g1.tv_sec-g0.tv_sec)*1000000 + (g1.tv_nsec-g0.tv_nsec)/1000),
            (unsigned long long)top);
    }
}

void a_db_gc(ADb* db){ db_gc_internal(db, 0); }

/* ================= ALPHA-PLAN A2: the maintenance tick ==================
 * The v2.1.2 commit-side auto-GC (a_db_commit's gc_next law) fires only
 * when a commit happens to land past the threshold — a daemon whose
 * write traffic pauses (or whose version fanout outpaces its commit
 * rate) accumulates the snapshot pile with nothing to trigger the
 * sweep. A2 lands the BACKGROUND CADENCE: a tick the daemon's main
 * loop calls on its own schedule (every pass or every N passes — the
 * caller owns the wall-clock policy; this function is cheap and
 * self-limiting).
 *
 * THE CADENCE LAW (the version-fanout axis — the same axis the
 * commit-side threshold owns):
 *   - trigger: tree->nsnaps >= db->gc_next. gc_next starts at
 *     2*retain_versions ("nsnaps exceeds retain_versions x 2" — the
 *     base law both paths share), re-arms at the steady-state floor
 *     after a productive run, and backs off exponentially while
 *     snapshots are pinned or the mark aborts — so a pinned workload
 *     cannot storm the tick either: the SAME threshold variable is
 *     shared with the commit path, and whichever fires first re-arms
 *     it. The tick therefore never runs a GC the commit path would
 *     not have run, and never skips one the law demands.
 *   - the sweep is the mid-run db_gc_internal(db, 0): the v2.1.2 B3
 *     keep_below law holds — below-ckpt_top freelist stock is frozen
 *     (never freed, never rebuilt), only [ckpt_top, alloc_top) dead
 *     blocks are reclaimed, so the tick cannot race a durable
 *     checkpoint (checkpoints advance ckpt_top and unfreeze).
 *   - gc_manual=1 hosts are skipped (the blob store's B3 contract: the
 *     host owns GC timing — the DST's determinism law).
 *   - raft mode (wal==NULL) is NOT skipped: the daemon's node db IS a
 *     raft-mode db and this tick is its only mid-run retention driver
 *     (commit-side auto-GC never fires there; the sim harnesses own
 *     their sweep timing precisely because they never call this).
 *   - reporting: the tick re-arms gc_next (the sys.gc surface's
 *     gc_next row) and its work is visible in sys.gc's nsnaps/freelist
 *     feeders; the per-tick counters below are exported for the
 *     operability agent's /metrics wiring (the sysviews' metric set is
 *     pinned by tests/test_sysviews.c this wave — noted wiring need).
 *     /METRICS NAMES (the wire note, matching http.c's convention — the
 *     operability agent deferred these to A2): alecto_gc_ticks_total
 *     (counter) = a_db_gc_ticks, alecto_gc_runs_total (counter) =
 *     a_db_gc_runs — the exact name their honest-gap note reserved;
 *     alecto_wal_flushes_total (counter) = a_wal_flushes for B1.
 */
/* alpha TTL mission: the sweeper rides this tick (forward decl — the
 * engine section sits below). Gated on ttl_n internally: dbs with no
 * registered TTL tables (every pre-feature battery) execute one taken
 * branch and nothing else — byte-identical by construction. The sweep
 * runs even under gc_manual=1: it is NOT the version GC, it is the
 * physical expiry reclaim, and the retention law does not govern it. */
static void ttl_sweep_tick(ADb* db);

void a_db_maintenance_tick(ADb* db){
    if (!db) return;
    db->gc_ticks++;
    ttl_sweep_tick(db);
    if (db->cfg.gc_manual) return;      /* the host owns GC timing */
    u64 r = db->cfg.retain_versions;
    if (db->tree->nsnaps < db->gc_next) return;
    u64 before = db->tree->nsnaps;
    db_gc_internal(db, 0);
    db->gc_runs++;
    u64 after = db->tree->nsnaps;
    if (after + (r ? r/4 : 1) < before){
        /* productive: re-arm at the steady-state floor (the commit-side
         * law, verbatim — one shared threshold variable) */
        db->gc_next = after > (r ? 2*r : 1) ? after : (r ? 2*r : 1);
    } else {
        /* no progress — snapshots pinned or the mark aborted: memory is
         * the pin-holder's to release; back off so the tick (or the
         * next commit) cannot storm (the wave-4 DST law) */
        db->gc_next = before * 2;
        if (db->gc_next < before) db->gc_next = ~(u64)0;
    }
}

u64 a_db_gc_ticks(ADb* db){ return db ? db->gc_ticks : 0; }
u64 a_db_gc_runs(ADb* db){ return db ? db->gc_runs : 0; }

/* ================= alpha TTL mission: the expiry engine =================
 * The full law is db.h's TTL block. Implementation notes:
 *  - the side key (db.h's band law) is derived with the plan.c fold:
 *    the physical row is band|key40, the side row is A_TTL_BAND |
 *    tid16<<40 | the same key40 — the registry's tid16 makes it
 *    injective by construction;
 *  - the read filter is inside a_db_get / a_db_scan / a_db_scan_leaves
 *    at asof_tx==0 ONLY (time travel replays history unfiltered);
 *  - the sweep rides the maintenance tick, bounded per tick, and
 *    issues its DELETEs through a_db_commit (standalone) or the
 *    registered sink (raft mode — replicated through the node's client
 *    submit path, never a local a_db_apply side channel). */
#define A_TTL_TAB_MAX  16
#define A_TTL_SWEEP_MAX 512u     /* expired rows swept per tick per table;
                                  * the bound keeps one tick's work O(1)
                                  * in steady state and makes the
                                  * mid-sweep crash axes cheap to stage */
extern u64 a_sql_band(u64 table_id);   /* src/query/plan.c (the sibling law:
                                        * exec.c/pgwire.c/http.c declare it
                                        * the same way) */

u64 a_ttl_side_key(u64 table_id, u64 logical_key){
    /* 40-bit key law: the row's logical key is the low 40 bits of the
     * physical key (plan.c); the side row re-addresses them under the
     * reserved band with the table id mod 2^16 as the injectivity salt
     * (db.h's law). logical_key above 2^40 folds the same way rows do
     * — masked, matching the physical row's key40 exactly. */
    return A_TTL_BAND | (((u64)(table_id & 0xFFFFull)) << 40) |
           (logical_key & 0xFFFFFFFFFFull);
}

int a_ttl_register(ADb* db, u64 table_id, u32 default_ttl_sec){
    if (!db) return A_ERR_IO;
    if (table_id == 0 || table_id >= (1ull << 24)) return A_ERR_CORRUPT;
    u64 tid16 = table_id & 0xFFFFull;
    for (u32 i = 0; i < db->ttl_n; i++){
        if (db->ttl_tab[i].tid16 == tid16){
            if (db->ttl_tab[i].band == a_sql_band(table_id)){
                db->ttl_tab[i].ttl = default_ttl_sec;   /* idempotent */
                return A_OK;
            }
            /* same salt, different band: the side keys would ALIAS
             * (db.h's injectivity law) — refuse loudly, never alias */
            return A_ERR_TOOBIG;
        }
    }
    if (db->ttl_n >= A_TTL_TAB_MAX) return A_ERR_TOOBIG;
    db->ttl_tab[db->ttl_n].band  = a_sql_band(table_id);
    db->ttl_tab[db->ttl_n].tid16 = tid16;
    db->ttl_tab[db->ttl_n].ttl   = default_ttl_sec;
    for (u32 w = 0; w < A_TTL_WATCH_MAX; w++){
        db->ttl_tab[db->ttl_n].watch[w] = NULL;
        db->ttl_tab[db->ttl_n].watch_del[w] = NULL;
    }
    db->ttl_n++;
    return A_OK;
}

int a_ttl_watch(ADb* db, u64 table_id, void* handle,
                int (*del_fn)(void*, u64)){
    if (!db) return A_ERR_IO;
    u64 tid16 = table_id & 0xFFFFull;
    for (u32 i = 0; i < db->ttl_n; i++){
        if (db->ttl_tab[i].tid16 == tid16){
            if (!handle){                    /* NULL handle: unwatches ALL
                                              * of this table's slots */
                for (u32 w = 0; w < A_TTL_WATCH_MAX; w++){
                    db->ttl_tab[i].watch[w] = NULL;
                    db->ttl_tab[i].watch_del[w] = NULL;
                }
                return A_OK;
            }
            for (u32 w = 0; w < A_TTL_WATCH_MAX; w++){
                if (db->ttl_tab[i].watch[w] == handle){   /* re-watch */
                    db->ttl_tab[i].watch_del[w] = del_fn;
                    return A_OK;
                }
                if (!db->ttl_tab[i].watch[w]){             /* free slot */
                    db->ttl_tab[i].watch[w] = handle;
                    db->ttl_tab[i].watch_del[w] = del_fn;
                    return A_OK;
                }
            }
            return A_ERR_TOOBIG;   /* both index kinds already watched */
        }
    }
    return A_ERR_NOTFOUND;
}

void a_db_ttl_clock_set(ADb* db, u64 now_sec){
    if (!db) return;
    db->ttl_clock = now_sec;
    db->ttl_virtual = 1;
}

u64 a_db_ttl_now(ADb* db){
    if (!db) return 0;
    if (db->ttl_virtual) return db->ttl_clock;
    return (u64)time(NULL);      /* CLOCK_REALTIME seconds (production) */
}

u64 a_db_ttl_swept(ADb* db){ return db ? db->ttl_swept : 0; }
u64 a_db_ttl_sweep_fails(ADb* db){ return db ? db->ttl_sweep_fails : 0; }

void a_ttl_set_sink(ADb* db, void (*fn)(void*, u8, u64, u64), void* ctx){
    if (!db) return;
    db->ttl_sink = fn;
    db->ttl_sink_ctx = ctx;
}

/* alpha triggers mission: the hook installer (db.h's law block). NULL
 * fn clears hook + ctx (the ctx is the ENGINE's to free — the owner
 * calls this from a_sql_trigger_unwire before freeing either side). */
int a_db_set_trigger_hook(ADb* db, ADbTrigHook fn, void* ctx){
    if (!db) return A_ERR_IO;
    db->trig_fn = fn;
    db->trig_ctx = ctx;
    return A_OK;
}

/* alpha wave-3 propagation: the hook's raft-side caller (db.h's law
 * block). The ADb layout is this file's own — cluster.c cannot reach
 * trig_fn directly, so this is the boundary accessor: fire the
 * installed hook exactly as a_db_commit would (same ctx, same extras
 * contract, same veto semantics), and let the caller decide what the
 * extras ride (the leader's submit path packs them into the same raft
 * entry). Additive + call-site-gated: no existing caller changes —
 * dbs with no hook answer A_OK + 0 extras, byte-identical. */
int a_db_trigger_expand(ADb* db, const AWalOp* ops, u32 n_ops,
                        AWalOp* extra, u32 cap, u32* n_extra){
    if (!db) return A_ERR_IO;
    if (!db->trig_fn){
        if (n_extra) *n_extra = 0;
        return A_OK;
    }
    return db->trig_fn(db->trig_ctx, ops, n_ops, extra, cap, n_extra);
}

/* the registry probes: the read filter's whole per-row cost. The key
 * probe misses on the first band compare for side rows (0x7F band) and
 * unregistered bands — before any side-row get; the id probe serves the
 * write path (a_ttl_put) and the sweep. */
static int ttl_slot_of(ADb* db, u64 k){
    if (db->ttl_n == 0) return -1;
    u64 band = k & ~(u64)0xFFFFFFFFFFull;   /* the 24-bit band prefix */
    for (u32 i = 0; i < db->ttl_n; i++)
        if (db->ttl_tab[i].band == band) return (int)i;
    return -1;
}

static int ttl_slot_of_key(ADb* db, u64 table_id){
    if (!db) return -1;
    u64 tid16 = table_id & 0xFFFFull;
    for (u32 i = 0; i < db->ttl_n; i++)
        if (db->ttl_tab[i].tid16 == tid16) return (int)i;
    return -1;
}

/* is this CURRENT-read key expired? asof!=0 callers never ask. */
static int ttl_expired(ADb* db, u64 k){
    int i = ttl_slot_of(db, k);
    if (i < 0) return 0;
    u64 side = a_ttl_side_key((u64)db->ttl_tab[i].tid16,
                              k & 0xFFFFFFFFFFull);
    /* side key is in the reserved band — the filter cannot recurse */
    u64 expiry = 0;
    if (a_db_get(db, side, &expiry, 0) != A_OK) return 0;  /* no side row:
                                                            * never expires */
    return expiry <= a_db_ttl_now(db);
}

int a_ttl_put(ADb* db, u64 table_id, u64 logical_key, u64 value, u32 ttl_sec){
    if (!db) return A_ERR_IO;
    int i = ttl_slot_of_key(db, table_id);
    if (i < 0) return A_ERR_NOTFOUND;     /* register first — the band is
                                           * the registry's single source */
    u32 eff = ttl_sec ? ttl_sec : db->ttl_tab[i].ttl;
    u64 k = db->ttl_tab[i].band | (logical_key & 0xFFFFFFFFFFull);
    u64 side = a_ttl_side_key(table_id, logical_key);
    AWalOp ops[2];
    memset(ops, 0, sizeof ops);
    ops[0].op = AWAL_PUT;
    ops[0].k = k;
    ops[0].v = value;
    u32 n = 1;
    if (eff){
        ops[1].op = AWAL_PUT;
        ops[1].k = side;
        ops[1].v = (u64)a_db_ttl_now(db) + eff;   /* absolute expiry */
        n = 2;
    } else {
        /* last write wins: a re-put without a TTL clears the old side
         * row (db.h's a_ttl_put law) — a stale expiry must not outlive
         * the row's own latest write. The DEL of an absent side row is
         * a legal no-op commit. */
        ops[1].op = AWAL_DEL;
        ops[1].k = side;
        n = 2;
    }
    u64 tx;
    int rc = a_db_commit(db, n, ops, &tx);
    return rc;
}

/* ---- the sweeper (rides the maintenance tick; db.h's MVCC law: pure
 * space reclamation, never on the correctness path) ----
 * The SIDE BAND is the expiry index: the sweep never scans table rows.
 * Per registered table, at most A_TTL_SWEEP_MAX side rows with
 * expiry <= now are collected; each expired key issues TWO deletes —
 * the row and its side row — through the normal commit path. Standalone
 * dbs batch them under ONE a_db_commit (row+side dels per key, two
 * keys per commit <= the group knob); raft-mode dbs route every op
 * through the registered sink (catalog.c's client-submit adapter) so
 * the deletes are RAFT-REPLICATED, never a local side channel. Every
 * tear converges: a committed row-del without its side-del re-sweeps
 * the side row (row already gone — the del is a no-op); a committed
 * side-del without its row-del leaves an immortal row (fail-safe — a
 * row without a side row never expires) until the next sweep of a
 * re-registered table; the crash axes in test_ttl prove both. */
typedef struct TtlSweep {
    ADb* db;
    u64  now;
    u64  dels[A_TTL_SWEEP_MAX];   /* physical row keys to delete */
    u64  sides[A_TTL_SWEEP_MAX];  /* their side keys                */
    u32  n;
    int  rc;                      /* first real scan error, sticky  */
} TtlSweep;

static int ttl_sweep_row(void* ctx, u64 k, u64 v){
    TtlSweep* s = (TtlSweep*)ctx;
    if (v > s->now) return 0;      /* not yet expired: KEEP SCANNING — the
                                    * side rows are ordered by KEY, not by
                                    * expiry, so a live low key never ends
                                    * the sweep while a higher-key expired
                                    * row still waits (the regression the
                                    * test pins: key 5 @ +100, key 9 @ +1) */
    if (s->n >= A_TTL_SWEEP_MAX) return 1; /* per-tick bound: the rest
                                            * re-sweeps next tick */
    s->sides[s->n] = k;
    s->n++;
    return 0;
}

static void ttl_sweep_tab(ADb* db, u32 t){
    /* side range for this table: [A_TTL_BAND | tid16<<40, +2^40) */
    u64 lo = A_TTL_BAND | (db->ttl_tab[t].tid16 << 40);
    u64 hi = lo | 0xFFFFFFFFFFull;
    TtlSweep s;
    memset(&s, 0, sizeof s);
    s.db = db;
    s.now = a_db_ttl_now(db);
    int rc = a_db_scan(db, lo, hi, 0, ttl_sweep_row, &s);
    if (rc != A_OK && rc != A_ERR_NOTFOUND && rc != 1){
        db->ttl_sweep_fails++;
        return;
    }
    if (s.n == 0) return;
    for (u32 i = 0; i < s.n; i++){
        /* the side key's low 40 bits ARE the logical key; the row key
         * re-bands them under the table's own band */
        s.dels[i] = db->ttl_tab[t].band | (s.sides[i] & 0xFFFFFFFFFFull);
    }
    if (db->ttl_sink && !a_db_has_wal(db)){
        /* raft mode: every delete rides the client submit path
         * (replicated); the sink is catalog.c's adapter. Submit failures
         * are the catalog's async-ack bookkeeping (n_refused) — the
         * sweeper is idempotent, the next tick resubmits what never
         * landed. The index prune rides the submit: the side row is
         * gone from the local replica's view only after the entry
         * applies, and a_vec_del/a_fts_del are themselves idempotent. */
        for (u32 i = 0; i < s.n; i++){
            db->ttl_sink(db->ttl_sink_ctx, AWAL_DEL, s.dels[i], 0);
            db->ttl_sink(db->ttl_sink_ctx, AWAL_DEL, s.sides[i], 0);
            for (u32 w = 0; w < A_TTL_WATCH_MAX; w++)
                if (db->ttl_tab[t].watch_del[w])
                    (void)db->ttl_tab[t].watch_del[w](
                        db->ttl_tab[t].watch[w],
                        s.sides[i] & 0xFFFFFFFFFFull);
            db->ttl_swept++;
        }
        return;
    }
    if (a_db_has_wal(db)){
        /* standalone: batch under one commit per key pair (row+side in
         * one atomic group; <=2 ops, far under the group knob). The
         * index prune fires only AFTER the pair's commit succeeded —
         * a_vec_del/a_fts_del must never drop an entry whose row
         * delete is still in flight (a failed commit re-sweeps the
         * same pair next tick; the prune is idempotent either way). */
        for (u32 i = 0; i < s.n; i++){
            AWalOp ops[2];
            memset(ops, 0, sizeof ops);
            ops[0].op = AWAL_DEL; ops[0].k = s.dels[i];
            ops[1].op = AWAL_DEL; ops[1].k = s.sides[i];
            u64 tx;
            if (a_db_commit(db, 2, ops, &tx) != A_OK){
                db->ttl_sweep_fails++;
                return;      /* the next tick re-sweeps: idempotent */
            }
            for (u32 w = 0; w < A_TTL_WATCH_MAX; w++)
                if (db->ttl_tab[t].watch_del[w])
                    (void)db->ttl_tab[t].watch_del[w](
                        db->ttl_tab[t].watch[w],
                        s.sides[i] & 0xFFFFFFFFFFull);
            db->ttl_swept++;
        }
        return;
    }
    /* raft-mode db with no registered sink: the host owns sweep
     * routing (documented; the daemon wires the sink via the catalog) */
}

static void ttl_sweep_tick(ADb* db){
    if (!db->ttl_n) return;
    for (u32 t = 0; t < db->ttl_n; t++)
        ttl_sweep_tab(db, t);
}

/* ---------- open/close ---------- */
ADb* a_db_open(AEnv* env, const char* dir, const ADbCfg* cfg){
    ADb* db = (ADb*)calloc(1,sizeof(ADb));
    if (!db) return NULL;
    db->env=env;
    snprintf(db->dir, sizeof db->dir, "%s", dir);
    db->cfg = *cfg;

    /* real env: open(O_CREAT) never creates parents (the same law
     * a_wal_open documents for its segments); create the db's own dir
     * so a fresh datadir works for standalone opens too. v2.1's
     * gauntlet edge phase carried the absence latently — full rounds
     * never opened a standalone db on a fresh datadir; the wave-6
     * backup smoke caught it. Sim envs keep their in-memory fs: no
     * host-dir side effects. */
    if (!env->is_sim) (void)mkdir(dir, 0755);
    char path[300]; snprintf(path,sizeof path,"%s/db.alog", dir);
    if (env->file_open(env, &db->dfile, path, 64)!=A_OK){ free(db); return NULL; }
    /* 0.0.2 β-1 (A8/A9/item 2): the storage knobs, read per open and
     * BEFORE any meta work — the fresh-db meta write below stamps the
     * FPW bit and must see the armed value. ALECTO_DB_FPW=1 arms the
     * torn-page spike; the cleaner runs by default (A9) with its pace
     * proportional to the checkpoint budget. */
    db->fpw = 0;
    {
        const char* e = getenv("ALECTO_DB_FPW");
        if (e) db->fpw = atoi(e) ? 1 : 0;
    }
    db->cleaner_on = 1;
    {
        const char* e = getenv("ALECTO_PAGE_CLEANER");
        if (e) db->cleaner_on = atoi(e) ? 1 : 0;
    }
    db->ckpt_budget = cfg->ckpt_wal_bytes ? cfg->ckpt_wal_bytes : (1ull<<48);
    /* pool takes ownership of file growth from here */
    db->pool = a_pool_new(env, &db->dfile, cfg->pool_pages ? cfg->pool_pages : 4096);
    if (!db->pool){ env->file_close(env,&db->dfile); free(db); return NULL; }

    /* load meta (both slots, pick max gen with valid CRC) */
    AMeta m; u64 best_gen=0; int have=0; u8 best_slot=0;
    for (u32 slot=0; slot<2; slot++){
        AMeta t;
        if (meta_read(db, slot, &t)==A_OK){
            if (!have || t.gen>best_gen){ best_gen=t.gen; m=t; have=1; best_slot=(u8)slot; }
        } else db->corruptions++;
    }
    if (have){
        db->meta_gen = m.gen;
        db->ckpt_tx = m.ckpt_tx;
        db->last_tx = m.ckpt_tx;
        /* local MVCC sequence resumes above the durable base version */
        db->ver_seq = m.ckpt_tx;
        db->meta_slot = best_slot;
        /* 0.0.2 β-1 (A8): the meta's FPW bit names a checkpoint that
         * armed the torn-page spike — repair any torn/never-landed
         * block from the durable frames BEFORE the open-GC walks the
         * tree (a torn page under the durable root aborts the mark
         * and strands the checkpoint's data; the repair restores it). */
        if (m._pad & A_META_FPW){
            (void)a_wal_fpw_repair(env, dir, m.ckpt_tx);
        }
        /* pool block allocator resumes at file end (all prior allocations
         * are re-derived: the checkpoint's live set, or garbage) */
        a_pool_set_alloc_top(db->pool, db->dfile.nblocks);
        a_pool_set_ckpt_top(db->pool, db->dfile.nblocks);
        db->tree = (ATree*)calloc(1,sizeof(ATree));
        ASnap* snap = (ASnap*)calloc(1,sizeof(ASnap));
        if (!db->tree || !snap){ free(db->tree); free(snap); a_pool_free(db->pool); env->file_close(env,&db->dfile); free(db); return NULL; }
        db->tree->pool = db->pool;
        snap->tx = m.ckpt_tx; snap->root = m.root; snap->depth = m.depth ? m.depth : 1;
        db->tree->snaps = snap; db->tree->nsnaps = 1;
        /* 0.0.2 (item 6): the reopen path arms the bloom by the same
         * knob as a_tree_new (the hand-built tree is every reopened
         * db's tree) */
        {
            const char* e = getenv("ALECTO_BTREE_BLOOM");
            a_tree_bloom_arm(db->tree, e ? (atoi(e) ? 1 : 0) : 0);
        }
        /* 0.0.2 β-1 (item 2): gc_next initializes on REOPEN too — the
         * fresh-db branch always did, but this branch left it 0, so
         * every commit after a reopen tripped `nsnaps >= 0` and ran
         * one spurious mid-run GC before the re-arm law set the floor
         * (harmless-but-wasteful on the commit path; DISASTROUS on the
         * replay cadence, where it would run a full GC per record).
         * The floor is the standing law's: max(2*retain, 2). */
        {   u64 r = cfg->retain_versions;
            db->gc_next = r ? 2*r : 2;
        }
        /* sweep now: rebuild the free list from the durable checkpoint */
        db_gc_internal(db, 1);
    } else {
        /* fresh database */
        db->tree = a_tree_new(db->pool);
        if (!db->tree){ a_pool_free(db->pool); env->file_close(env,&db->dfile); free(db); return NULL; }
        ASnap* s0 = db->tree->snaps;
        /* pages BEFORE meta: a crash between the two must never leave a
         * CRC-valid meta naming an unwritten root block (the inverse of
         * a_db_checkpoint's ordering) */
        db->meta_gen=1; db->ckpt_tx=0; db->last_tx=0; db->meta_slot=0;
        {   u64 r = cfg->retain_versions;
            db->gc_next = r ? 2*r : 2;
        }
        a_pool_set_ckpt_top(db->pool, a_pool_alloc_top(db->pool));
        if (a_pool_flush_all(db->pool)!=A_OK || env->file_flush(env,&db->dfile)!=A_OK){
            a_tree_free(db->tree); a_pool_free(db->pool); env->file_close(env,&db->dfile); free(db); return NULL;
        }
        if (meta_write(db, 0, 1, 0, s0->root, s0->depth)!=A_OK){
            a_tree_free(db->tree); a_pool_free(db->pool); env->file_close(env,&db->dfile); free(db); return NULL;
        }
        db_gc_internal(db, 1);
    }

    if (!cfg->raft_mode){
        db->wal = a_wal_open(env, dir);
        if (!db->wal){ a_tree_free(db->tree); a_pool_free(db->pool); env->file_close(env,&db->dfile); free(db); return NULL; }
    }
    /* ALPHA-PLAN B1: the group-commit knobs, read per open (the same
     * per-open law as wal.c's ALECTO_WAL_SEG_MAX — a test can retune
     * between databases without re-execs). */
    db->group_ops = A_WAL_GROUP_DEF;
    {
        const char* e = getenv("ALECTO_WAL_GROUP_OPS");
        if (e){ long v = atol(e);
                if (v >= (long)A_MAX_OPS && v <= (long)A_WAL_GROUP_MAX)
                    db->group_ops = (u32)v; }
    }
    db->coalesce = 1;
    {
        const char* e = getenv("ALECTO_WAL_COALESCE");
        if (e) db->coalesce = atoi(e) ? 1 : 0;
    }
    /* 0.0.2 β-1 (item 11): the group-commit autopilot arms when NO
     * explicit group claim was made (the operator-claim law — the
     * [4c] sweep and every ALECTO_WAL_GROUP_OPS caller keep their
     * static knob); ALECTO_WAL_AUTOGROUP=0 disarms outright. The
     * adaptive window starts mid-window so a fresh db samples before
     * its first step. */
    db->autopilot = 0;
    {
        const char* g = getenv("ALECTO_WAL_GROUP_OPS");
        const char* a = getenv("ALECTO_WAL_AUTOGROUP");
        if (!g && !(a && !atoi(a))) db->autopilot = 1;
    }
    db->ap_count = A_AP_WINDOW / 2;
    db->ap_flush_us = 0;
    db->ap_gap_us = 0;
    db->ap_last_us = 0;
    /* 0.0.2 β-1 (item 2): the recover-end checkpoint knob — cfg claim
     * OR env (ALECTO_RECOVER_CKPT=1). Default OFF: the batteries'
     * recover-then-inspect-WAL shapes keep their pre-feature segment
     * state; the daemon and bench_recovery arm it. The restore path
     * never arms it (bk_cfg_sized zeroes the cfg and the env is
     * suppressed-scoped by the test harness; a restore must not
     * mutate the image — backup.h's law). */
    db->recover_ckpt = cfg->recover_ckpt ? 1 : 0;
    {
        const char* e = getenv("ALECTO_RECOVER_CKPT");
        if (e) db->recover_ckpt = atoi(e) ? 1 : 0;
    }
    return db;
}

int a_db_load_checkpoint(ADb* db, u64* out){
    *out = db->ckpt_tx;
    return A_OK;
}

void a_db_close(ADb* db){
    if (!db) return;
    while (db->gc_roots){
        AGcRoot* r = db->gc_roots;
        db->gc_roots = r->next;
        free(r);
    }
    if (db->wal) a_wal_close(db->wal);
    a_tree_free(db->tree);
    a_pool_free(db->pool);
    db->env->file_close(db->env, &db->dfile);
    free(db);
}

/* ---------- recovery (standalone mode): replay WAL ---------- */
typedef struct ReplayCtx {
    ADb* db;
    u64  target;    /* v2.1.1 PITR: 0 = full tail; stop cleanly past it */
} ReplayCtx;

/* v2.1.1 PITR stop sentinel: a_wal_replay aborts on any nonzero cb
 * return and propagates it; REPLAY_STOP marks the CLEAN prefix stop. */
#define REPLAY_STOP 1

static int wal_replay_cb(void* ctx, u64 tx, const u8* payload, u32 len){
    ADb* db = (ADb*)((ReplayCtx*)ctx)->db;
    u64 target = ((ReplayCtx*)ctx)->target;
    if (target && tx > target){
        ((ReplayCtx*)ctx)->target = db->last_tx;   /* the reached prefix */
        return REPLAY_STOP;
    }
    u32 n = len / (u32)sizeof(AWalOp);
    if (n > A_MAX_OPS) return A_ERR_CORRUPT;
    /* 0.0.2 (A8): FPW frames ride raw records at the checkpoint tx;
     * in the mid-crash window (old meta) they reach this callback and
     * must be SKIPPED by tag (they are page images, not ops — the
     * repair pass owns them; the equal-tx record stream is intact). */
    if (len >= 16 && a_wal_is_fpw_frame(payload, len)) return A_OK;
    AWalOp ops[A_MAX_OPS];
    for (u32 i=0;i<n;i++){
        const u8* q = payload+(size_t)i*sizeof(AWalOp);
        ops[i].op = q[0];
        ops[i].k = a_get_le64(q+8);
        ops[i].v = a_get_le64(q+16);
    }
    /* 0.0.2 β-1 (item 2, recovery 2.0): ONE record -> ONE tree version
     * through the batched apply (a_tree_apply_batch — the law block in
     * btree.c carries the equivalence proofs). The old loop minted one
     * MVCC snapshot PER OP; per-record granularity is what the record
     * framing names (a read AS OF any tx maps to a record boundary —
     * the equal-tx front-most law). NOOPs drop in the batch's reduce
     * (the 2B law, same shape db_apply_ops keeps). Failure stays loud
     * per record (the B2 law: a record that cannot fully apply aborts
     * replay — the batch returns the first apply rc verbatim). */
    int arc = a_tree_apply_batch(db->tree, tx, ops, n);
    if (arc) return arc;
    if (tx > db->last_tx) db->last_tx = tx;
    /* THE REPLAY RETENTION CADENCE (the 250s tail's second mechanism):
     * the commit path's own gc_next law, run from the replay side —
     * nsnaps past the threshold triggers the same mid-run GC the
     * commit path runs, so dead versions die in the POOL before
     * eviction ever flushes them (a_pool_discard drops dirty dead pages
     * UNFLUSHED — the ~4-blocks-per-op file churn the alpha bench
     * documented as minutes of SMR writes never happens). Restore-
     * sized dbs (retain = ops+2) never trip it: their gc_next sits
     * past the whole window and the full AS OF contract holds,
     * untouched. The freelist rebuild defers to the recovery-end full
     * GC (db->replay_gc): the [ckpt_top, alloc_top) range walk is
     * O(range) and a long tail grows alloc_top linearly — per-cadence
     * rebuilds would walk O(tail²/cadence) blocks. */
    if (!db->cfg.gc_manual && db->tree->nsnaps >= db->gc_next){
        db->replay_gc = 1;
        db_gc_internal(db, 0);
        db->replay_gc = 0;
        u64 r = db->cfg.retain_versions;
        u64 after = db->tree->nsnaps;
        if (after + (r ? r/4 : 1) < db->gc_next)
            db->gc_next = after > (r ? 2*r : 1) ? after : (r ? 2*r : 1);
        else {
            db->gc_next = db->gc_next * 2;   /* no progress (pinned or the
                                               * mark aborted): back off */
            if (db->gc_next < after) db->gc_next = ~(u64)0;
        }
    }
    return A_OK;
}

int a_db_recover(ADb* db){
    if (!db->wal) return A_ERR_IO;
    ReplayCtx c = { db, 0 };
    u64 last=0;
    if (a_wal_replay(db->wal, db->ckpt_tx, wal_replay_cb, &c, &last)!=A_OK) return A_ERR_IO;
    if (last > db->last_tx) db->last_tx = last;
    /* v2.1.2 B2 (1B's finding): the FULL sweep at recovery end. The
     * mid-run GC (a_db_gc, full=0) rebuilds only [ckpt_top, alloc_top)
     * — which is EMPTY at a fresh open (both == nblocks) — and its
     * freelist RESET destroyed the open-time full-GC freelist, so
     * post-recovery allocations extended the file (the db file DOUBLED
     * per crash cycle, 131072->262144->524288 blocks) until the cap,
     * where the unchecked apply loop turned pressure into silent
     * partial records. Recovery is a fresh-derivation point exactly
     * like open: the full sweep's dead set is the truth.
     * 0.0.2 (item 2): when the recover-end checkpoint is armed the
     * checkpoint's OWN tail GC IS this sweep — running both would walk
     * the block range twice for nothing. */
    if (db->recover_ckpt){
        /* SNAPSHOT CHECKPOINT (the plan's third mechanism): the
         * recovered state lands durably (flush + meta + WAL rotate),
         * so the NEXT crash replays an EMPTY tail instead of re-paying
         * this one — recovery becomes idempotent-cheap. The restore
         * path opts out (backup.h: a restore must never mutate the
         * image; the rotate would unlink the backup's own segments). */
        if (a_db_checkpoint(db)!=A_OK) return A_ERR_IO;
        return A_OK;
    }
    db_gc_internal(db, 1);
    return A_OK;
}

/* v2.1.1 PITR: replay the WAL prefix through target_tx inclusive and
 * stop cleanly (the restored DB then reads exactly AS OF target_tx —
 * the MVCC law is the recovery law). target beyond the durable tail
 * replays everything (full-tail semantics); the reached prefix's last
 * tx lands in db->last_tx either way. This is the engine hook the
 * backup/restore surface (include/backup.h) builds on. */
int a_db_replay_prefix(ADb* db, u64 target_tx){
    if (!db->wal) return A_ERR_IO;
    ReplayCtx c = { db, target_tx };
    u64 last = 0;
    int rc = a_wal_replay(db->wal, db->ckpt_tx, wal_replay_cb, &c, &last);
    if (rc == REPLAY_STOP){
        rc = A_OK;                       /* clean prefix stop           */
        if (c.target > db->last_tx) db->last_tx = c.target;
    } else if (rc != A_OK){
        return A_ERR_IO;
    }
    if (last > db->last_tx) db->last_tx = last;
    return A_OK;
}

/* ---------- writes ---------- */
static int db_apply_ops(ADb* db, u64 tx, u32 n_ops, const AWalOp* ops){
    for (u32 i=0;i<n_ops;i++){
        int rc;
        if (ops[i].op==AWAL_NOOP) continue;
        if (ops[i].op==AWAL_PUT) rc = a_tree_insert(db->tree, tx, ops[i].k, ops[i].v, NULL);
        else { int f; rc = a_tree_delete(db->tree, tx, ops[i].k, &f, NULL); }
        if (rc) return rc;
    }
    return A_OK;
}

static u64 g_prof_append, g_prof_flush, g_prof_apply;

/* v2.1.2 B23: wal.h is frozen (fb807f4, same note as the 5B batch
 * introspection pair in wal.c) — the segment-watermark accessors are
 * declared at their call sites. */
u64 a_wal_seg_bytes(AWal* w);   /* current segment's consumed bytes */
u64 a_wal_seg_max(AWal* w);     /* the per-segment cap (B23) */

int a_db_commit(ADb* db, u32 n_ops, const AWalOp* ops, u64* tx_out){
    if (db->wal == NULL) return A_ERR_IO;   /* raft mode: use a_db_apply */
    /* phase profiling (BENCHPROF): where does a commit spend its time */
    static struct timespec t0,t1;
    int prof = getenv("BENCHPROF")!=NULL;
    if (prof) clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
    u64 tx = db->last_tx + 1;    if (n_ops==0){ if (tx_out) *tx_out = db->last_tx; return A_OK; }
    /* item 11: the autopilot's cost sample needs the commit's start */
    static struct timespec ap_ts;
    clock_gettime(CLOCK_MONOTONIC, &ap_ts);
    g_commit_t0_us = (u64)ap_ts.tv_sec*1000000ull + (u64)ap_ts.tv_nsec/1000ull;
    /* ALPHA-PLAN B1: the group-commit batch. n_ops up to the knob ride
     * ONE tx + ONE barrier (the full law block sits above the struct);
     * beyond the knob is the caller's mistake, refused loudly — a
     * silent sub-batch split would ack the group in pieces and break
     * the batch-atomicity law. */
    if (n_ops > db->group_ops) return A_ERR_TOOBIG;
    AWalOp coal[A_WAL_GROUP_MAX];
    const AWalOp* eff = ops;
    u32 n_eff = n_ops;
    if (db->coalesce){
        n_eff = db_coalesce_batch(n_ops, ops, coal);
        eff = coal;
    }
    /* ---- alpha triggers mission: the commit hook (db.h's ADbTrigHook
     * law). Fires ONCE per commit, AFTER within-batch coalescing and
     * BEFORE the first staged record: the engine's appended ops ride
     * the SAME tx + the SAME single barrier, so trigger writes are
     * crash-atomic with the triggering batch by the batch law itself.
     * A nonzero return VETOES: nothing is staged, last_tx untouched,
     * the caller's retry is a clean re-entry. The merged batch stays
     * within the group knob (cap = group_ops - n_eff) so the B1
     * single-tx/single-barrier law is preserved by construction. The
     * engine's extras enter the B23 record-size estimate below (n_extra
     * is 0 on every unhooked db — the pre-feature rec math is
     * byte-identical). */
    AWalOp merged[A_WAL_GROUP_MAX * 2];
    u32 n_extra = 0;
    if (db->trig_fn){
        memcpy(merged, eff, (size_t)n_eff * sizeof(AWalOp));
        u32 cap = db->group_ops > n_eff ? db->group_ops - n_eff : 0;
        int trc = db->trig_fn(db->trig_ctx, merged, n_eff,
                              merged + n_eff, cap, &n_extra);
        if (trc) return trc;                   /* VETO — nothing staged */
        if (n_extra > cap) return A_ERR_TOOBIG; /* engine overflowed its
                                                 * own cap: loud, never a
                                                 * silent tail drop */
        if (n_extra){ n_eff += n_extra; eff = merged; }
    }
    /* v2.1.2 B23 (the segment-watermark law — the full statement lives
     * in wal.c's law block): the append path never walks into the wall.
     * The WAL segment format has no size constant, but an unbounded
     * segment dies at an EXTERNAL wall (the backing store filling) with
     * A_ERR_IO at a doc count that varies with whatever shares the
     * store — the operator's no-checkpoint benches died mid-ingest by
     * lottery. At the watermark the commit path forces the CHECKPOINT:
     * flush + meta + rotate — the ONLY safe rotation, because the
     * un-checkpointed tail lands in the data file + meta BEFORE the old
     * segment goes away, so the recovery contract (replay the durable
     * tail over the checkpoint) survives; the current tx has not been
     * appended yet, so nothing is lost. A failed forced checkpoint is
     * the loud floor: A_ERR_TOOBIG with the remedy named, never a bare
     * IO at a varying count. */
    {
        u64 rec = 20ull + (u64)n_ops * sizeof(AWalOp)
                        + (u64)n_extra * sizeof(AWalOp);
        if (a_wal_seg_bytes(db->wal) + rec + A_PAGE_SIZE >=
                a_wal_seg_max(db->wal)){
            int crc = a_db_checkpoint(db);
            if (crc != A_OK){
                fprintf(stderr, "[db] B23 wall: WAL segment at the "
                        "%llu-byte watermark and the forced checkpoint "
                        "failed rc=%d — remedy: free the backing store, "
                        "or checkpoint by hand, or raise "
                        "ALECTO_WAL_SEG_MAX\n",
                        (unsigned long long)a_wal_seg_max(db->wal), crc);
                return A_ERR_TOOBIG;
            }
            db->wal_bytes_at_ckpt = a_wal_bytes(db->wal);
        }
    }
    /* B1: chunked records under one tx, then the single barrier. The
     * B23 watermark pre-check above covers the WHOLE caller batch
     * (n_ops, pre-coalescing — conservative), so each <=32-op chunk
     * fits; the per-append floor check stays as the loud last resort.
     * ENGINE-15 LAW (generalized to the group): any failure after the
     * first staged record burns the id — the possibly-staged prefix
     * may legally replay (unacked, gap-legal), and the retry must take
     * the next tx so no second record set ever lands under the same
     * id. A duplicate is not legal; a gap is. */
    {
        int arc = A_OK;
        for (u32 i = 0; i < n_eff && arc == A_OK; i += A_MAX_OPS){
            u32 n = n_eff - i;
            if (n > A_MAX_OPS) n = A_MAX_OPS;
            arc = a_wal_append(db->wal, tx, &eff[i], n);
        }
        if (arc != A_OK){ db->last_tx = tx; return A_ERR_IO; }
    }
    if (prof){ clock_gettime(CLOCK_MONOTONIC_RAW,&t1); g_prof_append += ((u64)(t1.tv_sec-t0.tv_sec))*1000000ull+((u64)(t1.tv_nsec-t0.tv_nsec))/1000; t0=t1; }
    /* durability barrier: everything before this point must hit platter */
    /* v2.1.2 (bug-hunt engine-15): a flush failure is a DURABILITY
     * UNKNOWN, not a "nothing happened" — the pwrite already staged the
     * record in the OS page cache and it typically reaches disk anyway.
     * The old path returned with last_tx unadvanced, so the caller's
     * retry re-entered with the SAME id and one later flush made BOTH
     * bodies durable under one tx: at recovery both replayed and a
     * resubmitted-with-changes batch diverged the recovered state. The
     * id is BURNED here (the retry takes the next one); a gap in the
     * WAL's tx sequence is legal, a duplicate is not. For a B1 group
     * the burn covers the whole group's single id. */
    if (a_wal_flush(db->wal)!=A_OK){ db->last_tx = tx; return A_ERR_IO; }
    /* ============ 0.0.2 β-1 (item 11): the group-commit autopilot ============
     * fsync-cost x arrival driven batch sizing: EWMA of the barrier's
     * wall cost vs the inter-commit arrival gap; one step per window
     * (512 commits), doubling while the barrier dominates arrival
     * (amortize harder), halving while it is cheap (latency wins).
     * Bounds [A_MAX_OPS, A_WAL_GROUP_MAX] — the atomicity law is
     * untouched (across-batch deferral stays FORBIDDEN): the knob
     * only sizes the group CALLERS may submit; the daemon's pump
     * adapts its submission through a_db_group_ops(). An explicit
     * ALECTO_WAL_GROUP_OPS claim is an operator claim — the autopilot
     * stands down for the handle's life (the [4c] sweep relies on
     * exactly that). ALECTO_WAL_AUTOGROUP=0 disarms outright. */
    if (db->autopilot){
        static struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        u64 now = (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
        if (db->ap_last_us){
            u64 gap = now - db->ap_last_us;
            db->ap_gap_us = (db->ap_gap_us*7 + gap) / 8;
            u64 cost = now - g_commit_t0_us;
            db->ap_flush_us = (db->ap_flush_us*7 + cost) / 8;
            if (--db->ap_count == 0){
                db->ap_count = A_AP_WINDOW;
                if (db->ap_flush_us > db->ap_gap_us &&
                    db->group_ops < A_WAL_GROUP_MAX){
                    db->group_ops *= 2;        /* barrier-bound: amortize */
                } else if (db->ap_flush_us*4 < db->ap_gap_us &&
                           db->group_ops > A_MAX_OPS){
                    db->group_ops /= 2;         /* barrier cheap: latency */
                }
            }
        }
        db->ap_last_us = now;
    }
    if (prof){ clock_gettime(CLOCK_MONOTONIC_RAW,&t1); g_prof_flush += ((u64)(t1.tv_sec-t0.tv_sec))*1000000ull+((u64)(t1.tv_nsec-t0.tv_nsec))/1000; t0=t1; }
    int rc = db_apply_ops(db, tx, n_eff, eff);
    if (prof){ clock_gettime(CLOCK_MONOTONIC_RAW,&t1); g_prof_apply += ((u64)(t1.tv_sec-t0.tv_sec))*1000000ull+((u64)(t1.tv_nsec-t0.tv_nsec))/1000; }
    if (rc) return rc;
    db->last_tx = tx;
    if (tx_out) *tx_out = tx;
    /* v2.1 fix: enforce the retention bound from the commit path.
     * cfg.retain_versions was only enforced when something happened to
     * call a_db_gc — and in standalone mode nothing did: no harness, no
     * checkpoint below 1TB of WAL. Every COW path copy (~4 blocks per
     * put) accumulated forever; the file walked any long-running
     * standalone workload straight into the memory ceiling. (The
     * wave-2 "200K 2Q desync" was exactly this: the sim env buffers
     * every written block, and at ~169K rows those buffers exhausted
     * the process — eviction flushes failed on malloc, btree mapped
     * the alloc failure to A_ERR_BUSY, and the failure wore a pool
     * costume for two waves.) Cadence: nsnaps past 2x the retention
     * window triggers the same mid-run GC the sim harnesses drive by
     * hand (full=0: the below-ckpt_top freeze discipline holds —
     * checkpoints advance ckpt_top and unfreeze). Raft mode (a_db_apply)
     * keeps harness-driven GC: its fault schedules are deterministic
     * and own the sweep timing. */
    if (!db->cfg.gc_manual){
        u64 r = db->cfg.retain_versions;
        if (db->tree->nsnaps >= db->gc_next){
            u64 before = db->tree->nsnaps;
            db_gc_internal(db, 0);
            u64 after = db->tree->nsnaps;
            if (after + (r ? r/4 : 1) < before){
                /* the GC reclaimed: re-arm at the steady-state floor */
                db->gc_next = after > (r ? 2*r : 1) ? after : (r ? 2*r : 1);
            } else {
                /* no progress — snapshots pinned (or the mark aborted on
                 * torn pages): memory is the pin-holder's to release.
                 * Back off exponentially so the trigger cannot fire on
                 * every commit (the wave-4 DST pinned its differential
                 * snapshots and the storm spun the whole run). */
                db->gc_next = before * 2;
                if (db->gc_next < before) db->gc_next = ~(u64)0;
            }
        }
    }
    return A_OK;
}
void a_db_prof(u64* append_us, u64* flush_us, u64* apply_us){
    *append_us = g_prof_append; *flush_us = g_prof_flush; *apply_us = g_prof_apply;
}

int a_db_apply(ADb* db, u64 commit_id, u32 n_ops, const AWalOp* ops){
    /* raft mode: durability is covered by the raft log on a quorum; replay
     * may re-apply entries already covered by a checkpoint (idempotent ops),
     * so there is no dedup here. MVCC versions use the node's LOCAL apply
     * sequence: strictly monotonic across every group sharing this db, so
     * the version chain is linear by construction. (Raft tags are kept only
     * as the caller's commit id / session semantic.) */
    u64 ver = ++db->ver_seq;
    int rc = db_apply_ops(db, ver, n_ops, ops);
    if (rc) return rc;
    if (commit_id > db->last_tx) db->last_tx = commit_id;
    return A_OK;
}

/* ---------- reads ---------- */
int a_db_get(ADb* db, u64 k, u64* v, u64 asof_tx){
    ASnap* s = asof_tx ? a_tree_snap_at(db->tree, asof_tx)
                       : a_tree_snap_latest_mainline(db->tree);
    if (!s) return A_ERR_NOTFOUND;
    int rc = a_tree_get(db->tree, s, k, v);
    if (rc==A_ERR_NOTFOUND) return A_ERR_NOTFOUND;
    /* alpha TTL mission (the MVCC law): at the CURRENT boundary an
     * expired row is invisible — the side row is the truth, the
     * sweeper is never on the read path. Time travel (asof_tx!=0)
     * replays history UNFILTERED: the row was real history (db.h).
     * The extra btree get happens only for dbs with registered TTL
     * tables; every pre-feature db takes the ttl_n==0 short branch. */
    if (rc == A_OK && !asof_tx && db->ttl_n && ttl_expired(db, k))
        return A_ERR_NOTFOUND;
    return rc;
}

int a_debug_locate(ADb* db, u64 k, u64* blk, u32* slot, u64* lsn){
    ASnap* s = a_tree_snap_latest(db->tree);
    if (!s) return A_ERR_NOTFOUND;
    return a_tree_locate(db->tree, s, k, blk, slot, lsn);
}

u64* a_debug_slot_addr(ADb* db, u64 k){
    /* address of the value cell holding k in the head snapshot's leaf —
     * stable for the run (pool slots are preallocated); a hardware
     * watchpoint on it catches any in-place mutation */
    ASnap* s = a_tree_snap_latest(db->tree);
    if (!s) return NULL;
    u64 blk; u32 slot;
    int rc = a_tree_locate(db->tree, s, k, &blk, &slot, NULL);
    if (rc!=A_OK) return NULL;
    int prc; APage* pg = a_pool_pin(db->pool, blk, &prc);
    if (!pg) return NULL;
    u64* addr = &an_vals(pg)[slot];
    a_pool_unpin(db->pool, pg);
    return addr;
}

u64 a_debug_head_tx(ADb* db){
    ASnap* s = a_tree_snap_latest(db->tree);
    return s ? s->tx : 0;
}
u32 a_debug_snap_top(ADb* db, u64* out, u32 n){
    u32 i = 0;
    for (ASnap* s = db->tree->snaps; s && i<n; s = s->next) out[i++] = s->tx;
    return i;
}
u32 a_debug_nsnaps(ADb* db){ return db->tree->nsnaps; }
u64 a_debug_ver_seq(ADb* db){ return db->ver_seq; }

int a_gc_root_add(ADb* db, u64 block, u32 n_pages){
    AGcRoot* r = (AGcRoot*)malloc(sizeof *r);
    if (!r) return A_ERR_NOMEM;
    r->block = block; r->n_pages = n_pages; r->next = db->gc_roots;
    db->gc_roots = r;
    return A_OK;
}
int a_gc_root_del(ADb* db, u64 block){
    AGcRoot** pp = &db->gc_roots;
    while (*pp){
        if ((*pp)->block == block){
            AGcRoot* dead = *pp;
            *pp = dead->next;
            free(dead);
            return A_OK;
        }
        pp = &(*pp)->next;
    }
    return A_ERR_NOTFOUND;
}
int a_gc_roots(ADb* db, int (*cb)(void*, u64, u32), void* ctx){
    int n = 0;
    for (AGcRoot* r = db->gc_roots; r; r = r->next){
        n++;
        if (cb && cb(ctx, r->block, r->n_pages)) return n;
    }
    return n;
}

ATree* a_db_tree(ADb* db){
    /* v2: branching (src/storage/branch.c) writes per-branch COW versions
     * directly through the tree — a_db_commit/apply always base at the
     * mainline head, so per-branch chains are inexpressible through them.
     * This is the sanctioned escape hatch; branch.c is its only caller. */
    return db->tree;
}

int a_debug_snap_walk(ADb* db, u64 k, ADebugSnapFn fn, void* ctx){
    /* walk every retained snapshot (tx-DESCENDING), reporting whether k is
     * present and its value — pinpoints the tx where a value materialized */
    for (ASnap* s = db->tree->snaps; s; s = s->next){
        u64 v = 0;
        int rc = a_tree_get(db->tree, s, k, &v);
        fn(ctx, s->tx, s->root, rc==A_OK, v);
    }
    return A_OK;
}

typedef struct RowCtx { ARowFn fn; void* ctx; ADb* db; } RowCtx;
static int row_leaf_cb(void* ctx, APage* leaf, u32 from, u32 to){
    RowCtx* rc = (RowCtx*)ctx;
    u64* keys = an_keys(leaf); u64* vals = an_vals(leaf);
    for (u32 i=from;i<to;i++){
        /* alpha TTL mission: expired rows skip the caller at the
         * CURRENT boundary only (rc->db is non-NULL only when this db
         * has registered TTL tables and the scan is at asof_tx==0);
         * pre-feature scans carry NULL and run the exact old loop */
        if (rc->db && ttl_expired(rc->db, keys[i])) continue;
        if (rc->fn(rc->ctx, keys[i], vals[i])!=0) return 1;
    }
    return 0;
}

int a_db_scan(ADb* db, u64 lo, u64 hi, u64 asof_tx, ARowFn fn, void* ctx){
    ASnap* s = asof_tx ? a_tree_snap_at(db->tree, asof_tx)
                       : a_tree_snap_latest_mainline(db->tree);
    if (!s) return A_ERR_NOTFOUND;
    RowCtx rc = { fn, ctx, (db->ttl_n && !asof_tx) ? db : NULL };
    return a_tree_scan(db->tree, s, lo, hi, row_leaf_cb, &rc);
}

/* alpha TTL mission: the leaf-level filtered view. The ALeafFn contract
 * hands the callee the raw leaf page (it reads an_keys/an_vals within
 * [from,to) itself — exec.c's raw_leaf_cb/jit_leaf_cb), so per-row
 * filtering materializes a FAKE PAGE: the surviving (k,v) pairs copied
 * into a scratch page's key/val arrays, the callee handed (scratch, 0,
 * n_kept). The untouched-leaf fast path (nothing expired in range)
 * forwards the REAL leaf — zero copy, zero behavior change. Used only
 * when this db has registered TTL tables and the scan is at the
 * current boundary; every pre-feature call takes the direct path. */
typedef struct LeafFilt { ADb* db; ALeafFn fn; void* ctx; APage* scratch; } LeafFilt;

static int ttl_leaf_cb(void* c, APage* leaf, u32 from, u32 to){
    LeafFilt* f = (LeafFilt*)c;
    u64* keys = an_keys(leaf); u64* vals = an_vals(leaf);
    u32 live = 0;
    for (u32 i = from; i < to; i++)
        if (!ttl_expired(f->db, keys[i])) live++;
    if (live == to - from)
        return f->fn(f->ctx, leaf, from, to);
    if (live == 0) return 0;
    u64* ok = an_keys(f->scratch); u64* ov = an_vals(f->scratch);
    f->scratch->h = leaf->h;    /* belt+braces: no leaf consumer reads
                                 * past the key/val arrays, but the
                                 * header carries the page's shape */
    u32 n = 0;
    for (u32 i = from; i < to; i++){
        if (ttl_expired(f->db, keys[i])) continue;
        ok[n] = keys[i]; ov[n] = vals[i]; n++;
    }
    return f->fn(f->ctx, f->scratch, 0, n);
}

int a_db_scan_leaves(ADb* db, u64 lo, u64 hi, u64 asof_tx, ALeafFn fn, void* ctx){
    ASnap* s = asof_tx ? a_tree_snap_at(db->tree, asof_tx)
                       : a_tree_snap_latest_mainline(db->tree);
    if (!s) return A_ERR_NOTFOUND;
    if (!db->ttl_n || asof_tx)
        return a_tree_scan(db->tree, s, lo, hi, fn, ctx);
    APage* scratch = (APage*)malloc(sizeof(APage));
    if (!scratch) return A_ERR_NOMEM;
    LeafFilt f = { db, fn, ctx, scratch };
    int rc = a_tree_scan(db->tree, s, lo, hi, ttl_leaf_cb, &f);
    free(scratch);
    return rc;
}

u64 a_db_latest_tx(ADb* db){ return db->last_tx; }
u64 a_db_corruptions(ADb* db){ return db->corruptions; }
u64 a_db_nsnaps(ADb* db){ return db->tree->nsnaps; }
u64 a_db_freelist_n(ADb* db){ return a_pool_freelist_n(db->pool); }

/* v2.1.1 wave 4B sysview accessors (one-liners; named in the 4B report) */
AEnv*       a_db_env(ADb* db){ return db ? db->env : NULL; }
const char* a_db_dir(ADb* db){ return db ? db->dir : NULL; }
u64         a_db_wal_bytes(ADb* db){
    return (db && db->wal) ? a_wal_bytes(db->wal) : 0;
}
int         a_db_has_wal(ADb* db){
    return db && db->wal != NULL;
}
/* ALPHA-PLAN B1: the metrics surface and the group-commit gates read
 * a_wal_flushes() through the db's own handle (db.h carries the decl). */
AWal*       a_db_wal(ADb* db){ return db ? db->wal : NULL; }
/* v2.1.2 B23 segment-watermark introspection (db.h frozen like wal.h —
 * declared at call sites; the battery's watermark section uses both) */
u64         a_db_wal_seg_bytes(ADb* db){
    return (db && db->wal) ? a_wal_seg_bytes(db->wal) : 0;
}
u64         a_db_wal_seg_max(ADb* db){
    return (db && db->wal) ? a_wal_seg_max(db->wal) : 0;
}
u64         a_db_gc_next(ADb* db){ return db ? db->gc_next : 0; }
/* 0.0.2 β-1 (item 11): the autopilot's adaptive group ceiling */
u32         a_db_group_ops(ADb* db){ return db ? db->group_ops : 0; }

/* ---------- checkpoint ---------- */
/* A8: the FPW spike — one raw WAL frame per flushed-page half, appended
 * to the POST-ROTATE segment and flushed durable (db.c's checkpoint
 * order: the census runs before flush_all empties the dirty set; the
 * frames ride after the pivot because the sim's rotate law deletes the
 * rotating generation (selftest: "empty after rotate") — the fresh
 * segment is the one every env keeps. The residual window — a lying
 * data flush + a crash between the meta and the frames — is documented:
 * the pre-rotate alternative re-walked the COW safety argument and
 * lost (the old meta cannot name the new blocks, so pre-meta the
 * pages need no repair material at all). Frame payload:
 * {'F','P','W',1}{block u64}{half u8}{pad3}{2048 image}{crc32c}. */
static int db_fpw_spike(ADb* db, const u64* blocks, u32 n){
    u8 frame[16 + 2048 + 4];
    u8 img[A_PAGE_SIZE];
    frame[0]='F'; frame[1]='P'; frame[2]='W'; frame[3]=1;
    for (u32 i = 0; i < n; i++){
        int irc = a_pool_page_image(db->pool, blocks[i], img);
        if (irc!=A_OK) return irc;
        for (u32 half = 0; half < 2; half++){
            memcpy(frame+4, &blocks[i], 8);
            frame[12] = (u8)half; frame[13]=frame[14]=frame[15]=0;
            memcpy(frame+16, img + (size_t)half*2048, 2048);
            u32 fc = a_crc32c(frame, 16 + 2048);
            memcpy(frame+16+2048, &fc, 4);
            if (a_wal_append_raw(db->wal, db->ckpt_tx, frame,
                                 16 + 2048 + 4)!=A_OK)
                return A_ERR_TOOBIG;         /* the B23 wall or IO: loud */
        }
    }
    if (n && a_wal_flush(db->wal)!=A_OK) return A_ERR_IO;
    if (getenv("ALECTO_FPW_DEBUG"))
        fprintf(stderr, "[fpw] spike: %u pages -> %u frames (tx=%llu)\n",
                n, n*2, (unsigned long long)db->ckpt_tx);
    return A_OK;
}
int a_db_checkpoint(ADb* db){
    /* A8: the census runs BEFORE the flush (the dirty set is the
     * repair manifest); the frames land after the rotate, into the
     * segment every env keeps. */
    u64* fpw_ids = NULL;
    u32 fpw_n = 0;
    if (db->fpw && db->wal){
        u32 cap = a_pool_slots(db->pool);
        if (cap){
            fpw_ids = (u64*)malloc((size_t)cap * 8);
            if (fpw_ids) fpw_n = a_pool_dirty_blocks(db->pool, fpw_ids, cap);
        }
    }
    /* 1. flush dirty COW pages to their fresh blocks */
    int rc = a_pool_flush_all(db->pool);
    if (rc!=A_OK) return rc;
    if (db->env->file_flush(db->env, &db->dfile)!=A_OK) return A_ERR_IO;
    /* 2. publish meta (double-buffered, CRC'd; torn write falls back to old
     * slot). The checkpoint names the MAINLINE head: once branches exist,
     * the snap-list front is a branch-band head ((0x80|b)<<56|seq) and
     * naming it here would make every restart recover a branch's state as
     * the mainline database. */
    ASnap* s = a_tree_snap_latest_mainline(db->tree);
    u64 gen = db->meta_gen + 1;
    u32 slot = (u32)(gen & 1);
    rc = meta_write(db, slot, gen, db->last_tx, s->root, s->depth);
    if (rc!=A_OK) return rc;
        db->meta_gen = gen; db->meta_slot = (u8)slot; db->ckpt_tx = db->last_tx;
    /* 3. WAL: every record <= last_tx is covered: rotate */
    if (db->wal){
        if (a_wal_rotate(db->wal)!=A_OK){ free(fpw_ids); return A_ERR_IO; }
    }
    /* 3.5 (A8): the FPW frames ride the fresh segment — the one every
     * env keeps — and flush durable; the tx is ckpt_tx so normal
     * replay's filter (tx > from_tx == ckpt_tx) never sees them and
     * the repair pass reads them by tag. */
    if (fpw_n){
        int frc = db_fpw_spike(db, fpw_ids, fpw_n);
        free(fpw_ids);
        if (frc!=A_OK) return frc;
    } else {
        free(fpw_ids);
    }
    /* 4. GC: the new meta is durable — reclaim everything unreachable */
    a_pool_set_ckpt_top(db->pool, a_pool_alloc_top(db->pool));
    db_gc_internal(db, 1);
    return A_OK;
}

void a_db_maybe_checkpoint(ADb* db){
    if (!db->wal) return;
    u64 since = a_wal_bytes(db->wal) - db->wal_bytes_at_ckpt;
    if (since > db->cfg.ckpt_wal_bytes){
        if (a_db_checkpoint(db)==A_OK)
            db->wal_bytes_at_ckpt = a_wal_bytes(db->wal);
        return;
    }
    /* ============ 0.0.2 β-1 (A9→item 2): the paced page cleaner ============
     * FUZZY CHECKPOINTING'S CLEANER HALF: between checkpoints, spread
     * the dirty-flush I/O across the WAL window instead of letting the
     * checkpoint's flush_all fall off a cliff (InnoDB adaptive
     * flushing / PG's completion_target lineage). The pace is the
     * checkpoint-age-vs-capacity ratio: at r = since/budget eighths,
     * each call flushes roughly dirty*r/16 pages — gentle early,
     * steeper near the wall, so the final checkpoint finds half or
     * less of the dirty set left and the p99 write latency shows no
     * flush cliff. Safety: dirty COW pages are WAL-covered the moment
     * their committing record is durable — early flushing moves I/O,
     * never semantics (the fresh-block COW law: no live page is ever
     * overwritten). The cleaner is ON by default; the checkpoint
     * boundary itself is unchanged (still the full pivot at the
     * budget). ALECTO_PAGE_CLEANER=0 disarms (bisection). */
    if (!db->cleaner_on || !db->ckpt_budget) return;
    u64 r8 = since * 8u / db->ckpt_budget;        /* 0..8 eighths */
    if (r8 == 0) return;
    u32 dirty = a_pool_dirty_count(db->pool);
    if (!dirty) return;
    u32 want = (u32)(((u64)dirty * r8) / 16u);
    if (want) (void)a_pool_flush_dirty_n(db->pool, want);
}

/* probe: does the key exist in ANY retained snapshot's version chain? */
int a_tree_dbg_scan(ADb* db, u64 k){
    for (ASnap* s = db->tree->snaps; s; s = s->next){
        u64 v;
        if (a_tree_get(db->tree, s, k, &v)==A_OK) return 1;
    }
    return 0;
}
