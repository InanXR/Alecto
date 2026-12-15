/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* backup.c — Alecto v2.1.1: online backup, restore, point-in-time recovery.
 *
 * THE DESIGN (backup.h, frozen): the backup is the checkpoint machinery
 * read backwards. The source's LAST checkpoint already sealed the
 * crash-consistent base: blocks [0, ckpt_top) of db.alog are COW-immutable
 * (mid-run GC freezes below ckpt_top; the meta names a root whose pages
 * nothing rewrites), and the WAL segments hold exactly the durable tail
 * (ckpt_tx, last_tx] — everything committed since. A backup materializes
 * that state into a foreign file space:
 *
 *   1. flush the source pool + fdatasync its data file (env hooks), and
 *      snapshot the frozen base (ckpt_tx, ckpt_top). NO new pivot is
 *      taken: a_db_checkpoint would rotate the WAL and advance ckpt_tx
 *      past the tail — and in this single-threaded engine nothing can
 *      commit between a pivot and the export, so the window would
 *      always collapse to a point. Writers stall at most one pivot
 *      (none); the frontier is the live last durable tx at the call.
 *   2. copy db.alog blocks [0, ckpt_top) into the dst dir, CRC-verifying
 *      every read through AEnv hooks — a backup over a corrupt source
 *      fails LOUDLY, never succeeds
 *   3. a_wal_export: the durable tail, same segment ids — AFTER the copy,
 *      so the copier's virtual-clock stalls let the tail grow while the
 *      copier is slow and the export captures the maximal window
 *   4. verify the dst opens and reads ckpt_tx back
 *
 * Restore = a_db_open on the copy (recovers the checkpoint) + a_db_replay
 * _prefix to the chosen tx: the MVCC law is the recovery law, so every
 * restored read equals the live AS OF read for the same tx.
 *
 * DETERMINISM: source reads go through the source env's hooks, dest
 * writes through the dest env's; cfg->stall_after_us consumes VIRTUAL
 * time on the dst env's clock exactly the way sim_file_read advances
 * e->now_us — the copier naps while the (real or simulated) cluster
 * runs on, and the exported tail proves those commits traveled.
 */

#include "backup.h"
#include "wal.h"
#include <sys/stat.h>   /* mkdir: fresh backup targets on real envs */
#include "pool.h"
#include "btree.h"
#include "vpage.h"      /* a_vpage_page_valid: the copier's vpage-family
                         * check (alpha-storage-05) */
#include "crc32c.h"
#include <dirent.h>
#include <unistd.h>
#include <string.h>

/* ---- glass-box view of the frozen ADb (db.c) ----
 * include/db.h froze ADb opaque, and the frozen backup.h contract passes
 * only the ADb* — but the backup must read the source through ITS env
 * hooks and find ITS dir. db.c's layout is pinned this wave; the struct
 * begins {AEnv* env; char dir[240];}. We lift just that prefix via
 * memcpy (no aliasing games) and validate the view before use: a wrong
 * or drifted layout fails loudly at the guards below or at the meta
 * read-back gate, never silently. Everything else — pool, ckpt_top,
 * ckpt_tx, replay — goes through the public db.h/pool.h surface. */
typedef struct ADbView {
    AEnv* env;
    char  dir[240];
} ADbView;

static int bk_view(ADb* src, ADbView* v){
    if (!src) return A_ERR_IO;
    memcpy(v, (const void*)src, sizeof *v);
    if (!v->env || !v->dir[0] || strlen(v->dir) >= sizeof v->dir) return A_ERR_IO;
    if (!v->env->file_open || !v->env->file_read || !v->env->file_write ||
        !v->env->file_grow || !v->env->file_flush) return A_ERR_IO;
    return A_OK;
}

/* the open cfg for every restored / verified db, sized from the
 * MEASURED tail (alpha-storage-17/-18). pool_pages must hold the
 * replay's dirty COW pages without eviction — eviction flushes into
 * the backup dir's db.alog and mutates the image, and the old fixed
 * 64K-slot "never evicts" assumption broke past MAXTX scale. The
 * replay inserts ONE snapshot per op (db.c's wal_replay_cb applies
 * per-op) and dirties ~4 path pages per op, so:
 *   pool_pages  = 4 * ops + 4096 (page floor for tiny/empty tails)
 *   retain_versions = ops + 2 (every replayed snapshot: the AS OF law
 *                    holds for ANY tx <= target — the old fixed 4096
 *                    silently pruned deeper windows to NOTFOUND)
 * Both clamp to u32; a tail whose honest pool exceeds what the host
 * can allocate fails a_db_open loudly (A_ERR_IO) instead of silently
 * mutating. raft_mode is set for EMPTY tails (no segments exist — the
 * old cfg dragged a full WAL lifecycle in and a_wal_open CREATED
 * wal-0000.alog inside the measured dir, alpha-storage-19). */
typedef struct BTailInfo {
    int have_tail;      /* >=1 exported segment exists */
    u64  ops;           /* Σ ops over the window's records */
    u64  last_tx;       /* the durable high-water (a_wal_replay's scan) */
} BTailInfo;

static u32 bk_list_wal(AEnv* env, const char* dir, u32* ids, u32 cap);

static ADbCfg bk_cfg_sized(const BTailInfo* ti){
    ADbCfg c;
    memset(&c, 0, sizeof c);
    u64 ops    = ti->ops + 2;
    u64 pool   = 4 * ops + 4096;
    u64 retain = ops;
    if (pool   > 0xFFFFFF00ull) pool   = 0xFFFFFF00ull;
    if (retain > 0xFFFFFF00ull) retain = 0xFFFFFF00ull;
    c.pool_pages      = (u32)pool;
    c.retain_versions = (u32)retain;
    c.raft_mode       = ti->have_tail ? 0 : 1;
    return c;
}

/* ---- the measure pass (alpha-storage-17/-18/-19) -----------------
 * Reads the backup dir's durable tail through wal.c's OWN replay
 * scanner (no format knowledge here): record count, op count and the
 * durable high-water. Mutation-free by construction — segments exist
 * (the caller gates on have_tail) so a_wal_open opens the latest
 * existing file, and the io_uring hooks are suppressed for the open
 * so wal.c's probe path cannot WRITE block 0 of the exported segment
 * (up to 10 probe writes + fsyncs per open on real uring envs; the
 * hooks are restored before returning — the engine is single-threaded
 * and the sim env never takes the probe path). */
static int bk_count_cb(void* ctx, u64 tx, const u8* payload, u32 len){
    (void)tx; (void)payload;
    BTailInfo* b = (BTailInfo*)ctx;
    b->ops += len / sizeof(AWalOp);
    return A_OK;
}

static int bk_measure(AEnv* env, const char* dir, u64 ckpt_tx,
                      BTailInfo* out){
    memset(out, 0, sizeof *out);
    u32 ids[16];
    if (!bk_list_wal(env, dir, ids, 16)) return A_OK;   /* empty tail */
    out->have_tail = 1;
    int (*io_submit)(AEnv*, int, const struct iovec*, int, int) = env->io_submit;
    int (*io_complete)(AEnv*, int, u64) = env->io_complete;
    env->io_submit = NULL;
    env->io_complete = NULL;
    AWal* w = a_wal_open(env, dir);
    env->io_submit = io_submit;
    env->io_complete = io_complete;
    if (!w) return A_ERR_IO;
    int rc = a_wal_replay(w, ckpt_tx, bk_count_cb, out, &out->last_tx);
    a_wal_close(w);
    return rc;
}

/* open a db ON A BACKUP IMAGE without letting the WAL subsystem's open
 * mutate the measured bytes: io_uring suppressed around a_db_open
 * (wal.c's probes write block 0 of the latest segment on real envs —
 * alpha-storage-19; the restored/verified handle then writes through
 * the classic path for its lifetime). Segment creation is prevented
 * by the cfg (raft_mode=1 when no segments exist). */
static ADb* bk_db_open(AEnv* env, const char* dir, const ADbCfg* cfg){
    int (*io_submit)(AEnv*, int, const struct iovec*, int, int) = env->io_submit;
    int (*io_complete)(AEnv*, int, u64) = env->io_complete;
    env->io_submit = NULL;
    env->io_complete = NULL;
    ADb* db = a_db_open(env, dir, cfg);
    env->io_submit = io_submit;
    env->io_complete = io_complete;
    return db;
}

static int bk_page_is_zero(const u8* p){
    const u64* q = (const u64*)(const void*)p;
    for (u32 i = 0; i < A_PAGE_SIZE/8; i++) if (q[i]) return 0;
    return 1;
}

/* does <dir>/db.alog exist in env's file space? (validation must not
 * create anything: the real env's file_open is O_CREAT) */
static int bk_dbfile_exists(AEnv* env, const char* dir){
    char path[300];
    snprintf(path, sizeof path, "%s/db.alog", dir);
    if (env->is_sim){
        u32 n = 0; char** lst = a_sim_list(env, path, &n);
        int ok = 0;
        for (u32 i = 0; i < n; i++){ if (!strcmp(lst[i], path)) ok = 1; free(lst[i]); }
        free(lst);
        return ok;
    }
    return access(path, F_OK) == 0;
}

/* manifest read WITHOUT opening a database: both meta slots of
 * <dir>/db.alog through env hooks, the engine's own meta semantics
 * (magic + CRC32C over the struct, max-gen wins). Returns A_OK with
 * *ckpt_tx set when at least one slot is valid; A_ERR_* loudly when the
 * dir holds no readable manifest. Never mutates: the caller gates on
 * bk_dbfile_exists first, and file_open never truncates an existing
 * file. This is also the "restore of a never-backed-up dir must fail
 * loudly" gate — a_db_open alone would happily initialize a fresh db
 * there instead of failing. */
static int bk_manifest(AEnv* env, const char* dir, u64* ckpt_tx){
    char path[300];
    snprintf(path, sizeof path, "%s/db.alog", dir);
    AFile f;
    if (env->file_open(env, &f, path, 64)!=A_OK) return A_ERR_IO;
    u8* buf = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!buf){ env->file_close(env, &f); return A_ERR_NOMEM; }
    u64 best_gen = 0; int have = 0;
    for (u32 slot = 0; slot < 2; slot++){
        if (env->file_read(env, &f, slot, buf)!=A_OK) continue;
        AMeta m; memcpy(&m, buf, sizeof m);
        u32 crc = m.crc; m.crc = 0;
        if (m.magic==A_MAGIC_META && a_crc32c(&m, sizeof m)==crc){
            if (!have || m.gen > best_gen){ best_gen = m.gen; *ckpt_tx = m.ckpt_tx; have = 1; }
        }
    }
    free(buf);
    env->file_close(env, &f);
    return have ? A_OK : A_ERR_CORRUPT;
}

/* wal segment ids under dir, ascending (sim: fs table; real: dirent) */
static u32 bk_list_wal(AEnv* env, const char* dir, u32* ids, u32 cap){
    u32 n = 0;
    char pfx[256]; snprintf(pfx, sizeof pfx, "%s/wal-", dir);
    if (env->is_sim){
        u32 cnt = 0; char** lst = a_sim_list(env, pfx, &cnt);
        for (u32 i = 0; i < cnt && n < cap; i++){
            u32 id; if (sscanf(lst[i]+strlen(pfx), "%u", &id)==1) ids[n++] = id;
            free(lst[i]);
        }
        free(lst);
    } else {
        DIR* d = opendir(dir);
        if (d){
            struct dirent* de;
            while ((de = readdir(d)) && n < cap){
                u32 id;
                if (sscanf(de->d_name, "wal-%u.alog", &id)==1) ids[n++] = id;
            }
            closedir(d);
        }
    }
    for (u32 i = 1; i < n; i++){ u32 k = ids[i]; u32 j = i; while (j>0 && ids[j-1]>k){ ids[j]=ids[j-1]; j--; } ids[j]=k; }
    return n;
}

/* fault injection (cfg->torn_tail): zero the final sector of the
 * highest exported segment's last content block — the deterministic
 * model of a power cut in the tail sector. The sim's files are block
 * maps, so zeroed bytes ARE the truncated tail: a record whose bytes
 * reach into the sector fails its CRC (or reads a zero header) at
 * replay and is refused; everything before it is the durable prefix.
 * Nothing to tear (empty/zero tail) is legal — nothing is lost. */
static void bk_torn_tail(AEnv* env, const char* dst_dir){
    u32 ids[64];
    u32 n = bk_list_wal(env, dst_dir, ids, 64);
    if (!n) return;
    char path[300];
    snprintf(path, sizeof path, "%s/wal-%04u.alog", dst_dir, ids[n-1]);
    AFile f;
    if (env->file_open(env, &f, path, 64)!=A_OK) return;
    u8* buf = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!buf){ env->file_close(env, &f); return; }
    for (u64 blk = f.nblocks; blk > 1; ){   /* wal records start at block 1 */
        blk--;
        if (env->file_read(env, &f, blk, buf)!=A_OK) break;
        if (bk_page_is_zero(buf)) continue;    /* grown capacity, never written */
        memset(buf + A_PAGE_SIZE - A_SECTOR, 0, A_SECTOR);
        (void)env->file_write(env, &f, blk, buf);
        (void)env->file_flush(env, &f);
        break;
    }
    free(buf);
    env->file_close(env, &f);
}

/* ============ 0.0.2 β-1 (item 3): the chunked copier ============
 * BACKUP PARALLELISM, single-threaded honestly stated: the copy moves
 * in ALECTO-sized chunks (BK_CHUNK blocks, one syscall per chunk
 * through the env's batched readv/writev hooks — 256x fewer syscalls
 * than the per-block loop), and the VALIDATION still runs per block
 * (every CRC and magic law unchanged: a corrupt source still fails
 * LOUDLY, at the same block, with the same rc). Sim envs take the
 * hook-loop fallback inside the env, so every io-counter digest the
 * determinism battery captures stays byte-identical. The measured
 * alpha stall (2746ms on a ~40MB db) was syscall- and fsync-bound;
 * the chunking is what removes it. */
#define BK_CHUNK 256u

/* one block's worth of the source CRC law (factored from the loop so
 * the chunked copier keeps the exact per-block semantics). */
static int bk_validate_block(const u8* buf, u64 b, u64 ckpt_tx, int* meta_valid){
    if (bk_page_is_zero(buf)){
        /* never-written tail: no bytes were ever durably here */
        return A_OK;
    }
    if (b < 2){
        AMeta m; memcpy(&m, buf, sizeof m);
        u32 crc = m.crc; m.crc = 0;
        if (m.magic==A_MAGIC_META && a_crc32c(&m, sizeof m)==crc
            && m.ckpt_tx == ckpt_tx)
            *meta_valid = 1;                     /* the live meta slot */
        return A_OK;
    }
    /* v2.1.2 (alpha-storage-05): [0, ckpt_top) is NOT exclusively
     * btree pages on any database that ever took a variable-width
     * value — vpage heads ('VPG1'), continuation chains AND A5 toast
     * index pages ('VPC1', CRC at offset 4) seal below the checkpoint
     * frontier like any reachable block. The vpage-family check lives
     * in vpage.c (a_vpage_page_valid) so the layout knowledge stays
     * in one file; a vpage page that fails its CRC is still LOUD. */
    int vpg = a_vpage_page_valid((void*)buf);
    if (vpg == A_ERR_CORRUPT) return A_ERR_CORRUPT;   /* LOUD: corrupt source */
    if (vpg == 0){
        APage* pg = (APage*)(void*)buf;
        u32 crc = pg->h.crc; pg->h.crc = 0;
        u32 calc = a_crc32c(pg, A_PAGE_SIZE);
        pg->h.crc = crc;
        if ((pg->h.magic!=A_MAGIC_LEAF && pg->h.magic!=A_MAGIC_INNER)
            || calc!=crc)
            return A_ERR_CORRUPT;                     /* LOUD: corrupt source */
    }
    return A_OK;
}

/* ============================ the contract ============================ */

int a_backup_online(ADb* src, AEnv* dst_env, const char* dst_dir,
                    const ABackupCfg* cfg){
    if (!dst_env || !dst_dir || !dst_dir[0]) return A_ERR_IO;
    if (!src) return A_ERR_IO;
    /* v2.1.2 (alpha-storage-06): raft-mode sources have no wal-*.alog
     * tail — their durable tail is the raft log (raftlog-g*), which
     * this module does not export. The old code's name-pattern
     * discovery found zero segments, silently skipped the export, and
     * the verify blessed a stale checkpoint copy with A_OK — an
     * operator backup of every raft node quietly missing hours of
     * committed writes. Refuse loudly until raft-log export lands. */
    if (!a_db_has_wal(src)) return A_ERR_IO;
    /* real env: the destination dir must exist before any dst file is
     * created (the same open(O_CREAT)-never-creates-parents law db.c
     * and wal.c document); a fresh backup target is the normal case. */
    if (!dst_env->is_sim) (void)mkdir(dst_dir, 0755);
    ABackupCfg zero;
    memset(&zero, 0, sizeof zero);
    if (!cfg) cfg = &zero;
    ADbView v;
    if (bk_view(src, &v)!=A_OK) return A_ERR_IO;

    /* 1. MATERIALIZE THE EXISTING CRASH-CONSISTENT STATE. Flush the
     * source's pool and fdatasync its data file through the env hooks
     * (the same barrier a checkpoint's step 1 is), then snapshot the
     * frozen base: ckpt_tx from the live meta, ckpt_top from the pool.
     * No NEW pivot is taken — a_db_checkpoint would rotate the WAL and
     * advance ckpt_tx past the tail, and in this single-threaded engine
     * nothing can commit between a pivot and the export, so the backup
     * window would always collapse to a point. The EXISTING checkpoint
     * state is already crash-consistent (that is what checkpoints are
     * for); the backup just materializes checkpoint-state + tail.
     * Writers stall at most one pivot (none); the frontier is the
     * source's live last durable tx at the call. */
    u64 ckpt_tx = 0;
    (void)a_db_load_checkpoint(src, &ckpt_tx);
    u64 ckpt_top = a_pool_ckpt_top_of(a_db_tree(src)->pool);

    /* 2. read handle on the source data file (source env hooks only) */
    AFile sf; char spath[300];
    snprintf(spath, sizeof spath, "%s/db.alog", v.dir);
    if (v.env->file_open(v.env, &sf, spath, 64)!=A_OK) return A_ERR_IO;
    if (a_pool_flush_all(a_db_tree(src)->pool)!=A_OK ||
        v.env->file_flush(v.env, &sf)!=A_OK){
        v.env->file_close(v.env, &sf);
        return A_ERR_IO;
    }
    if (ckpt_top > sf.nblocks){
        /* the immutable ceiling walked past the file: impossible-legal */
        v.env->file_close(v.env, &sf);
        return A_ERR_CORRUPT;
    }

    /* 3. the verified copy: blocks [0, ckpt_top) — meta slots 0/1 ride
     * along (they ARE blocks 0/1). Every data page is CRC'd on read;
     * any mismatch aborts LOUDLY. All-zero pages are never-written
     * grown capacity and travel as zeros. The current meta slot must
     * read back valid (the other slot is the previous generation:
     * torn-tolerant by the engine's double-buffer law, copied as-is). */
    AFile df; char dpath[300];
    snprintf(dpath, sizeof dpath, "%s/db.alog", dst_dir);
    if (dst_env->file_open(dst_env, &df, dpath, 64)!=A_OK){
        v.env->file_close(v.env, &sf);
        return A_ERR_IO;
    }
    u8* buf = (u8*)a_env_alloc2(v.env, BK_CHUNK * A_PAGE_SIZE);
    if (!buf){
        v.env->file_close(v.env, &sf);
        dst_env->file_close(dst_env, &df);
        return A_ERR_NOMEM;
    }
    int rc = A_OK;
    int meta_valid = 0;
    u64 stall_countdown = cfg->stall_every_blocks;
    for (u64 b = 0; b < ckpt_top && rc==A_OK; ){
        u32 n = (ckpt_top - b) < BK_CHUNK ? (u32)(ckpt_top - b) : BK_CHUNK;
        /* the chunk read: one batched syscall on real envs, the env's
         * per-block loop on sim (identical counters, identical bytes) */
        if (v.env->file_readv){
            if (v.env->file_readv(v.env, &sf, b, n, buf)!=A_OK){ rc = A_ERR_IO; break; }
        } else {
            for (u32 i = 0; i < n; i++){
                if (v.env->file_read(v.env, &sf, b+i, buf + (size_t)i*A_PAGE_SIZE)!=A_OK){
                    rc = A_ERR_IO; break;
                }
            }
            if (rc!=A_OK) break;
        }
        /* per-block validation: the exact law, unchanged (the copier
         * never blesses a block the per-block loop would have refused) */
        for (u32 i = 0; i < n && rc==A_OK; i++){
            rc = bk_validate_block(buf + (size_t)i*A_PAGE_SIZE, b+i, ckpt_tx,
                                   &meta_valid);
        }
        if (rc!=A_OK) break;
        while (b + n > df.nblocks){
            if (dst_env->file_grow(dst_env, &df, df.nblocks ? df.nblocks*2 : 64)!=A_OK){
                rc = A_ERR_IO; break;
            }
        }
        if (rc!=A_OK) break;
        if (dst_env->file_writev){
            if (dst_env->file_writev(dst_env, &df, b, n, buf)!=A_OK){ rc = A_ERR_IO; break; }
        } else {
            for (u32 i = 0; i < n; i++){
                if (dst_env->file_write(dst_env, &df, b+i, buf + (size_t)i*A_PAGE_SIZE)!=A_OK){
                    rc = A_ERR_IO; break;
                }
            }
            if (rc!=A_OK) break;
        }
        /* the deterministic copier stall: consume VIRTUAL time on the
         * dst env's clock, the way sim_file_read advances e->now_us —
         * the cluster keeps committing while the copier naps */
        if (cfg->stall_every_blocks && cfg->stall_after_us){
            for (u32 i = 0; i < n; i++){
                if (--stall_countdown == 0){
                    dst_env->now_us += cfg->stall_after_us;
                    stall_countdown = cfg->stall_every_blocks;
                }
            }
        }
        b += n;
    }
    if (rc==A_OK && !meta_valid) rc = A_ERR_CORRUPT;  /* pivot lost its manifest */
    if (rc==A_OK && dst_env->file_flush(dst_env, &df)!=A_OK) rc = A_ERR_IO;
    if (getenv("BKDBG")) fprintf(stderr, "[bk] copy step rc=%d\n", rc);
    free(buf);
    dst_env->file_close(dst_env, &df);
    v.env->file_close(v.env, &sf);
    if (rc!=A_OK) return rc;

    /* 4. WAL export: the durable tail (ckpt_tx, last_tx], same segment
     * ids. Open a private handle on the source WAL and position it at
     * the durable tail with a no-op replay (fn==NULL scans only,
     * nothing applies; the cursor reposition IS the durable high-water),
     * then let wal.c copy through its own segment knowledge. */
    u64 tail_tx = 0;
    {
        u32 ids[16];
        if (bk_list_wal(v.env, v.dir, ids, 16)){
            AWal* w = a_wal_open(v.env, v.dir);
            if (!w) return A_ERR_IO;
            if (a_wal_replay(w, 0, NULL, NULL, &tail_tx)!=A_OK){
                a_wal_close(w);
                return A_ERR_IO;
            }
            rc = a_wal_export(w, dst_env, dst_dir);
            if (getenv("BKDBG")) fprintf(stderr, "[bk] export rc=%d\n", rc);
            a_wal_close(w);
            if (rc!=A_OK) return rc;
        }
    }

    /* 5. verify: the exported tail replays — through wal.c's own
     * scanner, in memory — to exactly the source's durable high-water,
     * and the dst opens as a database that reads the pivot's ckpt_tx
     * back (the manifest round-trip). Nothing persists from the check:
     * the open runs io-suppressed with a tail-sized pool (no WAL
     * probe writes, no segment creation, no eviction flushes —
     * alpha-storage-17/-18/-19; the old step replayed the whole tail
     * through a db opened ON the just-written backup). */
    {
        BTailInfo ti;
        if (bk_measure(dst_env, dst_dir, ckpt_tx, &ti)!=A_OK){ if (getenv("BKDBG")) fprintf(stderr, "[bk] measure fail\n"); return A_ERR_IO; }
        if (getenv("BKDBG")) fprintf(stderr, "[bk] measure ops=%llu last=%llu tail_tx=%llu\n", (unsigned long long)ti.ops, (unsigned long long)ti.last_tx, (unsigned long long)tail_tx);
        if (tail_tx && ti.last_tx != tail_tx){ if (getenv("BKDBG")) fprintf(stderr, "[bk] TAIL MISMATCH\n"); return A_ERR_CORRUPT; }
        ADbCfg vcfg = bk_cfg_sized(&ti);
        ADb* vd = bk_db_open(dst_env, dst_dir, &vcfg);
        if (getenv("BKDBG")) fprintf(stderr, "[bk] verify open=%p\n", (void*)vd);
        if (!vd) return A_ERR_IO;
        u64 back = 0;
        (void)a_db_load_checkpoint(vd, &back);
        if (getenv("BKDBG")) fprintf(stderr, "[bk] verify back=%llu want=%llu\n",
                (unsigned long long)back, (unsigned long long)ckpt_tx);
        rc = (back == ckpt_tx) ? A_OK : A_ERR_CORRUPT;
        a_db_close(vd);
        if (rc!=A_OK) return rc;
    }

    /* 6. fault injection: tear the exported tail's final sector AFTER
     * the verification (a torn backup is a SUCCESSFUL backup of the
     * durable prefix; restore recovers it and refuses the torn bytes). */
    if (getenv("BKDBG")) fprintf(stderr, "[bk] step6 done\n");
    if (cfg->torn_tail) bk_torn_tail(dst_env, dst_dir);
    return A_OK;
}

int a_backup_restore(AEnv* env, const char* dst_dir, u64 target_tx,
                     ADb** out){
    if (out) *out = NULL;
    if (!env || !dst_dir || !dst_dir[0] || !out) return A_ERR_IO;

    /* a dir that was never backed up fails LOUDLY (a_db_open alone
     * would initialize a fresh db there — the manifest gate prevents
     * both the silent success and the mutation) */
    if (!bk_dbfile_exists(env, dst_dir)) return A_ERR_NOTFOUND;
    u64 ckpt_tx = 0;
    if (bk_manifest(env, dst_dir, &ckpt_tx)!=A_OK) return A_ERR_CORRUPT;
    if (target_tx && target_tx < ckpt_tx) return A_ERR_NOTFOUND;  /* below the base */

    /* v2.1.2 (alpha-storage-17/-18/-19): measure the tail BEFORE any
     * open — the window sizes the pool (no eviction -> no writes into
     * the backup's db.alog) and the retention (the whole window ->
     * the AS OF law), the frontier pre-check refuses past-the-end
     * targets before anything is opened, and an empty tail opens the
     * db raft-mode so no WAL handle (and no wal-0000.alog) is dragged
     * into the image. */
    BTailInfo ti;
    if (bk_measure(env, dst_dir, ckpt_tx, &ti)!=A_OK) return A_ERR_CORRUPT;
    u64 frontier = ti.last_tx > ckpt_tx ? ti.last_tx : ckpt_tx;
    if (target_tx && target_tx > frontier) return A_ERR_TOOBIG;

    ADbCfg cfg = bk_cfg_sized(&ti);
    ADb* db = bk_db_open(env, dst_dir, &cfg);
    if (!db) return A_ERR_IO;

    int rc;
    if (!ti.have_tail){
        /* empty tail: nothing to replay — the db opens AT the checkpoint
         * (target_tx was gated to ckpt_tx above). The handle is
         * raft-mode: a_db_commit refuses loudly, so an empty-tail
         * restore cannot write into the backup image. */
        rc = A_OK;
    } else if (target_tx){
        rc = a_db_replay_prefix(db, target_tx);
        if (rc==A_OK){
            if (a_db_latest_tx(db)!=target_tx){
                a_db_close(db);
                return A_ERR_TOOBIG;      /* tx gap inside the window */
            }
            a_db_gc(db);                 /* mirror a_db_recover's sweep */
        }
    } else {
        rc = a_db_recover(db);           /* the full durable tail */
    }
    if (rc!=A_OK){ a_db_close(db); return rc; }
    *out = db;
    return A_OK;
}

u64 a_backup_frontier(AEnv* env, const char* dst_dir){
    if (!env || !dst_dir || !dst_dir[0]) return 0;
    /* validate the manifest WITHOUT opening a db: a_db_open would
     * initialize a fresh db in a garbage dir — the frontier read must
     * never mutate what it measures */
    if (!bk_dbfile_exists(env, dst_dir)) return 0;
    u64 ckpt_tx = 0;
    if (bk_manifest(env, dst_dir, &ckpt_tx)!=A_OK) return 0;
    /* v2.1.2 (alpha-storage-18/-19): no db open at all. The tail is
     * measured through wal.c's own read-only scanner (in-memory; the
     * io-suppressed open cannot probe-write the image, and the old
     * open's full-window replay dragged a 64K-slot pool over the
     * measured dir — past MAXTX scale its eviction physically mutated
     * the bytes being reported). The frontier is the durable
     * high-water vs the checkpoint base. */
    BTailInfo ti;
    if (bk_measure(env, dst_dir, ckpt_tx, &ti)!=A_OK) return 0;
    return ti.last_tx > ckpt_tx ? ti.last_tx : ckpt_tx;
}
