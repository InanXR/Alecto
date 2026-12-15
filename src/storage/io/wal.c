/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "wal.h"
#include "probe.h"
#include <execinfo.h>
#include "crc32c.h"
#include "vpage.h"      /* A8: a_vpage_page_valid — the FPW repair's
                         * vpage-family torn test (no cycle: vpage.h
                         * pulls pool.h/env.h only) */
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/vfs.h>   /* 0.0.2 (item 10): the band reserve's tmpfs skip */
#include <errno.h>
#include <string.h>
#include <time.h>

/* Record format (within a 4096 block, never spanning):
 *   u32 crc32c(payload)  — over everything after crc
 *   u32 len             — payload bytes (0 => end of valid log)
 * payload:
 *   u64 tx_id, u32 n_ops, AWalOp ops[n_ops]
 */
#define WAL_HDR 8
#define WAL_FIRST_BLOCK 1
#define WAL_MAX_OPS_REC A_MAX_OPS
#define WAL_MAX_PAYLOAD (A_PAGE_SIZE - WAL_HDR)

/* v2.1 io_uring batch commit: staged blocks accumulate in 64KB batch
 * slots and are submitted to the ring as one writev each (+ one barrier
 * fdatasync at flush), so one syscall covers a whole group. The submit
 * target adapts to queue pressure: it grows while the pending queue
 * stays deeper than 2x the last batch, shrinks under trickle load, and
 * is capped at WAL_BATCH_MAX_B per submission. */
#define WAL_BATCH_PAGES 16
#define WAL_BATCH_MAX_B  (WAL_BATCH_PAGES * A_PAGE_SIZE)   /* 64KB */
/* v2.1.1 5B: the adaptive curve's INITIAL submit target (grows under
 * pressure to the cap, decays back to the A_PAGE_SIZE floor). Was a
 * bare A_PAGE_SIZE; now a named default, env-overridable for the re-tune
 * sweep (targets 4K/16K/64K). Measured: all three starts produce the
 * identical curve (trickle/bulk/decay avg 4096/62961/4096 B — the
 * growth law reaches the 64KB cap within 4 staged pages from any start
 * and the decay floor is A_PAGE_SIZE); no move. */
#define WAL_BATCH_TGT    A_PAGE_SIZE
#define WAL_FLUSH_TIMEOUT_US 30000000ull

/* v2.1.2 B23 — the segment watermark law.
 * The segment FORMAT has no size constant: blocks address u64, ftruncate
 * and pwrite take 64-bit offsets, so a segment can be arbitrarily big.
 * But an unbounded segment walks into an EXTERNAL wall — the backing
 * store filling (tmpfs, disk, quota) — and dies with A_ERR_IO at a doc
 * count that varies with whatever shares that store: the operator's
 * no-checkpoint benches died mid-ingest by lottery (~2GiB on a shared
 * 3.8GiB tmpfs). Two defenses, one deterministic outcome:
 *   - wal.c (the floor): a per-segment byte cap, default 2GiB
 *     (ALECTO_WAL_SEG_MAX, read per a_wal_open). An append that would
 *     push the current segment past the cap returns A_ERR_TOOBIG — a
 *     DETERMINISTIC watermark: the same op stream trips it at the same
 *     record every run, with the cap named, never a bare IO at a
 *     varying count.
 *   - db.c (the fix): a_db_commit checks the watermark BEFORE appending
 *     and forces the checkpoint path (flush + meta + rotate — the only
 *     safe rotation: the un-checkpointed tail lands in the data file +
 *     meta before the old segment goes). The commit path therefore never
 *     reaches this floor; it stands for raw appenders (the raft log) and
 *     as the loud last resort.
 * The cap is NOT a format constraint: raising it (or shrinking it for a
 * bounded test) changes only where the deterministic watermark sits. */
#define WAL_SEG_MAX_DEFAULT (1ull << 31)     /* 2GiB: the observed wall */
#define WAL_SEG_MAX_FLOOR   (64ull * 1024)   /* degenerate-cap floor */

/* ============ 0.0.2 β-1 (A7→item 1): WAL frame compression ============
 * PG's wal_compression precedent with the in-repo codec law (zero new
 * deps): a frame whose 4-byte length carries bit 31 (0x80000000) holds
 * a COMPRESSED op-record payload. Old binaries refuse the frame
 * LOUDLY at the existing `len > A_PAGE_SIZE - WAL_HDR` bound (the
 * format law's old-reader safety — never a wrong read); new binaries
 * decode regardless of the write knob (a knob-off db replays a
 * compressed log fine, exactly like the page codec's law).
 *
 * The stream (versioned by its magic):
 *   ['W','C',1][method u8][ops...]
 *   method 0 (OP_DELTA): tx raw u64, n_ops raw u32, then per op:
 *     op byte, then LEB128 varints of zigzag(k[i]-k[i-1]) and
 *     zigzag(v[i]-v[i-1]) (k[-1]=v[-1]=0). Sequential-key records —
 *     the dominant commit shape — drop to ~1-2 bytes/key.
 * CRC stays per-frame, over the compressed bytes (cheaper too).
 * The encoder measures and never grows a frame: raw rides when the
 * compressed stream is not >=1/8 smaller (the P3 engagement floor).
 * Raw (non-op) records — raft/backup opaque payloads — never compress.
 * ALECTO_WAL_COMPRESS=1 arms the write side (read once per open). */
#define WAL_FCOMP_BIT 0x80000000u
static const u8 WAL_CMAGIC[4] = { 'W', 'C', 1, 0 };
#define WAL_CMETHOD_OP_DELTA 0u
/* the staged op payload fits A_MAX_OPS * 40 + 12 = 1292 bytes; the
 * compressed stream is bounded by it (varints of u64 deltas are at
 * most 10 bytes, so the pathological worst case exceeds raw and the
 * encoder falls back — the bound below is the same arithmetic as the
 * encoder's measure). */
#define WAL_OPS_BUF (12u + A_MAX_OPS * (u32)sizeof(AWalOp))

static u8* wal_cput(u8* p, u64 v){
    while (v >= 0x80){ *p++ = (u8)(v | 0x80u); v >>= 7; }
    *p++ = (u8)v;
    return p;
}
static const u8* wal_cget(const u8* p, const u8* end, u64* out){
    u64 v = 0; u32 sh = 0;
    while (p < end){
        u8 b = *p++;
        if (sh > 63 || (sh == 63 && (b & 0x7Fu) > 1u)) return NULL;
        v |= (u64)(b & 0x7Fu) << sh;
        if (!(b & 0x80u)){ *out = v; return p; }
        sh += 7;
    }
    return NULL;
}
static u64 wal_zz(i64 d){ return ((u64)d << 1) ^ (u64)(d >> 63); }
static i64 wal_uzz(u64 z){ return (i64)((z >> 1) ^ (~(z & 1) + 1)); }

/* compress the op record into out (cap = WAL_OPS_BUF); returns the
 * stream length, or 0 when raw wins / the stream cannot fit. */
static u32 wal_compress_ops(u64 tx, const AWalOp* ops, u32 n, u8* out, u32 cap){
    u8* p = out;
    u8* end = out + cap;
    memcpy(p, WAL_CMAGIC, 4); p += 4;
    *p++ = WAL_CMETHOD_OP_DELTA;
    memcpy(p, &tx, 8); p += 8;
    memcpy(p, &n, 4); p += 4;
    u64 pk = 0, pv = 0;
    for (u32 i = 0; i < n; i++){
        if (end - p < 24) return 0;              /* would overflow: raw */
        *p++ = ops[i].op;
        p = wal_cput(p, wal_zz((i64)(ops[i].k - pk))); pk = ops[i].k;
        p = wal_cput(p, wal_zz((i64)(ops[i].v - pv))); pv = ops[i].v;
    }
    u32 raw = 12 + n * (u32)sizeof(AWalOp);
    u32 used = (u32)(p - out);
    /* engagement floor (the P3 law): ride compressed only when the
     * whole record (framing echo + stream) wins >= 1/8 of the raw
     * record's payload bytes */
    if ((12u + used) * 8u >= raw * 7u) return 0;
    return used;
}

/* the decode twin: a compressed frame's ops stream -> the raw ops
 * region (n*40 bytes, 24 live + 16 zeroed dead per op — the callback's
 * exact stride) in out (cap WAL_OPS_BUF); returns the region length or
 * A_ERR_CORRUPT. Full structural verify — every anomaly is loud,
 * never wrong bytes; the framing echo (tx, n) is cross-checked against
 * the frame header the caller parsed (a stream swapped under the CRC
 * refuses here). */
static int wal_decompress_ops(const u8* in, u32 slen, u64 ftx, u32 fnops,
                              u8* out, u32 cap){
    const u8* p = in;
    const u8* end = in + slen;
    if (slen < 16 || memcmp(p, WAL_CMAGIC, 3)!=0 || p[3] != 0) return A_ERR_CORRUPT;
    p += 4;
    if (*p++ != WAL_CMETHOD_OP_DELTA) return A_ERR_CORRUPT;
    u64 tx; memcpy(&tx, p, 8); p += 8;
    u32 n; memcpy(&n, p, 4); p += 4;
    if (tx != ftx || n != fnops) return A_ERR_CORRUPT;
    if (n > A_MAX_OPS) return A_ERR_CORRUPT;
    if (cap < n * (u32)sizeof(AWalOp)) return A_ERR_CORRUPT;
    AWalOp* ops = (AWalOp*)(void*)out;
    u64 pk = 0, pv = 0;
    for (u32 i = 0; i < n; i++){
        if (p >= end) return A_ERR_CORRUPT;      /* the op byte leads */
        u8 opb = *p++;
        u64 dk, dv;
        p = wal_cget(p, end, &dk); if (!p) return A_ERR_CORRUPT;
        p = wal_cget(p, end, &dv); if (!p) return A_ERR_CORRUPT;
        u64 k = (u64)((i64)pk + wal_uzz(dk));
        u64 v = (u64)((i64)pv + wal_uzz(dv));
        memset(&ops[i], 0, sizeof ops[i]);
        ops[i].op = opb;
        ops[i].k = k; ops[i].v = v;
        pk = k; pv = v;
    }
    if (p != end) return A_ERR_CORRUPT;          /* stuffed tail: refuse */
    return (int)(n * (u32)sizeof(AWalOp));
}

struct AWal {
    AEnv* env;
    char  dir[240];
    u32   seg;            /* current segment id */
    AFile file;           /* current segment (open) */
    u8*   cur;            /* staging block (page aligned) */
    u32   cur_used;
    u64   cur_block;      /* block being staged */
    int   tail_closed;    /* a block was flushed; next append goes to cur_block+1 */
    u64   last_tx;
    u64   bytes;
    int   dirty;
    int   open_ok;
    /* ---- v2.1: io_uring batch + adaptive group commit ---- */
    u8*   bat[2];         /* two WAL_BATCH_PAGES batch slots (page aligned) */
    u32   bat_b[2];       /* bytes staged per slot */
    u64   bat_blk[2];     /* first block staged per slot */
    int   slot_busy[2];   /* slot has writes in flight */
    int   s;              /* staging slot */
    u32   inflight;       /* ring cqes owed by this WAL */
    int   uring;          /* io_uring path active (probed at open) */
    int   poisoned;       /* v2.1.2: durability-uncertain fail-stop (B12) */
    u32   batch_tgt;      /* adaptive submit target (bytes) */
    u64   pend_total;     /* bytes staged since the last flush barrier */
    u64   last_batch_b;   /* queue depth covered by the previous flush */
    u64   last_sub_b;     /* bytes of the previous submission */
    u64   avg_b;          /* EWMA of submission sizes = a_wal_batch_avg() */
    u64   seg_max;        /* B23: per-segment byte cap (env, per open) */
    /* 0.0.2 (A7→item 1): WAL frame compression arm — read per open
     * (ALECTO_WAL_COMPRESS, default 0 = the frozen raw frames,
     * byte-identical). The READ path decodes compressed frames
     * regardless (the format law: a knob-off db replays a compressed
     * log fine, exactly like the page codec). */
    u8    fcompress;
    /* ALPHA-PLAN B1: durability barriers issued (one per a_wal_flush
     * that actually syncs — classic file_flush, or the uring fsync
     * submission + drain). The group-commit knob (db.c) halves this
     * count per offered op; the counter is how the gate proves it and
     * how the daemon's metrics surface will report it. */
    u64   flushes;
};

static void wal_seg_path(const AWal* w, char* out, size_t n, u32 seg){
    snprintf(out, n, "%s/wal-%04u.alog", w->dir, seg);
}

/* batch logging gate (ALECTO_WALBATCH=1 or a_debug), getenv'd once */
static int wal_batch_log(void){
    static int v = -1;
    if (v < 0) v = a_debug || getenv("ALECTO_WALBATCH") != NULL;
    return v;
}

/* B23: parse ALECTO_WAL_SEG_MAX ("<n>[kKmMgG]"), default 2GiB, floored at
 * 64KiB so a degenerate knob cannot make every commit rotate. Read per
 * a_wal_open (a test can retune the cap between databases). */
static u64 wal_seg_max_env(void){
    u64 v = WAL_SEG_MAX_DEFAULT;
    const char* e = getenv("ALECTO_WAL_SEG_MAX");
    if (e && *e){
        char* end = NULL;
        double n = strtod(e, &end);
        if (n > 0 && end && end != e){
            double mult = 1.0;
            if (*end == 'k' || *end == 'K') mult = 1024.0;
            else if (*end == 'm' || *end == 'M') mult = 1024.0 * 1024.0;
            else if (*end == 'g' || *end == 'G') mult = 1024.0 * 1024.0 * 1024.0;
            v = (u64)(n * mult);
        }
    }
    if (v < WAL_SEG_MAX_FLOOR) v = WAL_SEG_MAX_FLOOR;
    return v;
}

/* submit one batch slot to the ring: a single writev over the staged
 * pages (contiguous file range from bat_blk), plus a drain-fdatasync
 * when asked. No syscall here — io_submit only prepares SQEs; the one
 * enter() happens in wal_drain. */
static int wal_submit_slot(AWal* w, int slot, int fsync){
    if (w->bat_b[slot] == 0 && !fsync) return A_OK;
    struct iovec iov[WAL_BATCH_PAGES];
    u32 n = w->bat_b[slot] / A_PAGE_SIZE;
    /* v2.1.2 (bug-hunt engine-42): the block index rides the io_submit
     * op_flags word as (blk << 1) — blk >= 2^30 sign-shifts negative on
     * the consumer side and the SQE writes at a bogus file offset with
     * A_OK (silent WAL corruption on a >4 TiB segment). Refuse loudly;
     * the op_flags plumbing widening is tracked separately. */
    if (w->bat_blk[slot] >= (1ull << 30)) return A_ERR_IO;
    for (u32 i = 0; i < n; i++){
        iov[i].iov_base = w->bat[slot] + (size_t)i * A_PAGE_SIZE;
        iov[i].iov_len  = A_PAGE_SIZE;
    }
    u32 opf = ((u32)w->bat_blk[slot] << 1) | (fsync ? A_IO_FLAG_FSYNC : 0u);
    if (w->env->io_submit(w->env, (int)(intptr_t)w->file.impl,
                          n ? iov : NULL, (int)n, (int)opf) != A_OK)
        return A_ERR_IO;
    w->inflight += 1u + (fsync ? 1u : 0u);
    if (n) w->slot_busy[slot] = 1;
    if (n){
        w->last_sub_b = w->bat_b[slot];
        w->avg_b = w->avg_b ? (w->avg_b * 15 + w->bat_b[slot]) / 16 : w->bat_b[slot];
    }
    if (wal_batch_log())
        fprintf(stderr, "[walbatch] submit slot=%d blocks=%u start=%llu bytes=%u tgt=%u fsync=%d avg=%llu\n",
            slot, n, (unsigned long long)w->bat_blk[slot], w->bat_b[slot],
            w->batch_tgt, fsync, (unsigned long long)w->avg_b);
    w->bat_b[slot] = 0;
    return A_OK;
}

/* hand everything to the kernel and wait for every outstanding cqe:
 * the durability barrier. Short reaps (timeout, error) fail the flush. */
static int wal_drain(AWal* w){
    if (!w->inflight) return A_OK;
    int got = w->env->io_complete(w->env, (int)w->inflight, WAL_FLUSH_TIMEOUT_US);
    int owed = (int)w->inflight;
    if (got < 0 || got < owed){
        /* v2.1.2 (bug-hunt engine-43): a short drain means the kernel
         * STILL OWNS the SQEs and is reading the staged batch buffers
         * through their iovecs. The old code zeroed inflight/slot_busy
         * and returned, so the next a_wal_append restaged bat[slot]
         * under the kernel — torn, interleaved WAL blocks (the exact
         * corruption class the CRC framing exists to catch) layered under
         * new writes with the old ones unaccounted. Keep the accounting
         * (the next drain retries the same batch) and fail-stop the WAL:
         * durability of the timed-out batch is uncertain, so every later
         * append/flush refuses loudly (the B12 discipline) until the
         * host recovers via restart. */
        w->poisoned = 1;
        return A_ERR_IO;
    }
    w->inflight = 0;
    w->slot_busy[0] = w->slot_busy[1] = 0;
    return A_OK;
}

/* probe the ring with a no-op SQE: setup can succeed in sandboxes that
 * then block enter; a failed probe silently selects the fallback path */
static int wal_uring_probe(AWal* w){
    if (!w->env->io_submit || !w->env->io_complete) return 0;
    if (w->env->io_submit(w->env, (int)(intptr_t)w->file.impl, NULL, 0, 0) != A_OK)
        return 0;
    if (w->env->io_complete(w->env, 1, 500000) < 1) return 0;
    return 1;
}

static u64 wal_now_us(void){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
}

/* one writev+fdatasync through the ring, on the probe block */
static int wal_uring_flush_probe(AWal* w){
    struct iovec iov = { w->bat[0], A_PAGE_SIZE };
    if (w->env->io_submit(w->env, (int)(intptr_t)w->file.impl, &iov, 1,
                          (int)((0u << 1) | A_IO_FLAG_FSYNC)) != A_OK) return A_ERR_IO;
    if (w->env->io_complete(w->env, 2, WAL_FLUSH_TIMEOUT_US) < 2) return A_ERR_IO;
    return A_OK;
}

/* pick the flush path for this WAL. io_uring is the default shape of the
 * v2.1 commit, but on hosts where ring completions cost more than plain
 * syscalls (tmpfs-class storage with near-free fdatasync, heavily
 * virtualized boxes) the classic pwrite+fdatasync path is simply faster
 * and the WAL must not regress to win a fashion contest. The probe times
 * one uring flush against one classic flush on block 0 (records start at
 * block 1, so the probe page is free space) and keeps the winner.
 * ALECTO_WAL_URING=force/off bypasses the comparison; the silent
 * fallback on any ring failure is unchanged. */
static int wal_pick_uring(AWal* w){
    const char* k = getenv("ALECTO_WAL_URING");
    if (k && (!strcmp(k,"0") || !strcmp(k,"off"))) return 0;
    if (!wal_uring_probe(w)) return 0;
    if (k && (!strcmp(k,"1") || !strcmp(k,"force"))) return 1;
    u64 best_u = ~0ull, best_c = ~0ull;
    for (int i=0;i<5;i++){
        u64 t = wal_now_us();
        if (wal_uring_flush_probe(w)!=A_OK) return 0;
        u64 d = wal_now_us()-t; if (d<best_u) best_u=d;
    }
    for (int i=0;i<5;i++){
        u64 t = wal_now_us();
        if (w->env->file_write(w->env,&w->file,0,w->cur)!=A_OK) return 0;
        if (w->env->file_flush(w->env,&w->file)!=A_OK) return 0;
        u64 d = wal_now_us()-t; if (d<best_c) best_c=d;
    }
    if (wal_batch_log())
        fprintf(stderr, "[walbatch] path probe uring=%lluus classic=%lluus -> %s\n",
            (unsigned long long)best_u, (unsigned long long)best_c,
            best_u < best_c ? "io_uring" : "classic");
    return best_u < best_c;
}

/* scan dir for highest segment id (sim: persistent fs table; real: dirent) */
static u32 wal_scan_latest(AEnv* env, const char* dir, u32* latest){
    u32 hi = 0; int found = 0;
    *latest = 0;   /* never leave the out-param uninitialized on early return */
    if (env->is_sim){
        char pfx[256]; snprintf(pfx, sizeof pfx, "%s/wal-", dir);
        u32 n=0; char** lst = a_sim_list(env, pfx, &n);
        for (u32 i=0;i<n;i++){
            u32 id=0; if (sscanf(lst[i]+strlen(pfx), "%u", &id)==1){ if(!found||id>hi){hi=id;found=1;} }
            free(lst[i]);
        }
        free(lst);
    } else {
        DIR* d = opendir(dir);
        if (!d) return A_OK;
        struct dirent* de;
        while ((de = readdir(d))){
            u32 id=0;
            if (sscanf(de->d_name, "wal-%u.alog", &id)==1){ if(!found||id>hi){hi=id;found=1;} }
        }
        closedir(d);
    }
    *latest = found?hi:0;
    return A_OK;
}

static int wal_open_segment(AWal* w, u32 seg, u64 nblocks){
    char path[300]; wal_seg_path(w, path, sizeof path, seg);
    if (w->open_ok) w->env->file_close(w->env, &w->file);
    memset(&w->file, 0, sizeof w->file);
    if (w->env->file_open(w->env, &w->file, path, nblocks)!=A_OK) return A_ERR_IO;
    w->seg = seg;
    w->open_ok = 1;
    /* ============ 0.0.2 β-1 (item 10): the sequential-band reserve ============
     * SMR/FDP placement, ZoneFS-informed: reserve the whole segment as
     * ONE contiguous sparse extent up front (ftruncate to the segment
     * cap — metadata-only cost), so the WAL's writes can never
     * interleave with db.alog's growth inside what would have been
     * the WAL's own allocation range. On SMR media the seek-storm
     * class (the measured 4.6s storms — WAL fsyncs ping-ponging
     * against data-file extents) needs the two streams in separate
     * bands; reserving the range is the guarantee the filesystem
     * cannot take back. Sim envs keep their exact block accounting
     * (nblocks semantics — the sim's law); the real env's
     * never-shrink open keeps a pre-existing larger extent.
     * FDP RECLAIM UNITS (the plan's "when NVMe exposes them"): no
     * NVMe exists on this host (lsblk: one SMR spinner) and no stable
     * zero-dep FDP placement API exists without liburing/nvme-cli —
     * the reclaim-unit hint is DEFERRED with that reason; the band
     * reserve is the placement awareness this hardware can prove. */
    if (!w->env->is_sim){
        /* tmpfs is RAM: the reserve is a real 2GiB allocation there
         * (the B23 wall's own shape — the no-checkpoint benches died
         * by lottery at ~2GiB on the shared 3.8GiB tmpfs), and the
         * seek-storm class the band exists for cannot exist on a
         * memory-backed store. THE STATFS CATCH (the stall bench's
         * EDQUOT): the check must run against the OPEN FD — statfs
         * on the segment's not-yet-existing path returns ENOENT and
         * the guard silently fell through, reserving the band on
         * tmpfs and eating the quota. */
        struct statfs sf;
        int ram_backed = 0;
        int wfd = (int)(intptr_t)w->file.impl;
        if (wfd >= 0 && fstatfs(wfd, &sf)==0)
            ram_backed = (sf.f_type == 0x01021994ull /* TMPFS_MAGIC */);
        if (!ram_backed){
            u64 band = w->seg_max / A_PAGE_SIZE;
            if (band > w->file.nblocks)
                (void)w->env->file_grow(w->env, &w->file, band);
        }
    }
    return A_OK;
}

AWal* a_wal_open(AEnv* env, const char* dir){
    /* real env: the WAL dir must exist before segments can be created —
     * open(O_CREAT) never creates parents, so without this every raft
     * node died at a_node_open on a fresh datadir. */
    if (!env->is_sim && mkdir(dir, 0755)!=0 && errno!=EEXIST){
        return NULL;
    }
    AWal* w = (AWal*)calloc(1,sizeof(AWal));
    if (!w) return NULL;
    w->env=env;
    snprintf(w->dir, sizeof w->dir, "%s", dir);
    w->cur = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!w->cur){ free(w); return NULL; }
    u32 latest;
    wal_scan_latest(env, dir, &latest);
    /* nblocks hint: small; grow on demand */
    /* 0.0.2 (item 10): the band reserve at open reads the cap — set
     * it BEFORE the first segment opens (the first segment is where
     * the reserve matters most: the WAL's whole generation lands in
     * one contiguous extent). */
    w->seg_max = wal_seg_max_env();
    if (wal_open_segment(w, latest, 64)!=A_OK){ free(w->cur); free(w); return NULL; }
    /* v2.1: enable the io_uring batch path when the ring probes clean
     * AND this host's ring round trip beats plain syscalls for the
     * flush shape of this segment; otherwise the classic
     * pwrite+fdatasync path serves everything, silently. */
    if (!w->env->is_sim && w->env->io_submit && w->env->io_complete){
        w->bat[0] = (u8*)a_env_alloc2(env, WAL_BATCH_MAX_B);
        w->bat[1] = (u8*)a_env_alloc2(env, WAL_BATCH_MAX_B);
        if (w->bat[0] && w->bat[1]){
            w->uring = wal_pick_uring(w);
            if (w->uring){
                u32 tgt = WAL_BATCH_TGT;
                const char* e = getenv("ALECTO_WAL_BATCH_TGT");
                if (e){ long v = atol(e);
                        if (v >= (long)A_PAGE_SIZE && v <= (long)WAL_BATCH_MAX_B)
                            tgt = (u32)v; }
                w->batch_tgt = tgt;
            }
        }
        if (!w->uring){   /* classic path: batch buffers would be dead weight */
            free(w->bat[0]); free(w->bat[1]);
            w->bat[0] = w->bat[1] = NULL;
        }
    }
    w->cur_block = WAL_FIRST_BLOCK;
    w->cur_used = 0;
    w->fcompress = 0;
    {
        const char* e = getenv("ALECTO_WAL_COMPRESS");
        if (e) w->fcompress = atoi(e) ? 1 : 0;
    }
    return w;
}

void a_wal_close(AWal* w){
    if (!w) return;
    if (w->uring){ (void)wal_drain(w); }   /* writes in flight outlive nothing */
    if (w->open_ok) w->env->file_close(w->env, &w->file);
    free(w->cur);
    if (w->bat[0]) free(w->bat[0]);
    if (w->bat[1]) free(w->bat[1]);
    free(w);
}

static int wal_write_cur(AWal* w){
    memset(w->cur + w->cur_used, 0, A_PAGE_SIZE - w->cur_used);
    while (w->cur_block + 8 >= w->file.nblocks){
        if (w->env->file_grow(w->env, &w->file, w->file.nblocks ? w->file.nblocks*2 : 64)!=A_OK) return A_ERR_IO;
    }
    if (a_debug && w->cur_block && (w->cur_block & (w->cur_block-1))==0){
        fprintf(stderr, "[walgrow] %s cur_block=%llu nblocks=%llu used=%u\n",
            w->dir, (unsigned long long)w->cur_block,
            (unsigned long long)w->file.nblocks, w->cur_used);
        if (w->cur_block == (1u<<20)){
            extern void a_wal_bt(void);
            a_wal_bt();
        }
    }
    if (w->uring){
        /* batch stage: pages of consecutive blocks accumulate in the
         * current slot; a full slot (per the adaptive target) is handed
         * to the ring as one writev with no syscall. */
        if (w->bat_b[w->s] && w->cur_block != w->bat_blk[w->s] + w->bat_b[w->s]/A_PAGE_SIZE){
            /* repositioned (rotate/replay): drain, start a fresh range */
            if (wal_drain(w)!=A_OK) return A_ERR_IO;
        }
        if (w->bat_b[w->s]==0) w->bat_blk[w->s] = w->cur_block;
        memcpy(w->bat[w->s] + w->bat_b[w->s], w->cur, A_PAGE_SIZE);
        w->bat_b[w->s] += A_PAGE_SIZE;
        w->pend_total  += A_PAGE_SIZE;
        w->bytes += A_PAGE_SIZE;
        w->dirty = 1;
        /* adaptive growth: a queue running deeper than 2x the last
         * submitted batch wants bigger, cheaper batches */
        if (w->pend_total > 2ull*w->last_sub_b && w->batch_tgt < WAL_BATCH_MAX_B)
            w->batch_tgt = w->batch_tgt*2;
        if (w->bat_b[w->s] >= w->batch_tgt){
            int rc = wal_submit_slot(w, w->s, 0);
            w->s ^= 1;
            if (w->slot_busy[w->s]){    /* older slot still in flight */
                rc = wal_drain(w)!=A_OK ? A_ERR_IO : rc;
            }
            if (rc!=A_OK) return rc;
        }
        return A_OK;
    }
    if (w->env->file_write(w->env, &w->file, w->cur_block, w->cur)!=A_OK) return A_ERR_IO;
    w->bytes += A_PAGE_SIZE;
    w->dirty = 1;
    return A_OK;
}

int a_wal_append_raw(AWal* w, u64 tx_id, const void* payload, u32 len){
    if (w->poisoned) return A_ERR_IO;   /* v2.1.2: fail-stop (engine-43) */
    /* v2.1.2 (bug-hunt engine-13): the additive form computed
     * WAL_HDR + 12 + len in u32 — a len >= 2^32-20 wrapped the total
     * small, passed the cap, and the memcpy staged gigabytes through
     * one page. Subtractive: the constant cannot wrap and len is
     * refused before anything is derived from it. */
    if (len > A_PAGE_SIZE - WAL_HDR - 12) return A_ERR_TOOBIG;
    u32 total = WAL_HDR + 12 + len;      /* <= A_PAGE_SIZE: proven above */
    /* B23 floor: the deterministic per-segment cap (law block above) */
    if (w->cur_block * A_PAGE_SIZE + (u64)w->cur_used + total > w->seg_max)
        return A_ERR_TOOBIG;
    if (w->tail_closed){ w->cur_block++; w->cur_used=0; w->tail_closed=0; }
    if (w->cur_used + total > A_PAGE_SIZE){
        int rc = wal_write_cur(w);
        if (rc!=A_OK) return rc;
        w->cur_block++;
        w->cur_used = 0;
    }
    u8* p = w->cur + w->cur_used;
    a_put_le32(p+0, 0);
    a_put_le32(p+4, (u32)(12 + len));
    a_put_le64(p+8, tx_id);
    a_put_le32(p+16, 0);          /* n_ops = 0: raw payload marker */
    if (len) memcpy(p+20, payload, len);
    a_put_le32(p+0, a_crc32c(p+WAL_HDR, 12+len));
    w->cur_used += total;
    w->last_tx = tx_id;
    return A_OK;
}

int a_wal_append(AWal* w, u64 tx_id, const AWalOp* ops, u32 n_ops){
    if (w->poisoned) return A_ERR_IO;   /* v2.1.2: fail-stop (engine-43) */
    if (n_ops > WAL_MAX_OPS_REC) return A_ERR_TOOBIG;
    /* 0.0.2 (A7): stage the ops and price both forms. The RAW frame is
     * the frozen v2 layout — 12 + n*40 frame bytes with 24 live and 16
     * historically-dead bytes per op (the framing's own law, byte-
     * identical when the knob is off). The compressed frame replaces
     * only the ops region; tx and n_ops keep their raw offsets so the
     * replay's framing reads never branch on the compression bit. */
    u32 raw_ops = n_ops * (u32)sizeof(AWalOp);
    u8  cbuf[WAL_OPS_BUF];
    u32 clen = 0;
    if (w->fcompress)
        clen = wal_compress_ops(tx_id, ops, n_ops, cbuf, sizeof cbuf);
    u32 payload = clen ? (12 + clen) : (12 + raw_ops);
    u32 total = WAL_HDR + payload;
    if (total > A_PAGE_SIZE){
        if (clen) return A_ERR_TOOBIG;    /* compressed cannot fit either */
        return A_ERR_TOOBIG;
    }
    /* B23 floor: the deterministic per-segment cap (law block above) */
    if (w->cur_block * A_PAGE_SIZE + (u64)w->cur_used + total > w->seg_max)
        return A_ERR_TOOBIG;
    if (w->tail_closed){ w->cur_block++; w->cur_used=0; w->tail_closed=0; }
    if (w->cur_used + total > A_PAGE_SIZE){
        int rc = wal_write_cur(w);
        if (rc!=A_OK) return rc;
        w->cur_block++;
        w->cur_used = 0;
    }
    u8* p = w->cur + w->cur_used;
    a_put_le32(p+0, 0);
    if (clen){
        a_put_le32(p+4, payload | WAL_FCOMP_BIT);
        a_put_le64(p+8, tx_id);
        a_put_le32(p+16, n_ops);
        memcpy(p+20, cbuf, clen);
        a_put_le32(p+0, a_crc32c(p+WAL_HDR, payload));
    } else {
        a_put_le32(p+4, payload);
        a_put_le64(p+8, tx_id);
        a_put_le32(p+16, n_ops);
        for (u32 i=0;i<n_ops;i++){
            u8* q = p+20+(size_t)i*sizeof(AWalOp);
            q[0]=ops[i].op;
            memset(q+1,0,7);
            a_put_le64(q+8, ops[i].k);
            a_put_le64(q+16, ops[i].v);
        }
        a_put_le32(p+0, a_crc32c(p+WAL_HDR, payload));
    }
    w->cur_used += total;
    w->last_tx = tx_id;
    return A_OK;
}

int a_wal_flush(AWal* w){
    if (w->poisoned) return A_ERR_IO;   /* v2.1.2: fail-stop (engine-43) */
    if (w->cur_used > 0){
        int rc = wal_write_cur(w);
        if (rc!=A_OK) return rc;
        w->tail_closed = 1;   /* block is durable now: never rewrite it */
    }
    if (!w->uring){
        if (w->dirty){
            if (w->env->file_flush(w->env, &w->file)!=A_OK) return A_ERR_IO;
            w->dirty = 0;
            w->flushes++;
        }
        return A_OK;
    }
    /* ---- v2.1 io_uring flush: adaptive group commit ----
     * depth = every byte the appends staged since the previous barrier.
     * The submit target grows while the pending queue runs deeper than
     * 2x the last batch (heavy pressure => bigger, cheaper batches),
     * shrinks back toward one page under trickle load, and no single
     * submission ever exceeds the 64KB cap. */
    u64 depth = w->pend_total + w->cur_used;
    if (depth > 2ull*w->last_batch_b && w->batch_tgt < WAL_BATCH_MAX_B)
        w->batch_tgt = w->batch_tgt*2;
    else if (2ull*depth < w->last_batch_b && w->batch_tgt > A_PAGE_SIZE)
        w->batch_tgt = w->batch_tgt/2;
    if (!w->dirty){
        /* nothing new since the previous barrier */
        w->last_batch_b = depth; w->pend_total = 0;
        return A_OK;
    }
    /* submit what is still staged with the barrier fdatasync chained
     * behind it (io_uring IOSQE_IO_DRAIN: the sync also covers pages
     * the append path streamed into the kernel earlier); if everything
     * already streamed, this is the fsync-only submission */
    if (wal_submit_slot(w, w->s, 1)!=A_OK) return A_ERR_IO;
    if (wal_drain(w)!=A_OK) return A_ERR_IO;
    w->dirty = 0;
    w->last_batch_b = depth;
    w->pend_total = 0;
    w->flushes++;   /* B1: one barrier covered this whole group */
    if (wal_batch_log())
        fprintf(stderr, "[walbatch] flush dir=%s depth=%llu tgt=%u last=%llu avg=%llu infl_done\n",
            w->dir, (unsigned long long)depth, w->batch_tgt,
            (unsigned long long)w->last_batch_b, (unsigned long long)w->avg_b);
    return A_OK;
}

int a_wal_rotate(AWal* w){
    /* checkpoint committed: drop all segments, start a fresh higher one */
    if (w->uring){
        /* writes in flight reference the old segment fd: complete them
         * before the file goes away, then reset the batch ranges */
        if (wal_drain(w)!=A_OK) return A_ERR_IO;
        w->bat_b[0] = w->bat_b[1] = 0;
        w->slot_busy[0] = w->slot_busy[1] = 0;
        w->s = 0;
        w->pend_total = 0;
    }
    if (w->open_ok) w->env->file_close(w->env, &w->file);
    w->open_ok = 0;
    /* unlink every wal segment (sim: fs table; real: filesystem) */
    char pfx[256]; snprintf(pfx, sizeof pfx, "%s/wal-", w->dir);
    if (w->env->is_sim){
        /* 0.0.2 β-1 (A8): the sim's total-delete rotate is THE FROZEN
         * LAW (selftest: "empty after rotate") — the FPW spike
         * therefore writes its frames into the POST-rotate segment
         * (db.c's checkpoint order: meta first, rotate, then spike),
         * which every env keeps. A first attempt aligned the sim with
         * the real env's keep-one-generation retention instead; it
         * broke the frozen law and was REVERTED — the model answer
         * was to move the spike, not to move the law. */
        u32 n=0; char** lst = a_sim_list(w->env, pfx, &n);
        for (u32 i=0;i<n;i++){ a_sim_unlink(w->env, lst[i]); free(lst[i]); }
        free(lst);
    } else {
        DIR* d = opendir(w->dir);
        if (d){
            struct dirent* de;
            while ((de = readdir(d))){
                u32 id;
                /* keep the PREVIOUS generation: if the new checkpoint meta
                 * tears, recovery falls back to the old slot whose ckpt_tx
                 * still needs the just-rotated segment's records */
                if (sscanf(de->d_name, "wal-%u.alog", &id)==1 && id + 1 < w->seg){
                    char path[600];
                    snprintf(path, sizeof path, "%s/%s", w->dir, de->d_name);
                    unlink(path);
                }
            }
            closedir(d);
        }
    }
    int rc = wal_open_segment(w, w->seg+1, 64);
    if (w->env->dir_flush) w->env->dir_flush(w->env, w->dir);  /* unlinks + create: durable dirent state */
    w->cur_block = WAL_FIRST_BLOCK;
    w->cur_used = 0;
    w->tail_closed = 0;
    w->dirty = 0;
    return rc;
}

u64 a_wal_bytes(AWal* w){ return w->bytes; }
u32 a_wal_seg(AWal* w){ return w->seg; }

/* v2.1.2 B23 segment-watermark introspection (wal.h frozen, fb807f4 —
 * same declaration law as the two 5B accessors directly below: db.c and
 * the tests declare these at their call sites). The live extent is the
 * append cursor — blocks [0, cur_block) consumed plus the staging bytes
 * — which rotate and replay already reposition, so it needs no extra
 * state to stay exact. */
u64 a_wal_seg_bytes(AWal* w){
    return w ? (w->cur_block * A_PAGE_SIZE + (u64)w->cur_used) : 0;
}
u64 a_wal_seg_max(AWal* w){ return w ? w->seg_max : 0; }

/* v2.1 adaptive group commit introspection. wal.h is frozen this wave
 * (fb807f4), so the declarations live with the callers (tests); promote
 * both to wal.h when headers unfreeze. */
u64 a_wal_batch_avg(AWal* w){ return w ? w->avg_b : 0; }
int a_wal_is_uring(AWal* w){ return w ? w->uring : 0; }

/* ALPHA-PLAN B1: durability barriers issued since open (the fsync count).
 * wal.h grew this declaration (unlike the two above it, the daemon's
 * metrics surface and test_wal_perf's group gates call it from many
 * sites — ad-hoc externs do not scale to a product API). */
u64 a_wal_flushes(AWal* w){ return w ? w->flushes : 0; }

void a_wal_bt(void){
    void* bt[24]; int n = backtrace(bt, 24); backtrace_symbols_fd(bt, n, 2);
}

/* ============ 0.0.2 β-1 (A8→item 2): the FPW repair pass ============
 * Scans EVERY live segment for FPW frames (raw records tagged with the
 * 'FPW' magic — the tx filter is BYPASSED here on purpose: the frames
 * ride at tx == ckpt_tx, invisible to normal replay, and they may
 * live in the previous-generation segment the last rotate kept). For
 * each frame: read the named block; when its page fails its own CRC
 * law (torn/never-landed — the lying-drive model), rewrite the
 * frame's half. The repair is IDEMPOTENT (a clean block is never
 * touched) and conservative (a frame whose own payload fails CRC is
 * skipped — a torn frame repairs nothing, loudly counted). Returns
 * the number of blocks repaired (>=0) or A_ERR_IO. */
#define WAL_FPW_MAGIC0 'F'
#define WAL_FPW_MAGIC1 'P'
#define WAL_FPW_MAGIC2 'W'
#define WAL_FPW_VER    1u
#define WAL_FPW_HALF   2048u
#define WAL_FPW_REG    (16u + WAL_FPW_HALF)   /* magic4 + block8 + half1 + pad3
                                                * + 2048 + crc4 */

/* is this raw payload an FPW frame of the current format? */
static int fpw_frame_parse(const u8* payload, u32 len,
                           u64* block_out, u32* half_out, u32* crc_out){
    if (len < WAL_FPW_REG) return 0;
    if (payload[0]!=WAL_FPW_MAGIC0 || payload[1]!=WAL_FPW_MAGIC1 ||
        payload[2]!=WAL_FPW_MAGIC2 || payload[3]!=(u8)WAL_FPW_VER) return 0;
    u64 blk; memcpy(&blk, payload+4, 8);
    u32 half = payload[12];
    u32 fcrc; memcpy(&fcrc, payload+16+WAL_FPW_HALF, 4);
    if (half > 1) return 0;
    *block_out = blk; *half_out = half; *crc_out = fcrc;
    return 1;
}

/* does this 4096 image pass its page-family CRC law? (the torn test) */
static int fpw_page_intact(const u8* pgbuf){
    u32 magic; memcpy(&magic, pgbuf, 4);
    if (magic == A_VPAGE_MAGIC || magic == A_VPAGE_CONT_MAGIC)
        return a_vpage_page_valid((void*)pgbuf) == 1;
    {
        APage* pg = (APage*)(void*)pgbuf;
        u32 pcrc = pg->h.crc; pg->h.crc = 0;
        u32 calc = a_crc32c(pg, A_PAGE_SIZE);
        pg->h.crc = pcrc;
        if (pcrc != calc) return 0;
        return pg->h.magic==A_MAGIC_LEAF || pg->h.magic==A_MAGIC_INNER ||
               pg->h.magic==A_MAGIC_CLEAF || pg->h.magic==A_MAGIC_CINNER;
    }
}

/* the frame-parse twin, exported for db.c's replay callback: the
 * mid-crash window (old meta, new WAL) feeds FPW frames to
 * wal_replay_cb; it must SKIP them by tag, not abort on the op-stride
 * math (the raw-payload marker makes them look like op records). */
int a_wal_is_fpw_frame(const u8* payload, u32 len){
    u64 blk; u32 half, crc;
    return fpw_frame_parse(payload, len, &blk, &half, &crc);
}

int a_wal_fpw_repair(AEnv* env, const char* dir, u64 ckpt_tx){
    (void)ckpt_tx;
    if (!env || !dir) return A_ERR_IO;
    /* enumerate segments ascending — the exact enumeration law of
     * a_wal_replay/a_wal_export (sim: fs table; real: dirent) */
    u32 ids[256]; u32 nids = 0;
    {
        char pfx[256]; snprintf(pfx, sizeof pfx, "%s/wal-", dir);
        if (env->is_sim){
            u32 n=0; char** lst = a_sim_list(env, pfx, &n);
            for (u32 i=0;i<n && nids<256;i++){ u32 id; if (sscanf(lst[i]+strlen(pfx), "%u", &id)==1) ids[nids++]=id; free(lst[i]); }
            free(lst);
        } else {
            DIR* d = opendir(dir);
            if (d){
                struct dirent* de;
                while ((de = readdir(d)) && nids<256){
                    u32 id;
                    if (sscanf(de->d_name, "wal-%u.alog", &id)==1) ids[nids++]=id;
                }
                closedir(d);
            }
        }
        for (u32 i=1;i<nids;i++){ u32 k=ids[i]; u32 j=i; while(j>0 && ids[j-1]>k){ids[j]=ids[j-1];j--;} ids[j]=k; }
    }
    u8* blkbuf = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    u8* pgbuf  = (u8*)a_env_alloc2(env, A_PAGE_SIZE);
    if (!blkbuf || !pgbuf){ free(blkbuf); free(pgbuf); return A_ERR_NOMEM; }
    AFile df; int df_ok = 0;
    {
        char dpath[300]; snprintf(dpath, sizeof dpath, "%s/db.alog", dir);
        df_ok = (env->file_open(env, &df, dpath, 64)==A_OK);
    }
    if (getenv("ALECTO_FPW_DEBUG"))
        fprintf(stderr, "[fpw] repair scan: dir=%s nids=%u ids: %u %u %u\n",
                dir, nids, nids>0?ids[0]:0, nids>1?ids[1]:0, nids>2?ids[2]:0);
    u64 repaired = 0, frames = 0, badframe = 0;
    for (u32 si=0; si<nids; si++){
        char path[300];
        snprintf(path, sizeof path, "%s/wal-%04u.alog", dir, ids[si]);
        AFile f;
        if (env->file_open(env, &f, path, 64)!=A_OK) continue;
        for (u64 b = WAL_FIRST_BLOCK; b < f.nblocks; b++){
            if (env->file_read(env, &f, b, blkbuf)!=A_OK) break;
            u32 off = 0;
            int any = 0;
            while (off + WAL_HDR <= A_PAGE_SIZE){
                u32 crc = a_get_le32(blkbuf+off);
                u32 len = a_get_le32(blkbuf+off+4);
                if (len == 0) break;
                if (len < 12 || len > A_PAGE_SIZE - WAL_HDR ||
                    off + WAL_HDR + len > A_PAGE_SIZE) break;
                if (a_crc32c(blkbuf+off+WAL_HDR, len) != crc) break;
                u32 n = a_get_le32(blkbuf+off+16);
                const u8* payload = blkbuf+off+20;
                u32 plen = len - 12;
                u64 blk; u32 half, fcrc;
                if (n != 0 ||
                    !fpw_frame_parse(payload, plen, &blk, &half, &fcrc)){
                    off += WAL_HDR + len; any = 1; continue;   /* op record or
                                                    a foreign raw record
                                                    (raft/backup): not ours */
                }
                frames++;
                if (a_crc32c(payload, WAL_FPW_REG) != fcrc){
                    badframe++;                 /* a torn frame repairs
                                                    * nothing — counted */
                    off += WAL_HDR + len; any = 1; continue;
                }
                if (df_ok && blk < (1ull<<32)){
                    int rc = env->file_read(env, &df, blk, pgbuf);
                    if (rc!=A_OK || !fpw_page_intact(pgbuf)){
                        /* torn/never-landed: rewrite this half from the
                         * frame image (the OTHER half's frame repairs
                         * its own — both were durable before the flush) */
                        memcpy(pgbuf + (size_t)half*WAL_FPW_HALF,
                               payload + 16, WAL_FPW_HALF);
                        if (env->file_write(env, &df, blk, pgbuf)==A_OK)
                            repaired++;
                        else badframe++;
                    }
                }
                any = 1;
                off += WAL_HDR + len;
            }
            if (!any) break;
        }
        env->file_close(env, &f);
    }
    if (df_ok){
        if (repaired) (void)env->file_flush(env, &df);
        env->file_close(env, &df);
    }
    free(blkbuf);
    free(pgbuf);
    if (getenv("ALECTO_FPW_DEBUG"))
        fprintf(stderr, "[fpw] repair: frames=%llu repaired=%llu badframe=%llu\n",
                (unsigned long long)frames, (unsigned long long)repaired,
                (unsigned long long)badframe);
    return (int)repaired;
}

/* v2.1.1 backup export: copy every live segment's DURABLE bytes into a
 * foreign destination directory under the SAME segment ids, so a restore
 * in that dir replays the identical tail (the recovery scan finds
 * segments by id order). dst_dir must live in dst's file space; every
 * byte travels through env hooks on both sides.
 *
 * The caller passes a WAL POSITIONED AT ITS DURABLE TAIL: the live WAL
 * right after a flush barrier, or a freshly opened handle that ran
 * a_wal_replay (its cursor repositioning IS the durable high-water).
 * Bytes past the flush barrier never travel: the current segment copies
 * whole blocks [WAL_FIRST_BLOCK, high_water) only — tail_closed means
 * block cur_block was flushed and sealed; the staging block is not
 * durable otherwise. Rotated-away generations are fully flushed by
 * construction (their last commit flushed before the rotate), so they
 * copy [1, nblocks) whole; replay's unwritten-block break and torn-tail
 * truncation absorb any zero padding at restore time, faithfully.
 * The current segment's dst file is created even when its durable extent
 * is empty, so a backup dir always holds its segment-id lineage and a
 * restore never has to create one (restore must not mutate the dir). */
int a_wal_export(AWal* w, AEnv* dst, const char* dst_dir){
    if (!w || !w->open_ok || !dst || !dst_dir || !dst_dir[0]) return A_ERR_IO;
    u64 hw = w->tail_closed ? w->cur_block + 1 : w->cur_block;

    /* live segment ids, ascending — same enumeration as a_wal_replay */
    u32 ids[256]; u32 nids = 0;
    {
        char pfx[256]; snprintf(pfx, sizeof pfx, "%s/wal-", w->dir);
        if (w->env->is_sim){
            u32 n=0; char** lst = a_sim_list(w->env, pfx, &n);
            for (u32 i=0;i<n && nids<256;i++){ u32 id; if (sscanf(lst[i]+strlen(pfx), "%u", &id)==1) ids[nids++]=id; free(lst[i]); }
            free(lst);
        } else {
            DIR* d = opendir(w->dir);
            if (d){
                struct dirent* de;
                while ((de = readdir(d)) && nids<256){
                    u32 id;
                    if (sscanf(de->d_name, "wal-%u.alog", &id)==1) ids[nids++]=id;
                }
                closedir(d);
            }
        }
        for (u32 i=1;i<nids;i++){ u32 k=ids[i]; u32 j=i; while(j>0 && ids[j-1]>k){ids[j]=ids[j-1];j--;} ids[j]=k; }
    }

    u8* buf = (u8*)a_env_alloc2(w->env, A_PAGE_SIZE * 256);
    if (!buf) return A_ERR_NOMEM;
    /* 0.0.2 β-1 (item 3): chunked export — 256 blocks (1MB) per
     * readv/writev pair on real envs (the env hooks fall back to the
     * per-block loop on sim, keeping every io-counter digest
     * byte-identical); the backup wall clock is export-dominated at
     * the alpha's measured stall. */
    #define WAL_EXP_CHUNK 256u
    int rc = A_OK;
    for (u32 si=0; si<nids && rc==A_OK; si++){
        u32 id = ids[si];
        int is_cur = (id == w->seg);
        AFile stackf;
        AFile* sf = NULL;
        if (is_cur){
            sf = &w->file;               /* live handle, read-only use */
        } else {
            char spath[300]; wal_seg_path(w, spath, sizeof spath, id);
            if (w->env->file_open(w->env, &stackf, spath, 64)!=A_OK) continue;
            sf = &stackf;
        }
        u64 top = is_cur ? hw : sf->nblocks;
        if (top > sf->nblocks) top = sf->nblocks;   /* hw is a block count */
        char dpath[300];
        snprintf(dpath, sizeof dpath, "%s/wal-%04u.alog", dst_dir, id);
        AFile df;
        if (dst->file_open(dst, &df, dpath, 64)!=A_OK){
            if (!is_cur) w->env->file_close(w->env, sf);
            rc = A_ERR_IO;
            break;
        }
        for (u64 b = WAL_FIRST_BLOCK; b < top && rc==A_OK; ){
            u32 n = (top - b) < WAL_EXP_CHUNK ? (u32)(top - b) : WAL_EXP_CHUNK;
            if (w->env->file_readv){
                if (w->env->file_readv(w->env, sf, b, n, buf)!=A_OK){ rc = A_ERR_IO; break; }
            } else {
                for (u32 i = 0; i < n; i++)
                    if (w->env->file_read(w->env, sf, b+i, buf + (size_t)i*A_PAGE_SIZE)!=A_OK){
                        rc = A_ERR_IO; break;
                    }
                if (rc!=A_OK) break;
            }
            while (b + n > df.nblocks){
                if (dst->file_grow(dst, &df, df.nblocks ? df.nblocks*2 : 64)!=A_OK){ rc = A_ERR_IO; break; }
            }
            if (rc!=A_OK) break;
            if (dst->file_writev){
                if (dst->file_writev(dst, &df, b, n, buf)!=A_OK){ rc = A_ERR_IO; break; }
            } else {
                for (u32 i = 0; i < n; i++)
                    if (dst->file_write(dst, &df, b+i, buf + (size_t)i*A_PAGE_SIZE)!=A_OK){
                        rc = A_ERR_IO; break;
                    }
                if (rc!=A_OK) break;
            }
            b += n;
        }
        /* v2.1.2 engine-53 (docs/bug-hunt/engine-53.md): seal the exported
         * extent with ONE zero block at `top`. Neither env ever shrinks a
         * file (real_file_open keeps a pre-existing length; the dst may be
         * a reused backup dir holding a LONGER stale copy of the same
         * segment id from an earlier generation), and restore's replay
         * walks to f.nblocks — without the seal, CRC-valid records of the
         * OLD generation sat past the new high-water and replayed after
         * the new tail, resurrecting previous-backup writes and advancing
         * a_backup_restore's latest-tx bookkeeping past the frontier.
         * Replay's unwritten-block law (the `!any` break) stops the walk
         * at an all-zero block, so one zero page at the boundary makes
         * the exported extent self-delimiting exactly like the source's
         * own never-written capacity. */
        if (rc==A_OK){
            memset(buf, 0, A_PAGE_SIZE);
            u64 seal = top;
            while (seal >= df.nblocks){
                if (dst->file_grow(dst, &df, df.nblocks ? df.nblocks*2 : 64)!=A_OK){
                    rc = A_ERR_IO; break;
                }
            }
            if (rc==A_OK && dst->file_write(dst, &df, seal, buf)!=A_OK)
                rc = A_ERR_IO;
        }
        if (rc==A_OK && dst->file_flush(dst, &df)!=A_OK) rc = A_ERR_IO;
        dst->file_close(dst, &df);
        if (!is_cur) w->env->file_close(w->env, sf);
    }
    free(buf);
    return rc;
}

int a_wal_replay(AWal* w, u64 from_tx, AWalReplayFn fn, void* ctx, u64* last_tx_out){
    /* ============ 0.0.2 β-1 (items 1+2): the replay read pipeline ============
     * PARALLEL REPLAY, single-threaded honestly stated: the WAL's
     * sequential READ stream overlaps the CPU's record apply — chunk
     * c+1 is submitted to the ring (raw IORING_OP_READ, O_DIRECT-
     * aligned) while chunk c's records decode/apply against the OTHER
     * buffer, so disk latency hides under CPU work instead of
     * serializing ahead of it. Exactly ONE submission is outstanding
     * at each wait (completion accounting is unambiguous), two chunk
     * buffers alternate. Fallbacks are byte-identical in semantics:
     * sim envs and hosts without the ring hook (or ALECTO_NO_IOURING)
     * fill the same chunks through per-block file_read — the sim's
     * io.reads counters keep their exact pre-feature values (the
     * determinism battery's io-count digests depend on it). */
    #define WAL_RA_BLOCKS 16u     /* 64KB chunks: one syscall per 16 blocks */
    u8* ra = (u8*)a_env_alloc2(w->env, WAL_RA_BLOCKS * A_PAGE_SIZE * 2);
    if (!ra) return A_ERR_NOMEM;
    int piped = w->env->io_pread_submit && !w->env->is_sim;
    /* chunk state: [pending_blk, pending_blk+pending_n) submitted into
     * ra[(cur^1)*..]; ra[cur] holds the TAKEN chunk being processed */
    u64  pending_blk = 0; u32 pending_n = 0; int cur = 0;
    /* submit chunk (blk, n) into the OTHER buffer; on any fill failure
     * pending_n stays 0 and the walk stops at this segment's read
     * frontier (the old per-block break, same semantics) */
    #define RA_SUBMIT(blk, n) do { \
        u32 _ok = 1; \
        if (piped){ \
            if (w->env->io_pread_submit(w->env, (int)(intptr_t)f.impl, \
                    ra + (size_t)(cur^1)*WAL_RA_BLOCKS*A_PAGE_SIZE, \
                    (u32)(n), (u64)(blk)) != A_OK){ piped = 0; _ok = 0; } \
        } \
        if (!piped){ \
            for (u32 _i = 0; _i < (u32)(n); _i++){ \
                if (w->env->file_read(w->env, &f, (u64)(blk)+_i, \
                        ra + (size_t)(cur^1)*WAL_RA_BLOCKS*A_PAGE_SIZE \
                            + (size_t)_i*A_PAGE_SIZE)!=A_OK){ _ok = 0; break; } \
            } \
        } \
        if (_ok){ pending_blk = (u64)(blk); pending_n = (u32)(n); } \
        else { pending_n = 0; } \
    } while (0)
    #define RA_TAKE() do { \
        if (piped && pending_n){ \
            if (w->env->io_complete(w->env, 1, WAL_FLUSH_TIMEOUT_US) < 1){ \
                (void)w->env->io_complete(w->env, 1<<30, WAL_FLUSH_TIMEOUT_US); \
                free(ra); return A_ERR_IO; \
            } \
        } \
        cur ^= 1; /* the submitted buffer becomes the processing buffer */ \
    } while (0)

    u64 last = 0;

    /* collect segment ids ascending */
    u32 ids[256]; u32 nids=0;
    {
        char pfx[256]; snprintf(pfx, sizeof pfx, "%s/wal-", w->dir);
        if (w->env->is_sim){
            u32 n=0; char** lst = a_sim_list(w->env, pfx, &n);
            for (u32 i=0;i<n && nids<256;i++){ u32 id; if (sscanf(lst[i]+strlen(pfx), "%u", &id)==1 && nids<256) ids[nids++]=id; free(lst[i]); }
            free(lst);
        } else {
            DIR* d = opendir(w->dir);
            if (d){
                struct dirent* de;
                while ((de = readdir(d)) && nids<256){
                    u32 id;
                    if (sscanf(de->d_name, "wal-%u.alog", &id)==1 && nids<256) ids[nids++]=id;
                }
                closedir(d);
            }
        }
        for (u32 i=1;i<nids;i++){ u32 k=ids[i]; u32 j=i; while(j>0 && ids[j-1]>k){ids[j]=ids[j-1];j--;} ids[j]=k; }
    }

    u64 end_block = WAL_FIRST_BLOCK, end_used = 0;
    u32 end_seg = nids ? ids[nids-1] : w->seg;
    if (a_debug){
        u64 tb=0; for (u32 si=0; si<nids; si++){ AFile f; char path[300]; wal_seg_path(w, path, sizeof path, ids[si]);
            if (w->env->file_open(w->env, &f, path, 64)==A_OK){ tb += f.nblocks; w->env->file_close(w->env, &f);} }
        fprintf(stderr, "[replay] dir=%s segs=%u blocks=%llu from_tx=%llu\n",
            w->dir, nids, (unsigned long long)tb, (unsigned long long)from_tx);
    }

    for (u32 si=0; si<nids; si++){
        AFile f;
        char path[300]; wal_seg_path(w, path, sizeof path, ids[si]);
        if (w->env->file_open(w->env, &f, path, 64)!=A_OK) continue;
        /* the chunk pipeline (block above): submit the first chunk, then
         * take / submit-next / process — one read in flight while the
         * CPU applies the previous chunk's records. */
        u64 b = WAL_FIRST_BLOCK;
        u64 nb = f.nblocks;
        int seg_done = 0;
        if (nb > b){
            u32 n0 = (nb - b) < WAL_RA_BLOCKS ? (u32)(nb - b) : WAL_RA_BLOCKS;
            RA_SUBMIT(b, n0);
        }
        while (b < nb && !seg_done){
            if (!pending_n) break;         /* fill failed: unreadable block */
            RA_TAKE();
            u64 cb0 = pending_blk;
            u32 cn = pending_n;
            pending_n = 0;
            /* submit the NEXT chunk into the other buffer before the
             * CPU grinds this one (the overlap — the whole point) */
            if (cb0 + cn < nb){
                u64 nb2 = cb0 + cn;
                u32 n2 = (nb - nb2) < WAL_RA_BLOCKS ? (u32)(nb - nb2) : WAL_RA_BLOCKS;
                RA_SUBMIT(nb2, n2);
            }
            for (u32 bi = 0; bi < cn && !seg_done; bi++){
                u64 blk = cb0 + bi;
                u8* pg = ra + (size_t)cur*WAL_RA_BLOCKS*A_PAGE_SIZE
                            + (size_t)bi*A_PAGE_SIZE;
                u32 off = 0;
                int stop = 0;
                int any = 0;
                while (off + WAL_HDR <= A_PAGE_SIZE){
                    u32 crc = a_get_le32(pg+off);
                    u32 len = a_get_le32(pg+off+4);
                    if (len == 0) break;   /* zero padding: more blocks may follow */
                    /* 0.0.2 (A7): bit 31 flags the compressed op frame.
                     * Strip it BEFORE the bounds — an old binary's
                     * `len > A_PAGE_SIZE-WAL_HDR` law is exactly the
                     * loud refusal this format rides (never a wrong
                     * read); a new binary decodes the stream below. */
                    u32 fcomp = (len & WAL_FCOMP_BIT) != 0;
                    len &= ~WAL_FCOMP_BIT;
                    /* v2.1.2 (bug-hunt engine-14): the bound checked len only
                     * from ABOVE — a CRC-consistent record with len < 12
                     * (crafted, or the chaos bitflip landing the 2^-32 CRC
                     * collision) reached the callback with len-12 underflowed
                     * to ~4 GiB. The layout's minimum is the 12-byte record
                     * framing itself. */
                    if (len < 12 || len > A_PAGE_SIZE - WAL_HDR ||
                        off + WAL_HDR + len > A_PAGE_SIZE){ stop=1; break; }
                    if (a_crc32c(pg+off+WAL_HDR, len) != crc){ stop=1; break; }  /* torn/corrupt */
                    u64 tx = a_get_le64(pg+off+8);
                    u32 n  = a_get_le32(pg+off+16);
                    if (n > WAL_MAX_OPS_REC){ stop=1; break; }
                    if (tx > from_tx){
                        /* the payload the callback consumes: the raw ops
                         * region for plain frames, the decoded region for
                         * compressed ones (same stride, same lengths —
                         * db.c's wal_replay_cb never sees the difference) */
                        u8  dec[WAL_OPS_BUF];
                        const u8* ops_bytes = pg+off+20;
                        u32 olen = len - 12;
                        if (fcomp){
                            int drc = wal_decompress_ops(pg+off+20, olen, tx, n,
                                                         dec, sizeof dec);
                            if (drc < 0){ stop=1; break; }   /* loud, corrupt */
                            ops_bytes = dec;
                            olen = (u32)drc;
                        }
                        if (fn){
                            int frc = fn(ctx, tx, ops_bytes, olen);
                            if (frc!=A_OK){
                                /* the segment AFile is stack-local and registered
                                 * in the env file table: close before returning
                                 * or a_env_free later writes into a dead frame
                                 * (ASan stack-use-after-return; A_ERR_DIVERGED's
                                 * group-reset path is the frequent trigger) */
                                w->env->file_close(w->env, &f);
                                /* THE PIPELINE DRAIN LAW (the [4c] catch):
                                 * every exit path reaps the chunks it
                                 * submitted BEFORE the buffers die — a
                                 * prepared-but-unentered read SQE holds
                                 * a raw pointer into ra, and the next
                                 * ring user (the engine's first commit
                                 * flush) would enter it against FREED
                                 * memory: the kernel's 64KB lands in
                                 * the heap and the drain's completion
                                 * accounting breaks (short drain ->
                                 * WAL poison -> every commit A_ERR_IO). */
                                if (w->env->io_complete)
                                    (void)w->env->io_complete(w->env, 1<<30,
                                                        WAL_FLUSH_TIMEOUT_US);
                                free(ra);
                                return frc;
                            }
                        }
                        if (tx > last) last = tx;
                    }
                    off += WAL_HDR + len;
                    any = 1;
                }
                if (ids[si]==end_seg && !stop){ end_block = blk; end_used = off; }
                if (stop){
                    if (ids[si]==end_seg){ end_block = blk; end_used = off; }
                    seg_done = 1;         /* stop this segment at the torn block */
                }
                if (!any){ seg_done = 1; }  /* unwritten block: nothing past
                                              * here was ever flushed — the
                                              * grown capacity beyond is noise */
                b = blk + 1;
            }
        }
        w->env->file_close(w->env, &f);
    }
    /* the drain law again, at the normal exit: the walk may have left
     * a submitted chunk in flight (seg_done fired with its successor
     * already queued). io_complete clamps to what is actually
     * outstanding — prepared-but-unentered SQEs enter here and their
     * buffers stay owned until reaped. */
    if (w->env->io_complete)
        (void)w->env->io_complete(w->env, 1<<30, WAL_FLUSH_TIMEOUT_US);
    free(ra);

    /* position append cursor: everything recovered is durable; continue
     * in the last segment, in a fresh block after the recovered tail. */
    if (w->uring){
        /* replay repositions cur_block: complete anything still in
         * flight, then drop staged (never-submitted) batch state the
         * same way the classic path drops the staging block. */
        if (wal_drain(w)!=A_OK) return A_ERR_IO;
        w->bat_b[0] = w->bat_b[1] = 0;
        w->slot_busy[0] = w->slot_busy[1] = 0;
        w->s = 0;
        w->pend_total = 0;
    }
    if (w->seg != end_seg){
        if (wal_open_segment(w, end_seg, 64)!=A_OK) return A_ERR_IO;
    }
    w->cur_block = end_block + (end_used ? 1 : 0);
    w->cur_used = 0;
    w->tail_closed = 0;
    w->last_tx = last;
    if (last_tx_out) *last_tx_out = last;
    return A_OK;
}
