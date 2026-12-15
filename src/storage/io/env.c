/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "env.h"
#include <stdalign.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdarg.h>
#include <string.h>
#include <execinfo.h>
#include "probe.h"

void needles_scan(const char* what, const char* fname, u64 blk, const u8* buf);

static void hm_free_val(void* ctx, u64 key, u64 val){
    (void)ctx; (void)key; free((void*)val);
}

/* TCP hooks (defined later; both env constructors wire them) */
static int env_tcp_listen(AEnv* e, u16 port);
static int env_tcp_accept(AEnv* e, int lfd);
static int env_tcp_read(AEnv* e, int fd, void* buf, size_t n);
static int env_tcp_write(AEnv* e, int fd, const void* buf, size_t n);
static void env_tcp_close(AEnv* e, int fd);

/* ---------------- shared helpers ---------------- */
void* a_env_alloc2(AEnv* e, size_t n){
    void* p = NULL;
    if (posix_memalign(&p, A_PAGE_SIZE, (n + A_PAGE_SIZE-1) & ~(size_t)(A_PAGE_SIZE-1)) != 0)
        return NULL;
    memset(p, 0, (n + A_PAGE_SIZE-1) & ~(size_t)(A_PAGE_SIZE-1));
    (void)e;
    return p;
}

/* v2.1.2 engine-49 (docs/bug-hunt/engine-49.md): reserve one registry
 * slot for the open about to happen. The registry grows by doubling
 * (first growth 24 — the historical footprint); a failed growth fails
 * the OPEN loudly (A_ERR_NOMEM) instead of silently losing track of
 * the file. Call BEFORE any open side effect (fd taken, sim file
 * interned) so a failure leaves nothing to unwind. */
static int env_track_reserve(AEnv* e){
    if (e->nfiles < e->file_cap) return A_OK;
    u32 nc = e->file_cap ? e->file_cap * 2 : 24;
    AFile** nf = (AFile**)realloc(e->files, (size_t)nc * sizeof(AFile*));
    if (!nf) return A_ERR_NOMEM;
    e->files = nf;
    e->file_cap = nc;
    return A_OK;
}

void a_env_logf(AEnv* e, const char* fmt, ...){
    if (!e || !e->log_line) return;
    char buf[512];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    e->log_line(e, buf);
}

/* ---------------- SIM environment ---------------- */
static ASimFile* sim_fs_lookup(AEnv* e, const char* path){
    ASimFs* fs = (ASimFs*)e->sim_fs;
    if (!fs) return NULL;
    for (u32 i=0;i<fs->n;i++) if (!strcmp(fs->e[i].path, path)) return fs->e[i].f;
    return NULL;
}
static int sim_fs_intern(AEnv* e, const char* path, ASimFile* f){
    ASimFs* fs = (ASimFs*)e->sim_fs;
    if (!fs){ fs = (ASimFs*)calloc(1,sizeof(ASimFs)); e->sim_fs = fs; if (!fs) return A_ERR_NOMEM; }
    if (fs->n >= 64) return A_ERR_TOOBIG;
    snprintf(fs->e[fs->n].path, A_NAME_MAX, "%s", path);
    fs->e[fs->n].f = f; fs->n++;
    return A_OK;
}

static int sim_file_open(AEnv* e, AFile* f, const char* path, u64 nblocks){
    if (env_track_reserve(e)!=A_OK) return A_ERR_NOMEM;   /* engine-49 */
    ASimFile* sf = sim_fs_lookup(e, path);
    if (!sf){
        sf = (ASimFile*)calloc(1,sizeof(ASimFile));
        if (!sf) return A_ERR_NOMEM;
        sf->stable = a_hmap_new(64); sf->pending = a_hmap_new(16);
        if (!sf->stable || !sf->pending){ a_hmap_free(sf->stable); a_hmap_free(sf->pending); free(sf); return A_ERR_NOMEM; }
        sf->nblocks = nblocks;
        snprintf(sf->name, sizeof sf->name, "%s", path);
        if (sim_fs_intern(e, path, sf)!=A_OK){
            a_hmap_iter(sf->stable, hm_free_val, NULL);
            a_hmap_iter(sf->pending, hm_free_val, NULL);
            a_hmap_free(sf->stable); a_hmap_free(sf->pending); free(sf); return A_ERR_NOMEM;
        }
    }
    memset(f, 0, sizeof *f);
    f->env=e; f->impl=sf; f->sim=1; f->nblocks=sf->nblocks; f->alloc_top=0;
    snprintf(f->name, sizeof f->name, "%s", path);
    e->files[e->nfiles++] = f;              /* engine-49: reserved above */
    return A_OK;
}
static void sim_file_close(AEnv* e, AFile* f){
    (void)e;
    f->impl=NULL;    /* ASimFile stays in the fs table; it IS the persisted disk */
    for (u32 i=0;i<e->nfiles;i++) if (e->files[i]==f){ e->files[i]=e->files[--e->nfiles]; break; }
}
void a_sim_unlink(AEnv* e, const char* path){
    ASimFs* fs=(ASimFs*)e->sim_fs; if (!fs) return;
    for (u32 i=0;i<fs->n;i++) if (!strcmp(fs->e[i].path, path)){
        ASimFile* sf = fs->e[i].f;
        a_hmap_iter(sf->stable, hm_free_val, NULL);
        a_hmap_iter(sf->pending, hm_free_val, NULL);
        a_hmap_free(sf->stable); a_hmap_free(sf->pending); free(sf);
        fs->e[i] = fs->e[--fs->n];
        return;
    }
}
void a_sim_fs_destroy(AEnv* e){
    ASimFs* fs=(ASimFs*)e->sim_fs; if (!fs) return;
    while (fs->n){
        ASimFile* sf = fs->e[fs->n-1].f;
        a_hmap_iter(sf->stable, hm_free_val, NULL);
        a_hmap_iter(sf->pending, hm_free_val, NULL);
        a_hmap_free(sf->stable); a_hmap_free(sf->pending); free(sf);
        fs->n--;
    }
    free(fs); e->sim_fs=NULL;
}
char** a_sim_list(AEnv* e, const char* prefix, u32* n_out){
    ASimFs* fs=(ASimFs*)e->sim_fs; *n_out=0;
    if (!fs || !fs->n) return NULL;
    size_t plen = strlen(prefix);
    char** out = (char**)calloc(fs->n, sizeof(char*));
    u32 n=0;
    for (u32 i=0;i<fs->n;i++){
        if (!strncmp(fs->e[i].path, prefix, plen) && n < (u32)fs->n)
            out[n++] = strdup(fs->e[i].path);
    }
    /* insertion order is deterministic; sort by string for safety of ordering semantics */
    for (u32 i=1;i<n;i++){ char* k=out[i]; u32 j=i; while(j>0 && strcmp(out[j-1],k)>0){out[j]=out[j-1];j--;} out[j]=k; }
    *n_out=n;
    return out;
}
static int sim_file_grow(AEnv* e, AFile* f, u64 nblocks){
    (void)e; ASimFile* sf=(ASimFile*)f->impl; sf->nblocks=nblocks; f->nblocks=nblocks; return A_OK;
}
static u8* sim_block_get(AHMap* m, u64 block){
    u64 v; if (a_hmap_get(m, block, &v)==A_OK) return (u8*)v;
    return NULL;
}

/* power cut for one persisted file: drop pending, or tear-commit a
 * sector-granularity prefix (torn page / lying drive cache) */
static void a_sim_crash_sf(AEnv* e, ASimFile* sf){
    /* v2.1.2 B2 (1B's finding): tear the WHOLE pending map — the old
     * code tore only the first 1024 entries and left the rest as
     * durable-lookup zombies: pinned-but-never-flushed blocks that
     * rotted the recovered tree cycle over cycle (blob chunks
     * unreadable at CRC with manifests fine). */
    u64 keys[1024];
    for (;;){
        size_t n = a_hmap_keys(sf->pending, keys, 1024);
        if (!n) break;
        for (size_t i=0;i<n;i++){
            u64 k = keys[i];
            u64 v; a_hmap_get(sf->pending, k, &v);
            u8* buf = (u8*)v;
            if (sf->tear_on_crash){
                u32 keep = (u32)(a_rng_next(&e->rng) % (A_PAGE_SIZE/A_SECTOR)) * A_SECTOR;
                u8* s = sim_block_get(sf->stable, k);
                if (!s){ s=(u8*)calloc(1,A_PAGE_SIZE); if(s){ a_hmap_put(sf->stable,k,(u64)s);} }
                if (s){ memset(s,0,A_PAGE_SIZE); memcpy(s, buf, keep); }
                if (s) needles_scan("TEAR-COMMIT", sf->name, k, s);
            }
            free(buf);
        }
        for (size_t i=0;i<n;i++) a_hmap_del(sf->pending, keys[i]);
    }
}
static int sim_file_read(AEnv* e, AFile* f, u64 block, void* buf){
    ASimFile* sf=(ASimFile*)f->impl;
    e->now_us += e->sim_lat.read_us;
    a_io_count_read(e);
    u8* p = sim_block_get(sf->pending, block);
    if (!p) p = sim_block_get(sf->stable, block);
    if (p){ needles_scan("READ", f->name, block, p); memcpy(buf, p, A_PAGE_SIZE); }
    else memset(buf, 0, A_PAGE_SIZE);
    return A_OK;
}
static int sim_file_write(AEnv* e, AFile* f, u64 block, const void* buf){
    ASimFile* sf=(ASimFile*)f->impl;
    e->now_us += e->sim_lat.write_us;
    a_io_count_write(e);
    if (block >= f->nblocks){
        if (getenv("ALECTO_POOL_VERIFY"))
            fprintf(stderr, "[simwrite-fail] file=%s block=%llu nblocks=%llu\n",
                    f->name, (unsigned long long)block,
                    (unsigned long long)f->nblocks);
        return A_ERR_IO;
    }
    needles_scan("WRITE", f->name, block, (const u8*)buf);
    u8* p = sim_block_get(sf->pending, block);
    if (!p){
        p = (u8*)malloc(A_PAGE_SIZE);
        if (!p) return A_ERR_NOMEM;
        if (a_hmap_put(sf->pending, block, (u64)p)!=A_OK){ free(p); return A_ERR_NOMEM; }
    }
    memcpy(p, buf, A_PAGE_SIZE);
    return A_OK;
}

/* 0.0.2 (item 3): the sim's batched hooks are the per-block loop —
 * identical counters, identical latencies, identical bytes. The
 * determinism battery's io digests are part of the product contract. */
static int sim_file_readv(AEnv* e, AFile* f, u64 block, u32 n_blocks, void* buf){
    for (u32 i = 0; i < n_blocks; i++){
        int rc = sim_file_read(e, f, block + i, (u8*)buf + (size_t)i*A_PAGE_SIZE);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}
static int sim_file_writev(AEnv* e, AFile* f, u64 block, u32 n_blocks, const void* buf){
    for (u32 i = 0; i < n_blocks; i++){
        int rc = sim_file_write(e, f, block + i, (const u8*)buf + (size_t)i*A_PAGE_SIZE);
        if (rc != A_OK) return rc;
    }
    return A_OK;
}
static int sim_file_flush(AEnv* e, AFile* f){
    ASimFile* sf=(ASimFile*)f->impl;
    e->now_us += e->sim_lat.flush_us + (e->sim_lat.flush_jitter_us ? a_rng_below32(&e->rng,e->sim_lat.flush_jitter_us) : 0);
    a_io_count_flush(e);
    /* commit pending -> stable; honour lying-cache fault.
     * v2.1.2 B2 (1B's finding): drain the WHOLE pending map — the old
     * code drained at most 1024 blocks per call and reported success:
     * a durability barrier that LIES. Anything past the first 1024
     * pending blocks stayed unwritten across an A_OK flush. */
    u64 keys[1024];
    for (;;){
        size_t n = a_hmap_keys(sf->pending, keys, 1024);
        if (!n) break;
        for (size_t i=0;i<n;i++){
            u64 k = keys[i];
            u64 v; a_hmap_get(sf->pending, k, &v);
            u8* buf = (u8*)v;
            int lie = sf->lie_pct > 0 && (a_rng_below32(&e->rng,100) < sf->lie_pct);
            if (!lie){
                u8* s = sim_block_get(sf->stable, k);
                if (!s){ s=(u8*)calloc(1,A_PAGE_SIZE); if(!s) return A_ERR_NOMEM; a_hmap_put(sf->stable,k,(u64)s); }
                needles_scan("FLUSH-COMMIT", f->name, k, buf);
                memcpy(s, buf, A_PAGE_SIZE);
            }
            free(buf);
            /* v2.1.2 (bug-hunt engine-26): the pending entry is deleted
             * WITH its buffer. The old code freed the whole batch first
             * and deleted the map entries only after the batch loop —
             * an A_ERR_NOMEM mid-drain returned with the freed buffers
             * still mapped, and the next flush (or a tear) read/freed
             * the dead pointers: a use-after-free under exactly the
             * memory pressure the failure describes. Per-entry delete
             * leaves only UNPROCESSED entries pending on any failure. */
            a_hmap_del(sf->pending, k);
        }
    }
    return A_OK;
}

void a_sim_crash_file(AFile* f){
    if (!f->sim || !f->impl) return;
    ASimFile* sf=(ASimFile*)f->impl;
    a_sim_crash_sf(f->env, sf);
}

/* crash every persisted file of this node's disk (drop/tear pending) */
void a_sim_crash_all(AEnv* e){
    ASimFs* fs=(ASimFs*)e->sim_fs;
    if (!fs) return;
    for (u32 i=0;i<fs->n;i++) a_sim_crash_sf(e, fs->e[i].f);
}

/* ---- forensic needle hooks (SIMNEEDLE=hex64[,hex64...]) ----
 * Scans every storage boundary (write, read, flush-commit, tear-commit)
 * for up to 4 eight-byte patterns and reports the first appearance of
 * each, with a backtrace on the write path. Zero overhead when unset. */
#define SIM_NEEDLES_MAX 4
static u64  g_needles[SIM_NEEDLES_MAX];
static int  g_needles_n;
static int  g_needles_seen[SIM_NEEDLES_MAX];
static u64  g_flip_hits, g_flip_misses;

static void needles_init(void){
    if (g_needles_n || !getenv("SIMNEEDLE")) return;
    const char* p = getenv("SIMNEEDLE");
    int n = 0;
    while (*p && n < SIM_NEEDLES_MAX){
        g_needles[n++] = strtoull(p, (char**)&p, 16);
        while (*p==','||*p==' ') p++;
    }
    g_needles_n = n;
}
int a_needle_check(const char* what, u64 x){
    /* returns 1 exactly once per needle: on its first sighting anywhere */
    needles_init();
    if (!g_needles_n) return 0;
    for (int i=0;i<g_needles_n;i++){
        if (g_needles_seen[i] || g_needles[i]!=x) continue;
        g_needles_seen[i] = 1;
        fprintf(stderr, "[needle] %s val=%#llx\n", what, (unsigned long long)x);
        void* bt[20]; int bn = backtrace(bt, 20);
        backtrace_symbols_fd(bt, bn, 2);
        return 1;
    }
    return 0;
}
int g_needles_active(void){ needles_init(); return g_needles_n != 0; }
void needles_scan(const char* what, const char* fname, u64 blk, const u8* buf){
    needles_init();
    for (int i=0;i<g_needles_n;i++){
        if (g_needles_seen[i]) continue;
        for (u32 off=0; off+8<=A_PAGE_SIZE; off++){
            u64 x; memcpy(&x, buf+off, 8);
            if (x==g_needles[i]){
                g_needles_seen[i]=1;
                fprintf(stderr, "[needle] %s file=%s blk=%llu off=%u val=%#llx\n",
                    what, fname, (unsigned long long)blk, off,
                    (unsigned long long)g_needles[i]);
                void* bt[20]; int bn = backtrace(bt, 20);
                backtrace_symbols_fd(bt, bn, 2);
            }
        }
    }
}

void a_sim_bitflip(AEnv* e, u64 block_hint, u32 byte_off, u8 mask){
    /* flip bits in one stable page: models silent media rot */
    ASimFs* fs=(ASimFs*)e->sim_fs;
    if (!fs || !fs->n) return;
    u64 v;
    if (a_hmap_get(fs->e[block_hint % fs->n].f->stable, block_hint, &v)==A_OK){
        u8* p=(u8*)v;
        p[byte_off % A_PAGE_SIZE] ^= mask;
        g_flip_hits++;
        if (a_debug)
            fprintf(stderr, "[flip] HIT file=%s blk=%llu byte=%u t=%llu\n",
                fs->e[block_hint % fs->n].path, (unsigned long long)block_hint,
                byte_off % A_PAGE_SIZE, (unsigned long long)e->now_us);
    } else {
        g_flip_misses++;
    }
}
void a_sim_flipstat(void){
    fprintf(stderr, "[flipstat] hits=%llu misses=%llu\n",
        (unsigned long long)g_flip_hits, (unsigned long long)g_flip_misses);
}
void a_sim_flush_drop_pending(AFile* f){
    if (f->sim && f->impl) ((ASimFile*)f->impl)->lie_pct = 100;
}
u32 a_sim_file_count(AEnv* e){ return e->is_sim ? ((ASimFs*)e->sim_fs ? ((ASimFs*)e->sim_fs)->n : 0) : 0; }
ASimFile* a_sim_file_at(AEnv* e, u32 idx){
    ASimFs* fs=(ASimFs*)e->sim_fs;
    return (e->is_sim && fs && idx<fs->n) ? fs->e[idx].f : NULL;
}

static void* sim_mem_alloc(AEnv* e, size_t n){ (void)e; return calloc(1,n); }
static void  sim_mem_free(AEnv* e, void* p){ (void)e; free(p); }
static void sim_log(AEnv* e, const char* line){
    if (e->verbose) fprintf(stderr, "[sim t=%llu] %s\n", (unsigned long long)e->now_us, line);
}

AEnv* a_env_sim_new(u64 seed, u64 stream){
    /* v2.1.2 (tests-gauntlet-37, CLOSED not-a-bug): e->send stays NULL
     * here BY DESIGN — it is the "not yet wired" marker: the sim
     * harness wires its own in-memory MPkt hook after construction,
     * and presence-sensitive paths probe it. A loud-refuse stub was
     * tried and REVERTED: test_sim_dbsp's sync-log rebuild failed
     * deterministically (replay rc=-2 idx=14806, 2/2 runs) with the
     * stub present — the NULL marker is load-bearing. */
    AEnv* e = (AEnv*)calloc(1,sizeof(AEnv));
    if (!e) return NULL;
    e->is_sim=1;
    e->rng = a_rng_seed(seed, stream);
    e->file_open=sim_file_open; e->file_close=sim_file_close; e->file_grow=sim_file_grow;
    e->file_read=sim_file_read; e->file_write=sim_file_write; e->file_flush=sim_file_flush;
    e->file_readv=sim_file_readv; e->file_writev=sim_file_writev;
    e->mem_alloc=sim_mem_alloc; e->mem_free=sim_mem_free;
    e->log_line=sim_log;
    e->tcp_listen=env_tcp_listen; e->tcp_accept=env_tcp_accept;
    e->tcp_read=env_tcp_read; e->tcp_write=env_tcp_write; e->tcp_close=env_tcp_close;
    e->udp_fd=-1;
    return e;
}

/* ---------------- TCP (v2 protocol servers) ----------------
 * Loopback-only, real OS sockets for BOTH env kinds. The sim's fault
 * model never touches these (no crash/tear/lie) — protocol determinism
 * for the wave-4 fuzzers comes from the pure parsers in src/net/, fed
 * bytes directly, not from these hooks. */
static int env_tcp_listen(AEnv* e, u16 port){
    (void)e;
    int fd = socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, 0);
    if (fd < 0) return A_ERR_IO;
    struct sockaddr_in6 sa; memset(&sa,0,sizeof sa);
    sa.sin6_family = AF_INET6; sa.sin6_port = htons(port);
    sa.sin6_addr = in6addr_loopback;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    /* 0.0.2 item 56: the backlog feeds the 4K-connection gate — the
     * old 64 made the 65th CONNECT BLOCK (a listening socket's accept
     * queue is the batch-handshake path; the kernel caps the request
     * at somaxconn, so 1024 asks for the max and usually gets it).
     * Behavior-neutral for every existing battery (none exceeds a
     * handful of pending accepts). */
    if (bind(fd, (struct sockaddr*)&sa, sizeof sa)!=0 ||
        listen(fd, 1024)!=0){
        close(fd); return A_ERR_IO;
    }
    return fd;
}
static int env_tcp_accept(AEnv* e, int lfd){
    (void)e;
    int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
    return fd < 0 ? A_ERR_IO : fd;
}
static int env_tcp_read(AEnv* e, int fd, void* buf, size_t n){
    (void)e;
    ssize_t r;
    /* v2.1.2 (tests-gauntlet-34): EINTR is a retry, not a dead session */
    do { r = recv(fd, buf, n, 0); } while (r < 0 && errno == EINTR);
    if (r < 0) return A_ERR_IO;
    return (int)r;    /* 0 = EOF */
}
static int env_tcp_write(AEnv* e, int fd, const void* buf, size_t n){
    (void)e;
    /* v2.1.2 (tests-gauntlet-34): send-ALL with EINTR retries — the old
     * one-shot send turned every partial send (a full socket buffer,
     * i.e. exactly the backpressure moment) into a hard A_ERR_IO. */
    const u8* q = (const u8*)buf; size_t left = n;
    while (left){
        ssize_t r = send(fd, q, left, MSG_NOSIGNAL);
        if (r > 0){ q += (size_t)r; left -= (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        return A_ERR_IO;
    }
    return A_OK;
}
static void env_tcp_close(AEnv* e, int fd){
    (void)e;
    if (fd >= 0) close(fd);
}

/* ---------------- io_uring: raw syscalls, no liburing (v2.1) ----------------
 * One ring per process, created lazily on first io_submit. Setup mmap
 * protocol per uapi/linux/io_uring.h: SQ ring (head/tail/mask/flags/
 * dropped/array), CQ ring (head/tail/mask/overflow/cqes) and the SQE
 * array (IORING_OFF_SQES). IORING_FEAT_SINGLE_MMAP folds SQ+CQ into one
 * mapping when the kernel offers it. No SQPOLL thread, no fixed files:
 * the WAL submits one writev (+ optional drain-fsync) per flush and
 * reaps in the same enter, so a small interrupt-driven ring is enough.
 * The engine is single-threaded: no locks, one batch client per ring. */
#include <sys/syscall.h>
#include <sys/mman.h>
#include <linux/io_uring.h>

typedef struct ARing {
    int  fd;
    int  broken;         /* enter failed hard: fail every op from now on */
    int  ext_arg;        /* kernel supports IORING_ENTER_EXT_ARG (timeouts) */
    u32  sq_entries, cq_entries;
    u32  sq_tail_own;    /* next SQ index we fill */
    u32  sq_pending;     /* prepared but not yet handed to the kernel */
    u32  cq_head_own;
    u32  in_flight;      /* entered, awaiting completion */
    void *sq_map, *cq_map;   /* mapping bases (equal under SINGLE_MMAP) */
    size_t sq_map_sz, cq_map_sz;
    struct io_uring_sqe* sqes;
    struct io_uring_cqe* cqes;
    u32  *sq_head, *sq_tail, *sq_mask, *sq_flags, *sq_dropped, *sq_array;
    u32  *cq_head, *cq_tail, *cq_mask, *cq_overflow;
} ARing;

static ARing g_ring = { .fd = -1 };
static u32  g_ring_users;   /* real envs holding uring hooks */

/* reap every visible CQE; returns count, or A_ERR_IO if any failed */
static int ring_reap(ARing* r){
    int n = 0, err = 0;
    u32 tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
    while (r->cq_head_own != tail){
        struct io_uring_cqe* cqe = &r->cqes[r->cq_head_own & *r->cq_mask];
        if (cqe->res < 0){
            err = 1;
            if (getenv("ALECTO_IOURING_DEBUG"))
                fprintf(stderr, "[uring] cqe res=%d (%s) user_data=%#llx\n",
                    cqe->res, strerror(-cqe->res), (unsigned long long)cqe->user_data);
        }
        r->cq_head_own++;
        if (r->in_flight) r->in_flight--;
        n++;
        tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
    }
    if (n) __atomic_store_n(r->cq_head, r->cq_head_own, __ATOMIC_RELEASE);
    return err ? A_ERR_IO : n;
}

static int ring_init(void){
    if (g_ring.fd >= 0) return g_ring.broken ? A_ERR_IO : A_OK;
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    int fd = (int)syscall(SYS_io_uring_setup, 256, &p);
    if (fd < 0) return A_ERR_IO;
    size_t sq_sz = p.sq_off.array + (size_t)p.sq_entries * sizeof(u32);
    size_t cq_sz = p.cq_off.cqes + (size_t)p.cq_entries * sizeof(struct io_uring_cqe);
    void *sq_m = MAP_FAILED, *cq_m = MAP_FAILED;
    if (p.features & IORING_FEAT_SINGLE_MMAP){
        sq_m = mmap(NULL, sq_sz > cq_sz ? sq_sz : cq_sz, PROT_READ|PROT_WRITE,
                    MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQ_RING);
        cq_m = sq_m;
    } else {
        sq_m = mmap(NULL, sq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQ_RING);
        cq_m = mmap(NULL, cq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_CQ_RING);
    }
    void* sqe_m = mmap(NULL, (size_t)p.sq_entries * sizeof(struct io_uring_sqe),
                       PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQES);
    if (sq_m == MAP_FAILED || cq_m == MAP_FAILED || sqe_m == MAP_FAILED){
        if (sq_m != MAP_FAILED) munmap(sq_m, (p.features & IORING_FEAT_SINGLE_MMAP) ? (sq_sz>cq_sz?sq_sz:cq_sz) : sq_sz);
        if (cq_m != MAP_FAILED && cq_m != sq_m) munmap(cq_m, cq_sz);
        if (sqe_m != MAP_FAILED) munmap(sqe_m, (size_t)p.sq_entries * sizeof(struct io_uring_sqe));
        close(fd);
        return A_ERR_IO;
    }
    g_ring.fd = fd;
    g_ring.sq_entries = p.sq_entries; g_ring.cq_entries = p.cq_entries;
    g_ring.sqes = (struct io_uring_sqe*)sqe_m;
    g_ring.sq_map = sq_m; g_ring.sq_map_sz = (p.features & IORING_FEAT_SINGLE_MMAP) ? (sq_sz>cq_sz?sq_sz:cq_sz) : sq_sz;
    g_ring.cq_map = cq_m; g_ring.cq_map_sz = cq_sz;
    g_ring.sq_head = (u32*)((char*)sq_m + p.sq_off.head);
    g_ring.sq_tail = (u32*)((char*)sq_m + p.sq_off.tail);
    g_ring.sq_mask = (u32*)((char*)sq_m + p.sq_off.ring_mask);
    g_ring.sq_flags = (u32*)((char*)sq_m + p.sq_off.flags);
    g_ring.sq_dropped = (u32*)((char*)sq_m + p.sq_off.dropped);
    g_ring.sq_array = (u32*)((char*)sq_m + p.sq_off.array);
    g_ring.cqes = (struct io_uring_cqe*)((char*)cq_m + p.cq_off.cqes);
    g_ring.cq_head = (u32*)((char*)cq_m + p.cq_off.head);
    g_ring.cq_tail = (u32*)((char*)cq_m + p.cq_off.tail);
    g_ring.cq_mask = (u32*)((char*)cq_m + p.cq_off.ring_mask);
    g_ring.cq_overflow = (u32*)((char*)cq_m + p.cq_off.overflow);
    g_ring.ext_arg = 1;
    return A_OK;
}

/* one raw sqe; NULL when the ring is full or broken */
static struct io_uring_sqe* ring_sqe(ARing* r){
    if (r->broken) return NULL;
    u32 head = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
    if (r->sq_tail_own - head >= r->sq_entries) return NULL;
    struct io_uring_sqe* sqe = &r->sqes[r->sq_tail_own & (*r->sq_mask)];
    memset(sqe, 0, sizeof *sqe);
    r->sq_array[r->sq_tail_own & (*r->sq_mask)] = r->sq_tail_own & (*r->sq_mask);
    r->sq_tail_own++;
    r->sq_pending++;
    return sqe;
}

/* enter: submit pending sqes, wait for min_complete, honor timeout if
 * the kernel takes EXT_ARG (else fall back to a plain blocking wait) */
static int ring_enter(ARing* r, u32 min_complete, u64 timeout_us){
    u32 to_submit = r->sq_pending;
    if (to_submit){
        __atomic_store_n(r->sq_tail, r->sq_tail_own, __ATOMIC_RELEASE);
        r->sq_pending = 0;
    }
    for (;;){
        unsigned flags = IORING_ENTER_GETEVENTS;
        long ret;
        if (r->ext_arg && timeout_us){
            struct __kernel_timespec ts = {
                .tv_sec = (__kernel_time64_t)(timeout_us / 1000000ull),
                .tv_nsec = (long)((timeout_us % 1000000ull) * 1000ull),
            };
            struct io_uring_getevents_arg arg;
            memset(&arg, 0, sizeof arg);
            arg.ts = (u64)(uintptr_t)&ts;
            flags |= IORING_ENTER_EXT_ARG;
            ret = syscall(SYS_io_uring_enter, r->fd, to_submit, min_complete, flags, &arg, sizeof arg);
            if (ret == -EINVAL && (flags & IORING_ENTER_EXT_ARG)){
                r->ext_arg = 0;      /* pre-EXT_ARG kernel: retry unbounded */
                continue;
            }
        } else {
            ret = syscall(SYS_io_uring_enter, r->fd, to_submit, min_complete, flags, NULL, 0);
        }
        if (ret < 0){
            if (errno == EINTR) { to_submit = 0; continue; }
            r->broken = 1;
            return A_ERR_IO;
        }
        r->in_flight += (u32)ret;   /* sqes the kernel accepted */
        return A_OK;
    }
}

static int env_io_submit(AEnv* e, int fd, const struct iovec* iov, int n, int op_flags){
    (void)e;
    if (ring_init()!=A_OK) return A_ERR_IO;
    ARing* r = &g_ring;
    if (r->broken) return A_ERR_IO;
    /* space for the op + a trailing linked fsync */
    u32 head = __atomic_load_n(r->sq_head, __ATOMIC_ACQUIRE);
    if (r->sq_tail_own - head > r->sq_entries - 2) return A_ERR_IO;
    if (n > 0){
        struct io_uring_sqe* sqe = ring_sqe(r);
        if (!sqe) return A_ERR_IO;
        u64 off = (u64)(op_flags >> 1) * A_PAGE_SIZE;
        /* The WAL stages its batch as n back-to-back page buffers: when
         * the iovecs are contiguous, submit ONE write of the whole range
         * (IORING_OP_WRITE, ITER_UBUF) instead of a writev — some
         * direct-IO implementations (tmpfs among them) accept single-
         * buffer direct writes but reject iovec-iter ones. */
        int contiguous = 1;
        for (int i = 1; i < n; i++)
            if ((char*)iov[i].iov_base != (char*)iov[i-1].iov_base + iov[i-1].iov_len){ contiguous = 0; break; }
        if (contiguous && n >= 1){
            /* v2.1.2 (bug-hunt U8): the total length is u32-truncated in
             * the SQE — a contiguous write whose product reaches 2^32
             * writes the wrong (mod-2^32) byte count. Take the WRITEV
             * branch instead: the kernel walks the iov list itself. */
            u64 total = (u64)iov[0].iov_len * (u64)n;
            if (total < (1ull << 32)){
                sqe->opcode = IORING_OP_WRITE;
                sqe->fd = fd;
                sqe->off = off;
                sqe->addr = (u64)(uintptr_t)iov[0].iov_base;
                sqe->len = (u32)total;
            } else {
                sqe->opcode = IORING_OP_WRITEV;
                sqe->fd = fd;
                sqe->off = off;
                sqe->addr = (u64)(uintptr_t)iov;
                sqe->len = (u32)n;
            }
        } else {
            sqe->opcode = IORING_OP_WRITEV;
            sqe->fd = fd;
            sqe->off = off;
            sqe->addr = (u64)(uintptr_t)iov;
            sqe->len = (u32)n;
        }
        sqe->user_data = 0x57;   /* 'W': write */
    }
    if ((unsigned)op_flags & A_IO_FLAG_FSYNC){
        struct io_uring_sqe* sqe = ring_sqe(r);
        if (!sqe) return A_ERR_IO;
        sqe->opcode = IORING_OP_FSYNC;
        sqe->fd = fd;
        sqe->flags = IOSQE_IO_DRAIN;   /* barrier: all prior writes complete first */
        sqe->fsync_flags = IORING_FSYNC_DATASYNC;
        sqe->user_data = 0x53;    /* 'S': sync */
    } else if (n == 0){
        /* availability probe: a no-op SQE exercises the full
         * submit+enter+complete path with no side effects */
        struct io_uring_sqe* sqe = ring_sqe(r);
        if (!sqe) return A_ERR_IO;
        sqe->opcode = IORING_OP_NOP;
        sqe->fd = fd;
        sqe->user_data = 0x4e;    /* 'N': nop */
    }
    return A_OK;
}

static int env_io_complete(AEnv* e, int min_completions, u64 timeout_us){
    (void)e;
    if (ring_init()!=A_OK) return A_ERR_IO;
    ARing* r = &g_ring;
    if (r->broken) return A_ERR_IO;
    /* first flush any already-visible completions without waiting */
    int got = ring_reap(r);
    if (got < 0) return A_ERR_IO;
    /* the caller's min counts ops it queued: prepared-but-unentered
     * SQEs count too — they enter (and complete) on the next enter */
    long avail = (long)r->in_flight + (long)r->sq_pending;
    long need = min_completions < 0 ? 0 : min_completions;
    if (need > avail) need = avail;
    while (r->in_flight + r->sq_pending > 0 && got < need){
        if (ring_enter(r, (u32)(need - got), timeout_us)!=A_OK) return A_ERR_IO;
        int n = ring_reap(r);
        if (n < 0) return A_ERR_IO;
        got += n;
    }
    return got;
}

/* 0.0.2 β-1 (item 1): one async contiguous read SQE (IORING_OP_READ).
 * The buffer must be page-aligned and the length a 4096 multiple for
 * O_DIRECT fds; both are the caller's law (wal.c stages through
 * a_env_alloc2). Completion through the shared io_complete — the
 * replay pipeline keeps exactly one submission outstanding at each
 * wait, so the accounting is exact. */
static int env_io_pread_submit(AEnv* e, int fd, void* buf, u32 n_blocks,
                               u64 block_index){
    (void)e;
    if (!n_blocks) return A_OK;
    if (ring_init()!=A_OK) return A_ERR_IO;
    ARing* r = &g_ring;
    if (r->broken) return A_ERR_IO;
    struct io_uring_sqe* sqe = ring_sqe(r);
    if (!sqe) return A_ERR_IO;
    sqe->opcode = IORING_OP_READ;
    sqe->fd = fd;
    sqe->off = block_index * A_PAGE_SIZE;
    sqe->addr = (u64)(uintptr_t)buf;
    sqe->len = n_blocks * A_PAGE_SIZE;
    sqe->user_data = 0x52;    /* 'R': read */
    return A_OK;
}

static void ring_release(void){
    if (!g_ring_users) return;
    if (--g_ring_users) return;
    if (g_ring.fd < 0) return;
    munmap(g_ring.sqes, g_ring.sq_entries * sizeof(struct io_uring_sqe));
    if (g_ring.cq_map && g_ring.cq_map != g_ring.sq_map) munmap(g_ring.cq_map, g_ring.cq_map_sz);
    if (g_ring.sq_map) munmap(g_ring.sq_map, g_ring.sq_map_sz);
    close(g_ring.fd);
    memset(&g_ring, 0, sizeof g_ring);
    g_ring.fd = -1;
}


static int real_file_open(AEnv* e, AFile* f, const char* path, u64 nblocks){
    if (env_track_reserve(e)!=A_OK) return A_ERR_NOMEM;   /* engine-49 */
    int fd = open(path, O_CREAT|O_RDWR|O_DIRECT|O_CLOEXEC, 0644);
    int direct = 1;
    if (fd < 0){ fd = open(path, O_CREAT|O_RDWR|O_CLOEXEC, 0644); direct = 0; }
    if (fd < 0) return A_ERR_IO;
    /* never SHRINK on reopen: callers pass a constant 64-block hint; the
     * file may have grown to millions of blocks. ftruncate to the hint
     * destroyed every real dataset on restart (sim env preserved grown
     * size, so the simulator could never catch this). */
    {
        struct stat st;
        if (fstat(fd, &st)!=0){ close(fd); return A_ERR_IO; }
        if ((u64)st.st_size > nblocks*A_PAGE_SIZE)
            nblocks = ((u64)st.st_size + A_PAGE_SIZE-1)/A_PAGE_SIZE;
    }
    if (ftruncate(fd, (off_t)(nblocks*A_PAGE_SIZE)) != 0){ close(fd); return A_ERR_IO; }
    /* ============ 0.0.2 (A10): the O_DIRECT alignment probe ============
     * open(O_DIRECT) succeeding does NOT mean direct IO works on this
     * fd — the LUKS2 4K-sector class (Oct '26) accepts the open and
     * then fails the first aligned access with EIO. Probe the ACTUAL
     * IO shape at a scratch tail block: extend by one page, pwrite+
     * pread it back (aligned buffer, aligned offset, page-multiple
     * length — the discipline every other path obeys), truncate back.
     * Any EIO/EINVAL: reopen buffered. No EIO crash class is left
     * reachable past this gate — every later access is either proven
     * direct-legal or already buffered. */
    if (direct){
        __attribute__((aligned(A_PAGE_SIZE))) u8 probe[A_PAGE_SIZE];
        int ok = 1;
        if (ftruncate(fd, (off_t)((nblocks+1)*A_PAGE_SIZE))!=0) ok = 0;
        if (ok && pwrite(fd, probe, A_PAGE_SIZE,
                         (off_t)(nblocks*A_PAGE_SIZE)) != (ssize_t)A_PAGE_SIZE) ok = 0;
        if (ok && pread(fd, probe, A_PAGE_SIZE,
                        (off_t)(nblocks*A_PAGE_SIZE)) != (ssize_t)A_PAGE_SIZE) ok = 0;
        if (ftruncate(fd, (off_t)(nblocks*A_PAGE_SIZE))!=0) ok = 0;
        if (!ok){
            close(fd);
            fd = open(path, O_RDWR|O_CLOEXEC, 0644);
            if (fd < 0) return A_ERR_IO;
            direct = 0;
            if (ftruncate(fd, (off_t)(nblocks*A_PAGE_SIZE)) != 0){ close(fd); return A_ERR_IO; }
        }
    }
    memset(f, 0, sizeof *f);
    f->env=e; f->impl=(void*)(intptr_t)fd; f->sim=0; f->nblocks=nblocks;
    f->alloc_top=0;
    snprintf(f->name, sizeof f->name, "%s%s", path, direct?"":" (buffered)");
    e->files[e->nfiles++] = f;              /* engine-49: reserved above */
    /* new file? fsync the parent directory or the dirent can vanish on
     * power loss while the file's contents are already fsynced */
    {
        if (e->dir_flush){
            char dir[600];
            snprintf(dir, sizeof dir, "%s", path);
            char* slash = strrchr(dir, '/');
            if (slash){ *slash = 0; (void)e->dir_flush(e, dir); }
        }
    }
    return A_OK;
}
static int real_dir_flush(AEnv* e, const char* dir){
    (void)e;
    int dfd = open(dir, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (dfd < 0) return A_ERR_IO;
    /* 0.0.2 (A11): the sweep's second fsync site */
    int rc;
    for (;;){
        if (fsync(dfd)==0){ rc = A_OK; break; }
        if (errno == EINTR) continue;
        rc = A_ERR_IO; break;
    }
    close(dfd);
    return rc;
}
static void real_file_close(AEnv* e, AFile* f){
    (void)e;
    if (!f->impl) return;
    close((int)(intptr_t)f->impl); f->impl=NULL;
    for (u32 i=0;i<e->nfiles;i++) if (e->files[i]==f){ e->files[i]=e->files[--e->nfiles]; break; }
}
static int real_file_grow(AEnv* e, AFile* f, u64 nblocks){
    int fd=(int)(intptr_t)f->impl;
    (void)e;
    /* 0.0.2 (A11): the sweep's ftruncate site */
    while (ftruncate(fd, (off_t)(nblocks*A_PAGE_SIZE))!=0){
        if (errno == EINTR) continue;
        return A_ERR_IO;
    }
    f->nblocks=nblocks; return A_OK;
}
static int real_file_read(AEnv* e, AFile* f, u64 block, void* buf){
    int fd=(int)(intptr_t)f->impl;
    u8* p = (u8*)buf;
    ssize_t r;
    /* v2.1.2 (tests-gauntlet-33): a signal mid-syscall is a retry, never
     * a spurious hard error (the old code turned EINTR into A_ERR_IO). */
    do { r = pread(fd, p, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE)); }
    while (r < 0 && errno == EINTR);
    if (r != (ssize_t)A_PAGE_SIZE){
        if (errno==EINVAL && ((uintptr_t)buf % A_PAGE_SIZE)){ /* unaligned buf on O_DIRECT */
            __attribute__((aligned(A_PAGE_SIZE))) static u8 tmp[A_PAGE_SIZE];
            r = pread(fd, tmp, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
            if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
            memcpy(buf, tmp, A_PAGE_SIZE);
            return A_OK;
        }
        if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
    }
    e->io.reads++;
    return A_OK;
}
static int real_file_write(AEnv* e, AFile* f, u64 block, const void* buf){
    int fd=(int)(intptr_t)f->impl;
    /* v2.1.2 (tests-gauntlet-36): the sim env bounds writes at the file's
     * block count and the real env silently extended — the same call
     * errored on sim and grew the file on disk. Growth is file_grow's
     * job (the explicit API); a write past nblocks is a bug: refuse. */
    if (block >= f->nblocks) return A_ERR_IO;
    ssize_t r;
    /* v2.1.2 (tests-gauntlet-33): EINTR is a retry */
    do { r = pwrite(fd, buf, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE)); }
    while (r < 0 && errno == EINTR);
    if (r != (ssize_t)A_PAGE_SIZE){
        if (errno==EINVAL && ((uintptr_t)buf % A_PAGE_SIZE)){
            __attribute__((aligned(A_PAGE_SIZE))) static u8 tmp[A_PAGE_SIZE];
            memcpy(tmp, buf, A_PAGE_SIZE);
            r = pwrite(fd, tmp, A_PAGE_SIZE, (off_t)(block*A_PAGE_SIZE));
        }
        if (r != (ssize_t)A_PAGE_SIZE) return A_ERR_IO;
    }
    e->io.writes++;
    if (block >= f->alloc_top) f->alloc_top = block+1;
    return A_OK;
}

/* ============ 0.0.2 β-1 (items 3+A10): batched multi-block I/O ========
 * One pread/pwrite of n_blocks*A_PAGE_SIZE at the page-aligned base —
 * the backup parallelism's syscall shape (a megaclass chunk per
 * syscall instead of 256). ALIGNMENT DISCIPLINE (A10): the caller
 * passes a page-aligned buffer and a 4096-aligned block index, so the
 * offset and length are O_DIRECT-legal by construction; the EIO
 * fallback still guards the degenerate host (stack tmp through the
 * per-block path, the LUKS2 4K-sector landmine's shape — a partial
 * short read/write is retried blockwise, never a silent hole). EINTR
 * discipline (A11): the loop restarts the WHOLE chunk on EINTR (the
 * kernel never keeps partial transfer state for pread/pwrite —
 * restarting is the correct resume, PEP-475's rationale). */
static ssize_t real_pread_all(int fd, void* buf, size_t n, off_t off){
    /* positional read-all: short reads legally happen past EOF holes */
    size_t done = 0;
    while (done < n){
        ssize_t r = pread(fd, (u8*)buf + done, n - done, off + (off_t)done);
        if (r < 0){ if (errno == EINTR) continue; return -1; }
        if (r == 0){ /* EOF: the grown-but-unwritten tail reads as zeros */
            memset((u8*)buf + done, 0, n - done);
            return (ssize_t)n;
        }
        done += (size_t)r;
    }
    return (ssize_t)done;
}
static ssize_t real_pwrite_all(int fd, const void* buf, size_t n, off_t off){
    size_t done = 0;
    while (done < n){
        ssize_t r = pwrite(fd, (const u8*)buf + done, n - done, off + (off_t)done);
        if (r < 0){ if (errno == EINTR) continue; return -1; }
        done += (size_t)r;
    }
    return (ssize_t)done;
}
static int real_file_readv(AEnv* e, AFile* f, u64 block, u32 n_blocks, void* buf){
    int fd = (int)(intptr_t)f->impl;
    size_t n = (size_t)n_blocks * A_PAGE_SIZE;
    ssize_t r = real_pread_all(fd, buf, n, (off_t)(block * A_PAGE_SIZE));
    if (r != (ssize_t)n){
        if (errno == EINVAL || errno == EIO){    /* alignment/host refusal:
                                                  * fall back blockwise */
            for (u32 i = 0; i < n_blocks; i++){
                if (real_file_read(e, f, block + i, (u8*)buf + (size_t)i*A_PAGE_SIZE)!=A_OK)
                    return A_ERR_IO;
            }
            return A_OK;
        }
        return A_ERR_IO;
    }
    e->io.reads += n_blocks;                     /* the batched counter law:
                                                  * N blocks, one syscall */
    return A_OK;
}
static int real_file_writev(AEnv* e, AFile* f, u64 block, u32 n_blocks, const void* buf){
    int fd = (int)(intptr_t)f->impl;
    if (block + n_blocks > f->nblocks) return A_ERR_IO;   /* the gauntlet-36 law */
    size_t n = (size_t)n_blocks * A_PAGE_SIZE;
    ssize_t r = real_pwrite_all(fd, buf, n, (off_t)(block * A_PAGE_SIZE));
    if (r != (ssize_t)n){
        if (errno == EINVAL || errno == EIO){
            for (u32 i = 0; i < n_blocks; i++){
                if (real_file_write(e, f, block + i, (const u8*)buf + (size_t)i*A_PAGE_SIZE)!=A_OK)
                    return A_ERR_IO;
            }
            return A_OK;
        }
        return A_ERR_IO;
    }
    e->io.writes += n_blocks;
    if (block + n_blocks > f->alloc_top) f->alloc_top = block + n_blocks;
    return A_OK;
}
static int real_file_flush(AEnv* e, AFile* f){
    int fd=(int)(intptr_t)f->impl;
    e->io.flushes++;
    /* 0.0.2 (A11): fsync-class calls are interruptible slow syscalls —
     * EINTR here is a RETRY (the barrier has not been refused), never
     * a reported failure. The sweep commit names this and the dir-flush
     * twin below as the two unguarded fsync sites in the storage tree. */
    while (fdatasync(fd)!=0){
        if (errno == EINTR) continue;
        return A_ERR_IO;
    }
    return A_OK;
}
static void* real_mem_alloc(AEnv* e, size_t n){ (void)e; return calloc(1,n); }
static void  real_mem_free(AEnv* e, void* p){ (void)e; free(p); }
static void real_log(AEnv* e, const char* line){
    fprintf(stderr, "[%s t=%llu] %s\n", e->dir, (unsigned long long)e->now_us, line);
}
static int real_send(AEnv* e, u32 dst, const void* buf, u32 len){
    if (e->udp_fd<0) return A_ERR_IO;
    struct sockaddr_in6 sa; memset(&sa,0,sizeof sa);
    sa.sin6_family=AF_INET6; sa.sin6_port=htons((u16)(e->udp_base_port+dst));
    sa.sin6_addr = in6addr_loopback;
    ssize_t r = sendto(e->udp_fd, buf, len, 0, (struct sockaddr*)&sa, sizeof sa);
    if (r != (ssize_t)len) return A_ERR_IO;
    a_io_count_pkt(e);
    return A_OK;
}

void a_env_time_real(AEnv* e){
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    e->now_us = (u64)ts.tv_sec*1000000ull + (u64)ts.tv_nsec/1000ull;
}

AEnv* a_env_real_new(const char* dir, u32 self_id, u32 udp_base_port){
    AEnv* e = (AEnv*)calloc(1,sizeof(AEnv));
    if (!e) return NULL;
    mkdir(dir, 0755);
    snprintf(e->dir, sizeof e->dir, "%s", dir);
    e->self_id=self_id; e->udp_base_port=udp_base_port;
    e->file_open=real_file_open; e->file_close=real_file_close; e->file_grow=real_file_grow;
    e->file_read=real_file_read; e->file_write=real_file_write; e->file_flush=real_file_flush; e->dir_flush=real_dir_flush;
    e->file_readv=real_file_readv; e->file_writev=real_file_writev;
    e->mem_alloc=real_mem_alloc; e->mem_free=real_mem_free;
    e->log_line=real_log;
    e->send=real_send;
    e->tcp_listen=env_tcp_listen; e->tcp_accept=env_tcp_accept;
    e->tcp_read=env_tcp_read; e->tcp_write=env_tcp_write; e->tcp_close=env_tcp_close;
    /* v2.1 io_uring hooks: installed (and counted) only when not
     * disabled. The ring itself is created lazily by io_submit's first
     * caller; if setup or the first enter fails (old kernel, sandboxed
     * syscall filter) the WAL silently falls back to pwrite+fdatasync. */
    if (!getenv("ALECTO_NO_IOURING")){
        e->io_submit = env_io_submit;
        e->io_complete = env_io_complete;
        e->io_pread_submit = env_io_pread_submit;   /* 0.0.2 item 1 */
        g_ring_users++;
    }
    e->udp_fd=-1;
    e->rng = a_rng_seed(0x5eed0000ull ^ (self_id*0x9e3779b1ull), 0);
    if (udp_base_port){
        e->udp_fd = socket(AF_INET6, SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0);
        struct sockaddr_in6 sa; memset(&sa,0,sizeof sa);
        sa.sin6_family=AF_INET6; sa.sin6_port=htons((u16)(udp_base_port+self_id));
        sa.sin6_addr=in6addr_loopback;
        if (bind(e->udp_fd,(struct sockaddr*)&sa,sizeof sa)!=0){
            /* a silently deaf node is a zombie: fail the whole env */
            close(e->udp_fd); free(e); return NULL;
        }
        int sz = 1<<20; setsockopt(e->udp_fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    }
    return e;
}

void a_env_free(AEnv* e){
    if (!e) return;
    while (e->nfiles){ AFile* f=e->files[0]; e->file_close(e, f); }
    free(e->files);                        /* engine-49: the grown registry */
    if (e->is_sim) a_sim_fs_destroy(e);
    else if (e->io_submit == env_io_submit) ring_release();   /* last uring user frees the ring */
    if (e->udp_fd>=0) close(e->udp_fd);
    free(e);
}
