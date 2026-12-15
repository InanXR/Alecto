/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_ENV_H
#define A_ENV_H
#include "alecto.h"
#include "rng.h"
#include "hmap.h"
#include <sys/uio.h>   /* struct iovec, for the v2.1 io_uring hooks below */

/* THE environment interface. Every source of nondeterminism or OS contact
 * hides behind an AEnv: clocks, randomness, disk, network, logging.
 * The deterministic simulation kernel and the real daemon both implement
 * it, so the entire engine (storage, raft, cluster) is bit-identical
 * code under simulation and on real hardware. */

typedef struct AEnv AEnv;
typedef struct AFile AFile;

/* Simulated file: stable sparse block store + a write-back "drive cache"
 * (pending). flush() commits pending; a crash drops or tears pending. */
typedef struct ASimFile {
    AHMap* stable;    /* block -> malloc'd A_PAGE_SIZE buffer */
    AHMap* pending;   /* block -> malloc'd A_PAGE_SIZE buffer */
    u64 nblocks;
    u32 lie_pct;      /* lying-drive-cache: % of pending blocks dropped by flush, yet reported durable */
    u32 tear_on_crash;/* 0: drop pending, 1: commit a torn prefix (sector granularity) */
    char name[A_NAME_MAX];
} ASimFile;

/* Simulated node "filesystem": named files that survive close and crash.
 * Small linear table (a node has <64 files); lookup order deterministic. */
typedef struct ASimFsEntry { char path[A_NAME_MAX]; ASimFile* f; } ASimFsEntry;
typedef struct ASimFs { ASimFsEntry e[64]; u32 n; } ASimFs;

struct AFile {
    AEnv* env;
    u32  id;
    u64  nblocks;      /* usable size in blocks */
    u64  alloc_top;     /* append-only: next block never used before */
    char name[A_NAME_MAX];
    void* impl;        /* real: int* fd; sim: ASimFile* */
    u8   sim;
};

typedef int  (*AEnvSendFn)(AEnv*, u32 dst_id, const void* buf, u32 len);
typedef void (*AEnvLogFn)(AEnv*, const char* line);

struct AEnv {
    u64 now_us;                       /* virtual (sim) or monotonic (real) */
    ARng rng;                         /* env-level stream: latencies, chaos draws */

    int  (*file_open)(AEnv*, AFile*, const char* path, u64 nblocks);
    void (*file_close)(AEnv*, AFile*);
    int  (*file_grow)(AEnv*, AFile*, u64 nblocks);
    int  (*file_read)(AEnv*, AFile*, u64 block, void* buf);        /* 4096, aligned */
    int  (*file_write)(AEnv*, AFile*, u64 block, const void* buf); /* 4096, aligned */
    /* 0.0.2 β-1 (item 3): batched multi-block I/O — the backup
     * parallelism's syscall shape. Optional by the NULL-fallback law:
     * real envs implement ONE pread/pwrite of n_blocks*A_PAGE_SIZE at
     * the page-aligned base (a single syscall per megabyte-class
     * chunk instead of 256); sim envs implement the per-block loop so
     * every io-counter digest stays byte-identical under the
     * determinism battery. Same failure law as the per-block hooks. */
    int  (*file_readv)(AEnv*, AFile*, u64 block, u32 n_blocks, void* buf);
    int  (*file_writev)(AEnv*, AFile*, u64 block, u32 n_blocks, const void* buf);
    int  (*file_flush)(AEnv*, AFile*);
    int  (*dir_flush)(AEnv*, const char* dir);   /* fsync a directory (real only) */                             /* durability barrier */

    AEnvSendFn send;                  /* unreliable datagram to node dst_id */
    void* net_ctx;

    /* v2 protocol servers: TCP over the env abstraction (loopback in the
     * sim env so protocol tests run deterministically without OS sockets
     * leaking into the fault model). Parsers are pure byte-stream state
     * machines living in the net modules; these hooks only move bytes. */
    int  (*tcp_listen)(AEnv*, u16 port);            /* fd or A_ERR_* */
    int  (*tcp_accept)(AEnv*, int listen_fd);       /* fd or A_ERR_* */
    int  (*tcp_read)(AEnv*, int fd, void* buf, size_t n);  /* n, 0=EOF, neg=err */
    int  (*tcp_write)(AEnv*, int fd, const void* buf, size_t n);
    void (*tcp_close)(AEnv*, int fd);

    /* ---- v2.1 io_uring batched-IO hooks (real env only) ----
     * Raw io_uring with zero dependencies: SYS_io_uring_setup /
     * SYS_io_uring_enter / SYS_io_uring_register syscalls only, ABI
     * structs from <linux/io_uring.h> (kernel UAPI header, not a
     * library — no liburing). NULL on the sim env and on any real env
     * where io_uring is unavailable (kernel < 5.1, seccomp'd sandbox,
     * or ALECTO_NO_IOURING=1); callers must silently fall back to the
     * synchronous file_write/file_flush path. The engine is
     * single-threaded: the hooks take no locks and are not re-entrant,
     * and a process multiplexes one batch client (one real env, one WAL).
     *
     * io_submit: enqueue, WITHOUT a syscall, one writev of the n
     * page-aligned iovec buffers to fd as a contiguous run of
     * A_PAGE_SIZE blocks starting at block index (op_flags >> 1), i.e.
     * byte offset (u64)(op_flags >> 1) * A_PAGE_SIZE. op_flags bit 0
     * (A_IO_FSYNC) chains a barrier fdatasync of fd behind the writes
     * (IOSQE_IO_DRAIN: it starts only after every previously submitted
     * op has completed, so it flushes all prior writes on fd); with
     * n == 0 the fdatasync is submitted alone. n == 0 with bit 0 clear
     * submits a no-op probe SQE — used to test that the ring is
     * actually usable (setup can succeed in sandboxes that then block
     * enter). Returns A_OK once queued, A_ERR_IO when the ring is
     * missing, broken or full.
     *
     * io_complete: hand every queued submission to the kernel and block
     * until at least min_completions CQEs have landed (best-effort
     * timeout_us; 0 waits forever). Reaps all visible completions and
     * returns the number reaped (>= 0), or A_ERR_IO if any completed
     * op reported an error or the ring is broken. */
    #define A_IO_FLAG_FSYNC 1u
    int (*io_submit)(AEnv*, int fd, const struct iovec* iov, int n, int op_flags);
    int (*io_complete)(AEnv*, int min_completions, u64 timeout_us);

    /* ---- 0.0.2 β-1 (plan item 1): O_DIRECT async READS ----
     * Raw io_uring IORING_OP_READ (same ring, same completion path —
     * no liburing). One submission = one contiguous read of
     * n_blocks*A_PAGE_SIZE bytes into the page-aligned buffer at
     * byte offset block_index*A_PAGE_SIZE. Completions ride the
     * EXISTING io_complete (during replay nothing else occupies the
     * ring, so completion accounting is unambiguous). NULL on the sim
     * env and wherever the write-path hooks are absent — callers fall
     * back to per-block file_read, byte-identical semantics. Consumer
     * today: wal.c's replay read pipeline (item 2's parallel replay —
     * I/O overlapped with the CPU's record apply). */
    int (*io_pread_submit)(AEnv*, int fd, void* buf, u32 n_blocks,
                           u64 block_index);

    void* (*mem_alloc)(AEnv*, size_t);
    void  (*mem_free)(AEnv*, void*);

    void (*log_line)(AEnv*, const char* line);
    int  verbose;

    /* Open-file registry: a_env_free closes everything still registered,
     * and file_close removes entries. v2.1.2 engine-49: this used to be a
     * silent inline 24-slot cap — every open past 24 was untracked, so the
     * real env leaked O_DIRECT fds for the process life (an 8-group node
     * holds db.alog + a WAL per group + meta per group + snapshots +
     * backups > 24 legitimately), and NO caller could even detect the
     * truncation. Now a heap array grown by doubling, never silently
     * capped (a full machine fails the open with A_ERR_NOMEM, loudly).
     * NOTE: the crash/bitflip walk is the sim_fs table (a_sim_crash_all),
     * which is independent of this registry. */
    AFile** files;
    u32   nfiles;
    u32   file_cap;
    void* sim_fs;      /* sim: ASimFs — files persist across close/crash */

    u32  self_id;
    u32  udp_base_port;   /* real mode: socket = udp_base_port + id */
    int  udp_fd;         /* real mode */
    char dir[256];        /* node data dir */

    /* sim disk latency model (us); zero => zero latency */
    struct { u32 read_us, write_us, flush_us, flush_jitter_us; } sim_lat;

    struct { u64 reads, writes, flushes, pkts; } io;
    u8 is_sim;
};

AEnv* a_env_sim_new(u64 seed, u64 stream);
AEnv* a_env_real_new(const char* dir, u32 self_id, u32 udp_base_port);
void  a_env_free(AEnv*);

void  a_env_time_real(AEnv*);                 /* real: refresh now_us from CLOCK_MONOTONIC */
void* a_env_alloc2(AEnv*, size_t);            /* aligned 4096 alloc via env */
void  a_env_logf(AEnv*, const char* fmt, ...);

/* sim-only fault helpers (no-ops on real env) */
void a_sim_flush_drop_pending(AFile*);        /* chaos: make NEXT flush lie and drop all */
void a_sim_bitflip(AEnv*, u64 block_hint, u32 byte_off, u8 mask); /* flip bits in stable storage */
void a_sim_flipstat(void);                                   /* print bitflip hit/miss counters */
int  a_needle_check(const char* what, u64 x);                /* forensic: first-sighting hook */
int  g_needles_active(void);                                 /* SIMNEEDLE set? */
void needles_scan(const char* what, const char* fname, u64 blk, const u8* buf);
void a_sim_crash_file(AFile*);                /* crash semantics for one file */
void a_sim_crash_all(AEnv*);                  /* crash semantics for whole node disk */
u32  a_sim_file_count(AEnv*);
ASimFile* a_sim_file_at(AEnv*, u32 idx);
void a_sim_unlink(AEnv*, const char* path);   /* remove a persisted sim file */
char** a_sim_list(AEnv*, const char* prefix, u32* n_out); /* deterministic path list; free() the array + strings */
void a_sim_fs_destroy(AEnv*);                  /* free all persisted sim files (run teardown) */

/* ops that count */
static inline void a_io_count_read(AEnv* e){ e->io.reads++; }
static inline void a_io_count_write(AEnv* e){ e->io.writes++; }
static inline void a_io_count_flush(AEnv* e){ e->io.flushes++; }
static inline void a_io_count_pkt(AEnv* e){ e->io.pkts++; }
#endif
