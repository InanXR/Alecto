/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_WAL_H
#define A_WAL_H
#include "alecto.h"
#include "env.h"

/* Write-ahead log: CRC32C-framed logical redo records, 4096-byte blocks.
 * Segmented files: <dir>/wal-<id>.alog. One record per committed tx;
 * records never span blocks. A torn/corrupt tail (power cut at any byte
 * offset, lying drive caches) is detected by CRC32C or length sanity and
 * truncated at replay.
 *
 * Durability protocol: appends land in the env file's write-back cache;
 * flush() is the barrier. A flushed block is never rewritten (torn
 * rewrites could destroy previously-durable sectors), so after a flush
 * new records continue in a fresh block.
 *
 * Checkpoint protocol (single-threaded, no interleaved commits):
 *   1. engine flushes dirty pages (covered by already-durable WAL records)
 *   2. engine writes+flushes its meta {checkpoint_tx, root}
 *   3. a_wal_rotate(): delete every segment, open a fresh higher-id one.
 * Recovery: replay records with tx_id > checkpoint_tx from every segment
 * in ascending id order. Every interleaving of crash and checkpoint
 * replays to a correct prefix. */

enum { AWAL_PUT = 0, AWAL_DEL = 1, AWAL_NOOP = 2 };

typedef struct AWalOp { u8 op; u8 pad[7]; u64 k, v;
                        u32 client; u32 pad2; u64 req; } AWalOp;  /* 40B: client+req
                        * identify the SUBMITTED op so duplicate proposals
                        * (retries that raced leadership changes) can be
                        * dropped at apply instead of clobbering later writes */

typedef struct AWal AWal;

/* replay hands the caller the raw record payload (caller decodes).
 * Return A_OK to continue, or an error to ABORT the replay (returned by
 * a_wal_replay) — used when the reconstructed log proves the node's durable
 * state diverged from the cluster inside the applied prefix. */
typedef int (*AWalReplayFn)(void* ctx, u64 tx_id, const u8* payload, u32 len);

AWal* a_wal_open(AEnv* env, const char* dir);   /* opens/creates latest segment */
void  a_wal_close(AWal*);

int   a_wal_append(AWal*, u64 tx_id, const AWalOp* ops, u32 n_ops);   /* ops record */
int   a_wal_append_raw(AWal*, u64 tx_id, const void* payload, u32 len);/* opaque record */
int   a_wal_flush(AWal*);                       /* durability barrier */
int   a_wal_rotate(AWal*);                       /* checkpoint done: fresh segment */

/* Replay records with tx_id > from_tx across all segments, ascending.
 * Raw payloads are handed to fn as bytes (caller decodes its own formats). */
int   a_wal_replay(AWal*, u64 from_tx, AWalReplayFn fn, void* ctx, u64* last_tx_out);

/* v2.1.1 backup: copy every live segment's DURABLE bytes into dst_dir
 * (a foreign file space, via dst's env hooks) under the SAME segment
 * ids — a restore there replays the identical tail by id order. Pass a
 * WAL positioned at its durable tail: the live handle right after a
 * flush barrier, or a fresh handle that has run a_wal_replay. Bytes past
 * the flush barrier never travel; the current segment's dst file is
 * created even when its durable extent is empty. */
int   a_wal_export(AWal* w, AEnv* dst, const char* dst_dir);

u64   a_wal_bytes(AWal*);
u32   a_wal_seg(AWal*);

/* ============ 0.0.2 β-1 (A8→item 2): full-page-write (FPW) frames ============
 * Torn-page protection for the checkpoint flush window, PG's FPW shape
 * (picked over InnoDB's doublewrite: Alecto is WAL-heavy, one format
 * bit, and the spike lands only at checkpoints). When armed
 * (ALECTO_DB_FPW=1, default off — byte-identity for every existing
 * battery), a_db_checkpoint appends ONE raw WAL frame per flushed
 * page half — {'F','P','W',1}{block u64}{half u8}{2048 bytes} — and
 * flushes them DURABLY BEFORE the data-file flush they protect. A
 * lying drive (or a torn sector run) then leaves the durable meta
 * naming unreadable pages, and a_wal_fpw_repair — called by a_db_open
 * when the meta's FPW bit is set, BEFORE the open-GC walks the tree —
 * rewrites every torn block from its frames (frame CRC verified; a
 * block that still reads CRC-clean is left untouched).
 * OLD-READER SAFETY (the frozen-format law): FPW frames are raw
 * records (n_ops==0) whose payload is NOT an op array — an old
 * binary's replay computes n=len/40 and ABORTS LOUDLY at the first
 * frame (A_ERR_CORRUPT -> A_ERR_IO at recover). Never a wrong read.
 * The AMeta._pad bit 0 is the format bit: 0.0.2 readers run the
 * repair pass exactly when the checkpoint that wrote the meta armed
 * it; old metas carry _pad==0 and behave as before. */
int a_wal_fpw_repair(AEnv* env, const char* dir, u64 ckpt_tx);
/* the frame test, for db.c's replay callback: the mid-crash window
 * (old meta, new WAL) feeds FPW frames to wal_replay_cb; it must SKIP
 * them by tag, not abort on the op-stride math. */
int a_wal_is_fpw_frame(const u8* payload, u32 len);

/* ALPHA-PLAN B1: durability barriers issued since open — one per
 * a_wal_flush that actually synced (classic fdatasync or the uring
 * fsync submission+drain). The group-commit batch (db.c) amortizes one
 * barrier over up to a_db_group_ops() ops; this counter is the proof
 * and the daemon's reporting surface. */
u64   a_wal_flushes(AWal*);
#endif
