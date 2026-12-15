/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_BACKUP_H
#define A_BACKUP_H

/* ALECTO v2.1.1 — online backup, restore, and point-in-time recovery.
 *
 * THE DESIGN (built from what the engine already is):
 * The data file is append-only COW: everything below ckpt_top is
 * immutable after its checkpoint pivot. The checkpoint meta names
 * (root, depth, ckpt_tx). The WAL segments hold exactly the durable
 * tail (ckpt_tx, last_tx]. A backup is therefore:
 *
 *   1. flush + checkpoint pivot  (writers stall ONE pivot, never the copy)
 *   2. copy db.alog blocks [0, ckpt_top)      — the immutable region
 *   3. copy the WAL segment files covering (ckpt_tx, last_tx]
 *   4. copy the two meta slots                  — the manifest IS the
 *      checkpoint meta; a_db_open reads it back
 *
 * Restore = open the copy (a_db_open recovers the checkpoint) + replay
 * the WAL tail to a chosen tx. PITR to any tx T in [ckpt_tx, last_tx]:
 * replay applies ops with tx <= T and stops; every read then behaves
 * exactly like live `AS OF T` — the MVCC law IS the recovery law.
 *
 * DETERMINISM: every byte travels through AEnv file hooks. The
 * destination env is an ordinary sim env in tests (crash-injectable:
 * stall mid-copy, torn tails, lying drives — the same fault model as
 * the chaos battery) and a real env in production.
 *
 * INVARIANT LAW (tests/test_backup.c gates this):
 *   for every tx T in the backup window and every key k:
 *     restore+replay(T) read of k  ==  live AS OF T read of k
 *   byte-exact, under kill -9 mid-backup, stalled copies, torn WAL
 *   tails. The live DB is the brute-force reference.
 */

#include "alecto.h"
#include "env.h"
#include "db.h"

typedef struct ABackupCfg {
    /* DST fault injection (deterministic; 0 = off in production):
     * stall_after_us pauses the COPIER for this many virtual us after
     * the given number of copied blocks — simulating a slow backup
     * device while the cluster keeps committing. */
    u64  stall_after_us;
    u32  stall_every_blocks;
    /* torn_tail: truncate the copied WAL tail's last sector — restore
     * must recover to the last durable prefix and REFUSE the torn
     * bytes loudly (never read garbage as data). */
    int  torn_tail;
} ABackupCfg;

/* Take a crash-consistent online backup of `src` into the file space
 * (env, dst_dir). Writers on `src` stall for one checkpoint pivot.
 * The dst_dir receives: db.alog (blocks [0, ckpt_top)), the WAL
 * segment(s) covering (ckpt_tx, last_tx], and the meta slots.
 * Returns A_OK, or A_ERR_IO / A_ERR_CORRUPT (source CRC failures are
 * LOUD — a backup over a corrupt source must never succeed).
 * v2.1.2 (alpha-storage-06): raft-mode sources (a_db_has_wal(src)==0
 * — the raft log IS the WAL there) are refused with A_ERR_IO: this
 * module exports the standalone wal-*.alog tail only, and a copy
 * without it is a stale checkpoint image, not a backup. Raft-log
 * export is the documented follow-up. */
int  a_backup_online(ADb* src, AEnv* dst_env, const char* dst_dir,
                     const ABackupCfg* cfg);

/* Restore + replay to target_tx in one call. Opens the backup at
 * dst_dir (must contain a prior a_backup_online result), recovers its
 * checkpoint, then replays the WAL tail up to and INCLUDING target_tx.
 * target_tx == 0 replays the full durable tail (the whole point of the
 * backup). Reads then satisfy the AS OF law for any tx <= target —
 * the open cfg is sized from the measured tail so retention holds the
 * whole replayed window and the pool never evicts a replay's dirty
 * page into the image (v2.1.2, alpha-storage-17/-18).
 * A target beyond the backup's frontier is A_ERR_TOOBIG (loudly); a
 * target below the checkpoint is A_ERR_NOTFOUND (the WAL holds nothing
 * there — the checkpoint IS the base).
 * v2.1.2 (alpha-storage-20, the honest contract): the returned handle
 * is BOUND TO THE BACKUP IMAGE — its data/WAL files ARE the backup's
 * bytes. Writes through it land in the image, and the FIRST
 * checkpoint rotates (unlinks) the exported tail: using the restore
 * destroys the restore. The read-only discipline the tests apply (and
 * this header now states) is: copy the dir before using the handle as
 * a live database; an empty-tail restore opens raft-mode and refuses
 * commits loudly, but a tailed restore does not. The structural fix
 * (restore-to-working-dir + promote, or a write-guard cfg flag) needs
 * the db.c cfg surface and is deferred with that owner. */
int  a_backup_restore(AEnv* env, const char* dst_dir, u64 target_tx,
                      ADb** out);

/* The backup's durable frontier: after a successful a_backup_online,
 * the largest tx the backup can restore. Never mutates what it
 * measures: the manifest is read directly and the tail is measured
 * through wal.c's in-memory replay scanner (no db open, no WAL
 * handle, no segment creation — v2.1.2, alpha-storage-18/-19). */
u64  a_backup_frontier(AEnv* env, const char* dst_dir);

#endif /* A_BACKUP_H */
