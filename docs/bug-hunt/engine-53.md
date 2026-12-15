# BUG-53: a_wal_export never truncates the destination segment — a re-used backup dir replays a stale record tail past the exported high-water
**Area:** storage | **File:** src/storage/wal.c:492-557 (export) with 599-636 (replay) | **Severity:** medium

## Code
```c
521:     for (u32 si=0; si<nids && rc==A_OK; si++){
522:         u32 id = ids[si];
523:         int is_cur = (id == w->seg);
...
533:         u64 top = is_cur ? hw : sf->nblocks;
...
543:         for (u64 b = WAL_FIRST_BLOCK; b < top; b++){
544:             if (w->env->file_read(w->env, sf, b, buf)!=A_OK){ rc = A_ERR_IO; break; }
545:             while (b >= df.nblocks){
546:                 if (dst->file_grow(dst, &df, df.nblocks ? df.nblocks*2 : 64)!=A_OK){ rc = A_ERR_IO; break; }
547:             }
...
549:             if (dst->file_write(dst, &df, b, buf)!=A_OK){ rc = A_ERR_IO; break; }
550:         }
```
Replay at restore reads the WHOLE destination segment:
```c
598:         if (w->env->file_open(w->env, &f, path, 64)!=A_OK) continue;
599:         for (u64 b = WAL_FIRST_BLOCK; b < f.nblocks; b++){
```
and real_file_open never shrinks (env.c:628-636).

## Why this is a bug
The export overwrites blocks [1, hw) of the destination segment but neither
truncates the dst file nor records hw in it. If the destination dir was used
before by a LONGER backup of the same segment id (a re-run backup after the
source checkpointed/shrank its active segment — the rotate keeps the previous
generation, so segment ids repeat across checkpoints), the dst segment retains
its OLD bytes at blocks ≥ hw: CRC-valid records from an EARLIER epoch of the
same segment id sit past the new high-water. Restore's replay loop (line 599)
walks to f.nblocks and happily replays those stale records — after the newly
exported tail — resurrecting writes from a previous backup generation
(highest-tx bookkeeping `last` even advances past the backup frontier,
a_backup_restore's `a_db_latest_tx != target_tx` check then reports "past the
backup's frontier" spuriously, or worse silently restores mixed-generation
state). The header's contract says "a restore there replays the identical tail
by id order" — which only holds for a pristine dst dir.

## Reproduction / trigger
Backup a db (seg N, big tail) into dir D; source checkpoints (rotate), shrinks
its active segment; backup again into the SAME dir D; restore D and observe
records from the first backup's generation replaying after the second's tail.

## Suggested fix
After the block copy, truncate/grow-lock the dst segment to exactly `hw`
blocks via the dst env (file_grow down is not supported — instead refuse to
export into a non-empty dst segment, or write a sentinel zero block at hw to
stop the replay walk).
