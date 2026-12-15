# BUG-14: WAL replay hands `len - 12` to the callback without a `len >= 12` check — u32 underflow
**STATUS: FIXED — v2.1.2 backlog sweep batch 11 (len < 12 stops the replay at the framing minimum; the CRC-consistent short-record regression in test_backup).**
**Area:** storage | **File:** src/storage/wal.c:604-616 | **Severity:** medium

## Code
```c
604:             while (off + WAL_HDR <= A_PAGE_SIZE){
605:                 u32 crc = a_get_le32(buf+off);
606:                 u32 len = a_get_le32(buf+off+4);
607:                 if (len == 0) break;   /* zero padding: more blocks may follow */
608:                 if (len > A_PAGE_SIZE - WAL_HDR || off + WAL_HDR + len > A_PAGE_SIZE){ stop=1; break; }
609:                 if (a_crc32c(buf+off+WAL_HDR, len) != crc){ stop=1; break; }  /* torn/corrupt */
...
613:                 if (tx > from_tx){
614:                     if (fn){
615:                         int frc = fn(ctx, tx, buf+off+20, len-12);
```

## Why this is a bug
The record layout is [crc][len=12+body][tx][n_ops][body], and every
A_OK-reachable record has len >= 12 (a_wal_append writes payload = 12 + …).
But line 608 only bounds len from ABOVE; a record with len in [1, 11] that
passes the CRC check (a crafted or bit-flipped record — the CRC covers `len`
bytes, so flipping len alone fails CRC with probability 1-2^-32 per flip, and
the chaos battery does flip stable bytes) reaches line 615 with `len - 12`
underflowing to ~4 GiB. The callback (wal_replay_cb in db.c: `u32 n = len/40`
defends via n > A_MAX_OPS; cluster.c log_replay_cb via ent_decode's own checks)
happens to survive, but the API contract hands a bogus length to every replay
consumer; the first one that memcpys by len (e.g., a raw export/backup hook)
overflows.

## Reproduction / trigger
Craft/corrupt a WAL record with a CRC-consistent len < 12 (or flip bytes until
the 2^-32 CRC collision lands) and replay.

## Suggested fix
```c
if (len < 12 || len > A_PAGE_SIZE - WAL_HDR || ...) { stop=1; break; }
```
