# BUG-43: wal_drain resets inflight/slot_busy on a timeout while kernel writes are still in flight — batch buffers can be rewritten under the kernel
**Area:** storage | **File:** src/storage/wal.c:110-120 (with env.c:588-608) | **Severity:** medium

## Code
```c
110: static int wal_drain(AWal* w){
111:     if (!w->inflight) return A_OK;
112:     int got = w->env->io_complete(w->env, (int)w->inflight, WAL_FLUSH_TIMEOUT_US);
113:     int owed = (int)w->inflight;
114:     w->inflight = 0;
115:     w->slot_busy[0] = w->slot_busy[1] = 0;
116:     if (got < 0 || got < owed) return A_ERR_IO;
117:     return A_OK;
118: }
```
io_complete's timeout path (env.c):
```c
601:     while (r->in_flight + r->sq_pending > 0 && got < need){
602:         if (ring_enter(r, (u32)(need - got), timeout_us)!=A_OK) return A_ERR_IO;
```
— `timeout_us` (WAL_FLUSH_TIMEOUT_US = 30 s) expires, enter returns fewer
completions, ring_reap returns what it got, and io_complete returns a short
count WITHOUT marking the ring broken (only hard enter failures set
r->broken).

## Why this is a bug
On a short drain, wal_drain unconditionally zeroes inflight and slot_busy and
returns an error — but the outstanding SQEs are still owned by the kernel,
reading the staged batch buffers `w->bat[0]/w->bat[1]` via their iovecs. The
WAL handle is still alive (the error propagates to a_db_commit's caller; only
storage-fault fail-stops kill the process). The next a_wal_append after a
recovered flush failure writes into the same `bat[slot]` pages while the
kernel may still be DMA-reading them — torn/interleaved WAL blocks on disk
(the exact corruption class the whole CRC-framing exists to catch), and
wal_submit_slot will happily layer new writes on the same slot with the old
ones unaccounted. If the process instead dies, this is fine; the bug is for
every non-fatal timeout path (slow fsync under load — the 30-second bound is
plenty reachable on a stalled device).

## Reproduction / trigger
Stall fdatasync > 30 s (real env) so io_complete times out short, survive the
error, and continue committing on the same AWal handle.

## Suggested fix
On a short drain, do NOT clear inflight/slot_busy: keep the ring's
in-flight accounting and either fail-stop the WAL (poison it for the B12
discipline) or retry the drain before allowing any new stage into those
slots.
