# BUG-20: u32 "double until big enough" loops can wrap to zero — infinite loop / zero-byte allocation
**STATUS: FIXED — v2.1.2 backlog sweep batch 4 (u64 doubling math, the rx buffer capped at the region law up front, the wipe-collector OOM fail-stops instead of silently skipping the delete phase).**
**Area:** consensus | **File:** src/consensus/cluster.c:187-194 (RowBuf) + 562-567 (rx buffer) | **Severity:** medium

## Code
rowbuf_grow (used by snapshot build, range wipes, snap_collect):
```c
187: static void rowbuf_grow(RowBuf* b, u32 need){
188:     if (b->len + need <= b->cap) return;
189:     u32 nc = b->cap ? b->cap*2 : 256;
190:     while (nc < b->len + need) nc *= 2;
191:     u8* np = (u8*)realloc(b->p, nc);
```
io_snapshot_install (follower receive buffer):
```c
562:     if (g->rx_len + m->snap_len > g->rx_cap){
563:         u32 nc = g->rx_cap ? g->rx_cap*2 : 4096;
564:         while (nc < g->rx_len + m->snap_len) nc *= 2;
565:         u8* nb = (u8*)realloc(g->rx_buf, nc);
```

## Why this is a bug
`nc`, `b->len` and `need` are u32. Once the required size exceeds 2^31, the
`nc *= 2` wraps to 0 and the loop never terminates (`0 < need` → double 0 → 0):
the calling thread spins forever (a follower wedges inside the snapshot install;
the leader wedges inside snapshot_build). Even before the hard hang, `b->len +
need` itself wraps for sizes above 4 GiB, so the guard at line 188 passes with
a wrapped sum and realloc gets a small size while the writers write the large
one — heap overflow. The snapshot paths have no upstream cap (the 16 MiB loader
cap applies only on load; a group range with a huge live set builds arbitrary
sizes, and the install side trusts whatever the leader streams).

## Reproduction / trigger
A group-range snapshot above ~2 GiB of rows (long-duration sessions/ledger
data) on build, or a leader streaming > 2 GiB of assembled chunks to a
follower.

## Suggested fix
Compute `need`/`nc` in u64 and enforce the 16 MiB snapshot cap at build/install
time (fail A_ERR_TOOBIG instead of looping).
