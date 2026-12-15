# BUG-19: 16 MiB snapshot exactly overflows its 4096-block region into the sibling region
**Area:** consensus | **File:** src/consensus/cluster.c:442 (writer) + 1298 (loader cap) | **Severity:** low

## Code
```c
123: #define SNAP_REGION_STRIDE 4096u
124: #define SNAP_REGION_BASE(r) (2ull + (u64)(r) * SNAP_REGION_STRIDE)
...
442:     u64 need = base + 1 + ((u64)len + A_PAGE_SIZE - 1)/A_PAGE_SIZE;
...
458:         int rc = n->env->file_write(n->env, &g->meta_file, base + 1 + off/A_PAGE_SIZE, page);
```
Loader cap:
```c
1298:     if (best.len < 4 || best.len > (16u<<20)){ free(page); return 1; }
```

## Why this is a bug
A region holds one header block (at `base`) plus payload pages; its stride is
4096 blocks, so the largest payload that fits is 4095 pages = 16,763,136 bytes
(0xFFFF000... precisely (4096-1)*4096). The loader accepts `best.len` up to
16<<20 = 16,777,216 — 4096 bytes MORE. A snapshot whose len falls in
[16,763,137 .. 16,777,216] passes the loader cap, and its writer's payload
pages occupy base+1 .. base+4096 — the last page lands exactly on the OTHER
region's header block (base of region r+1 = 2 + (r+1)*4096 = base_r + 4096).
Writing region 1's last payload page destroys region 0's snapshot header (and
vice versa), so the last-known-good snapshot that B12's alternating regions
exist to protect is silently destroyed by a legal-sized build.

## Reproduction / trigger
Grow a group's snapshot to ≥ 16,763,137 bytes (large retained session rows /
ledger transfer rows) and let compaction write it; the other region's header
becomes zeros.

## Suggested fix
Cap len at (SNAP_REGION_STRIDE-1)*A_PAGE_SIZE = 16,763,136 in BOTH
snapshot_store and the loader (or grow the stride).
