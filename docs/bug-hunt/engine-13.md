# BUG-13: a_wal_append_raw size check overflows before the bound test
**STATUS: FIXED — v2.1.2 backlog sweep batch 11 (subtractive bound; the wrap probe regression in test_backup — pre-fix the harness SIGSEGVs).**
**Area:** storage | **File:** src/storage/wal.c:318-320 | **Severity:** low

## Code
```c
318: int a_wal_append_raw(AWal* w, u64 tx_id, const void* payload, u32 len){
319:     u32 total = WAL_HDR + 12 + len;
320:     if (total > A_PAGE_SIZE) return A_ERR_TOOBIG;
```

## Why this is a bug
`WAL_HDR + 12 + len` (i.e., 20 + len) is computed in u32. For
len >= 0xFFFFFFEC the sum wraps to a small value, passes the `> A_PAGE_SIZE`
test, and the function then writes a record header with `12 + len` (also
wrapped) and memcpy's `len` bytes at line 333 — a multi-gigabyte overflow of the
staging block. Compare a_wal_append (line 340-343) which computes its payload
from a pre-validated n_ops and checks `n_ops > WAL_MAX_OPS_REC` first, so it
cannot be driven past the wrap; only the raw path takes an unvalidated u32 len.
Practical callers (cluster.c io_persist_entries via ent_encode, capped at
A_PAGE_SIZE) cannot produce such a len today, which is why this is a latent
robustness hole rather than a live overflow.

## Reproduction / trigger
Direct API misuse or any future caller passing a hostile length
(e.g., backup/restore paths handing decoded lengths to append_raw).

## Suggested fix
```c
if (len > A_PAGE_SIZE - WAL_HDR - 12) return A_ERR_TOOBIG;
```
(subtract from the constant so no addition can wrap).
