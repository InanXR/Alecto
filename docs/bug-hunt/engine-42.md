# BUG-42: WAL io_uring batch submit encodes the block index in an int / truncated u32 — silent wrong file offset past 2^30 blocks
**Area:** storage | **File:** src/storage/wal.c:92 (producer) + src/storage/env.c:544 (consumer) | **Severity:** low

## Code
wal.c (opf built from a u64 block):
```c
 92:     u32 opf = ((u32)w->bat_blk[slot] << 1) | (fsync ? A_IO_FLAG_FSYNC : 0u);
 93:     if (w->env->io_submit(w->env, (int)(intptr_t)w->file.impl,
 94:                           n ? iov : NULL, (int)n, (int)opf) != A_OK)
```
env.c (consumer — the documented contract in include/env.h says
"block index (op_flags >> 1)"):
```c
544:     u64 off = (u64)(op_flags >> 1) * A_PAGE_SIZE;
```
(the parameter is `int op_flags`).

## Why this is a bug
The block index is squeezed through a 32-bit field with bit 0 stolen for the
fsync flag. `(u32)w->bat_blk[slot] << 1` truncates any block ≥ 2^31 outright
(and the int-typed op_flags then sign-shifts on the consumer side for blocks
≥ 2^30: `op_flags >> 1` on a negative int is an arithmetic shift, producing a
negative block → `off` computes to a huge unsigned value). The resulting write
lands at a wrong file offset with A_OK — silent WAL corruption on any segment
large enough. Today the WAL segment sizes stay below this range in practice
(the 2-GiB wall discussion is tracked separately), but the plumbing contract
itself is broken for exactly the large-segment case the io_uring path was
built for, and nothing rejects the out-of-range block.

## Reproduction / trigger
Grow a WAL segment past 2^30 blocks (4 TiB) or set cur_block ≥ 2^30 and force
the uring path: opf overflows int, the SQE writes at a bogus offset.

## Suggested fix
Widen the submit signature (u64 start_block / separate flags word), or
explicitly reject bat_blk ≥ 2^30 with A_ERR_TOOBIG before building opf.
