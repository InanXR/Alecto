# BUG-U7: GC mark phase ignores a_hmap_put failure — live blocks freed
**Area:** storage/db.c | **File:** src/storage/db.c:116,219 | **Severity:** high

## Code
```c
// Line 116 (first GC mark loop):
if (a_hmap_get(live, b, NULL)==A_OK) continue;   /* shared & marked */
a_hmap_put(live, b, 1);                          // ← return ignored
```
```c
// Line 219 (second GC mark loop — page run registration):
if (a_hmap_get(live, b, NULL)==A_OK) continue;
a_hmap_put(live, b, 1);                          // ← return ignored
```

## Why this is a bug
The `live` hmap is the GC mark set. If `a_hmap_put` fails with `A_ERR_NOMEM` (hash map needs to grow, calloc fails), the block is silently absent from the live set. The sweep phase then treats it as unreachable and frees the block — **a live, in-use block gets freed while still referenced by a B+Tree page, a snapshot, or an index page run.** This is a use-after-free/data-loss path on an OOM condition.

The code carefully sets `g_mark_failed` when a page *pin* fails (lines 113, 222), but doesn't when the hmap insertion itself fails — the same fail-stop discipline was applied to one failure mode and not the adjacent one.

## Trigger
GC mark under memory pressure. The `live` hmap grows by doubling; the realloc during growth is the failure point. Any mark set large enough to trigger a grow that fails.

## Suggested fix
```c
if (a_hmap_put(live, b, 1) != A_OK){ g_mark_failed = 1; continue; }
```
(Both sites.)

---

**STATUS (U8): FIXED by the wave-7A env work — the committed env.c carries the u64 total + the WRITEV split (verified at the merge).**

# BUG-U8: env.c io_uring u32 truncation of write length
**Area:** storage/env.c | **File:** src/storage/env.c:558 | **Severity:** low (4GB threshold)

## Code
```c
sqe->len = (u32)(iov[0].iov_len * (u64)n);
```

## Why this is a bug
If `iov[0].iov_len * n >= 2^32`, the length silently truncates. A contiguous write of >4GB via this path writes the wrong (mod-2^32) byte count. In practice, `iov_len` is 4096 (page size) and `n` is the number of pages; the threshold is `n >= 1M` pages. The WAL group-commit pipeline writes in this exact path. A single WAL flush of >4GB would corrupt the length.

## Suggested fix
Add a guard: if the product exceeds u32 max, split the submission.

---

# BUG-U9: K8 table in crc32c.c is dead code
**Area:** util/crc32c.c | **File:** src/util/crc32c.c:6,13 | **Severity:** trivial (dead code)

## Code
```c
static u32 K8[8]; /* Kn=0x82f63b78 shifted */
...
for (int i=0;i<8;i++) K8[i] = (u32)(0x82f63b78ull << (8*i));
```

## Why this is a bug
K8 is computed on every `init_tables()` call but never read by any code path. The actual CRC computation uses only T8. Dead code wastes init time and misleads readers into thinking K8 participates in the algorithm.

## Suggested fix
Delete K8 and its computation.
