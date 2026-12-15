# BUG-alpha-storage-05: The backup copier's page verifier only knows the two btree magics — the first vpage block below ckpt_top aborts the backup as A_ERR_CORRUPT on a healthy database
**Area:** backup | **File:** src/storage/backup.c:263-278 × src/storage/vpage.c:55,104 (magics/CRC layout) | **Severity:** high

## Code
```c
// src/storage/backup.c:263-278 — the copy loop's per-page validation:
        } else if (b < 2){
            AMeta m; memcpy(&m, buf, sizeof m);
            ...
        } else {
            APage* pg = (APage*)(void*)buf;
            u32 crc = pg->h.crc; pg->h.crc = 0;           // ← CRC field assumed at offset 8
            u32 calc = a_crc32c(pg, A_PAGE_SIZE);
            pg->h.crc = crc;
            if ((pg->h.magic!=A_MAGIC_LEAF && pg->h.magic!=A_MAGIC_INNER)
                || calc!=crc){
                rc = A_ERR_CORRUPT;             /* LOUD: corrupt source */
                break;
            }
        }

// src/storage/vpage.c:55, 104 — the formats the copier does not know:
#define A_VPAGE_CONT_MAGIC  A_MAGIC('V','P','C','1')
...
    if (vh(pg)->magic != A_VPAGE_MAGIC || !vp_crc_ok(pg, 4) || !vp_sane(pg)){
//                                        ^^^ vpage CRC lives at offset 4,
//                                            and vpage.c's vp_crc_set/pg,4)
//                                            writes it — not ANodeHdr.crc@8
```

## Why this is a bug
The backup contract (backup.h:56-57) is that "source CRC failures are
LOUD — a backup over a corrupt source must never succeed", and the copier
implements that by re-validating **every data block in [0, ckpt_top)**
against the btree's page format: magic `ALN1`/`ALN2` and a CRC32C over the
whole page with the `ANodeHdr.crc` field (offset 8) zeroed.

But the block range [0, ckpt_top) is *not* exclusively btree pages on any
database that has ever taken a variable-width value:

* `a_tree_insert_v` (btree.c) stores spilled values in **vpage** blocks —
  slotted pages with magic `A_VPAGE_MAGIC` ('AVP…') and **continuation**
  blocks with magic `VPC1` — allocated from the same pool, in the same
  block range.
* Any checkpoint after such writes sets `ckpt_top = alloc_top`, sealing
  those vpage blocks *inside* the immutable region the backup copies
  (they are reachable from retained snapshots' bit-63 leaf cells, so the
  GC never reclaims them; db.c's mark even has a dedicated
  `a_vpage_mark` path for exactly these blocks).
* The copier hits the first vpage head block and fails **both** of its
  checks: the magic is neither `A_MAGIC_LEAF` nor `A_MAGIC_INNER`, and the
  CRC it recomputes zeroes offset 8 while vpage.c stamps its CRC at
  **offset 4** — so even a magic-tolerant comparison would mismatch.

Result: `a_backup_online` returns `A_ERR_CORRUPT` — the loud corruption
signal — on a perfectly healthy database, for every backup taken after the
first spilled value lands below a checkpoint frontier. Since the only
production writer of spilled values is the raft apply path
(`CL_OP_PUT_V` → `a_tree_insert_v`, cluster.c:854), this is the *normal*
shape of every raft node's data file — backups are structurally broken
for exactly the databases the module most needs to back up. The in-tree
tests never catch it because the backup harness (tests/test_backup.c)
commits only fixed-width `AWalOp`s, so its source db never contains a
vpage block.

## Reproduction / trigger
1. Open a standalone db; write a key with a variable-width value through
   `a_tree_insert_v` (or run any cluster node that has applied
   `CL_OP_PUT_V` entries and checkpointed via `a_node_checkpoint`).
2. `a_db_checkpoint` (so the vpage block falls below `ckpt_top`).
3. `a_backup_online(src, dst_env, dir, NULL)` → `A_ERR_CORRUPT` on the
   first vpage head/continuation block, with no corruption present
   (a full `a_db_gc` and every read of the value succeed).

## Suggested fix
Teach the copier the vpage formats alongside the btree ones — the
verification stays byte-exact and loud:

```c
} else {
    APage* pg = (APage*)(void*)buf;
    u32 magic; memcpy(&magic, buf, 4);
    if (magic == A_VPAGE_MAGIC || magic == A_VPAGE_CONT_MAGIC){
        /* vpage.c layout: crc at offset 4, whole page, field zeroed */
        u32 crc; memcpy(&crc, buf + 4, 4);
        memset(buf + 4, 0, 4);
        u32 calc = a_crc32c(buf, A_PAGE_SIZE);
        memcpy(buf + 4, &crc, 4);
        if (calc != crc){ rc = A_ERR_CORRUPT; break; }
    } else {
        ... existing leaf/inner check ...
    }
}
```
(Requires exposing the two magics from vpage.h, or adding a
`a_vpage_page_valid(const void*)` helper in vpage.c so the layout
knowledge stays in one file.)
