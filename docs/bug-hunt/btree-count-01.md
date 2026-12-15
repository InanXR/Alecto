# BUG-R1 (updated): a_tree_count — dead code with a live 32-child truncation bug
**Area:** storage/btree | **File:** src/storage/btree.c:733-750 | **Severity:** medium (loaded gun — dead code, but exported API)

## Additional context
`a_tree_count` has **zero callers** in the current tree (grep confirms: only the definition at btree.c:733). It's exported API surface that any future caller can invoke, and it carries the exact 32-child truncation bug that was already fixed in `a_tree_scan` — the comment in the fixed sibling describes the bug this dead function still has.

The audit-tests law applies: **an exported function that exists but is never called is a loaded gun** (the test_jit_expand lesson). This function will be called eventually, and it will silently undercount.
