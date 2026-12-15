# BUG-41: the phantom-demotion path memcpy's n pointers into a 42-slot stack array — stack buffer overflow for any key with >42 ops that fails linearization
**Area:** sim/checker | **File:** src/sim/check.c:520-524 | **Severity:** high

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth (per-defect citations in the 6A commit).**

## Code
```c
519:         if (dem >= 0){
520:             ChkOpRec* mod[42];
521:             ChkOpRec demoted;
522:             memcpy(mod, recs, (size_t)n * sizeof(ChkOpRec*));
523:             demoted = *recs[dem]; demoted.ok = 2;
524:             mod[dem] = &demoted;
```
`n` arrives from `check_key_chunked`, whose overlap extension allows up to `lim + 40` records (line 727), and from `a_check_run`'s per-key bucket of up to 256 records (line 762).

## Why this is a bug
The demotion block runs when a key **fails** the linearization search while `phantom_possible` is set (lying drives active — `a_check_set_phantom(chk, lies>0)`, sim.c:911). The code copies the caller's entire `recs` array — `n * 8` bytes — into a fixed 336-byte stack buffer. With the chunker's legal maximum `n = 80`, that writes 304 bytes past `mod[]`, smashing `demoted`, other locals, saved registers and the return address of `check_key_impl`. With the final-run bucket's legal `n = 256`, the overflow is 1712 bytes — deep into the caller's frame. This is not an unreachable corner: it is precisely the state the checker is in when it has *found a violation on a lie-active run* — the moment the tool exists for. Beyond the crash, a non-crashing overflow writes the copied pointers over `demoted`/adjacent state, so the "demote the last acked write and re-search" logic then operates on corrupted arrays — the reclassification can silently mislabel a real violation as lost-ack (or vice versa).

The `demand[42]` companion array (line 390) is correctly bounded by its own `n_demand < 42` guards; `mod[]` got no such treatment because the author assumed `n <= 40` — the same wrong assumption as sim-index-04.

## Reproduction / trigger
Any lie-window kernel run where a hot key (>42 retained records after in-flight churn, or one 41..80-record chunk from the overlap extension) fails the final linearization: the memcpy at 522 overflows. `-fstack-protector` catches it as a __stack_chk_fail; ASan reports a stack-buffer-overflow in check_key_impl.

## Suggested fix
`ChkOpRec* mod[256];` sized to the largest caller bucket (or heap-allocate for n > 42), or better: don't copy the pointer array at all — copy the single demoted record and temporarily flip `recs[dem]->ok` to 2, recursing on `recs` and restoring `ok` afterwards.
