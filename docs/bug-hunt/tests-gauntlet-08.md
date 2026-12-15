# BUG-08: mc_faults bit-rot remaps the block against the WRONG file — the rot guard misfires
**Area:** tests/gauntlet/contracts | **File:** tests/test_sim_tx.c:486-499 vs src/storage/env.c:291-296 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
486:     if (mc.now >= mc.next_rot){
487:         mc.next_rot = mc.now + 400000 + a_rng_next(&mc.frng) % 300000;
488:         u32 victim = a_rng_below32(&mc.frng, mc.nopen);
489:         u64 blk = a_rng_next(&mc.frng);
490:         u32 byte = (u32)a_rng_next(&mc.frng);
491:         u8 mask = (u8)(1u << a_rng_below32(&mc.frng, 8));
492:         u32 nfiles = a_sim_file_count(mc.envs[victim]);
493:         if (nfiles){
494:             ASimFile* sf = a_sim_file_at(mc.envs[victim], (u32)(blk % nfiles));
495:             blk = (sf && sf->nblocks) ? (blk % sf->nblocks) : blk;
496:         }
497:         a_sim_bitflip(mc.envs[victim], blk, byte, mask);
498:         mc.rots++;
499:     }
```
Env-side file selection (src/storage/env.c):
```c
291: void a_sim_bitflip(AEnv* e, u64 block_hint, u32 byte_off, u8 mask){
292:     /* flip bits in one stable page: models silent media rot */
293:     ASimFs* fs=(ASimFs*)e->sim_fs;
294:     if (!fs || !fs->n) return;
295:     u64 v;
296:     if (a_hmap_get(fs->e[block_hint % fs->n].f->stable, block_hint, &v)==A_OK){
```

## Why this is a bug
The harness picks file `sf = file_at(env, blk % nfiles)` and re-mods `blk` into
*that* file's `nblocks` — but `a_sim_bitflip` then chooses the target file as
`fs->e[block_hint % fs->n]` using the **re-modded** blk. Except by coincidence,
`fs->e[blk_remapped % nfiles] != sf`, so:
- The `blk % nblocks` bound was computed against the wrong file's size; the
  flip's hmap key is effectively an arbitrary small number.
- The guard's purpose ("land inside a real block of the file we chose") is
  defeated — the (file, block) pair is skewed and the flip mostly misses
  (`g_flip_misses`), rotting a biased subset (small block indices of files
  whose index equals the remapped block mod nfiles).
- The `mc.rots++` counter counts *attempts*, so the harness believes it drove N
  rot events when a large fraction were no-ops.

Deterministic, but not the fault the harness claims to inject; rot coverage of
the WAL/meta/data files is skewed by an accidental coupling between block index
and file index.

## Reproduction / trigger
Instrument `a_sim_bitflip`'s hit/miss counters (`a_sim_flipstat`) during a p2
run: hit rate is far below `avg_nblocks/nblocks_of_chosen_file` that the guard
implies; the chosen file (by the remapped index) frequently has fewer than
`blk_remapped` blocks.

## Suggested fix
Make the harness pick the file itself and pass a block bounded for that file:
`u32 fi = a_rng_below32(&mc.frng, nfiles); ASimFile* sf = a_sim_file_at(env, fi);
u64 nb = sf ? sf->nblocks : 0; u64 blk2 = nb ? blk % nb : blk;` — then extend
`a_sim_bitflip` (or use a new hook) to take the file index explicitly, since the
current `block_hint % fs->n` selection cannot express "this file, this block".
