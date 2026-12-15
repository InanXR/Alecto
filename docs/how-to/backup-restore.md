# Back up and restore

Directions for online backup and restore — the API, the tool, and the
one number you must know.

## The API

```c
a_backup_online(env, "/live", "/backup-image");   /* live, writer-visible */
a_backup_restore(env, "/backup-image", 0, &db);  /* reopen from the image */
```

Online backup walks the live set while the database runs: writers
stall at most one checkpoint pivot. The verifier law: a backup blesses
only structurally valid pages, and a corrupt image is refused loudly.

## The tool

`bin/bench_backup_stall` carries the backup-stall measurement (the
Part-E 2.0 row lives in [benchmarks.md](../reference/benchmarks.md)) —
usable as a smoke of the backup path on real hardware. The measurement
is also the honest caveat:

**Single-threaded means writer-visible.** The engine runs the copy
between its own pump passes, so during the copy writers wait — the
full stall is the copy's wall time on your storage. Faster storage
shrinks it linearly; the threaded-host design (writers proceed while
the copy streams) is future work, stated in the benchmark table with
its mechanism.

## Restore law

- Restores open the image read-only-in-spirit: an empty-tail restore
  refuses commits loudly rather than write into the backup image.
- The image is a sparse file set — valid on the machine that made it;
  `hash_dir` in `bin/test_backup` documents the image integrity
  walk.
- Recovery replays the image's write-ahead tail at open — the same
  crash-recovery path a killed node takes (the 17/17-window
  crash-atomicity battery gates this class).
