# BUG-35: AEnv's file registry is capped at 24 with a silent skip — files opened past the cap leak their fds at a_env_free
**Area:** tests/gauntlet/contracts | **File:** src/storage/env.c:82, 643, 772-779 | **Severity:** low

**STATUS: FIXED — wave 7A (b596efd), duplicate of engine-49: the env file registry doubles loudly past the 24-cap.**

## Code
```c
 82:     if (e->nfiles < 24) e->files[e->nfiles++] = f;      /* sim_file_open */
...
643:     if (e->nfiles < 24) e->files[e->nfiles++] = f;      /* real_file_open */
...
772: void a_env_free(AEnv* e){
773:     if (!e) return;
774:     while (e->nfiles){ AFile* f=e->files[0]; e->file_close(e, f); }
775:     if (e->is_sim) a_sim_fs_destroy(e);
776:     else if (e->io_submit == env_io_submit) ring_release();
777:     if (e->udp_fd>=0) close(e->udp_fd);
778:     free(e);
779: }
```

## Why this is a bug
The `e->files[]` registry is the ONLY close-path a_env_free knows
(`while (e->nfiles) file_close(...)`). Once 24 AFile handles are open
concurrently, every further `file_open` silently skips registration
(`if (e->nfiles < 24)` — no error, no warning), and therefore:
1. `a_env_free` never closes those files → **fd leak** on real envs (sim
   envs: the ASimFile survives in the fs table so the leak is memory-neutral,
   but the AFile registration slot is lost so `a_sim_file_count`-independent
   bookkeeping like hash_dir's file_open/close still works — only real fds
   actually leak).
2. `a_env_free`'s close-all loop closes only the first 24 in LIFO order —
   fine — but any close-order dependency (e.g. WAL segments that must close
   before the meta file) is undefined for files past the cap.
Count the gauntlet's `g_env[0]`: node-0 raft db (data + WAL segment(s) +
meta), the backup source db (db + wal), the session db (db + wal), the edge
db (db + wal), plus transient restored-backup dbs (each a db + wal + meta) —
with restores open per pass, concurrent open handles reach the high teens;
`pool_pages=16384` raft nodes with multiple WAL segments after rotation get
closer still. The cap is real, silent, and the leak accumulates per process
lifetime (alectod runs for months).

## Reproduction / trigger
Open 25 AFiles on one real env in a loop without closing; strace the process
at exit — one fd (the 25th) is never closed. Under the gauntlet: add a debug
print of e->nfiles at teardown of env[0]; reaching 24 is plausible in long
rounds with restore traffic in flight.

## Suggested fix
Make the cap loud or dynamic: return A_ERR_TOOBIG from file_open when the
registry is full (forcing callers to close), or grow `files[]` (it's a small
pointer array — make it heap with a count) so a_env_free always owns every
open handle. At minimum add a one-time fprintf when the skip happens.
