# BUG-49: env file registry silently truncates at 24 files — extra files are never closed on env teardown (real-env fd leak)
**Area:** util (env) | **File:** src/storage/env.c:82 + 643 (registration), 772-779 (free) | **Severity:** low

## Code
```c
 82:     if (e->nfiles < 24) e->files[e->nfiles++] = f;      /* sim_file_open */
...
643:     if (e->nfiles < 24) e->files[e->nfiles++] = f;      /* real_file_open */
```
Teardown closes only registered files:
```c
772: void a_env_free(AEnv* e){
773:     if (!e) return;
774:     while (e->nfiles){ AFile* f=e->files[0]; e->file_close(e, f); }
```

## Why this is a bug
The registry is silently capped at 24 with no error: the 25th (and later)
file_open succeeds but the AFile is never inserted into e->files.
Consequences: (a) a_env_free's close loop never sees them — on the real env
that leaks the O_DIRECT file descriptors for the life of the process (a
long-lived node opening more than 24 files across db/WALs/meta/snapshots/backups
exhausts the fd table); (b) the sim crash walk (a_sim_crash_all /
a_sim_bitflip iterate files) misses unregistered files — fault-injection
coverage silently differs by open order. Nothing rejects the open, so callers
cannot even detect the truncation.

## Reproduction / trigger
Open 25 files through one AEnv (a node holds db.alog + 1 WAL per group + meta
per group + snapshot handles + backup handles — already >24 with 8 groups);
watch fd count on the real env after a_env_free.

## Suggested fix
Return A_ERR_TOOBIG from file_open when the registry is full, or grow the
registry dynamically.
