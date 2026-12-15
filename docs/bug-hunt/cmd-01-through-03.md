# BUG-C1: alectod — no argument validation; --groups 0, --peers 0 crash paths
**STATUS: FIXED — v2.1.2 backlog sweep batch 1 (alectod validates id/peers/groups/port/path loudly).**
**Area:** cmd | **File:** cmd/alectod.c:19-26 | **Severity:** medium

## Code
```c
u32 id = 0, port_base = 7300, groups = 2, nodes = 1;
for (int i=1;i<argc;i++){
    ...
    else if (!strcmp(argv[i],"--groups") && i+1<argc) groups = strtoul(argv[++i],0,10);
    else if (!strcmp(argv[i],"--peers") && i+1<argc) nodes = strtoul(argv[++i],0,10);
}
```

## Why this is a bug
`strtoul` returns 0 on parse failure and there's no post-validation:
- `--groups 0` → n_groups = 0 → downstream code divides by groups or indexes `groups[gi]` with gi derived from `key % 0` (division by zero)
- `--peers 0` → n_nodes = 0 → raft membership arrays empty, quorum = 0/2+1 = 1 but there are zero members
- `--id 99999` → self_id beyond A_MAX_NODES (16) → OOB access into per-node arrays
- `--port-base abc` → silently 0 → binds to arbitrary port

## Suggested fix
Validate after parsing: `if (groups == 0 || groups > A_MAX_GROUPS) fail; if (nodes == 0 || nodes > A_MAX_NODES) fail; if (id >= nodes) fail;`

---

# BUG-C2: alectod — dir path truncation (256-byte buffer, arbitrary-length --dir)
**Area:** cmd | **File:** cmd/alectod.c:27-28 | **Severity:** low

## Code
```c
char path[256];
snprintf(path,sizeof path,"%s/node-%u", dir, id);
```

## Why this is a bug
A `--dir` argument longer than ~245 bytes silently truncates the path. The daemon opens the wrong directory (or a nonexistent prefix) without error. snprintf's truncation is never checked.

## Suggested fix
Check the snprintf return: `if (snprintf(...) >= sizeof path) fail("dir too long")`.

---

# BUG-C3: alectod — port_base + id can overflow the u16 port space
**Area:** cmd | **File:** cmd/alectod.c:23,29 | **Severity:** low

## Code
```c
u32 port_base = 7300;
...
AEnv* env = a_env_real_new(path, id, port_base);
```

## Why this is a bug
If `--port-base 65500 --id 100`, the effective port is 65600, which exceeds u16. The socket layer either truncates to port 64 or fails silently. No guard.

## Suggested fix
`if (port_base + id > 65535) fail`.
