# BUG-U1: a_slab_new — unchecked calloc for blocks array
**Area:** util | **File:** src/util/slab.c:18 | **Severity:** low (OOM path)

## Code
```c
ASlab* a_slab_new(size_t cell_size, size_t cells_per_block){
    ASlab* s = (ASlab*)calloc(1,sizeof(ASlab));
    if (!s) return NULL;
    s->cell = cell_size < sizeof(void*) ? sizeof(void*) : cell_size;
    s->per_block = cells_per_block;
    s->blocks = (void**)calloc(64, sizeof(void*));  // ← no NULL check
    s->nblocks = 0;
    return s;
}
```

## Why this is a bug
If the `calloc(64, sizeof(void*))` fails, `s->blocks` is NULL but the function returns non-NULL. Later, `slab_grow()` writes `s->blocks[s->nblocks++] = blk` — a NULL pointer dereference (write).

## Reproduction
Force allocation failure (ulimit or malloc hook) → a_slab_new returns a slab with NULL blocks → any a_slab_get crashes.

## Suggested fix
```c
s->blocks = (void**)calloc(64, sizeof(void*));
if (!s->blocks) { free(s); return NULL; }
```

---

# BUG-U2: a_timers_add — silently drops timer on OOM, void return
**Area:** util | **File:** src/util/twheel.c:41-47 | **Severity:** medium

## Code
```c
void a_timers_add(ATimers* t, u64 when, void* self, ATimerFn fn){
    if (t->n == t->cap){
        size_t nc = t->cap*2;
        Ev* nh = (Ev*)realloc(t->h, nc*sizeof(Ev));
        if (!nh) return;           // ← silent drop, no return code
        t->h = nh; t->cap = nc;
    }
    ...
}
```

## Why this is a bug
The function returns `void`. On OOM it silently returns without adding the timer. In raft.c, `schedule_timer()` calls this to arm election/heartbeat timers. If the add fails silently, the node stops ticking: no elections fire, no heartbeats send. The node becomes a zombie. No code path detects this.

## Reproduction
Force realloc failure during high timer churn → node stops campaigning → hangs.

## Suggested fix
Change return type to `int`, check callers. Or at minimum: abort on OOM (fail-stop, consistent with the project's poison philosophy).

---

# BUG-U3: a_timers_new — unchecked calloc for heap array
**Area:** util | **File:** src/util/twheel.c:10 | **Severity:** medium

## Code
```c
ATimers* a_timers_new(void){
    ATimers* t = (ATimers*)calloc(1,sizeof(ATimers));
    t->cap = 64;
    t->h = (Ev*)calloc(t->cap, sizeof(Ev));   // ← no NULL check
    return t;
}
```

## Why this is a bug
If `calloc(64, sizeof(Ev))` fails, `t->h` is NULL, `t` is non-NULL. Any subsequent `a_timers_add`, `a_timers_next`, or `a_timers_run_due` dereferences NULL (t->h[0]).

## Suggested fix
```c
t->h = (Ev*)calloc(t->cap, sizeof(Ev));
if (!t->h) { free(t); return NULL; }
```
Callers of a_timers_new need to check the return.

---

# BUG-U4: a_flist_new — unchecked calloc, and a_flist_new(0) leads to OOB
**Area:** util | **File:** src/util/slab.c:126-130 | **Severity:** medium (edge case)

## Code
```c
AFreelist* a_flist_new(size_t cap){
    AFreelist* f = (AFreelist*)calloc(1,sizeof(AFreelist));
    f->v = (u64*)malloc(cap*sizeof(u64)); f->cap = cap;
    return f;
}
```

## Why this is a bug
1. No NULL check on `f` (calloc) or `f->v` (malloc).
2. `a_flist_new(0)`: `malloc(0)` returns a valid pointer on glibc. `f->cap = 0`. First `a_flist_push`: `f->n == f->cap` (0==0) → `realloc(f->v, 0)` → returns NULL on glibc → push returns NOMEM. But on allocators where `realloc(p, 0)` returns a valid pointer, `f->cap` stays 0 and `f->v[f->n++]` writes to index 0 of a 0-capacity array → OOB.

## Suggested fix
Check both allocations. Guard `cap < 1` to at least 1. Free `f` on `f->v` failure.

---

# BUG-U5: a_arena_alloc(a, 0) returns same pointer without advancing
**Area:** util | **File:** src/util/slab.c:105-121 | **Severity:** low

## Code
```c
static u8* chunk_take(AArenaChunk* c, size_t n){
    size_t need = (n + 15) & ~(size_t)15;  // n=0 → need=0
    ...
}
```

## Why this is a bug
`a_arena_alloc(a, 0)` computes `need = (0+15) & ~15 = 0`, returns `c->base + c->used` without advancing. Two consecutive calls return the same pointer. If any caller stores two "different" zero-size allocations, they alias. Standard allocators return unique pointers for size 0.

## Suggested fix
`if (n == 0) n = 1;` at the top of `chunk_take`.

---

# BUG-U6: a_hmap_new — memory leak on partial calloc failure
**Area:** util | **File:** src/util/hmap.c:16-19 | **Severity:** low

## Code
```c
m->keys=(u64*)calloc(c,8); m->vals=(u64*)calloc(c,8); m->state=(u8*)calloc(c,1);
if (!m->keys||!m->vals||!m->state){ free(m); return NULL; }
```

## Why this is a bug
If `keys` succeeds but `vals` fails, `free(m)` frees the AHMap struct but leaks `m->keys`.

## Suggested fix
```c
if (!m->keys||!m->vals||!m->state){
    free(m->keys); free(m->vals); free(m->state); free(m);
    return NULL;
}
```
(free(NULL) is a no-op, safe to free all three unconditionally.)
