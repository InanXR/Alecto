# BUG-23: a_hmap_new leaks the already-allocated arrays on partial calloc failure
**Area:** util | **File:** src/util/hmap.c:14-22 | **Severity:** low

## Code
```c
14: AHMap* a_hmap_new(size_t cap){
15:     size_t c = 16; while (c < cap*2) c <<= 1;
16:     AHMap* m = (AHMap*)calloc(1,sizeof(AHMap));
17:     if (!m) return NULL;
18:     m->keys=(u64*)calloc(c,8); m->vals=(u64*)calloc(c,8); m->state=(u8*)calloc(c,1);
19:     if (!m->keys||!m->vals||!m->state){ free(m); return NULL; }
20:     m->cap=c; m->mask=c-1;
21:     return m;
22: }
```

## Why this is a bug
Line 19 frees only `m` — whichever of keys/vals/state were successfully
allocated leak. Every map in the engine allocates under memory pressure
(a_pool_new allocates one hmap per pool plus the live-set map per GC pass,
db.c:209), so this leaks precisely under the OOM conditions the chaos battery
exercises. The same pattern is done correctly elsewhere (e.g., wal_open
frees w->cur).

## Reproduction / trigger
Under a VA cap, force one of the three callocs to fail; the other two leak per
retry loop iteration.

## Suggested fix
```c
if (!m->keys || !m->vals || !m->state){
    free(m->keys); free(m->vals); free(m->state); free(m); return NULL;
}
```
