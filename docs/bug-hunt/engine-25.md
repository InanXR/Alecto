# BUG-25: AFreelist created with cap 0 can never accept a push (realloc(p, 0) returns NULL)
**Area:** util | **File:** src/util/slab.c:132-135 | **Severity:** low

## Code
```c
132: int a_flist_push(AFreelist* f, u64 x){
133:     if (f->n==f->cap){ u64* nv=(u64*)realloc(f->v,(f->cap*2)*sizeof(u64)); if(!nv) return A_ERR_NOMEM; f->v=nv; f->cap*=2; }
134:     f->v[f->n++]=x; return A_OK;
135: }
```
Constructor:
```c
128:     f->v = (u64*)malloc(cap*sizeof(u64)); f->cap = cap;
```

## Why this is a bug
For cap == 0, `malloc(0)` may return a non-NULL zero-size pointer (glibc does
not — it returns NULL — so on glibc a_flist_new returns an object with v==NULL,
cap==0). Then the first push takes the grow branch: `realloc(v, 0)` frees the
pointer and returns NULL (glibc semantics) → a_flist_push returns A_ERR_NOMEM
forever — the freelist can never hold anything, and callers that rely on
push/pop recycling (pool free blocks) silently leak storage. Even on libc
variants where realloc(p,0) returns a unique pointer, `f->cap *= 2` keeps cap
at 0, so line 134 writes v[0] on a zero-byte allocation — heap overflow.
The zero-cap shape is reachable via a_pool_new(env, file, 0) → freelist_cap
4096 (not hit) — but AFreelist is a public util constructor and any caller
passing 0 gets a broken object.

## Reproduction / trigger
`AFreelist* f = a_flist_new(0); a_flist_push(f, 1);` — returns NOMEM (glibc) or
corrupts the heap (other libcs).

## Suggested fix
In a_flist_new clamp cap to a minimum (e.g. 8) or treat cap==0 as "allocate the
first doubling eagerly"; in a_flist_push grow as `max(cap*2, 8)`.
