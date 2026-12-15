# BUG-24: a_flist_new dereferences the calloc result without a NULL check
**Area:** util | **File:** src/util/slab.c:126-130 | **Severity:** low

## Code
```c
126: AFreelist* a_flist_new(size_t cap){
127:     AFreelist* f = (AFreelist*)calloc(1,sizeof(AFreelist));
128:     f->v = (u64*)malloc(cap*sizeof(u64)); f->cap = cap;
129:     return f;
130: }
```

## Why this is a bug
If the calloc at line 127 fails (returns NULL), line 128 dereferences `f` — an
immediate NULL-pointer write under memory exhaustion, instead of a clean
A_ERR_NOMEM. Every caller (the pools' freelist arrays in a_pool_new) would
propagate NULL correctly if it were checked. Note also that `malloc(0)` (cap
== 0) legitimately returns NULL here and the constructor can't distinguish it,
leaving a permanently-broken freelist object (see BUG-25).

## Reproduction / trigger
Run under a memory cap where the small AFreelist calloc fails; crash at
f->v = ... .

## Suggested fix
```c
AFreelist* f = (AFreelist*)calloc(1,sizeof(AFreelist));
if (!f) return NULL;
f->v = (u64*)malloc(cap ? cap*sizeof(u64) : 8);
if (!f->v){ free(f); return NULL; }
f->cap = cap;
return f;
```
