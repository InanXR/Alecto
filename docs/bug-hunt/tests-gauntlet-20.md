# BUG-20: gauntlet vector phase counts hits but never validates them — filter law, self-recall, and hit contents are unchecked
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:1932-1951 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
1932:         /* 3. filtered vector query */
1933:         if ((round & 3) == 2 && vidx){
1934:             u64 k = a_rng_below32(&g_rng, 256);
1935:             f32 vec[VEC_DIM];
1936:             for (u32 i = 0; i < VEC_DIM; i++)
1937:                 vec[i] = (f32)(a_rng_below32(&g_rng, 1000)) / 1000.0f;
1938:             if (a_vec_put(vidx, k, vec, A_VEC_PUT_NORMALIZE) == A_OK)
1939:                 c_vec_puts++;
1940:             f32 q[VEC_DIM];
1941:             for (u32 i = 0; i < VEC_DIM; i++)
1942:                 q[i] = (f32)(a_rng_below32(&g_rng, 1000)) / 1000.0f;
1943:             AVecFilter fl;
1944:             memset(&fl, 0, sizeof fl);
1945:             fl.mask = 0xFFFFFFFFFFFFFF00ull;
1946:             fl.match = 0;
1947:             AVecHit hits[8];
1948:             u32 nh = 0;
1949:             if (a_vec_search(vidx, q, 8, &fl, hits, &nh) == A_OK)
1950:                 c_vec_hits += nh;
1951:         }
```

## Why this is a bug
The phase claims (sh line 16-17) "filtered vector queries — RaBitQ+ACORN index
with mask/match filtered ANN searches over the live table". What it verifies:
nothing about the results.
1. **No filter law**: every hit's row_id must satisfy `(row_id & mask) ==
   match` (keys 0..255 in the events band) — never checked. A filtered search
   returning out-of-filter rows is the exact class test_vector_v2 gates at
   (`CHECK((hr & 0xF) == 5, ...)`, tests/test_vector_v2.c:412-416); the
   gauntlet doesn't.
2. **No correctness of any kind**: hit distances/order/row identity are
   discarded; `nh` can be 0 forever (BUG-16) or 8 arbitrary rows.
3. **No self-recall probe**: with VEC_DIM=4 and a fresh put of a known vector,
   a query of the same vector must return that row with distance ~0 — a
   one-line property that would catch an index that silently dropped the put
   (a_vpage tombstoning, eviction of code-slot pages under the kill cadence).
4. `a_vec_put` re-puts a random existing key each round — delete/re-put churn
   and normalization are never round-tripped either.
Combined with the missing nonzero gate, the vector surface contributes zero
verifiable signal to the gauntlet.

## Reproduction / trigger
Make `a_vec_search` return the first 8 live rows regardless of the filter and
distance (a plausible early-termination regression): c_vec_hits still grows 8
per round; run PASSes.

## Suggested fix
After the search: `for (u32 i = 0; i < nh; i++) if ((hits[i].row_id & fl.mask) != fl.match) die("vec filter violated");`
plus a periodic self-query: put vector X at a known key, immediately search
with X, require the key present among hits (d=4 makes this deterministic
enough), and count violations instead of dying if preferred.
