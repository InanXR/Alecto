# BUG-26: sim_file_flush's A_ERR_NOMEM path leaves freed buffers mapped in `pending` — use-after-free on the next I/O
**STATUS: FIXED — v2.1.2 backlog sweep batch 12 (per-entry pending delete: the map entry dies WITH its buffer, so any mid-drain failure leaves only UNPROCESSED entries — a freed pointer can never stay mapped). Dedicated regression deferred: needs a forced calloc failure mid-drain (no fault-injection hook); the fix removes the class structurally.**
**Area:** util (env) | **File:** src/storage/env.c:203-223 | **Severity:** medium

## Code
```c
204:     u64 keys[1024];
205:     for (;;){
206:         size_t n = a_hmap_keys(sf->pending, keys, 1024);
207:         if (!n) break;
208:         for (size_t i=0;i<n;i++){
209:             u64 k = keys[i];
210:             u64 v; a_hmap_get(sf->pending, k, &v);
211:             u8* buf = (u8*)v;
212:             int lie = sf->lie_pct > 0 && (a_rng_below32(&e->rng,100) < sf->lie_pct);
213:             if (!lie){
214:                 u8* s = sim_block_get(sf->stable, k);
215:                 if (!s){ s=(u8*)calloc(1,A_PAGE_SIZE); if(!s) return A_ERR_NOMEM; a_hmap_put(sf->stable,k,(u64)s);}
216:                 needles_scan("FLUSH-COMMIT", f->name, k, buf);
217:                 memcpy(s, buf, A_PAGE_SIZE);
218:             }
219:             free(buf);
220:         }
221:         for (size_t i=0;i<n;i++) a_hmap_del(sf->pending, keys[i]);
222:     }
```

## Why this is a bug
The inner loop `free(buf)`s each pending buffer as it goes. If the loop
aborts early — the only abort is the `return A_ERR_NOMEM` at line 215 when the
stable-page calloc fails — the entries processed SO FAR (their bufs already
freed at line 219) are still mapped in `sf->pending` (the deletion pass at line
221 never runs). Every later sim_file_read/sim_file_flush/a_sim_crash_sf on
this file finds those keys in pending and reads/writes/frees the dangling
pointers: a textbook use-after-free (double free at the next flush's line 219,
or memcpy-from-freed at sim_file_read line 169).

## Reproduction / trigger
Under a memory cap, trigger a sim flush whose stable-page calloc fails
mid-batch; then perform any further I/O on that file (the very next WAL flush
retry suffices).

## Suggested fix
On the failure path, delete the already-freed keys from pending before
returning (or defer all frees until after the whole batch, so a failure
aborts cleanly with pending unchanged).
