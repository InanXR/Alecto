# BUG-25: test_backup's pin-balance law exempts the live AS-OF oracle db — fx_teardown closes it without checked_close
**Area:** tests/gauntlet/contracts | **File:** tests/test_backup.c:634-646 vs 213-220, 1443-1446 | **Severity:** medium

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census one-liners — the monotone OLTP req base, the pin-balance law on the live oracle, the all-rows denied-key walk, EINTR retries, send-ALL backpressure, the real-env write bound.**

## Code
```c
213: /* close with the pin-balance law (every open db leaves a quiet pool) */
214: static void checked_close(ADb* db){
215:     if (!db) return;
216:     ATree* t = a_db_tree(db);
217:     if (t && t->pool && a_pool_pinned(t->pool) != 0) g_pin_bad++;
218:     g_closes++;
219:     a_db_close(db);
220: }
...
634: static void fx_teardown(Fixture* fx){
635:     if (!fx->env) return;
...
641:     }
642:     if (fx->live){ a_db_close(fx->live); fx->live = NULL; }
643:     a_env_free(fx->benv);
644:     a_env_free(fx->env);
...
1443: static int t_teardown_balance(void){
1444:     CHECK(g_pin_bad == 0, "%llu pin-balance failures at db close",
1445:           (unsigned long long)g_pin_bad);
1446:     CHECK(g_closes >= 20, "checked closes %llu", (unsigned long long)g_closes);
```

## Why this is a bug
The pin-balance gate ("every open db leaves a quiet pool") is enforced only
for dbs closed via `checked_close` — the ~100 restored backup dbs. The most
exercised db in the whole battery — the LIVE source db that runs 157+230
commits, 5 backups, a checkpoint, crash-reopen + a_db_recover and 5 more
commits — is closed by `fx_teardown` with a bare `a_db_close` (line 642), and
so are all three determinism re-runs' live dbs. If the backup path (a_backup_
online's pivot/copy, the most pin-intensive code in the tree) or the
crash-recovery path leaked a pool pin on the source db, `g_pin_bad` would stay
0 and section 40 passes. The section name ("teardown_balance") claims teardown
coverage it doesn't have: the actual teardowns (fx_teardown ×3+) are exactly
the closes that bypass the check.

## Reproduction / trigger
Introduce a pin leak in `a_backup_online`'s page-walk on the SOURCE side
(e.g. an early-return path that skips a_pool_unpin), or in `a_db_recover`.
Every restore still checks clean (they close their own fresh dbs), the
teardown_balance section passes, and the leak is invisible to the battery
despite the live db being pinned dirty at close three separate times.

## Suggested fix
In fx_teardown, replace `a_db_close(fx->live)` with `checked_close(fx->live)`
(checked_close must run before a_env_free and before `fx->dig` capture — it is).
That adds the live db (and each determinism run's live db) to the pin law with
a one-line change and makes section 40 cover the teardowns it names.
