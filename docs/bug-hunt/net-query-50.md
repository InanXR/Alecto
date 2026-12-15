# BUG-50: session.c savepoints — names are truncated on store but matched untruncated on lookup; long-named savepoints can never be resolved
**Area:** query | **File:** src/query/session.c:335-362 (store), header contract 62-63 | **Severity:** low

## Code
```c
335: static int mark_find(ASession* s, const char* name, u32* out){
336:     for (u32 i = s->n_marks; i-- > 0;)
337:         if (s->marks[i].name[0] && !strcmp(s->marks[i].name, name)){
...
350: int a_sess_savepoint(ASession* s, const char* name){
...
360:     u32 i = s->n_marks++;
361:     s->marks[i].pos = s->n_ops;
362:     snprintf(s->marks[i].name, sizeof s->marks[i].name, "%s", name);  /* truncates at 11 */
```
Contract (session.c:62-63): "A name resolves to the newest live mark carrying it, byte-exact (case-sensitive), truncated to 11 chars like the model's name[12]."

## Why this is a bug
The store side truncates (`snprintf` into `char name[12]`), but the lookup side (`mark_find`, used by `a_sess_rollback_to` / `a_sess_release`) compares the caller's **full** name against the truncated stored name. For any name longer than 11 characters the comparison can never succeed, so:

- `a_sess_savepoint(s, "checkpoint-alpha")` returns A_OK (stored as "checkpoint");
- `a_sess_rollback_to(s, "checkpoint-alpha")` returns A_ERR_NOTFOUND — the savepoint exists, was created successfully, and is unresolvable by the name that created it;
- worse, a later *shorter* name that happens to share the 11-char prefix ("checkpoint") resolves to the stored mark — the collision the truncation was supposedly modeling.

The "truncated to 11 chars" contract reads as both sides truncating (the model's `name[12]` stores and compares truncated); as implemented, only one side truncates, so the pair (savepoint, rollback_to) with any long name is broken.

## Reproduction / trigger
```c
a_sess_begin(s);
a_sess_put(s, 1, 1);
a_sess_savepoint(s, "a-really-long-savepoint-name");   /* A_OK */
a_sess_put(s, 2, 2);
a_sess_rollback_to(s, "a-really-long-savepoint-name"); /* A_ERR_NOTFOUND */
a_sess_rollback_to(s, "a-really-long");                /* silently resolves! */
```

## Suggested fix
Truncate the probe before comparing:
```c
static int mark_find(ASession* s, const char* name, u32* out){
    char key[12];
    snprintf(key, sizeof key, "%s", name);
    for (u32 i = s->n_marks; i-- > 0;)
        if (s->marks[i].name[0] && !strcmp(s->marks[i].name, key)) { ... }
```
