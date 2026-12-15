# BUG-29: a_auth_user_create permits duplicate usernames within a tenant — first-match login makes the second account a takeover vehicle
**STATUS: DEFERRED to the merge — auth.c is active WIP; the in-flight agent is landing exactly this fix (their WIP carries the engine-29 comment + gate).**
**Area:** auth | **File:** src/auth/auth.c:537-550 + 510-535 (user_put) vs 474-493 (user_find) | **Severity:** medium

## Code
```c
537: int a_auth_user_create(AAuth* a, u64 tenant_id, const char* user,
538:                        const char* password, u32 role, u64* user_id_out){
539:     if (!a) return A_ERR_IO;
540:     if (tenant_id == 0 || tenant_id > A_AUTH_MAX_TENANTS) return A_ERR_NOTFOUND;
541:     if (!au_name_ok(user)) return A_ERR_CORRUPT;
542:     if (!password || !password[0]) return A_ERR_CORRUPT;
543:     if (role > 2) return A_ERR_CORRUPT;
...
546:     int rc = row_get(a, A_AUTH_K_TENANT, 64u * (u32)(tenant_id & 63u), ...);
548:     if (rc != A_OK) return rc == A_ERR_NOTFOUND ? A_ERR_NOTFOUND : rc;
549:     return user_put(a, tenant_id, user, password, role, user_id_out);
```
user_put allocates without any name check:
```c
516:     u64 uid = uc + 1;
...
527:     rc = row_put(a, user_kind(uid), user_slot(uid), row, len);
```
and login resolves names by first match:
```c
474: static int user_find(AAuth* a, u64 tid, const char* name, u64* uid_out){
...
487:         if (rt == tid && ru == u && strcmp(nm, name) == 0){ ... return A_OK; }
```

## Why this is a bug
a_auth_user_create only verifies the TENANT row exists — it never checks that
(tenant, user) is unused. user_put allocates uid = counter+1 and stores it, so
a second "alice" in the same tenant gets a fresh uid and a fresh credential
row. Every name→id path (a_auth_lookup used by the pgwire login hook,
user_find in bootstrap idempotence) scans ascending uids and returns the FIRST
match, so the duplicate is unreachable by login while the original exists —
but a_auth_user_delete of the original (uid reuse of names is not blocked
either) immediately makes the duplicate the login answer with ITS password and
role. That is a silent account-substitution primitive: an admin who deletes a
compromised account resurrects attacker-controlled credentials under the same
login name. bootstrap is idempotent-by-name-check; create is not, and the
asymmetry is clearly unintended (the two paths disagree about the uniqueness
law).

## Reproduction / trigger
a_auth_user_create(t, "alice", pw1, 0) twice → both succeed; delete uid 1;
a_auth_lookup(t, "alice") now yields uid 2 (different principal, no signal).

## Suggested fix
In a_auth_user_create, run user_find(a, tenant_id, user, ...) first and return
A_ERR_BUSY on a hit (mirroring bootstrap), or enforce uniqueness at the row
level.
