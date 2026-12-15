# BUG-S1: SQL lexer accepts $0 parameter (0-based index into 1-based system)
**Area:** query/sql | **File:** src/query/sql.c:213-222 | **Severity:** medium

## Code
```c
if (c=='$'){
    /* $n parameter, 1-based */
    if (!(rem>=2 && p[1]>='0' && p[1]<='9')){ lx->k = T_BAD; return 0; }
    u64 v = 0; u32 i = 1;
    while (i < rem && p[i]>='0' && p[i]<='9'){
        v = v*10 + (u64)(p[i]-'0');
        if (v > 1000000ull){ lx->k = T_BAD; return 0; }
        i++;
    }
    lx->pos += i; lx->num = v; lx->k = T_PARAM; return 1;
}
```

## Why this is a bug
The comment says "1-based" but the parser accepts `$0` → parameter index 0. If any downstream code uses this index to address a parameter array (e.g., `params[n-1]` for 1-based), index 0 causes an off-by-one read at `params[-1]` (OOB read). If the executor indexes as `params[n]` with a 0-based array, then `$1` would need to be translated. Either way, `$0` is a valid PostgreSQL wire parameter number that this parser silently accepts without validating against the 1-based contract.

## Reproduction
Send `SELECT $0` through pgwire → parser accepts parameter index 0 → executor reads OOB or misbehaves depending on the indexing convention.

## Suggested fix
```c
if (v == 0){ lx->k = T_BAD; return 0; }  /* $0 is not a valid parameter */
```

---

# BUG-S3: SQL identifier lexer doesn't handle quoted identifiers
**Area:** query/sql | **File:** src/query/sql.c:266-282 | **Severity:** medium

## Code
```c
if (id_start(c)){
    u32 i = 0;
    while (i < rem && id_char(p[i])){
        ...
    }
}
```

## Why this is a bug
The lexer has no support for quoted identifiers (PostgreSQL's `"table name with spaces"` or `[bracketed]`). The `[` character is tokenized as `T_LB` (left bracket) — not as an identifier start. Any SQL query containing a quoted identifier will fail to parse. This is a documented PostgreSQL feature that clients (ORMs, admin tools) send routinely. If pgwire claims protocol-level PostgreSQL compatibility, quoted identifiers arriving in SQL will be rejected with syntax errors.

## Suggested fix
Add a quoted identifier path: `"..."` → identifier token with case preserved, `""` escaping a literal quote.

---

# BUG-S4: SCRAM salt is deterministic from username — rainbow-tableable
**Area:** net/pgwire | **File:** src/net/pgwire.c:41,2029 | **Severity:** high (security)

## Code
```c
/* pgwire.c header (line 41): */
 *   salt  = SHA-256("alecto.scram.salt.v1." || username)[0..15]
```

## Why this is a bug
The SCRAM salt is derived entirely from public data (the username). An attacker who knows a username can precompute a dictionary of `PBKDF2(password, SHA-256("alecto.scram.salt.v1." || username), 4096)` for common passwords. This defeats the purpose of salting — a salt must be unpredictable to prevent precomputation. Two installations using the same username have the same salt, enabling cross-installation rainbow tables.

The header documents this as a deliberate convention for embedders, but the default derivation is insecure. At minimum, a per-installation random pepper should be mixed in.

## Suggested fix
Derive salt from `SHA-256("alecto.scram.salt.v1." || username || installation_random_seed)` where the installation seed is generated once at init and persisted.

---

# BUG-S5: Session savepoint names truncated to 11 chars — silent collision
**Area:** query/session | **File:** src/query/session.c:63,82 | **Severity:** medium

## Code
```c
/* ... truncated to 11 chars like the model's name[12]. */
struct { char name[12]; u32 pos; } marks[A_SESS_MAX_SAVEPOINTS];
```

## Why this is a bug
Savepoint names arriving through pgwire (SAVEPOINT "my_savepoint_name") are silently truncated to 11 characters. Two savepoints whose names differ only after character 11 become the SAME savepoint. `ROLLBACK TO "very_long_name_a"` and `ROLLBACK TO "very_long_name_b"` both resolve to `"very_long_n"` — the operator rolls back to the wrong savepoint without any error. PostgreSQL allows 63-char identifiers.

## Suggested fix
At minimum: reject names > 11 chars with an error (loud). Better: expand name[12] to the pgwire identifier limit (64).
