# BUG-34: identifiers longer than 15 chars are silently split into two tokens
**Area:** sim/query | **File:** src/query/qlang.c:24-28 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
24:     if (isalpha((unsigned char)*s) || *s=='_'){
25:         size_t i=0;
26:         while (*s && (isalnum((unsigned char)*s)||*s=='_') && i<15) lx->ident[i++]=*s++;
27:         lx->ident[i]=0; lx->p=s; lx->tk=T_IDENT; return;
28:     }
```

## Why this is a bug
The loop stops at 15 chars but stops *consuming* there, so the remainder of the identifier is left in the input and lexes as a fresh token on the next `lex_next`: `user_supplied_column_name` → `T_IDENT("user_supplied_c")` followed by `T_IDENT("olumn_name")`. Tokenization of one lexical atom produces two tokens with no diagnostic. Downstream effects:

- In an expression the second fragment usually trips "expected 'k' or 'v'" (117) — an error, but one whose message ("near 'olumn_name'") points at a phantom token, and whose near-text (PSERR prints `ps->lx.p`) is the *middle* of the user's identifier.
- The split can manufacture keywords: an identifier whose tail after position 15 is exactly `LIMIT`/`AND`/`OR`/`NOT`/`BETWEEN` (e.g. a 20-char identifier ending in `...LIMIT`) lexes as IDENT + `LIMIT`, so the *tail of a name* is interpreted as query syntax. Same for a tail of digits (`...offset1` → IDENT + NUM), where the fragment number can silently bind to `AS OF`/`LIMIT` clauses.

The standard fix (consume the whole atom, truncate only the *stored* name) keeps the token stream faithful to the input.

## Reproduction / trigger
`SELECT * WHERE k = 1 AND aaaaaaaaaaaaaaaLIMIT` — the parser reports "unexpected trailing tokens" for what is one identifier; with the tail `LIMIT` it instead tries to parse a LIMIT clause out of the identifier's characters.

## Suggested fix
```c
size_t i=0;
while (*s && (isalnum((unsigned char)*s)||*s=='_')){ if (i<15) lx->ident[i++]=*s; s++; }
lx->ident[i>15?15:i]=0;
```
(and ideally error on truncation rather than accepting a mangled name).
