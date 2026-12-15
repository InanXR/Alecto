# BUG-35: the 512-node expression arena exhausts with an empty error buffer — the caller sees rc=-1 and errbuf[0]==0
**Area:** sim/query | **File:** src/query/qlang.c:79-86 + every `if (!e) return -1;` consumer | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
79: static AExpr* ex_new(Parse* ps, u8 type){
80:     if (ps->nexpr >= 512) return NULL;
81:     AExpr* e = (AExpr*)calloc(1,sizeof(AExpr));
82:     if (!e) return NULL;
...
86: }
```
Every consumer bails without a message, e.g.:
```c
100:         AExpr* e = ex_new(ps, EX_NOT); if (!e) return -1;
```
while the public contract is "returns error and sets errbuf" (qlang.h:52).

## Why this is a bug
Two distinct silent-failure modes share this path:
1. **Complexity cap**: a WHERE with more than 512 AST nodes (e.g. 100+ AND conjuncts over 5-node subtrees — cluster.c builds these from 130-byte qtexts, so ~25 conjuncts of `k BETWEEN ... AND ...` already approach it) returns -1 with `errbuf` left at its pre-call contents. The caller cannot distinguish "unparseable" from "too complex", and if the caller logs errbuf on failure it logs stale/empty text. cluster.c:879-881 uses exactly `err` in its failure path.
2. **OOM**: same, plus the partial tree stays in the arena and is freed at fail — fine — but no NOMEM signal is distinguishable.

`PSERR` exists precisely to make failures diagnosable; the ex_new paths bypass it.

## Reproduction / trigger
`SELECT * WHERE` + 200 ` AND k=1` conjuncts: returns -1, err[0]==0 (parse_agg's PSERR is not reached because the failure is inside parse_expr).

## Suggested fix
In ex_new, on both failure modes, write the message into the parse context (`snprintf(ps->err, ps->errlen, "expression arena %s", ...)`), and have the `if (!e) return -1;` sites route through PSERR, or check the cap up-front from a_qlang_parse.
