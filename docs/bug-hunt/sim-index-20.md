# BUG-20: the DOUBLEWIN forensics print emits a literal "\n" — the debug line can't be read by the failure triage it exists for
**Area:** sim/sim_tx | **File:** src/sim/sim_tx.c:545-546 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
541:                 if (getenv("W4A_DBG")){
542:                     /* double-win forensics: both racers resolved COMMITTED on
543:                      * overlapping keys — a strict-serializability break of the
544:                      * first-committer-wins law (see the wave report) */
545:                     fprintf(stderr, "[DOUBLEWIN] pair=%u cmt=%llu\\n",
546:                             pair, (unsigned long long)w->s_cmt);
547:                 }
```

## Why this is a bug
The format string contains `\\n` — an escaped backslash followed by `n` — so the output is the two characters `\` and `n`, not a newline. Every DOUBLEWIN event glues onto one growing line, and grep/line-based triage of the exact failure this forensics exists for (the first-committer-wins break — the harness's hardest signal) mis-parses the record. This is the only place in the tree with the doubled escape (compare any other fprintf, e.g. line 529).

## Reproduction / trigger
`W4A_DBG=1` on a run that produces a double-win; stderr shows `...cmt=123\n...cmt=456\n...` on one physical line.

## Suggested fix
`"\\n"` → `"\n"`.
