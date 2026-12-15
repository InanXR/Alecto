# BUG-12: the kernel client never issues DELs — the checker's entire CHK_DEL machinery is unreachable in sim.c's battery
**Area:** sim/fault-injection | **File:** src/sim/sim.c:211-215 (op draw), 224-228 (record), 314-317/689-692 (give-up) | **Severity:** low-medium

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
211:     u32 r = (u32)a_rng_next(&s->crng) % 100;
212:     if (r < 65) c->op = CL_OP_PUT;
213:     else if (r < 90) c->op = CL_OP_GET;
214:     else if (s->cfg.allow_scans) c->op = CL_OP_SCAN;
215:     else c->op = CL_OP_GET;
...
224:     ChkOp op = (c->op==CL_OP_PUT) ? CHK_PUT : CHK_GET;
```
Yet the give-up and response paths both model DEL flights:
```c
314:                 if (c->rec && (c->op==CL_OP_PUT || c->op==CL_OP_DEL))
315:                     a_check_update(s->chk, c->rec, s->quit_at + 1, 2, 0);
...
689:                 if (c->rec && (c->op==CL_OP_PUT || c->op==CL_OP_DEL))
690:                     a_check_update(s->chk, c->rec, s->quit_at + 1, 2, 0);  /* maybe-happened */
```

## Why this is a bug
`CL_OP_DEL` is never assigned at 211-215, so no delete ever flows through the cluster, and the checker never sees a `CHK_DEL` record. Everything downstream of DEL in the checker is therefore dead in the kernel battery: `poss_absent` population (check.c:683), the `demanded_absent`/maybe-DEL placement logic (349, 415), the DEL branches of `a_check_final_state_quorum` (168) and the maybe-DEL fold paths (see sim-index-06). The register semantics exercised are PUT/GET only — a delete-ack lost to a crash, an absent-read-after-delete race, or a resurrection (deleted key reappearing after recovery) are all outside what this harness can ever catch, despite the checker carrying first-class support for exactly those histories.

## Reproduction / trigger
Static: the only writers of `c->op` are lines 212-215. Run any seed; `c->op == CL_OP_DEL` never evaluates true at 314/689.

## Suggested fix
Add a DEL branch to the draw (e.g. `else if (r < 93) c->op = CL_OP_DEL;` behind a config flag), record it as `CHK_DEL`, and keep the give-up handling that already exists.
