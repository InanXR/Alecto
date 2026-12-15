# BUG-07: W4A_TOPO parsing: `5` opens zero nodes; `>= 60` smashes the mc struct — no bounds clamp
**Area:** tests/gauntlet/contracts | **File:** tests/test_sim_tx.c:218-219, 590-626 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
217: enum { MC_N = 5 };
218: static u32 mc_nn(void){ const char* t = getenv("W4A_TOPO"); return t ? (u32)atoi(t) / 10u : 5u; }
219: static u32 mc_ng(void){ const char* t = getenv("W4A_TOPO"); return t ? (u32)atoi(t) % 10u : 1u; }
...
228: static struct {
229:     AEnv*  envs[MC_N];
230:     ANode* nodes[A_MAX_NODES];
...
590:     u32 nopen = mc_nn();
591:     mc.nopen = nopen;
592:     for (u32 i = 0; i < nopen; i++){
...
620:         mc.nodes[i] = a_node_open(mc.envs[i], dir, &mc.cc[i]);
```

## Why this is a bug
`W4A_TOPO` is documented nowhere in the file and parsed as decimal digits
"tens = node count, ones = group count":
1. **Stack/struct overflow**: `mc.envs` is `AEnv*[5]`. `W4A_TOPO=95` parses to
   `nopen = 9`; the loop at 592 writes `mc.envs[5..8]` — past the end of the
   first struct member, corrupting `mc.nodes`, `mc.up`, ... (the store at 594
   and the `mc.envs[i]` writes at 593/596 land inside other members). No clamp
   against `MC_N` exists. Any value ≥ 60 produces out-of-bounds writes in the
   test binary; e.g. `W4A_TOPO=60` writes `envs[6]` → `nodes[0]` region.
2. **Surprising zero**: `W4A_TOPO=5` (a natural way to ask for 5 nodes) parses
   to `nopen = 0` — no nodes open, `elected` never becomes true, and the run
   fails 4000 pumps later with "initial election" instead of an obvious
   configuration error.
3. `mc_ng()` has the same problem in reverse: `W4A_TOPO=51` gives 1 group
   (fine), but the default-5 nodes path means users must encode "50" for the
   *default* topology — the knob's grammar contradicts its default.

## Reproduction / trigger
`W4A_TOPO=95 bin/test_sim_tx 1` → memory corruption inside the global `mc`
struct (silent under ASan-less builds; ASan aborts with a global-buffer-
overflow). `W4A_TOPO=5 bin/test_sim_tx 1` → "FAIL ... initial election".

## Suggested fix
Clamp at the source: `u32 n = atoi(t)/10u; return n && n <= MC_N ? n : 5u;` and
`u32 g = atoi(t)%10u; return g >= 1 && g <= 2 ? g : 1u;` — plus a usage comment
in the header ("W4A_TOPO=<nodes*10+groups>").
