# BUG-26: test_backup never asserts the torn backup actually tore — the whole refusal block can be skipped silently
**Area:** tests/gauntlet/contracts | **File:** tests/test_backup.c:879-933 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
879: static int t_torn_backup(void){
880:     REQ_FIXTURE();
881:     /* the torn-tail backup succeeded and its frontier landed at or
882:      * below the tx it was taken at (the torn record is refused) */
883:     CHECK(g_fx.live_last_torn == POP_TX + 3 * g_ncad / 5,
884:           "torn at %llu", (unsigned long long)g_fx.live_last_torn);
885:     CHECK(g_fx.fr_torn <= g_fx.live_last_torn,
886:           "torn frontier %llu beyond backup tx %llu", ...);
...
908: static int t_torn_refusal(void){
909:     REQ_FIXTURE();
910:     if (g_fx.fr_torn < g_fx.live_last_torn){
911:         /* the torn tail is refused loudly: nothing past the prefix */
912:         ADb* r = NULL;
913:         CHECK(a_backup_restore(g_fx.benv, "/bk-torn", g_fx.fr_torn + 1, &r)
914:               == A_ERR_TOOBIG, "torn target past prefix must be TOOBIG");
915:         CHECK(a_backup_restore(g_fx.benv, "/bk-torn", g_fx.live_last_torn, &r)
916:               == A_ERR_TOOBIG, "torn target at pre-tear tx must be TOOBIG");
917:     } else {
918:         printf("torn_refusal: tear landed on padding (frontier intact) — "
919:                "past-frontier refusal covered by loud_beyond\n");
920:     }
```

## Why this is a bug
The torn-tail fault axis is gated only by `fr_torn <= live_last_torn` — an
inequality that also holds when the "tear" removed NOTHING
(`fr_torn == live_last_torn`, i.e. cfg.torn_tail was a no-op). In that case:
- t_torn_backup's printf reports "tear cost 0 tx" — informational only;
- t_torn_refusal silently skips the entire TOOBIG-refusal block via the
  else-branch (917-919), so for that run the torn-prefix refusal contract
  ("nothing past the prefix") is never asserted;
- no section anywhere requires `fr_torn < live_last_torn` (the tear actually
  consumed a record), and the determinism checks (DN at 1325) compare fr_torn
  across runs but not against live_last_torn.
So a regression that makes `torn_tail = 1` tear nothing (e.g. the tear
randomness landing on padding *every* run after a block-count change, or the
torn-record code path dead) turns the whole fault axis into a clean-backup
rerun, and the battery has no assertion that can tell. The printf at 889-892
even prints the cost — the data is available and unused.

## Reproduction / trigger
Set `cfg.torn_tail` handling in a_backup_online to a no-op (return A_OK without
tearing): t_torn_backup passes (fr_torn == live_last_torn satisfies `<=`),
t_torn_prefix passes (probes at the intact frontier), t_torn_refusal prints the
skip message — full battery green with the torn path untested.

## Suggested fix
Assert the tear's effectiveness at the fixture level: after `do_backup(...,
torn=1)`, `CHECKB(fx->fr_torn < fx->live_last_torn || c_bk_torn_pad_runs... )`
— or require, for the default seed where the tear is designed to bite,
`CHECK(g_fx.fr_torn < g_fx.live_last_torn, "tear consumed no records")`. If
padding-tears are legitimate, make t_torn_refusal's skip branch fail when the
tear *should* have bitten (tear cost is derivable: the backup knows the last
WAL record boundary it copied).
