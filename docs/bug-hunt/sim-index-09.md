# BUG-09: the final-state quorum check never runs — members_with is computed and thrown away, a_check_final_state_quorum is dead code
**Area:** sim/sim | **File:** src/sim/sim.c:846-908 (dead computation) + src/sim/check.c:110-177 (dead API) | **Severity:** medium-high

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
sim.c's end-state scan builds exactly the inputs the quorum law needs:
```c
846:     for (u64 k=0;k<s->cfg.key_space;k+=1){
847:         int any_present = 0; u64 v_any = 0;
848:         u32 members_with = 0;
...
899:                     members_with++;
900:             }
...
907:             a_check_final_set(s->chk, k, any_present, v_any);
908:         }
```
But it feeds only `any_present/v_any` to the checker; `members_with` is written and never read, and `a_check_final_state_quorum` (check.c:110-177, which consumes `members_with` and a quorum threshold to count `lost_acked`) has **no caller anywhere in the tree** (grep over src/ and tests/ shows only its definition). The comment right above the loop claims the check:
```c
824:     /* final-state check: only members caught up to the max commit index are
825:      * compared (a lagging follower legitimately holds an older prefix).
826:      * Acked writes must be visible on a quorum of caught-up members. */
```

## Why this is a bug
The claimed verification — "an acked write is visible on a quorum of caught-up members, else lost_acked" — is never executed. What remains is `a_check_final_set`, which only constrains the *linearization search's terminal value*; combined with sim-index-03's `final_maybe` excusal and the phantom demotion in check.c:503-533, an acknowledged write that vanished from every replica is only reportable through `silent_corruptions` (sim.c:861-862 fires only when two caught-up nodes *disagree*), not through the lost-acked quorum law. A write that is uniformly absent on an honest-drive run reaches neither `rc=2` (a_check_lost_acked feeds it only from the dead quorum API and the linearization search) nor `rc=1`.

## Reproduction / trigger
Grep `a_check_final_state_quorum` — zero call sites. Any honest-drive run that loses an acked write uniformly (all replicas truncate the same entry) passes the final gate today.

## Suggested fix
Call it where the inputs exist:
```c
a_check_final_state_quorum(s->chk, 0, k, any_present, v_any, members_with,
                            s->cfg.n_nodes / 2 + 1);
```
(or delete the API and the comment — whichever matches the intended contract).
