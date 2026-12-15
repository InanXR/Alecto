# BUG-21: GROUP_AGG checkpoint restore publishes output rows for n==0 groups — restored state diverges from live state
**STATUS: FIXED — v2.1.2 backlog sweep batch 7 (n==0 groups publish no output row on restore; parked-group regression in test_dbsp).**
**Area:** stream | **File:** src/stream/dbsp.c:780-787 | **Severity:** medium

## Code
```c
780:             nd->gr[nd->gn++] = e;   /* n==0 entries persist (see op_group_step) */
781:         }
782:         /* derive the GROUP_AGG output rows from the group state */
783:     for (u32 i = 0; i < nd->gn; i++){
784:         const GRow* e = &nd->gr[i];
785:         int rc = a_zset_add(&nd->out, e->g, 1, group_val(nd->agg, e));
786:         if (rc != A_OK) return rc;
787:     }
```
Live semantics (op_group_step):
```c
461:             if (e->n == 0){
462:                 /* entry RETAINED: ... presence is purely n != 0 */
466:                 newp = 0;
```

## Why this is a bug
op_group_step defines presence as `n != 0`: when a group's weights cancel to
zero the live node emits a (-1, oldv) removal and nd->out holds NO row for that
group. a_dbsp_restore_state persists those n==0 GRows (correctly) but then
derives output rows for ALL groups, including the parked ones, adding
(g, +1, group_val) — for n==0 that is (g, +1, 0). The restored nd->out now has
a row the live state does not. On the next step that flips the group present
again, emit() adds another (+1, newv) row: the restored node's out set holds
two tuples for one key (weight-2 semantics in a_zset_nonzero / a_dbsp_state),
so restored pipelines answer differently from never-restarted ones — violating
the module's own "bit-exact: state -> blob -> state round-trips" contract
(dbsp.c:635-637) and poisoning every downstream subscriber with a phantom group
row.

## Reproduction / trigger
Run a GROUP_AGG view where some group's weights cancel to exactly zero (delete
all rows of a group), checkpoint the view (a_cdc_checkpoint_view), restore it,
then re-insert a row of that group and compare a_dbsp_state against a
never-restarted identical pipeline.

## Suggested fix
```c
for (u32 i = 0; i < nd->gn; i++){
    const GRow* e = &nd->gr[i];
    if (!e->n) continue;                    /* parked group: absent */
    a_zset_add(&nd->out, e->g, 1, group_val(nd->agg, e));
}
```
