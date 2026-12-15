# BUG-22: dm-flakey phase is excused unconditionally — "cluster kept a quorum while node 3's disk lied" is printed without any verification
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:2236-2240 | **Severity:** high

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```sh
2236:   : > "$LOG"
2237:   timeout $((KILL_EVERY + 10)) nice -n 19 bash -c \
2238:     "ulimit -v 2000000; exec '$DRIVER_BIN' --dir '$DIR' --port-base $PORT --secs $((KILL_EVERY / 2)) --expect $NEW_ACK" \
2239:     > "$LOG" 2>&1 || echo "   (flakey round driver exited nonzero — expected under disk faults)"
2240:   echo "   flakey round done; cluster kept a quorum while node 3's disk lied"
```

## Why this is a bug
The dm-flakey round is the only phase that puts a node's disk on a
write-dropping, read-corrupting device (sh lines 2206-2235), and its outcome
is verified by nothing:
1. `|| echo "...expected under disk faults"` swallows EVERY nonzero exit —
   including the driver's own fail-stop `die()` paths (poisoned node, marker
   regression, backup law violation, session law violation, RLS leak). A
   durability-law violation under disk faults is indistinguishable from the
   intended messy exit.
2. The success message at 2240 is unconditional — it prints even if the
   driver died before opening a single node, if the flakey driver never acked
   a single write, or if node 3 corrupted the whole quorum's snapshot install.
3. `$LOG` is never inspected: no MARKER check, no GAUNTLET-DRIVER-DONE parse,
   no `NEW_ACK` re-read — unlike every other phase which greps the log.
4. `--expect $NEW_ACK` does run the driver-side marker regression check
   (with its ±256 slack, BUG-24) — but only if the driver survives to that
   line, and a violation there is also excused by the `|| echo`.
The phase's stated claim ("the remaining quorum must keep serving while node
3's disk lies to it") is exactly what nobody checks.

## Reproduction / trigger
Run as root with dmsetup present; make the flakey table actually destroy
node-3 writes (it does). Kill the driver inside the flakey round with SIGKILL
from a second shell at t=1s: the script still prints "flakey round done;
cluster kept a quorum while node 3's disk lied". Zero assertions executed.

## Suggested fix
Grep the log like the other phases: require a `GAUNTLET-DRIVER-DONE` line
with `acked>0` for a PASS verdict on the quorum claim, and treat its absence
as a (soft, root-gated) failure: `if ! grep -q 'GAUNTLET-DRIVER-DONE' "$LOG";
then echo "flakey round: driver never finished — quorum claim UNVERIFIED"; fi`
— and only print the "kept a quorum" line when the DONE line exists.
