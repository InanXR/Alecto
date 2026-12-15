# BUG-X1: A_ERR_CLOSED renumbering — persistent/wire error code migration hazard
**STATUS: DEFERRED — include/alecto.h is active WIP (the engine-leftovers agent is mid-edit in the exact error-code block X1 documents; their A_ERR_RANGE(-10) addition is the adjacent lines). Both documentation items land on the merge.**
**Area:** core/include | **File:** include/alecto.h:50 | **Severity:** low (documentation/compatibility)

## Code
```c
#define A_ERR_DIVERGED (-7)  /* durable log diverged from the cluster inside */
#define A_ERR_CLOSED (-9)   /* (was -7: collided with A_ERR_DIVERGED) */
```

## Why this is a bug
A_ERR_CLOSED was renumbered from -7 to -9 because -7 was assigned to A_ERR_DIVERGED. If any persistent state (metadata files, WAL records, wire protocol messages) encodes error codes as numeric values, old -7 values (meaning CLOSED) would now be interpreted as DIVERGED. The comment acknowledges the collision but the migration story is undocumented.

The pgwire code at src/net/pgwire.c:600 returns A_ERR_CLOSED to callers who might compare against specific numeric values or log them. A log reader seeing `-7` from an old session cannot distinguish CLOSED from DIVERGED without knowing the code version.

## Suggested fix
Document whether any persistent/wire format encodes error codes numerically. If so, add a version field or stop persisting error codes.

---

# BUG-X2: 45 `int` API functions but 7 `u32` API functions — error-code sign convention undocumented
**Area:** core/include | **File:** include/*.h (aggregate) | **Severity:** low (API hygiene)

## Why this is a bug
45 functions in the public API return `int` (negative = error, positive/zero = success/value). But 7 return `u32`:
- `a_node_leader_hint` — returns u32 (node id or sentinel)
- `a_node_shard_of` — returns u32 (group index)
- `a_wal_seg` — returns u32 (segment id)
- and 4 others

A caller who assumes the project convention "int return, negative = error" might treat a u32 function's large return as an error code, or vice versa. The mixed convention is undocumented — there's no header comment stating which functions return error codes vs values. A `u32` function returning `0xFFFFFFFF` as a sentinel could be confused with `-1` = A_ERR_IO.

## Suggested fix
Document the convention: either all public API functions return `int` (with values encoded in the positive range), or each u32 function documents its sentinel/error convention.
