# BUG-6: u32 sequence numbers wrap at 2^32 — stream freezes and hold[] slots are freed while still needed
**STATUS: FIXED — v2.1.2 backlog sweep batch 11 (the epoch the receiver already resyncs on is bumped at the 2^32 seq wrap; the stream re-baselines exactly as for a restart).**
**Area:** consensus | **File:** src/consensus/transport.c:99,208-240,261 | **Severity:** medium

## Code
```c
 99:     u32 seq = p->next_send_seq++;
...
208:     if (f.seq < p->expect_seq){ ... re-ack; return; }   /* duplicate */
212:     if (f.seq >= p->expect_seq + 64){ ... return; }     /* far ahead */
222:     u32 slot = f.seq % 64;
223:     if (p->hold_seq[slot]==f.seq && p->hold[slot]) return;   /* duplicate */
...
230:     free(p->hold[slot]);
```

## Why this is a bug
Sequence numbers are a plain u32 with no epoch rollover. After 2^32 frames to
one peer (a long-lived cluster at ~100k frames/s reaches this in ~12 hours;
the epoch field only changes on process restart), new frames have small seq
values again: (a) `f.seq < p->expect_seq` classifies every fresh frame as a
duplicate and drops it (with only re-acks leaving the node) — a permanent
stream freeze; (b) near the wrap, `p->expect_seq + 64` itself wraps so the
far-ahead/held classification is wrong; (c) `slot = f.seq % 64` collides between
an in-window held frame (seq near 2^32) and a post-wrap frame (seq small): the
`hold_seq[slot]==f.seq` guard fails and line 230 frees the still-needed held
frame.

## Reproduction / trigger
Sustain > 2^32 sequenced frames between two nodes without a restart (the epoch
only advances per process start, transport.c:66).

## Suggested fix
Widen the per-peer stream to u64 seq, or bump the epoch (which the peer already
resyncs on, transport.c:185-194) on seq wrap.
