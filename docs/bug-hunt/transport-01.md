# BUG-T1: Transport u32 sequence wraparound breaks cumulative-ACK protocol
**Area:** consensus/transport | **File:** src/consensus/transport.c:17,99,124 | **Severity:** medium (long-lived clusters)

## Code
```c
u32 next_send_seq;                    // line 17: u32 sequence space
...
u32 seq = p->next_send_seq++;        // line 99: wraps at 2^32
...
if (ack > p->next_send_seq) return; // line 124: numeric comparison — breaks post-wrap
```

## Why this is a bug
The per-peer sequence counter is u32. After 2^32 frames between a pair (at sustained raft traffic — heartbeats + log entries + retransmits — this is ~12 hours at 100K frames/s), the counter wraps to 0. At that point:
- The sender's `next_send_seq` is small (post-wrap: 0, 1, 2, ...)
- A peer's cumulative ACK for pre-wrap frames (e.g., ack = 2^32 - 50) is numerically LARGER than the sender's wrapped `next_send_seq`
- The guard `if (ack > p->next_send_seq) return;` rejects the legitimate ACK
- Retransmit loops at line 261: `for (u32 s = p->ack; s < p->next_send_seq; s++)` — if ack is pre-wrap (large) and next_send_seq is post-wrap (small), the loop never executes (ack > next_send_seq) or re-sends everything (ack wraps below)
- The window freezes; the peer wedge (the exact B12 fail-stop class)

TCP solves this with modulo arithmetic (`(s - a) < W`). This code uses raw numeric comparison.

## Suggested fix
Use signed-window comparison: `(i32)(ack - p->next_send_seq) > 0` for the "future ack" guard, and `(i32)(s - p->ack) >= 0` for retransmit range membership. Or widen seq to u64 (wire format change).
