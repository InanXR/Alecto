# BUG-18: gauntlet ws_drain discards partial headers and skips oversized frames without consuming them — the delta counter silently stops counting
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:686-719 | **Severity:** medium

**STATUS: FIXED — wave B4+B5 (dde9529): the gauntlet rebuilt — seed-first readiness, the ledger stride + monotone req ring, the void-on-abort, the all-ten-surface demand gates, the ws_drain carried-state machine.**

## Code
```c
686: static int ws_drain(int fd, int pump_iters){
...
692:         u8 h[2];
693:         ssize_t r = recv(fd, h, 2, MSG_DONTWAIT);
694:         if (r != 2) continue;
695:         u32 n = h[1] & 0x7F;
696:         if (n == 126){
697:             u8 e[2];
698:             if (recv(fd, e, 2, MSG_DONTWAIT) != 2) continue;
699:             n = ((u32)e[0] << 8) | e[1];
700:         } else if (n == 127){
701:             u8 e[8];
702:             if (recv(fd, e, 8, MSG_DONTWAIT) != 8) continue;
703:             u64 v = 0;
704:             for (int j = 0; j < 8; j++) v = (v << 8) | e[j];
705:             if (v > 65536) continue;
706:             n = (u32)v;
707:         }
708:         if (n > 65536) continue;
709:         static u8 b[65536];
710:         u32 have = 0;
711:         while (have < n){
712:             ssize_t r2 = recv(fd, b + have, n - have, MSG_DONTWAIT);
713:             if (r2 <= 0) break;
714:             have += (u32)r2;
715:         }
716:         if (n >= 8 && memmem(b, have, "\"delta\"", 7)) got++;
717:     }
718:     return got;
719: }
```

## Why this is a bug
The client-side delta accounting (`c_ws_deltas`, the only measurement of the
DBSP/CDC surface — no gate per BUG-16) is structurally unable to survive
partial reads:
1. Line 694: a 1-byte header read discards that byte and `continue`s — the
   stream is now misaligned; every later "header" is a body byte, `n` is
   garbage, and either the n>65536 skip or a bogus small length eats random
   bytes. `got` freezes near zero with no error.
2. Lines 698/702: partial extended-length reads have the same discard-and-
   continue desync.
3. Lines 705/708: an oversized frame is skipped **without consuming its
   payload** — all subsequent parses are mid-frame garbage (the server batches
   deltas; a 65537+ byte frame is plausible with many rows).
4. Line 713: a short body read (`r2 <= 0`) breaks with `have < n`, then
   memmem scans a truncated buffer and the unconsumed remainder desyncs the
   next iteration.
Additionally, one frame containing multiple deltas counts once, and a frame
whose `"delta"` JSON key survives truncation may count a partial parse — the
metric is a rough proxy *when aligned*, and zero *when desynced*, which is
indistinguishable from "no deltas" in the report.

## Reproduction / trigger
Patch the server to send one >64 KiB delta frame (or run a long enough load
round to produce one batched frame): ws_drain hits 705/708, never realigns,
and c_ws_deltas stops growing while the ws surface keeps working — the run's
report undercounts delivery forever, with no failure.

## Suggested fix
Carry header/body state across calls like pg_read_frame does (static carry
buffers, fill to exact counts, never drop bytes), consume oversized frames by
reading-and-discarding exactly n bytes, and count per-delta occurrences of
`"k"` or decode the JSON instead of per-frame.
