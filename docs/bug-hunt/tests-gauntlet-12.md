# BUG-12: Gauntlet tenant "data readiness" poll runs BEFORE the seed it polls for — fresh-datadir kill rounds never reach the load loop
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:1741-1791 (driver) vs 2127-2146 (kill timer) | **Severity:** critical

**STATUS: FIXED — wave B4+B5 (dde9529): the gauntlet rebuilt — seed-first readiness, the ledger stride + monotone req ring, the void-on-abort, the all-ten-surface demand gates, the ws_drain carried-state machine.**

## Code
```sh
1736:         /* data readiness: the QUERIES read node 0's replica (the same
1737:          * replica every wire client hits); the seed landed on the
1738:          * LEADER. On slow disks the replica lags the seed by minutes —
1739:          * poll node 0 for the LAST seeded row before any query runs
1740:          * (an empty adversarial scan measures replica lag, not RLS). */
1741:         {
1742:             u64 spin3 = wall_us() + 180000000ull;
1743:             for (;;){
1744:                 drain_udp_all();
1745:                 tick_all_quiet();
1746:                 u64 v = 0;
1747:                 if (a_db_get(a_node_db(g_node[0]),
1748:                              g_band_ten | (G_TENANTS * G_TEN_ROWS - 1),
1749:                              &v, 0) == A_OK && v == G_TENANTS)
1750:                     break;
1751:                 if (wall_us() >= spin3) break;
1752:                 usleep(2000);
1753:             }
...
1762:         /* seed 16 tenants x 16 rows through the leader client path
...
1768:          * the first row reads back seeded: ... SKIP when */
1769:         {
1770:             u64 sv = 0;
1771:             int seeded = 0;
...
1777:             if (!seeded){
1778:             u64 req = 1;
1779:             for (u32 t = 1; t <= G_TENANTS; t++)
```
Kill timer in the script:
```sh
2140:     if (( ack_seen == 0 && slept >= KILL_EVERY * 4 )); then
2141:       echo "   no acks within $((KILL_EVERY * 4))s - killing anyway"
```

## Why this is a bug
The readiness poll waits for row `g_band_ten|255` to read back seeded **before
the seed block runs**. On a fresh datadir that row cannot exist yet, so the
poll always burns its full 180 s and only then seeds. Interacting with the
script's kill timer (which kills the driver 60 s after start if no `ACKED`
line appeared — KILL_EVERY=15 ⇒ 4×15 s), the sequence on a fresh datadir is:
1. Round 1 driver: election (~s), events table, marker, bk/sess setup, sync
   shape, tenant table, RLS policy — then the 180 s dead spin. The script
   kills it at ~60 s, *mid-setup*. No `ACKED` line, no load, no kill-mid-load.
2. Round 2 restarts into the same dir: row 255 still absent (the seed never
   ran), so the same 180 s spin → killed at ~60 s again. Round 3 identical.
3. Only the final no-kill round (`timeout SECS*2+300`, driver re-arms its load
   deadline at sh line 1890 after setup) reaches the seed and the load loop.
Net effect: with default knobs, **all three kill -9 rounds kill a driver stuck
in a pointless pre-seed poll; the "5 nodes die mid-fsync mid-load" scenario the
gauntlet exists for never happens on a fresh datadir**, and the run still prints
"gauntlet complete: acked writes survived 3 kill -9 rounds" / "PASS".

## Reproduction / trigger
`rm -rf gauntlet-data; SECS=15 ROUNDS=3 scripts/gauntlet_v2.sh` on a fresh tree:
the kill-round logs show "no acks within 60s - killing anyway" for every round,
and each driver log stops during the tenant phase (no `ACKED` line). Add a
timestamp print around the spin to observe the 180 s stall directly.

## Suggested fix
Move the seed block above the readiness poll (the poll's own comment says the
poll exists to wait *for the seed*), or seed inside the poll loop: re-check
`seeded` in the poll and run the seed when absent, then poll for row 255.
Also gate the kill timer on driver progress (e.g. a "SETUP-DONE" line) instead
of only ACKED.
