# BUG-24: The durability "never regresses" law has a 256-ack blind window and verifies only the single EV_MARK row
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:1441-1449, 2004-2018 | **Severity:** medium

**STATUS: DEFERRED — DESIGN — v2.1.2 release wave: the per-key durability readback (vs the 256-ack marker cadence + its tolerance) is a redesign of the gauntlet's durability law; the marker ack/refire law (B4+B5) covers the load-bearing half; owner: the v0.x hardening pass.**

## Code
```c
1443:         int rc = a_db_get(a_node_db(g_node[0]), g_band | EV_MARK, &v, 0);
1444:         g_marker_v = (rc == A_OK) ? v : 0;
1445:         if (g_expect && g_marker_v + 256 < g_expect)
1446:             die("marker regressed below the last acked value");
...
2004:         if (c_acked >= next_marker){
2005:             g_marker_v = c_acked;
2006:             u32 grp = (u32)((g_band | EV_MARK) >> 63);
2007:             int lead = leader_of(grp);
2008:             if (lead >= 0)
2009:                 (void)a_node_client_submit(g_node[lead], 0xC4E1,
2010:                                            9000000000ull + g_marker_v,
2011:                                            CL_OP_PUT, g_band | EV_MARK,
2012:                                            g_marker_v, NULL, NULL, NULL);
2013:             /* v2.1.1: 256-then-256 ... First marker at 64, then every 256. */
2017:             next_marker = c_acked + (g_marker_v ? 256 : 64);
2018:         }
```

## Why this is a bug
The gauntlet's headline law — "acked writes survived kill -9; the durability
marker never regresses" — is enforced at marker granularity only:
1. Markers are written every 256 acks, so up to 255 acked writes can sit
   between the last durable marker and the kill. The --expect check tolerates
   exactly that (`g_marker_v + 256 < g_expect`), i.e. a cluster that DROPPED
   the last 255 acked writes passes. Those 255 writes are never individually
   verified after restart — no post-restart readback of the `g_band|k` rows
   ever happens (only the marker row at 1443 and the pgwire SELECT count,
   which is not compared across rounds).
2. Worse, `c_acked` itself can be inflated by phantom acks from the dedup
   replay bug (BUG-13), so the marker row can legally advance past the number
   of writes that actually entered the log — the ±256 slack absorbs that too.
3. The marker submit's rc is `(void)`-discarded (2009), and `leader_of < 0`
   skips the write silently — after a kill, a whole round can produce zero
   marker writes with nothing noticing until the *next* driver's --expect
   check (which again tolerates 256).

## Reproduction / trigger
Make `a_db_commit`/raft drop (not just delay) every write issued in the last
5 seconds before the kill while still acking: the next round's marker reads
within 256 of LAST_ACKED — passes. Or count the actual durable `g_band|k`
rows after the final round vs c_acked deltas: no assertion exists comparing
them.

## Suggested fix
After the final round, read back a sample of the data keys written just
before the last kill (the driver knows each round's 8 keys from its rng —
record them in a ring) and require their values to match, or lower the marker
interval to the ack batch size and drop the ±256 slack to the marker-write
in-flight window only. At minimum, assert that a marker write actually fired
each round (count them) instead of silently skipping on `lead < 0`.
