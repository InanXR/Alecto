# BUG-M1: Makefile KNOWNFAIL_TX comment and parameter reference retired pin
**STATUS: build-cmd-01/02 FIXED — v2.1.2 backlog sweep batch 2 (the dead KNOWNFAIL_TX pin removed; `make check` now aliases the full battery, the smoke survives as check-quick). build-cmd-03 DEFERRED — the 20ms sleep is the daemon's RX poll: sleeping to the next timer event would add up to (next_event - now) receive latency for datagrams arriving while idle, and a real fix needs a poll(2) fd-wait redesign (design change, not a backlog one-liner); 50 wakeups/s idle overhead is negligible.**
**Area:** build | **File:** Makefile:168-172,175 | **Severity:** trivial (stale docs)

## Code
```makefile
# v2.1.1 wave 1 known-fail: test_sim_tx shipped in wave 4 never-run and
# fails identically at the v2.1 tag (673/902 — p2 stale-read divergence
# on the recovered cluster; tree-bisect verified pre-existing). The gate
# pins the exact count: the battery accepts that one failure signature
# and NOTHING else — any engine change that moves this harness fails
# the gate loudly until the finding is fixed and the pin retired.
KNOWNFAIL_TX := $(if $(ALECTO_KNOWNFAIL_TX),$(ALECTO_KNOWNFAIL_TX),673/902)
```

## Why this is a bug
The B1 fix landed and the pin was RETIRED in v2.1.2 (check-v2-loop.sh now gates on zero settle-divergence lines, not a count). But the Makefile still defines `KNOWNFAIL_TX` with the stale `673/902` value, the stale comment describes the retired pin mechanism, and the check-v2 invocation still passes `$(KNOWNFAIL_TX)` to the loop script — which no longer uses it (its $4 parameter is dead).

Any developer reading the Makefile will believe test_sim_tx is still a known-fail with a pinned count, when the law is now zero-divergence.

## Suggested fix
Delete the KNOWNFAIL_TX definition, its comment, and its parameter in the check-v2 invocation (or update both to reference the zero-divergence law).

---

# BUG-M2: Makefile `check` target runs only selftest + one chaos seed — no coverage of the 30+ wave tests
**Area:** build | **File:** Makefile:144-146 | **Severity:** medium (gate blindness)

## Code
```makefile
check: $(BINS)
	@bin/alecto-sim selftest
	@bin/alecto-sim chaos --seed 3 --vh 0.1
```

## Why this is a bug
`make check` runs only the 13-component selftest and a single chaos seed. The 30+ wave test binaries (the full battery) only run under `make check-v2`, which is NOT the default gate. A developer who runs `make && make check` gets a green result without testing:
- backup, session, explain, sysviews (v2.1.1 features)
- vector, fts, hybrid, dbsp, sql, pgwire, realtime (v2 features)
- the full chaos battery across 12 seeds
- sim_tx (the B1 regression class)

The `check` target's name implies "the" verification gate; a green `make check` is misleading about what's verified.

## Suggested fix
Either rename `check` to `check-quick` and make `check` alias `check-v2`, or add a prominent comment that `check` is a smoke only.

---

# BUG-M3: alectod main loop — 20ms sleep cap prevents sub-20ms response time
**Area:** cmd/alectod.c | **File:** cmd/alectod.c:87-95 | **Severity:** low (latency)

## Code
```c
struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000 };  /* 20ms */
if (next){
    a_env_time_real(env);
    if (next > env->now_us){
        u64 d = next - env->now_us;
        if (d < 20000000ull) ts.tv_nsec = (long)d;
    }
}
nanosleep(&ts, NULL);
```

## Why this is a bug
The sleep is capped at 20ms even when the next timer event is sooner. The code checks `if (d < 20000000ull) ts.tv_nsec = (long)d;` — this REDUCES the sleep when the next event is sooner than 20ms. So if the next event is 5ms away, the sleep is 5ms. If the next event is 30ms away, the sleep is 20ms (too short — the daemon wakes up, ticks, finds nothing due, sleeps again). This is actually correct behavior (wake up, check, go back to sleep).

But there's a REAL issue: the nanosleep granularity. `nanosleep` can overshoot by scheduling jitter (typically 50-100µs on Linux with CFS). Under load, the daemon might consistently wake 100µs+ late. For raft heartbeats (40ms period), this is 0.25% jitter. Acceptable.

However: there's no adaptive backoff — when the daemon has no work (single node, no clients, no traffic), it still wakes every 20ms to poll. That's 50 wakeups/second of pure overhead. A daemon with no peers and no traffic should sleep until the next heartbeat (40ms) or checkpoint (5s), not at a fixed 20ms.

## Suggested fix
When no incoming data is pending (the drain loop broke immediately), compute the actual sleep time from the next timer event. The fixed 20ms cap only needs to apply when data might arrive.
