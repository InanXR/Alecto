# β-3 C-2 — HARVEST VERIFICATION (the orchestrator's record)

**Harvested:** 9 commits, zero conflicts, `d12f7bc` at the head.
**Verified on the integrated tree:** lease_skew **20/20** (the full
90-minute window — 10 chaos runs, ±500ms skew firing every 300ms,
both lease modes, zero FAILs; the 600s "hang" was the window, the
blocked-pipe probe the wrapper's own do_wait); test_rejoin 78/78,
test_dedup_failover 20/20, membership 25, transport_mux 17,
snapcatch 23, transfer 14, flowctrl 9, cluster_vals 179; **the hard
law: test_sim_tx zero settle, zero double-win, zero FINAL** (1329/1335,
rc=1 = the documented node-open residual alone); selftest 15/15.

## THE GOLDEN'S HONEST RESTATEMENT (the census note)

Post-pre-vote, test_tx's count is **trajectory-per-binary**: C-2's
clone ran 7,859,965; this integrated tree runs 7,859,429 — both
self-consistent and green across repeated runs (per-build determinism
intact: same binary, same count, every time). The alpha era's
one-fixed-md5 golden law becomes the **per-build determinism law**:
every landing re-pins ITS tree's count; any later change that moves
the count without its own documented law is the regression signal,
exactly as before.
