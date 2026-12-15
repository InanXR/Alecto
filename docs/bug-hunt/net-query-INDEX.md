# Subagent audit: src/net/ + src/query/ — 50 findings (net-query-01..50)

Scope read line-by-line: pgwire.c (3122), http.c (1277), ws_realtime.c (1580),
sync.c (457), arrow_flight.c (1107), jit.c (2130), jit_vec.c (850), sql.c (1969),
plan.c (1932), exec.c (1793), parallel.c (1436), interp.c (58), session.c (385),
plus matching headers (pgwire.h, http.h, ws_realtime.h, sync.h, arrow.h, sql.h,
plan.h, exec.h, jit.h, jit_vec.h, qlang.h, session.h, alecto.h, cdc.h, hybrid.h, env.c).

Exclusions honored: portal-suspension-0-rows (B4), gauntlet vector-empty (B4),
torn backup (B4), vector recall dim>=512 (B19), FTS term caps (B21), WAL 2GiB (B23),
FTS write amp (B22), session snap pins (B7 fixed), blob batch atomicity (B2 fixed).

## Critical (remote RCE-class)
- 17, 18 — ws_realtime.c `leave` / `presence_list`: `memcpy` of an unbounded
  jkey-returned room string into `char name[96]` → stack smash from any connected
  WebSocket client.

## High
- 04 — pgwire: no output backpressure inside one Execute (unbounded backlog; u32 wrap in sess_out).
- 12 — http: 8 KiB head cap applied to total buffered bytes; >8 KiB POSTs / pipelined requests rejected.
- 13 — http: Content-Length / Transfer-Encoding / Host matched case-sensitively.
- 25 — sync: log_free leaves capture subscribed → UAF on next cdc apply.
- 29 — arrow: all-or-nothing tcp_write of the whole backlog kills large result streams.
- 31 — sql: mixed IN-list lowers to only the last equality (`IN ('a','b','c')` ⇒ `='c'`).
- 35 — jit: `% 2^k` (k≥32) compiles to identity (AND imm32 sign-extension).
- 36 — jit: VBLENDVPD reg/rm swap — AVX2 MIN/MAX aggregates never fold.
- 38 — jit: vector expression stack checks final depth, not peak — reserved ymm clobbered.
- 41 — jit_vec: VBLENDVPS same swap — RaBitQ estimator and FP16 rerank compute on garbage.
- 42 — exec: P_AGG/P_AGG_HASH sniff `col[0]=='k'` misses "0k"/"0v" — join GROUP BY aggregates the wrong column.
- 44 — parallel: pev clone omits SOP_LIKE — parallel LIKE queries return 0 rows when the JIT fallback engages.
- 49 — session: buffered in-range PUTs dropped when the pinned snapshot is empty.

## Medium
- 02 (Bind uninit format codes), 03 (repeated `$n`), 11 (rdc cache OOM UAF),
- 14 (http acc_grow hang), 16 (ws takeover body leak), 19 (room registry exhausts at 32),
- 20 (>8 rooms dead-id leak), 21 (ws out buffers unbounded), 24 (presence tombstone cap),
- 27 (sync log fills at 65536, no trim), 32 (desugar drops >32 conjuncts),
- 34 (plan.c error-path expr leaks), 37 (JIT star guard on stale flags),
- 39 (JIT SOP_SUB double sx_free → pool underflow), 40 (1u<<32 UB: 32-byte LIKE matches all),
- 43 (P_FUSION out[64] vs unclamped top_k), 45 (parallel uses the known-broken expanded JIT).

## Low
- 01 (pg_grow overflow/hang), 05 (COPY numeric overflow), 06 (NOTIFY truncation),
- 07 (1-col table uninit cols[1]), 08 (%llu vs uint64_t), 09 (catalog LIMIT wrap),
- 10 (stale revents in sess_flush), 15 (http flush tautology), 22 (jkey off-by-one),
- 23 (1-byte close payload), 26 (push stride overflow), 28 (hook_add side effect),
- 30 (arrow flush tautology), 33 (parser pend leaks), 46 (unchecked wsk/wsv malloc),
- 47 (parallel full-result materialization), 48 (interp early-stop loses aggs),
- 50 (savepoint name truncation mismatch).

Verification anchors: env.c:372-376 (all-or-nothing write, BUG-29), db.c:671-682
(NOTFOUND on empty scan, BUG-49), hybrid.c:126-136 (top_k-bound emit, BUG-43),
vector.h:21 (metric enum), plan.h kids[2]/A_PLAN_HINT.
