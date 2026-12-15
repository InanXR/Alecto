# W-SEC WAVE REPORT — SEC-3: PERIMETER 2.0 (items 70, 71, 72, 74)

**Agent:** SEC-3 (PERIMETER 2.0, respawned full redo — the prior
instance's work died with the OS reboot's tmpfs wipe before harvest) ·
**Clone:** clones/sec3 (ON DISK, the new law) ·
**Base:** fb2bac6 (the engine-60 close; Q-2's query 2.0, SEC-2's
authn/z, S-2's storage, V-2's vector, engine-60's harness fixes all
verified in-tree before a line was written) · **License:** every
commit rides the frozen BSL 1.1 + Alecto Additional Use Grant.

**Every in-scope item landed: 70 (hash-chained audit), 71
(wire-protocol fuzz harnesses), 72 (DoS hardening, riding A30's
rate-limit extension), 74 (release signing) — four commits at the
final tree, every gate's number re-verified there.**

## THE PER-ITEM TABLE

| # | Item | Verdict | Where |
|---|------|---------|-------|
| 70 | Hash-chained audit log — h_i = H(h_(i-1) ‖ entry), periodic digest anchor, retention | **LANDED** | 9cefb9e + f95012d |
| 71 | Wire-protocol fuzz harnesses — the OSS-Fuzz model, zero-dep, ASan+UBSan campaign | **LANDED** | e5a885e |
| 72 | DoS hardening — slowloris timeouts, per-IP caps, message caps as knobs, A30's auth lockout, WS Origin validation, statement cost cap | **LANDED** | f95012d |
| 74 | Release signing — Ed25519 detached signatures, minisign-shaped, the dogfood gate | **LANDED** | 1de1adc |

## ITEM 70 — THE HASH-CHAINED AUDIT STORE

The module (`include/audit.h` + `src/auth/audit.c`, the auth/audit
pattern): append-only segments with a versioned header, per-entry
`h_i = SHA-256(h_(i-1) ‖ canonical_entry)` over a fixed-field encoding,
the genesis constant seeding segment 0 (verify enforces it — a damaged
seg-0 link is detectable), the periodic digest anchor as a CHAINED
entry (the audit of the auditor — the chain covers its own writes;
seq%-cadenced, never wall-clock, so the chain is a pure function of
the event stream: identical streams produce identical heads across
process splits), retention as sealed-segment rollover with the
trust-root boundary documented (segment 0's link must be the genesis;
with retention the oldest RETAINED segment is the trust root), the
torn-tail resume contract (open truncates what the previous process
provably didn't finish; verify treats mid-file damage as corruption),
and fail-stop (a verify-known-broken chain refuses to grow; recovery
is an explicit clean re-verify). The default-store seam (the error
slot's precedent) is how landed call sites emit without handle
plumbing.

The event sources landed where the events happen: pgwire's auth
outcomes (the SCRAM failure sites, the role refusals, login success),
the DDL class walk in the default query fn, the scoped-key session
bind as a scope grant (key material never logged — item 75's law), and
the http/ws denial paths.

**The sys.audit_digest row is ADDITIVE** — `catalog.c` is S-2's
landed file; the row (readers + metric array + the A_SV_NVIEWS bump)
ships as the harvest-union patch in
`docs/design/w-sec-70-sysview-addendum.md`, coded against this tree's
accessors.

**The gate:** the battery's tamper sweep flips 12 byte positions across
every row's class/length/actor/tenant/ts/seq/text/hash — every flip
detected with `first_bad` naming the row; plus deletion, reorder,
duplication, header damage, torn-tail resume, live-store damage,
rollover/link/holes/retention, determinism, fail-stop, the seam, the
knobs.

## ITEM 71 — THE WIRE-PROTOCOL FUZZ HARNESSES

The three pure parsers (a_http_parse, a_realtime_parse,
a_pgwire_parse — fuzzer food by their own headers) under five classes
each: random bytes, golden mutation, truncation sweep, protocol
sequences (valid frame + garbage continuation), oversized
declarations. The invariants that make a fuzz result a CHECK: legal
return classes, caps on every complete, ownership freed, the
self-reset law (http/ws self-reset; pgwire latches by design — the
harness applies the documented reset and re-feeds the startup
handshake in the tagged modes), determinism via seeded ARng, and the
E0012 classification law (08P01; E0031's reservation held — it stays
O-2's commit_unknown).

**THE BOUNDED CAMPAIGN** (scripts/fuzz-campaign.sh — the parser layer
+ util rebuilt under ASan+UBSan; the shadow cannot live under a VA
cap, so the campaign is bounded by iterations, the wall timeout, and
ASan's own allocator): **5,000,000 iterations per class per parser ×
3 seeds = 225,000,105 iterations — zero sanitizer aborts, zero leaks
reported** (75,000,035/75,000,035 checks per seed). The campaign
caught one real defect — in the harness generator itself (the ws
golden's payload indexing read one byte before the constant; the
precedence law `i % sizeof PAY - 1`), fixed in e5a885e. The 24h-gate
shape is the operator's standing soak; this clone's bounded campaign
is honestly reported as bounded.

## ITEM 72 — THE DoS PERIMETER

Every cap is a knob, every knob default OFF (byte-identity — test_tx
7,859,429 holds), each armed and asserted by test_dos_perimeter's
default run (the audit-knobs law):

- **slowloris head/body receive timeouts** (the mod_reqtimeout
  pattern; the FIRST request's window starts at accept — the
  silent-socket class the storm exposed); 408 + close past it
- **idle keep-alive reap** (silent close)
- **per-IP concurrent session cap** — refused at accept, before any
  allocation
- **A30's auth failure lockout riding the landed authed serve** —
  per-peer penalty table (bounded 64 slots), refused at accept inside
  the window, cleared on the peer's successful login; the lifecycle
  proven over ONE served process (the anchor session — the serve's
  exit contract eats naive multi-connection scenarios)
- **WS Origin validation on upgrade** (CSWSH: OWASP's cheat sheet;
  the Traccar CVE-2025-68930 shape) — wrong origin → 403 + the E0012
  envelope; the header-copy restructure the Origin lookup forced
  (the shared static buffer law — behavior-neutral)
- **the statement cost cap** on the WS subscribe text
- **message size caps** = the parser's frozen constants, knob-ified
  surface documented

**THE 5K-SOCKET STORM:** 5000 attack sockets in 20 waves — the
session cap held (bounded memory by construction), every held session
timed out with its 408, the server answered a fresh request after.

Also fixed, found by the battery: `a_realtime_subscribe` never
returned the sub id its frozen header promises (the C-API had no
callers until now — the wire path drives ws_subscribe_full directly
and is untouched).

## ITEM 74 — RELEASE SIGNING

Ed25519 detached signatures in the minisign-shaped container
(`alecto-bench keygen/sign/verify/fingerprint` — the in-tree RFC 8032;
the one documented variance: the key-id is sha256(pk)[0:2], minisign's
BLAKE2b not being in-tree per the zero-dep law). The trusted comment
carries the global signature (Ed25519 over comment ‖ file signature).
`scripts/release-sign.sh` builds the tarball, signs, DOGFOODS
(verify rc=0), proves the tamper leg (rc=1), and emits the
fingerprint for `docs/reference/RELEASE-SIGNING.md` (the production
fingerprint: PENDING-RELEASE until the first tagged tarball ships).
The battery drives the REAL binary end-to-end — and caught its own
flaky tamper leg (the sed could no-op on a base64 line with no 'A';
the first char of the sig line is always 'E', so the flip is now
deterministic).

## GATES (every number re-verified at the final tree)

| Gate | Number |
|------|--------|
| selftest | 15/15 |
| test_tx (byte-identity) | 7,859,429/7,859,429 |
| test_audit | 991/991 (seeds 31337/777/12345/999) |
| test_fuzz_wire | 300,035/300,035 |
| test_dos_perimeter | 130/130 (12 consecutive seeds) |
| test_errors (grown) | 500/500 |
| test_ingress | 71,052/71,052 |
| test_operability | 383/383 |
| test_pgwire_prod | 4,857/4,857 |
| test_realtime_sync | 339/339 |
| THE CAMPAIGN (ASan+UBSan) | 225,000,105 iterations, zero aborts, zero leaks |
| audit-tests / audit-knobs | green / green |
| the release script (real tarball) | sign → verify rc=0 → tamper rc=1 → fingerprint |

## CENSUS DISPOSITION + HONEST ATTRIBUTION

- **E0012** exists natively (A_EID_PROTOCOL_VIOLATION, 08P01) — the
  brief's "may not exist" resolved by grep; no new catalog row was
  needed and the E0031 reservation was not crossed.
- **pgwire.c** carries surgical additive insertions (135/0): the auth
  lockout + audit event sources. It is not on the do-not-touch list
  and SEC-2's items are landed; the report states it plainly.
- **W1D_TEARDUMP** (engine-60, c3915e1) landed UNCLASSIFIED — the
  audit-knobs gate fails on the MAIN TREE at this clone's base. Closed
  as DEBUG with attribution in f95012d; the wave flags it for the
  census.
- The DoS caps default OFF per the byte-identity law; the 24h soak
  gate remains the operator's standing run — this clone's campaign is
  bounded and reported as such.
- The audit store's auth.c-side event sources (apikey creation in
  auth.c) remain the harvest/seam follow-up — auth.c is SEC-2's
  landed file; pgwire's session bind covers the scoped-grant class.
