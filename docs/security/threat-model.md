# Threat model — STRIDE (w-sec item 76)

Explanation page. The `v0.0.1-prealpha` tree (2026-12-15, the 0.0.2 W-SEC
landing). Every threat named here maps to a control and to a gate
that exists in this tree, with the gate's landed number. The machinery
reference is [hardening.md](hardening.md); the crypto disclosure is
[crypto.md](crypto.md); the disclosure process is
[disclosure.md](disclosure.md). Error ids resolve in
[ERRORS.md](../reference/ERRORS.md); the frozen plan is
[V0.0.2-PLAN.md](../design/V0.0.2-PLAN.md).

## Scope and deployment reality

Assets: stored rows and pages, the WAL, credentials (SCRAM verifiers,
API-key digests, refresh tokens, tenant signing seeds), audit records,
release tarballs, availability.

Surfaces in this tree — read the code, not the aspiration:

- **`alectod`**: UDP cluster transport and the HTTP surface
  (`/health`, `/metrics`, catalog auto-CRUD). The shipped real env
  binds both to loopback (`src/storage/io/env.c`'s `a_env_real_new`,
  `real_send`, `env_tcp_listen`). Auto-CRUD is not RLS-gated in this
  tree (`src/net/http.c`'s header note) and there is no TLS in tree.
  The daemon does not open a pgwire listener and does not attach the
  realtime WS server in this tree (README's alpha boundary).
- **Library / embedding surfaces**: `a_pgwire_serve_authed` (SCRAM,
  auth-required doctrine, AST guardrails, audit events),
  `a_http_serve` + `a_realtime_attach` (DoS knobs, WS Origin, audit
  denials), `a_transport_arm_noise` / `a_transport_pin_noise`,
  the pool encryption API (`a_pool_encrypt*`), the audit store
  (`a_audit_open` / `a_audit_verify`), the crypto suite and its
  power-on KAT (`src/util/crypto.c`, `crypto_selftest.c`).
- **Trust boundaries**: client ↔ server (pgwire / HTTP), node ↔ node
  (UDP transport), process ↔ disk (data dir, WAL, `crypt.aek`
  sidecar, audit segments), operator ↔ config (0600 credential file,
  cluster keys, release key), build/CPU ↔ runtime (power-on KAT).

Honest boundaries (stated where each lands below):

- TLS / X.509 is a W-SEC NO-list row: not hand-rolled, not in tree.
  PG-native TLS terminates at a proxy (stunnel / nginx).
- Noise transport is opt-in: an empty `cluster-static-key` keeps the
  plaintext transport; unarmed is byte-identical to the pre-item tree.
- DoS caps and the auth lockout are env knobs, default OFF (the
  byte-identity law); the operator arms them.
- TDE-lite covers pool blocks. WAL-frame encryption, the backup
  verifier's encrypted walk, and the daemon open-chain key plumbing
  are deferred with reasons in the item 66 commit.
- The audit store is landed with the default-store seam; the daemon
  opens it at boot (`<dir>/audit/`, `ALECTO_AUDIT_OFF=1` escape) and
  `sys.audit_digest` is the fifth sysview (`catalog.c`
  `A_SV_NVIEWS 5`).
- The auth-required-by-default doctrine is enforced at
  `a_pgwire_serve_authed`. The daemon does not expose pgwire in this
  tree, so no daemon flag triggers E0027.
- HTTP auto-CRUD is not RLS-gated; the real env binds loopback only.
  the deploy guide states the one-host loopback shape
  by `env.c` (brokered in the SEC-4 wave report).
- PBKDF2 in the auth store uses 4096 iterations per row
  (`A_AUTH_PBKDF2_ITERS`, stored per row; raising it is
  format-compatible). The tenant Ed25519 signing seed is stored in the
  clear in catalog band row kind 57 (auth.c's documented v1 handoff);
  pool encryption covers it only when the pool is armed via the API
  (daemon plumbing deferred).
- RLS keeps two documented residuals: predicate timing and the
  constraint existence oracle.
- No compliance claims (SOC2 / ISO are processes); no KMS integration;
  no WebAuthn / passkeys in the daemon; no ML anomaly / IDS detection.

## S — Spoofing

| # | Threat | Control | Gate |
| --- | --- | --- | --- |
| S1 | Cluster peer impersonation / on-path MITM on UDP | Noise_ik / Noise_XX as `25519_ChaChaPoly_SHA256`; static X25519 keys pinned in config (`cluster-static-key`, `cluster-peer-key-<id>`); identity is key possession; a wrong pin fails closed (no session, no degraded keys); all-zero DH output refused | `test_noise` 6/6 (cacophony vectors, wrong-static MITM fail-closed, 10⁷-message AEAD fuzz) + `test_crypto_rls` 125/125 (RFC 7748 X25519 vectors) |
| S2 | Password guessing / credential spoofing on pgwire | SCRAM-SHA-256 (RFC 7677 / RFC 5802 chain); verifier tables hold SaltedPassword chains, plaintext is not representable; `a_ct_equal` on secret compares; A30 per-peer auth-failure lockout (`ALECTO_PG_AUTH_LOCKOUT_MS`) | `test_sec_auth` 191/191 + `test_dos_perimeter` 130/130 (lockout) + `test_secret_hygiene` 45/45 + `test_pgwire` 251,147/251,147 |
| S3 | Unauthenticated default exposure (MongoBleed class) | Auth-required-by-default: a non-loopback bind with zero verifier rows refuses before any socket exists (E0027); credential file refuses group/world bits or malformed lines (E0028); loopback keeps trust auth for development; every session on a credentialed serve demands SCRAM | `test_sec_auth` 191/191 (E0027 refusal, SCRAM over a real 0.0.0.0 serve, store bridge) + `test_secret_hygiene` 45/45 |
| S4 | Forged JWT, API key, or refresh token | Ed25519-signed JWT (EdDSA, fixed format-locked payload); API keys stored as SHA-256 digests; one-shot rotating refresh tokens; ct compares at the four converted sites | `test_auth_wasm` 347/347 + `test_secret_hygiene` 45/45 + `test_crypto_rls` 125/125 |
| S5 | Forged or tampered release tarball | Ed25519 detached signature in the minisign-shaped container; fingerprint pinning; dogfood verify (`rc=0`) and tamper leg (`rc=1`) in the release script | `test_dos_perimeter` 130/130 (section 10, release signing) + `test_crypto_rls` 125/125 (RFC 8032 Ed25519) + `scripts/release/release-sign.sh` |
| S6 | Malicious handshake / small-order DH input | X25519 all-zero-output refusal; Noise fails closed on every DH refusal and state misuse | `test_crypto_rls` 125/125 (small-order refusals) + `test_noise` 6/6 (MITM refusal loop) |

S1 boundary: opt-in — an empty `cluster-static-key` leaves the
transport unencrypted and byte-identical; no periodic rekey (epoch
restarts re-key). S3 boundary: enforced at the serve entry, not by the
daemon binary (no pgwire listener in this tree). S5 boundary: the
release fingerprint is `PENDING-RELEASE` until the first signed
tarball ([RELEASE-SIGNING.md](../reference/RELEASE-SIGNING.md)); the
minisign key-id derivation variance is documented there.

## T — Tampering

| # | Threat | Control | Gate |
| --- | --- | --- | --- |
| T1 | Page / data-at-rest tampering or bit rot | ChaCha20-Poly1305 per pool block (TDE-lite); nonce `LE32(block) ‖ LE64(wctr)` with a strictly monotonic seal counter; corrupt tag = `A_ERR_CORRUPT` / E0018; envelope DEK wrapped under the operator KEK (`AEK1` sidecar, HMAC-domain-separated wrap key); wrong KEK refuses; KEK rotation re-wraps with zero page rewrites; fresh-file law; plaintext never reaches `file_write` | `test_tde` 9/9 (no-plaintext law, corrupt-tag refusal, envelope, encrypted backup, 4000-key tree) |
| T2 | WAL record corruption / torn tail / torn sector | CRC32C per WAL record; recovery stops at the first CRC/length failure; torn tail truncates; COW writes dirty pages only to fresh blocks; double-buffered meta slots; E0018 / E0020 / E0021 | `alecto-sim selftest` 15/15 (CRC vectors + WAL crash cases) + `test_backup` 47/47 (torn-tail restore) + `test_tx` 7,859,429/7,859,429 (byte-identity) |
| T3 | In-flight frame tampering, replay, reorder | Noise AEAD per frame under per-direction split keys; positional nonces (out-of-order fails its tag by construction); CRC32C torn-wire tripwire; duplicate handshake replay idempotent; epoch restarts re-key | `test_noise` 6/6 (10⁷-message fuzz, 2,442 tamper probes all caught; lossy plane) + `test_transport_mux` 17/17 |
| T4 | Audit record modification, deletion, reorder, truncation | Hash chain `h_i = SHA-256(h_(i-1) ‖ entry_i)` from a fixed genesis; periodic digest anchors are chained entries (the chain covers its own writes); segment headers link the previous sealed head; retention trust-root boundary; fail-stop on a known-broken chain; torn-tail resume contract | `test_audit` 991/991 (tamper sweep over every field class, structural attacks, fail-stop, retention, determinism) |
| T5 | Malformed wire input / parser memory corruption | Pure parser state machines (HTTP, WS, pgwire); frozen length caps; illegal transitions classified E0012; zero-dep fuzz harnesses (3 parsers × 5 classes) under ASan+UBSan | `test_fuzz_wire` 300,038/300,038 + bounded campaign 225,000,105 iterations (zero aborts, zero leaks, `scripts/chaos/fuzz-campaign.sh`) + `test_ingress` 71,052/71,052 |
| T6 | Unauthorized data / DDL mutation through an agent key | AST-level statement-class wall (`read` / `write` / `ddl`, unknown kinds fail closed as `ddl`); forbidden-table list; per-statement row and byte budgets; rolling rate cap; E0029 / E0030 / E0010 | `test_agent_guard` 188/188 |
| T7 | Backup tampering or torn-tail restore | Encrypted-backup law (ciphertext copy + KEK restore + byte-identical rows); torn-tail backup frontier refuses the torn record | `test_tde` 9/9 + `test_backup` 47/47 |
| T8 | Broken build, compiler, or CPU computes wrong cryptography | Power-on KAT for every primitive runs first at daemon boot, before env/logs/node; first mismatch names the primitive; cataloged refusal E0018 and exit 3; vector set is one shared header (`crypto_kat.h`) — drift is a compile error | `test_crypto_rls` 125/125 (7-primitive injection sweep, single-source check) + `smoke-single-node` 3/3 phases + `alecto-sim selftest` 15/15 |

T1 boundary: pool-level only; WAL frames, the backup verifier's
encrypted walk, and the daemon open-chain key plumbing are deferred;
the double-buffered meta slots and the sidecar container are plaintext
by the format's own law. T3 boundary: opt-in. T4 boundary: the store
is a library plus seam; the daemon does not install a default store in
this tree; `sys.audit_digest` is a pending addendum. The honest limit:
an attacker who can rewrite the whole file and every anchor copy is
outside the claim (no external-ledger claim). T5 boundary: the
sanitizer campaign was bounded (225,000,105 iterations), not the 24h
standing soak.

## R — Repudiation

| # | Threat | Control | Gate |
| --- | --- | --- | --- |
| R1 | Denying an auth event, DDL statement, scope grant, or perimeter denial | Append-only hash-chained audit store with event classes AUTH_LOGIN / AUTH_FAIL / DDL / SCOPE_GRANT / DENIAL / ANCHOR; fixed-field canonical encoding; caller-supplied clock (deterministic); event sources landed in pgwire (auth outcomes, DDL, scope bind), http and ws denial paths; retention knobs | `test_audit` 991/991 |
| R2 | Tampering with the audit trail's own anchors | Anchors are themselves chained entries; cadence is seq-based, never wall-clock; identical streams produce identical heads across process splits | `test_audit` 991/991 |
| R3 | Repudiating a released artifact | Signed tarball + checksum + trusted-comment global signature; fingerprint pinning; dogfood verification and tamper leg | `test_dos_perimeter` 130/130 (section 10) + `scripts/release/release-sign.sh` |

R1 boundary: no production opener installs the default audit store in
this tree, so daemon emissions are no-ops until wired; the store's own
gate is `test_audit`. R3 boundary: the fingerprint is
`PENDING-RELEASE` until the first tarball ships.

## I — Information disclosure

| # | Threat | Control | Gate |
| --- | --- | --- | --- |
| I1 | Cross-tenant row inference through RLS leak channels | RLS policies fail closed on NULL claims; claim-referencing scans suppress EXPLAIN selectivity estimates on both renderers (PG CVE-2019-10130 class); plan shape is claim-independent; ANALYZE row counts are post-RLS; error text names only global catalog objects. Residuals documented: predicate timing (Rasin '24) and the constraint existence oracle | `test_rls_leak` 104/104 + `test_crypto_rls` 125/125 (RLS truth table + 10k-policy soak) + `test_sim_sec` 9,004/9,004 |
| I2 | Plaintext at rest on disk | TDE-lite AEAD per pool block; structural no-plaintext law at `slot_flush`; FPW images sealed; blob chunks are pool rows; envelope DEK under operator KEK; fresh-file law | `test_tde` 9/9 |
| I3 | Cluster wire eavesdropping | Noise transport (IK / XX), per-direction split keys, opt-in via pinned static keys | `test_noise` 6/6 + `test_transport_mux` 17/17 |
| I4 | Client wire eavesdropping (pgwire / HTTP) | No TLS in tree by the W-SEC NO-list; documented control is TLS termination at stunnel / nginx; the shipped real env binds loopback; pgwire is not exposed by the daemon in this tree | `test_fuzz_wire` 300,038/300,038 (wire parser boundary); no in-tree gate claims confidentiality |
| I5 | Secret leakage in logs, errors, or debug surfaces | Never-plaintext law (verifiers only in store and 0600 file); ct-comparison audit; grep-law over 11 secret renderings across fault paths with `ALECTO_ERR_DEBUG` armed (zero hits on JSON contract, debug line, `[aerr]` surface); env-var caveat: credentials are never passed by environment | `test_secret_hygiene` 45/45 + `test_errors` 1,798/1,798 + `test_auth_wasm` 347/347 |
| I6 | RLS residuals becoming attribution channels | Documented honestly in `rls.c`'s census; the battery proves the residual exists while the visible answer stays clean; per-tenant physical isolation / key spaces are the staged closure | `test_rls_leak` 104/104 |

I2 boundary: WAL frames and the backup verifier's encrypted walk are
deferred; the tenant signing seed sits clear in catalog band row kind
57 unless the pool is armed via the API. I3 boundary: opt-in; unarmed
is plaintext. I4 boundary: confidentiality of the client wire is a
deployment control, not an in-tree claim.

## D — Denial of service

| # | Threat | Control | Gate |
| --- | --- | --- | --- |
| D1 | Slowloris / connection exhaustion | HTTP head and body receive timeouts (408 + close), idle keep-alive reap, per-IP concurrent session cap refused at accept; frozen parser caps (HTTP head 8 KiB, body 16 MiB; WS payload 1 MiB, 4096 conns, 8 MiB out); session caps (HTTP 256, pgwire 4096); denial audit events | `test_dos_perimeter` 130/130 (5K-socket storm in 20 waves: bounded, timed out, alive) + `test_fuzz_wire` 300,038/300,038 |
| D2 | Authentication brute force | A30 per-peer lockout over a bounded 64-slot table, refused at accept before any session allocation, cleared on the peer's successful login; `ALECTO_PG_AUTH_LOCKOUT_MS` | `test_dos_perimeter` 130/130 + `test_sec_auth` 191/191 |
| D3 | Cross-site WebSocket hijacking (CSWSH) | `ALECTO_WS_ORIGIN` allowlist on upgrade (exact origins and `.host-suffix` entries); wrong origin answers 403 + E0012 and an audit DENIAL; missing Origin passes (non-browser clients ride the RLS / claims path) | `test_dos_perimeter` 130/130 |
| D4 | Expensive WS subscribe / replay-window abuse | `ALECTO_WS_STMT_MAX` statement cost cap on the subscribe SQL; refusal is an audit DENIAL | `test_dos_perimeter` 130/130 |
| D5 | Tenant or agent resource exhaustion | Per-tenant QPS token bucket and storage quota at admission; per-key statement rate cap and row/byte budgets charged before a row ships (E0010 with wait-retry) | `test_auth_wasm` 347/347 + `test_sim_sec` 9,004/9,004 + `test_agent_guard` 188/188 |
| D6 | Audit log growth / disk exhaustion | Retention knobs `ALECTO_AUDIT_SEG_MAX` (64..1M entries, default 1024) and `ALECTO_AUDIT_RETAIN_SEGS` (0 = keep all); sealed-segment rollover with the trust-root boundary | `test_audit` 991/991 |

D1 boundary: every DoS cap is an env knob defaulting OFF
(byte-identity law); the operator arms it ([hardening.md](hardening.md)
is the knob reference). D3/D4 boundary: the realtime server is a
library attach (`a_realtime_attach`), not daemon-wired in this tree.

## E — Elevation of privilege

| # | Threat | Control | Gate |
| --- | --- | --- | --- |
| E1 | API-key scope escalation (read key attempting write or DDL) | Scope mask (READ / WRITE / ADMIN) plus a durable per-key guardrail profile: AST class mask, forbidden tables, row/byte budgets, rate cap; absent profile falls back to the scope-mask wall; E0029 / E0030 | `test_agent_guard` 188/188 + `test_auth_wasm` 347/347 + `test_sec_auth` 191/191 |
| E2 | Prompt-injection-driven escalation (hostile document orders DDL / exfiltration) | Deterministic parse-tree wall, no LLM or judge in the loop; injection simulation obeys the document verbatim: 6 class denials + 1 forbidden-table denial, the benign SELECT answers, DB verified unchanged | `test_agent_guard` 188/188 |
| E3 | Claim spoofing / RLS bypass | Claims ride every plan build; a verified API key binds to the session as an RLS principal (`a_pgwire_session_key`); RLS fails closed with NULL claims; plan shape claim-independent | `test_rls_leak` 104/104 + `test_crypto_rls` 125/125 + `test_agent_guard` 188/188 + `test_sim_sec` 9,004/9,004 |
| E4 | Credential theft leading to account takeover | Verifier-only storage; ct compares on secret material; one-shot rotating refresh tokens; SHA-256 API-key digests; 0600 credential file (E0028); lockout | `test_secret_hygiene` 45/45 + `test_auth_wasm` 347/347 + `test_sec_auth` 191/191 |
| E5 | Unauthorized schema change (DDL) | DDL is its own AST class and needs the `ddl` class grant; DDL statements emit an audit event; E0029 | `test_agent_guard` 188/188 + `test_audit` 991/991 |

E4 boundary: PBKDF2 work factor 100000 default (per-row stored count honored); the signing seed
lives clear in band row kind 57 (v1 handoff); the pool-encryption
protection of it requires arming via the API (daemon plumbing
deferred).

## Gate index

Counts are the landed-wave gate numbers at `the v0.0.1-prealpha tree`. SEC-4 re-ran the
marked gates at this tree on 2026-12-15; the others are the numbers in
the landing commits and the SEC-3 wave report
([wsec-SEC3-report.md](../waves/wsec-SEC3-report.md)).

| Gate | Number | Proves | SEC-4 run |
| --- | --- | --- | --- |
| `test_crypto_rls` | 125/125 | RFC/FIPS KATs, X25519, ct utilities, power-on self-test + injection sweep, RLS truth table + 10k soak | yes |
| `test_noise` | 6/6 | cacophony vectors, MITM fail-closed, 10⁷ AEAD fuzz, lossy session, throughput envelope | yes |
| `test_tde` | 9/9 | at-rest container, no-plaintext law, corrupt-tag refusal, envelope, encrypted backup, 4000-key tree | yes |
| `test_sec_auth` | 191/191 | cred-file law, store bridge, E0027 doctrine, loopback identity, SCRAM on 0.0.0.0 | yes |
| `test_agent_guard` | 188/188 | AST classifier, durable profiles, injection simulation, budgets/rate, claims bridge | yes |
| `test_rls_leak` | 104/104 | six leak channels: four closed, two documented residuals | yes |
| `test_secret_hygiene` | 45/45 | ct-sweep sanity + grep-law over 11 secret renderings across fault paths | yes |
| `test_audit` | 991/991 | hash chain, tamper sweep, structural attacks, fail-stop, retention, determinism | yes |
| `test_fuzz_wire` | 300,038/300,038 | three parser harnesses × five classes, E0012 law | yes |
| `test_dos_perimeter` | 130/130 | slowloris storm, timeouts, caps, Origin, statement cap, lockout, release signing | yes |
| `alecto-sim selftest` | 15/15 | CRC vectors, WAL crash cases, recovery, JIT equivalence, raft, checker teeth | yes |
| `test_pgwire` | 251,147/251,147 | pgwire wire byte-identity | no |
| `test_pgwire_prod` | 4,857/4,857 | production pgwire battery | no |
| `test_auth_wasm` | 347/347 | auth engine, tokens, keys, quotas | no |
| `test_sim_sec` | 9,004/9,004 | security chaos workload (leak=0, viol=0) | no |
| `test_errors` | 1,798/1,798 | error catalog, style law, docs coverage | yes |
| `test_ingress` | 71,052/71,052 | ingress battery | no |
| `test_operability` | 420/420 | operability surface | no |
| `test_realtime_sync` | 339/339 | realtime sync battery | no |
| `test_transport_mux` | 17/17 | transport multiplexing, unarmed byte-identity | no |
| `test_backup` | 47/47 | backup/restore including torn tail | no |
| `test_tx` | 7,859,429/7,859,429 | behavior-neutrality / byte-identity | no |
| `smoke-single-node` | 3/3 phases | daemon lifecycle + the power-on refusal leg | no |
| fuzz campaign | 225,000,105 iterations | bounded ASan+UBSan campaign: zero aborts, zero leaks | no |
| `audit-tests` / `audit-knobs` | green | every test wired, every env knob classified | no |

## Known gaps and brokered discrepancies

Documented honestly; resolved items are marked closed with their wave.

- **Closed (O-2 / SEC-3 harvest):** `sys.audit_digest` is the fifth
  sysview (`catalog.c` `A_SV_NVIEWS 5`); the daemon opens the default
  audit store at boot (`<dir>/audit/`, `ALECTO_AUDIT_OFF=1` escape);
  the CLI-over-file precedence is fixed; the PBKDF2 floor is
  `A_AUTH_PBKDF2_ITERS 100000` (per-row stored iters honored); the
  stale SCRAM comments were corrected; `--print-config` lists the
  `[cluster-encryption]` keys.
- `--print-config` emits key-material lines as comments (the secret
  never prints; the redacted placeholder is not a valid key), so a
  config with cluster keys set must carry those lines by hand —
  documented in [hardening.md](hardening.md) and
  [config.md](../reference/config.md).
- The shipped real env binds UDP/TCP to loopback
  (`src/storage/io/env.c`); [deploy-3node.md](../how-to/deploy-3node.md)
  states the one-host loopback shape.
- The plan's item 67 gate says "fresh daemon on 0.0.0.0 → E-class
  refusal"; the landed enforcement is at `a_pgwire_serve_authed`
  (`test_sec_auth`), not an `alectod` flag (the daemon has no pgwire
  listener in this tree).
- Item 66's deferred pieces: WAL-frame encryption, the backup
  verifier's encrypted walk, the daemon open-chain key plumbing.
