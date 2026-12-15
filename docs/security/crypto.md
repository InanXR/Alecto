# Crypto disclosure (w-sec item 76)

Explanation page. The `v0.0.1-prealpha` tree (2026-12-15).
what it is verified against, what is residual, and what is staged.
The threat map is [threat-model.md](threat-model.md); the machinery
reference is [hardening.md](hardening.md); the frozen plan is
[V0.0.2-PLAN.md](../design/V0.0.2-PLAN.md).

## The law and the lineage

Alecto is C17 and libc only — no TLS library, no crypto library, no
third-party code. That makes every primitive an audit obligation, so
the rule is: implement exactly the named RFC / FIPS algorithm, keep
the operations that touch secrets constant-time by construction, and
pin every implementation to official vectors shared between the
battery and the daemon's boot self-test.

Hand-rolling **Noise** is safe where hand-rolling TLS is not. The
citation is Noise* (IEEE S&P 2022): formally verified C
implementations for all 59 patterns. Alecto does not ship a generic
Noise library: it implements exactly the two patterns the transport
needs (`Noise_IK_25519_ChaChaPoly_SHA256` and
`Noise_XX_25519_ChaChaPoly_SHA256`) as spec-shaped, hard-coded message
flows — no PSK parser, no token interpreter, no in-band rekey (the
transport re-handshakes on an epoch restart), no out-of-order payload
support, empty prologue. Every DH refusal fails closed. The handshake and the four post-split transport messages are
verified byte-for-byte against the official cacophony corpus
(`tests/security/test_noise.c`).

TLS / X.509 is explicitly a W-SEC NO-list row: X.509 and ASN.1 parsing
is dependency-grade attack surface. Alecto-native paths use Noise;
PostgreSQL-native clients needing standard TLS terminate at stunnel or
nginx (documented, not implemented in tree).

## The in-tree primitives and their vectors

The single-source vector set is `include/crypto_kat.h`; the battery is
`tests/security/test_crypto_rls.c` (125/125); the boot self-test is
`src/util/crypto_selftest.c` (`a_crypto_selftest`). Both include the
same header — drift between the boot test and the battery is a compile
error.

| Primitive | Standard | Official vectors (KAT header + battery) |
| --- | --- | --- |
| SHA-256 | FIPS 180-4 §6.2 | `abc`, empty, two-block 448-bit (shared KAT); battery adds 10⁶ `a` streamed, streaming-equals-one-shot sweeps |
| SHA-512 | FIPS 180-4 §6.4 | internal only, feeds Ed25519 |
| HMAC-SHA-256 | RFC 2104 | RFC 4231 test cases 1 and 2 (shared KAT); battery adds case 6 (131-byte key), streaming equals one-shot |
| PBKDF2-HMAC-SHA-256 | RFC 8018 §5.2 | c=1 and c=4096 (shared KAT); battery adds c=2, 40-byte multi-block, c=0 edge |
| SCRAM-SHA-256 chain | RFC 7677 / RFC 5802 §3 | RFC 7677 §3 example (`user` / `pencil`, i=4096): SaltedPassword, ClientKey, StoredKey, ClientProof; server verify accepts the RFC proof and rejects bad proof / wrong auth message; server signature checked on the RFC 5802 chain |
| Ed25519 | RFC 8032 §5.1 | §7.1 TEST 1 keypair + empty-message signature (shared KAT); battery adds TEST 2/3, 100 seeded roundtrips, determinism, tamper, non-canonical S=L / L+1, invalid point (y ≥ p, y = p, p+1), sign-time pub mismatch |
| X25519 | RFC 7748 §5 | §5.2 vector 1 + §6.1 Alice/Bob keys and shared secret (shared KAT); battery adds §5.2 vector 2, 1,000-round iterated vector, both-side DH symmetry, small-order refusals (u=0, u=1), 200 seeded roundtrips |
| ChaCha20-Poly1305 AEAD | RFC 8439 §2.3, §2.4, §2.5, §2.8 | §2.8.2 example: ciphertext, tag, open (shared KAT); battery adds seeded roundtrips with edge lengths, tamper rejection (ct / aad / tag) |
| Constant-time utilities | — | `a_ct_equal` word-wise XOR accumulate, `a_ct_zero` volatile scrub; seeded sweeps and empty-buffer check |
| RLS policy engine | — | parse / eval truth table, all six comparators, precedence, encode/decode roundtrips, 10,000-policy property soak (inside `test_crypto_rls`) |

Boot self-test (`a_crypto_selftest`, item 73): SHA-256, HMAC, PBKDF2,
the SCRAM chain, Ed25519 sign/verify, ChaCha20-Poly1305 seal/open and
X25519 are checked in that order at daemon startup — before env, logs,
or node exist. The first mismatch names the primitive and returns
`A_ERR_CORRUPT`; `cmd/alectod.c` prints the cataloged refusal
(ALECTO-E0018, XX001) and exits 3. The injection knob
`ALECTO_SELFTEST_BREAK=<primitive>` forces each failure; the battery
sweeps all seven, and `smoke-single-node` phase 3 boots the real
binary under it. Gates: `test_crypto_rls` 125/125, `smoke-single-node`
3/3 phases, `alecto-sim selftest` 15/15.

## Implementation notes (what the code does)

- **Ed25519**: 10-limb radix 2^25.5 signed 64-bit field arithmetic
  (ref10 layout, portable C17 — no `__int128`, which the `-pedantic`
  law forbids). Fixed 256-step double-and-add ladder with masked point
  selection; scalar reduction mod L is a fixed 512-step shift/subtract
  with masked conditional subtracts. No secret-indexed table walks.
- **X25519**: Montgomery ladder over the same Curve25519 field as
  Ed25519 (the birational twin reuse), branchless `cswap`, all-zero
  output refused — RFC 7748's MAY promoted to MUST by the Noise DH
  law.
- **ChaCha20 / Poly1305**: pure data-flow, portable scalar (26-bit
  Poly1305 limbs because there is no `__int128`; no AES-NI because one
  codebase must run on x86 and ARM). No table lookups indexed by
  secrets.
- **Constant-time utilities**: `a_ct_equal` compares in 8-byte words
  with a branchless fold; `a_ct_zero` scrubs through a volatile pointer
  so the compiler cannot elide it. Crypto contexts are caller-stack;
  `crypto.c` performs no allocation.
- **Noise transport** (`noise.c`, `transport.c`): `SymmetricState` /
  `HKDF` / `MixKey` / `MixHash`; six hard-coded IK / XX message flows;
  Split per `HKDF(ck, zerolen)`; every DATA-class payload sealed under
  per-direction split keys; positional nonces (out-of-order delivery
  fails its tag by construction); the handshake rides the stream's own
  sequence machinery as `PM_NOISE_HS`; duplicate handshake replay is
  idempotent; epoch restarts re-key. Unarmed transport is byte-identical
  (`test_tx` 7,859,429/7,859,429, `test_transport_mux` 17/17).
  Daemon config: `cluster-static-key` and `cluster-peer-key-<id>`
  (64 hex chars, validated; `--print-config` redacts key material; the
  key is scrubbed with `a_ct_zero` after arming). The transport is
  opt-in: an empty `cluster-static-key` keeps the plaintext transport.
- **At-rest encryption, TDE-lite** (`pool.c` / `pool.h`): ChaCha20-
  Poly1305 per pool block. Container: 16-byte plaintext head (family
  magic, `kver`, `ptlen`, the pool's global seal counter `wctr`) plus
  ciphertext and tag; nonce `LE32(block) ‖ LE64(wctr)` with a strictly
  monotonic counter so `(block, wctr)` is never reused. Seal happens at
  `slot_flush` — plaintext never reaches `file_write` (the no-plaintext
  law is structural); open at `pool_load`, where a tag refusal is
  `A_ERR_CORRUPT` / E0018, never a wrong read. The full-page-write
  image path seals identically. Envelope: a random per-file DEK is
  wrapped under the operator KEK in the sidecar `crypt.aek` (`AEK1`,
  HMAC-domain-separated wrap key); `a_pool_kek_rotate` re-wraps with
  zero page rewrites; a wrong KEK refuses loudly. Fresh-file law:
  arming a data-bearing file refuses (a mixed file would leak); reopen
  arms via the sidecar. Plaintext by the format's own law: the
  double-buffered meta slots and the sidecar container. Every pool
  block numbered ≥ 2 is sealed; armed vpage continuation cap is 4056
  with a 12-byte head-gap reserve; blob chunks are pool rows and seal
  automatically.
  Gate: `test_tde` 9/9 (container magics, no-plaintext law, corrupt-tag
  refusal, envelope, encrypted backup, 4000-key B+tree churn).
- **Release signing**: Ed25519 detached signatures in the minisign
  container (`alecto-bench keygen/sign/verify/fingerprint`). One
  documented variance: the 2-byte key id is `SHA-256(pk)[0:2]`,
  because minisign uses BLAKE2b which is not in this tree. The key
  policy, container layout, fingerprint and verification commands live
  in [RELEASE-SIGNING.md](../reference/RELEASE-SIGNING.md) — the
  single source. Gate: `test_dos_perimeter` 130/130 section 10 and
  `scripts/release/release-sign.sh`.

## Costs, measured honestly

Measurements are from the development laptop (i5-1135G7, 8 GB RAM,
Seagate ST1000LM035 SMR HDD) at this tree; the battery pins the
envelopes.

- **Noise**: marginal crypto 26–31 µs per 3784 B frame (raw primitive
  pair 29.8 µs at `-O2`). SEC-4's `test_noise` run printed plain
  6.29 µs/frame, sealed 33.86 µs/frame, marginal 27.57 µs/frame; pack-16
  amortized 1.72 µs CPU/write = 17.2% of the 10 µs write budget — the
  strict 10% gate misses, mechanism named (portable-scalar ChaChaPoly:
  no `__int128`, no AES-NI). System throughput holds: crypto CPU
  ceiling ≈ 580K writes/s vs the 150K/s Part-E durable target (the
  fsync-bound write path overlaps crypto inside flush waits); the
  battery enforces the 3× margin and a 35 µs envelope.
- **TDE-lite**: marginal seal 13–19 µs per ~4034 B page = 379–440% of
  the plain sim flush (strict <10% gate misses, same mechanism);
  sustained flush ceiling ~52–76K pages/s vs the 150K writes/s × ~3 COW
  page envelope. The latency reading holds: the commit's critical
  section is the WAL fsync; sealing rides the paced cleaner.

## Residual timing channels (documented, not claimed closed)

- **Secret comparisons** (`src/auth/auth.c` header is the named
  ct-audit): four secret-material compare sites were converted to
  `a_ct_equal` (refresh issue overlay, refresh use overlay and durable
  row, API-key re-draw probe); four were verified already constant-time
  (password check, API-key verify, SCRAM server verify, guardrail
  provenance probe); public/wire-clear compares (usernames, SCRAM
  nonces, JWT format prefixes, forbidden-table lists) are dispositioned
  as non-secret. The evidence is a code audit plus the battery
  (`test_secret_hygiene` 45/45); there is no statistical constant-time
  measurement harness (dudect / ctgrind class) in this tree.
- **RLS predicate timing** (Rasin '24): the executor still scans
  forbidden rows and evaluates the policy per row, so wall time
  correlates with the physical table's row count; per-row evaluation is
  data-independent fixed u64 compares, but the total is row-count-
  dependent. Closure needs per-tenant physical isolation — staged.
  `test_rls_leak` 104/104 proves the residual exists and that the
  visible answer stays clean.
- **RLS constraint existence oracle**: a write colliding with a hidden
  row's key surfaces a constraint/existence error (the PG-documented
  tradeoff). Per-tenant key spaces are the staged closure;
  `test_rls_leak` 104/104 documents it.
- **Primitive implementation timing**: constant-time by construction
  (masked selection, fixed ladders, data-flow ciphers, word-wise
  compares), not formally verified; the signed arithmetic right shift
  in the field code is implementation-defined (gcc/clang floor
  division), documented in `crypto.c`. No compiler barrier claim.
- **Password work factor**: the auth store's PBKDF2 iteration count is
  4096 (`A_AUTH_PBKDF2_ITERS`, stored per row; the row format is
  compatible with raising it). `include/auth.h`'s ">=100k" comment is
  not the code's value — the auth.c header records the operator order
  that pinned 4096 for test speed. Raise it for production; the gate
  vectors use c=4096.

## Staged paths

- **Post-quantum**: 0.0.2 ships classical X25519 + ChaCha20-Poly1305 +
  SHA-256 only. The plan's beta path is NoisePQC++ (Aug '26) and the
  Go-1.24 / libp2p default of X25519MLKEM768; harvest-now-decrypt-later
  posture is therefore explicit: traffic captured today (and data at
  rest under the classical cipher) is classical-strength only. Because
  the Noise module hard-codes two patterns and the repo is zero-dep, a
  hybrid pattern (and an in-tree ML-KEM) is a spec-shaped addition,
  not a dependency swap. Not in this tree; no gate claims it.
- **AES-GCM**: pre-staged optional acceleration row for the two strict
  throughput misses (x86 AES-NI splits the one-codebase law); the
  battery pins the measured envelope so the staging lands against a
  number.
- **WAL-frame encryption, the backup verifier's encrypted walk, and
  the daemon open-chain key plumbing**: deferred with reasons in the
  item 66 commit (`wal.c` / `backup.c` / `db.c` were outside that
  wave's file partition; the pool API is the seam).
- **KMS adapter**: envelope pattern is the seam; the KEK stays
  operator-held. A KMS integration is a documented future, not a
  dependency.
- **TLS termination**: external (stunnel / nginx), per the W-SEC
  NO-list.

## Known gaps (no source edits by item 76)

- `include/auth.h` says ">=100k iterations" while `auth.c` defines
  `A_AUTH_PBKDF2_ITERS 4096`.
- `sys.audit_digest` is pending the harvest-union addendum; see
  [threat-model.md](threat-model.md).
