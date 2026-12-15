# Security disclosure policy (w-sec item 76)

The process behind the repository's [security.txt](../../security.txt).
The `v0.0.1-prealpha` tree (2026-12-15).

## Responsible party

The Licensor named in [LICENSE](../../LICENSE): Inan (the Alecto author),
sole proprietor, operating under trade license issued by Netrakona
Municipality, Bangladesh.

## Contact

`security.txt` carries the documented contact placeholder
`mailto:security@alecto.invalid`. The repository publishes no real
contact address at this tree, and `.invalid` is reserved by RFC 2606,
so the placeholder cannot deliver mail to a third party. Replace the
placeholder in [security.txt](../../security.txt) and here when the
Licensor pins a real channel — the same pending-value discipline as the
`PENDING-RELEASE` fingerprint in
[RELEASE-SIGNING.md](../reference/RELEASE-SIGNING.md).

## Scope

- In-tree software at this tag: the daemon, libraries, binaries,
  scripts, and docs.
- In scope classes: authentication and authorization bypass, memory
  safety in the parsers and engine, crypto implementation defects
  against the disclosed standards, secret disclosure in logs/errors,
  RLS leak channels, audit-chain verification defects, release-signing
  verification defects, DoS control bypasses.
- Out of tree by design (the W-SEC NO-list): TLS/X.509 termination
  (external proxy), KMS integration, WebAuthn/passkeys in the daemon,
  compliance certification, ML anomaly/IDS detection. No hosted
  service exists to test; the LICENSE's Additional Use Grant restricts
  offering Alecto itself as a hosted/managed database service.
- Do not test instances or data you do not own or have written
  permission to test. Research on your own deployment is welcome.

## Process

1. Report privately to the contact above. Include the tree/tag or
   commit, the affected surface, a reproduction, and the impact.
2. Do not open a public issue or publish details before triage and a
   fix or mitigation.
3. Triage, fix, and coordinated disclosure are best-effort; there is
   no bug-bounty program and no response-time SLA is claimed.
4. Release artifacts are signed; verify them per
   [RELEASE-SIGNING.md](../reference/RELEASE-SIGNING.md) before
   reporting a suspected supply-chain issue.

## The security docs set

- [threat-model.md](threat-model.md) — the STRIDE map, each threat →
  control → gate.
- [crypto.md](crypto.md) — the crypto disclosure: hand-rolled
  primitives, RFC vectors, residual timing channels, staged PQ path.
- [hardening.md](hardening.md) — the hardening reference: systemd
  directives (and the illegal JIT conflict), the
  auth-required-by-default doctrine, security env knobs.
- [security.txt](../../security.txt) — the machine-readable contact
  and expiry.
