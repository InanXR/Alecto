# Security policy

Report vulnerabilities privately through the process in
[docs/security/disclosure.md](docs/security/disclosure.md). The
machine-readable contact and expiry live in
[security.txt](security.txt); the contact is currently the documented
RFC 2606 `.invalid` placeholder until the Licensor pins a real channel.

Do not open a public issue or publish details before triage and a fix
or mitigation. Include the tree/tag or commit, the affected surface, a
reproduction, and the impact. There is no bug-bounty program and no
response-time SLA is claimed.

Scope and out-of-scope classes are in
[docs/security/disclosure.md](docs/security/disclosure.md). The
security documentation set:

- [docs/security/threat-model.md](docs/security/threat-model.md) — the
  STRIDE map (every named threat maps to a running gate)
- [docs/security/crypto.md](docs/security/crypto.md) — the crypto
  disclosure (in-tree primitives, RFC vectors, residual timing
  channels, staged post-quantum path)
- [docs/security/hardening.md](docs/security/hardening.md) — systemd
  directives (and the illegal JIT conflict), auth-required-by-default,
  security env knobs and frozen caps, the audit store, the power-on
  self-test, secret hygiene
- [docs/security/disclosure.md](docs/security/disclosure.md) — the
  disclosure process
- [security.txt](security.txt) — machine-readable contact/expiry

Release artifacts are signed; verify them per
[docs/reference/RELEASE-SIGNING.md](docs/reference/RELEASE-SIGNING.md)
before reporting a suspected supply-chain issue.
