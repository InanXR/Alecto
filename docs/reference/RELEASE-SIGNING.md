# Release signing (w-sec item 74)

Every Alecto release tarball carries an **Ed25519 detached signature** in
a minisign-shaped container, produced and verified by `alecto-bench`
itself — the same binary the benchmarks run on, using the in-tree
crypto (`src/util/crypto.c`'s RFC 8032 implementation; zero external
dependencies, per the repo's law).

## Verify a release

```sh
alecto-bench verify alecto-<version>.tar.gz \
                   alecto-<version>.tar.gz.minisig \
                   alecto-release.pub
```

Exit code `0` — the tarball is byte-for-byte the one that was signed,
and the trusted comment's global signature checks. Exit code `1` —
anything else: a modified file, a modified signature, a mismatched key,
or a malformed container. There is no "partially valid".

## The container

The files are minisign's own layout (field widths per
jedisct1/minisign):

- **`<name>.pub`** — one `untrusted comment:` line, then a base64 line
  decoding to `[sig_alg "Ed" (2 bytes)][key_id (2)][public key (32)]`.
- **`<name>.minisig`** — the `untrusted comment:` line, a base64 line
  decoding to `[sig_alg (2)][key_id (2)][signature (64)]`, then a
  `trusted comment:` line, then a base64 line decoding to the 64-byte
  **global signature**: Ed25519 over (trusted comment bytes ‖ the
  64-byte file signature).

One documented variance: minisign derives the 2-byte `key_id` with
BLAKE2b, which is not in this tree (the zero-dependency law). Alecto
derives it as the first two bytes of **SHA-256(public key)**. The
signature itself is exact RFC 8032 Ed25519 — it verifies under the
standard minisign mathematics; only the key-id derivation differs, so
third-party minisign binaries will not read Alecto keys unmodified.
Use `alecto-bench verify` (or read the container and apply any Ed25519
implementation to the 68-byte blob).

## Key policy

- **Generation, offline:**
  `alecto-bench keygen <64-hex-char-seed> release` writes
  `release.key` (secret — never committed, never on a networked
  machine) and `release.pub`. The seed is 256 bits of entropy from a
  source you trust (e.g. `head -c32 /dev/urandom | xxd -p -c64`).
- **The one fingerprint to pin:** `alecto-bench fingerprint release.pub`
  prints `sha256:<64 hex>` — the SHA-256 of the 32-byte public key.
  That fingerprint is the value this page pins at every release.
- **Rotation:** a new keypair plus a signed statement from the old key;
  the old fingerprint stays pinned below as history.

## The release fingerprint

**PENDING-RELEASE** — pinned here the day the first signed tarball
ships (`scripts/release/release-sign.sh` prints it; the release process is:
`ALECTO_SECRET_KEY=release.key scripts/release/release-sign.sh v0.0.1-prealpha`,
which signs, dogfood-verifies, proves the tamper leg fails, and emits
the fingerprint).

## The signing flow (the dogfood gate)

`scripts/release/release-sign.sh <version>`:

1. `git archive` builds the tarball from `HEAD`;
2. `sha256sum` records the checksum alongside;
3. `alecto-bench sign` writes the `.minisig` (Ed25519 over the tarball
   bytes + the trusted comment's global signature);
4. `alecto-bench verify` must return `0` — the shipped binary verifying
   the shipped artifact;
5. a tampered copy of the tarball must fail verification (`rc=1`) —
   the negative leg is part of the release gate, not an afterthought.

The same two legs run in the battery: `test_dos_perimeter`'s
release-signing section drives the real `bin/alecto-bench`
subcommands end-to-end (sign → verify `rc=0`; tampered file, tampered
signature, and a mismatched key each refuse with `rc=1`).

Security context: the crypto disclosure is
[crypto.md](../security/crypto.md); the spoofing/tampering rows of the
threat model are [threat-model.md](../security/threat-model.md); the
disclosure process is [disclosure.md](../security/disclosure.md).
