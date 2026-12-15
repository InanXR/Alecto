# Configuration reference

The single source for every `alectod` key. The authoritative generator
is the binary itself — `bin/alectod --print-config` prints this table
as a valid, commented file — and the CLI wins over the file (the load
order is defaults → file → CLI; O-2's broker fix made the CLI apply
after the file, correcting the inverted precedence documented in the
alpha).

## The boot law (0.0.2)

The daemon OPENS the hash-chained audit store at boot
(`<dir>/audit/`, w-sec item 70's segment format): every perimeter
emission (auth outcomes, DDL, scope grants, denials) lands in the
chain and `sys.audit_digest` has a live head to read. An unwritable
audit directory is FATAL at boot — an audit sink that cannot write is
a posture lie, not a degraded mode. `ALECTO_AUDIT_OFF=1` skips the
store explicitly (the dev/single-box escape hatch; the knob is
classified AXIS in the audit-knobs table).

The daemon also runs the power-on crypto self-test first: a KAT
mismatch prints the cataloged refusal (ALECTO-E0018, XX001) naming the
primitive and exits 3.

## `[node]`

| key | type | default | meaning |
| --- | --- | --- | --- |
| `dir` | path | `alecto-data` | the data directory (one per node, never shared) |
| `id` | u32 | 0 | this node's id; ids are 0..peers-1 |
| `peers` | u32 | 1 | cluster size |
| `groups` | u32 | 2 | Raft shard groups |
| `port-base` | u16 | 7300 | UDP transport: node i listens on port-base + i |
| `http-port` | u16 | 0 | HTTP surface port (0 = no /health, /metrics, CRUD); <1024 needs root |
| `ckpt-ms` | u32 | 5000 | checkpoint cadence in milliseconds |

## `[log]`

| key | type | default | meaning |
| --- | --- | --- | --- |
| `log-level` | enum | info | filter floor: debug, info, warn, error, fatal |
| `log-json` | on/off | off | on = JSON-lines for aggregation |
| `log-path` | path | (empty) | empty = stderr; a path owns a file sink, SIGHUP reopens it (rotate by rename) |

## `[cluster-encryption]`

| key | type | default | meaning |
| --- | --- | --- | --- |
| `cluster-static-key` | 64 hex chars | (empty) | this node's X25519 private scalar; empty = cluster transport encryption off (opt-in). Key material is redacted by `--print-config`; keep the config file 0600 |
| `cluster-peer-key-<id>` | 64 hex chars | (unset) | peer `<id>`'s pinned X25519 static public key (`id < peers`); the lower id initiates; a wrong pin fails closed |

## Security

- Threat model, crypto disclosure, and the security env knobs:
  [threat-model.md](../security/threat-model.md),
  [crypto.md](../security/crypto.md),
  [hardening.md](../security/hardening.md). The DoS/auth-lockout knobs
  are environment variables, not config keys — [hardening.md](../security/hardening.md)
  is their reference.
- Disclosure process: [disclosure.md](../security/disclosure.md).
- Release signing: [RELEASE-SIGNING.md](RELEASE-SIGNING.md).

## Sources of truth

- The file format and precedence: `--print-config` output round-trips
  through the parser (CLI-over-file precedence is fixed and covered by
  the operability battery). Key-material lines are emitted as comments
  (the secret never prints; `<set: 64-hex redacted>` / `(unset —
  encryption off)` are informational), so a config with cluster keys
  set must carry those lines by hand — the redacted placeholder is not
  a valid 64-hex key by design.
- The CLI flags: `alectod` with no arguments prints usage.
- The systemd unit: `--print-systemd-unit` carries the A31 hardened
  set (MDWE deliberately absent — the JIT conflict); the full table is
  in [hardening.md](../security/hardening.md).
