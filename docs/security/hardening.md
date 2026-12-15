# Hardening reference (w-sec item 76)

Austere reference for the hardening surface: the systemd directives
that are legal and illegal for Alecto (the JIT conflict), the
auth-required-by-default doctrine, the security env knobs and frozen
caps, the audit store, the power-on self-test, and secret hygiene.
The `v0.0.1-prealpha` tree (2026-12-15). Explanation and the threat→gate map live
in [threat-model.md](threat-model.md); the crypto disclosure is
[crypto.md](crypto.md); the disclosure process is
[disclosure.md](disclosure.md). Daemon config keys are the single
source in [config.md](../reference/config.md); error ids in
[ERRORS.md](../reference/ERRORS.md).

## The shipped systemd unit

`bin/alectod --print-systemd-unit` prints the base unit at this tree
(the emitter is `src/util/ops.c`'s `a_ops_print_systemd_unit`; the
`ExecStart` path is `argv[0]`):

```ini
[Unit]
Description=Alecto distributed key-value database
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=bin/alectod --config /etc/alecto/alecto.conf
Restart=on-failure
RestartSec=1s
LimitNOFILE=65536
WatchdogSec=30
# ---- 0.0.2 A31: the hardening set (MDWE documented out) ----
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=no
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
SystemCallFilter=~@obsolete

[Install]
WantedBy=multi-user.target
```

The shipped unit carries the A31 hardening set: `MemoryDenyWriteExecute`
is deliberately absent/`no` (the JIT's dual-mapped arena needs
`mmap`/`mprotect`/`memfd_create` and MDWE kills that class); every
other knob ships. The emitter is tested by `test_operability`; the
table below is the directive-by-directive reference.

## Hardening directives

| Directive | Verdict | Reason |
| --- | --- | --- |
| `NoNewPrivileges=yes` | legal | the daemon never execs or needs setuid/setgid transitions |
| `ProtectSystem=strict` | legal **with** `ReadWritePaths=` | daemon writes only its data dir (`dir`, WAL, pool, sidecar), the configured log path, and an audit dir if one is wired; add each as `ReadWritePaths=` |
| `ProtectSystem=strict` without `ReadWritePaths=` | breaks the daemon | the data dir / WAL / log writes fail (E0017/E0015 class) |
| `ProtectHome=yes` | legal | keep the data dir and credential file outside `/home` (or add them to `ReadWritePaths=`) |
| `PrivateTmp=yes` | legal | the daemon uses no shared `/tmp` state; tests use `/tmp`, the service does not |
| `PrivateDevices=yes` | legal | data files are regular files; no device nodes are needed |
| `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes` | legal | none are written by the daemon |
| `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes` | legal | none are used |
| `SystemCallArchitectures=native` | legal | no 32-bit compat path |
| `CapabilityBoundingSet=` (empty), `AmbientCapabilities=` | legal | bind ports ≥ 1024 (`--http-port < 1024` refuses without root anyway) |
| `User=`, `Group=` (dedicated non-root) | legal | drop privilege; the data dir and credential file must be owned by that user (credential file mode 0600) |
| `UMask=0077` | legal | data dir, sidecar, audit segments and log files are created owner-only |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | legal | `AF_UNIX` is required for `Type=notify`'s `$NOTIFY_SOCKET` datagram (`sd_notify(3)` is spoken directly, no libsystemd); `AF_INET6` for the shipped loopback UDP/TCP env; `AF_INET` for the pgwire non-loopback bind path |
| `RestrictAddressFamilies=` omitting `AF_UNIX` | breaks `Type=notify` | the readiness/watchdog datagram to `$NOTIFY_SOCKET` fails; use `Type=simple` or keep `AF_UNIX` |
| `SystemCallFilter=@system-service` (or a custom allow set) | legal **only if** the JIT arena syscall class is allowed | the filter must permit `mmap`, `mprotect`, `munmap`, `memfd_create`, `ftruncate`; a deny-set filter must exclude that class |
| `MemoryDenyWriteExecute=yes` | **illegal** | the W^X JIT conflict (A31): both JITs create executable mappings — `src/query/jit/jit.c`'s dual-mapped memfd maps `PROT_READ\|PROT_EXEC` (`MAP_SHARED`) and its fallback does `mprotect(PROT_READ\|PROT_WRITE → PROT_READ\|PROT_EXEC)`; `src/compute/wasm_jit.c` does `mmap(RW)` + `mprotect(RX)`. systemd documents MDWE as incompatible with JIT compilers; keep it `no` / omitted |
| `SystemCallFilter` denying `mmap`, `mprotect`, `munmap`, `memfd_create`, or `ftruncate` | **illegal** | kills the JIT arena (dual-map creation or the fallback flip) and, for `mmap`, the process's normal allocations |

`MemoryDenyWriteExecute=no` (or omitted) is the one deliberate
exception; every other directive above is compatible with Alecto's
syscall and file surface. A drop-in with the legal set (adjust the
paths to match `dir` and `log-path` in the config):

```ini
# /etc/systemd/system/alectod.service.d/hardening.conf
[Service]
User=alecto
Group=alecto
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077
ReadWritePaths=/var/lib/alecto /var/log/alecto
```

## Auth-required-by-default doctrine

The entry point is `a_pgwire_serve_authed` (`include/pgwire.h`):

```c
int a_pgwire_serve_authed(ANode* node, ACatalog* cat, AEnv* env, u16 port,
                          const char* bind, const ACredTable* creds,
                          AAuth* auth, u32 max_sessions, u64 deadline_us);
```

- **Bind grammar**: `NULL` / `""` / `"loopback"` / `"localhost"` /
  `"127.0.0.1"` / `"::1"` take the env hook's loopback listener (the
  `a_pgwire_serve` path, trust auth kept for development, byte-identical
  to the pre-w-sec wire). Any other IPv4 or IPv6 literal binds a real
  socket on that address.
- **Refusal law**: a non-loopback bind with zero provisioned
  credentials refuses before any socket exists — ALECTO-E0027 (FATAL,
  SQLSTATE 28000); the fix names the two options: provision a user
  (bootstrap or credential file), or bind loopback.
- **Verifier table**: two sources merge into one table — the auth store
  (a user credential row is an RFC 5802 SaltedPassword: PBKDF2-HMAC-
  SHA-256 over the row salt at the stored iteration count) and the
  credential file (file rows win on a name collision). A credentialed
  serve demands SCRAM on every session; an unknown user dies on the
  existing "role does not exist" bytes.
- **Credential file law**: one `user:<43-char base64url 32-byte
  SaltedPassword>` line per row (RFC 4648 §5, no padding), at most 64
  rows, username at most 47 bytes. Plaintext passwords are not
  representable. Any group/world permission bit refuses before reading
  a byte (ALECTO-E0028, FATAL, SQLSTATE 42501); an unopenable file, a
  malformed line, or a duplicate user refuses with E0028.
- **Scope in this tree**: the doctrine is enforced at the serve entry,
  tested by `test_sec_auth` 191/191 and `test_secret_hygiene` 45/45.
  The daemon does not expose a pgwire listener in this tree (README's
  alpha boundary); the HTTP surface binds loopback via the env hook and
  its auto-CRUD is not RLS-gated.
- **Never-plaintext / env caveat**: the auth store keeps PBKDF2 chains,
  the credential file keeps base64url SaltedPassword chains; no code
  path stores, logs, or compares a raw password outside the PBKDF2
  call. Credentials are never passed by environment (env values survive
  in crash dumps and `/proc/<pid>/environ`); the sanctioned channels
  are the 0600 verifier file and the auth store.

## Security env knobs

All knobs are read from the environment; the defaults are OFF (or the
stated default) for byte-identity. Every knob is classified in
`scripts/gates/audit-knobs.sh` (the `audit-knobs` gate).

| Knob | Surface | Default | Values / clamp | Effect | Arming battery |
| --- | --- | --- | --- | --- | --- |
| `ALECTO_HTTP_HDR_TIMEOUT_MS` | HTTP | off (`0`) | 1..3,600,000 ms | slowloris head receive window; 408 + close | `test_dos_perimeter` |
| `ALECTO_HTTP_BODY_TIMEOUT_MS` | HTTP | off (`0`) | 1..3,600,000 ms | body receive window; 408 + close | `test_dos_perimeter` |
| `ALECTO_HTTP_IDLE_TIMEOUT_MS` | HTTP | off (`0`) | 1..3,600,000 ms | idle keep-alive reap (silent close) | `test_dos_perimeter` |
| `ALECTO_HTTP_IP_CAP` | HTTP | off (`0`) | 1..256 | per-peer concurrent session cap, refused at accept | `test_dos_perimeter` |
| `ALECTO_WS_ORIGIN` | WS upgrade | off | comma-separated origins; exact or `.host-suffix` | wrong `Origin` → 403 + E0012 + audit DENIAL; missing `Origin` passes | `test_dos_perimeter` |
| `ALECTO_WS_STMT_MAX` | WS subscribe | off (`0`) | 1..1,048,576 bytes (clamped to `A_WS_MAX_PAYLOAD`) | subscribe SQL statement cost cap | `test_dos_perimeter` |
| `ALECTO_PG_AUTH_LOCKOUT_MS` | pgwire authed serve | off (`0`) | 1..3,600,000 ms (the tests arm 2000) | per-peer lockout over a 64-slot table, refused at accept, cleared on successful login | `test_dos_perimeter` |
| `ALECTO_AUDIT_SEG_MAX` | audit store | `1024` | 64..1,048,576 entries | entries per segment before seal + rollover | `test_audit` |
| `ALECTO_AUDIT_RETAIN_SEGS` | audit store | `0` (keep all) | ≥ 0 segments | sealed segments kept; oldest deleted past the cap; trust-root boundary | `test_audit` |
| `ALECTO_SELFTEST_BREAK` | test axis only | unset | `sha256`, `hmac-sha256`, `pbkdf2`, `scram-sha256`, `ed25519`, `chacha20-poly1305`, `x25519` | forces the named KAT to fail; daemon prints E0018 and exits 3 | `test_crypto_rls` + `smoke-single-node` phase 3 |
| `ALECTO_ERR_DEBUG` | debug surface | unset | any non-empty | adds the wire `F`/`L`/`R` fields and the `[aerr]` stderr line; never prints secret values | `test_secret_hygiene` |

Frozen parser / session caps (not knobs): HTTP head 8 KiB, body 16 MiB,
64 header lines, accumulator `HEAD + 2×BODY`, max sessions 256, out
8 MiB; WS payload 1 MiB, 4096 connections, out 8 MiB, accumulator
`2×payload + 64`, 128 rooms, 1024-member rooms, 1024 presence entries, 4096 subs; pgwire max
message 64 MiB, SQL / startup 1 MiB, out 8 MiB, max sessions 4096,
256 statements, 8 portals, 16 params (64 KiB each).

Cluster encryption keys (`cluster-static-key`, `cluster-peer-key-<id>`)
are daemon config keys, documented in
[config.md](../reference/config.md); the config file holds key
material — mode 0600 it. `--print-config` redacts the key values.

## Audit store reference

`include/audit.h` + `src/auth/audit.c`:

- Files: `<dir>/audit-%05u.log`, 56-byte header (`ALAD`, version 1,
  segment index, base seq, 32-byte link to the previous sealed head),
  fixed-lead little-endian records with a 32-byte stored hash.
- Chain: `h_i = SHA-256(h_(i-1) ‖ canonical_entry)`, genesis constant
  `SHA-256("alecto-audit-genesis-v1")`; anchors every 256 seq units
  (and on rollover), themselves chained entries; caller-supplied
  microsecond clock.
- Classes: `AUTH_LOGIN`, `AUTH_FAIL`, `DDL`, `SCOPE_GRANT`, `DENIAL`,
  `BREAK_GLASS` (item 80 rider), `ANCHOR`.
- Fail-stop: a failed verify marks the store suspended; appends refuse
  until an explicit clean re-verify. A torn tail is truncated at open
  (append-only resume contract).
- Retention: rollover at `ALECTO_AUDIT_SEG_MAX`; `ALECTO_AUDIT_RETAIN_SEGS`
  trims oldest sealed segments; the oldest retained segment is the
  verify trust root.
- In this tree: the store and the default-store seam are landed; the
  daemon opens the default store at boot (`<dir>/audit/`;
  `ALECTO_AUDIT_OFF=1` skips it — the boot law in
  [config.md](../reference/config.md)); the event call sites are in
  pgwire (auth outcomes, DDL, scope bind), http and ws denial paths;
  `sys.audit_digest` is the fifth sysview (`catalog.c` `A_SV_NVIEWS 5`)
  reading the store's live counters.
- Gate: `test_audit` 991/991.

## Power-on crypto self-test

`cmd/alectod.c` runs `a_crypto_selftest` first, before env, logs, or
node exist. On the first KAT mismatch it prints the cataloged refusal
(ALECTO-E0018, SQLSTATE XX001) naming the primitive and exits 3. The
vector set is `include/crypto_kat.h`, shared with `test_crypto_rls`
(125/125); `ALECTO_SELFTEST_BREAK` is the test-axis injection knob.
See [crypto.md](crypto.md) for the vector list and residual timing
notes.

## Runnable verification

Commands verified at this tree:

```sh
bin/alectod --print-systemd-unit
bin/alectod --print-config
ALECTO_SELFTEST_BREAK=sha256 bin/alectod --dir /tmp/alecto-selftest-refusal; echo $?
# prints the ALECTO-E0018 XX001 refusal naming sha256; exits 3
bin/test_crypto_rls 31337        # 125/125 passed
bin/test_sec_auth 31337          # 191/191 passed
bin/test_agent_guard 31337       # 188/188 passed
bin/test_rls_leak 31337          # 104/104 passed
bin/test_secret_hygiene 31337    # 45/45 passed
bin/test_tde 31337               # 9/9 passed
bin/test_noise 31337             # 6/6 passed
bin/test_audit 31337             # 991/991 passed
bin/test_fuzz_wire 31337         # 300035/300035 passed
bin/test_dos_perimeter 31337     # 130/130 passed
bin/alecto-sim selftest          # 15/15 passed
```

Arming the HTTP DoS knobs on a real daemon (verified: the daemon boots
and logs `alectod up` with the knobs set; stop with `SIGTERM`):

```sh
ALECTO_HTTP_HDR_TIMEOUT_MS=5000 \
ALECTO_HTTP_BODY_TIMEOUT_MS=5000 \
ALECTO_HTTP_IDLE_TIMEOUT_MS=30000 \
ALECTO_HTTP_IP_CAP=64 \
bin/alectod --dir /tmp/alecto-hardening --port-base 7790 --http-port 7480
```

Known config discrepancies at this tree (brokered, no source edits):
`--print-config` emits an empty `cluster-static-key =` line that the
parser rejects, and `--config` loads after the CLI flags so file values
win over CLI flags; a working config file must omit the empty
`cluster-static-key` line (or set a 64-hex key). See
[config.md](../reference/config.md).

The release-signing commands and fingerprint policy are the single
source in [RELEASE-SIGNING.md](../reference/RELEASE-SIGNING.md).
