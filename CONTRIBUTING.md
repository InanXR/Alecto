# Contributing to Alecto

Alecto is a zero-dependency C17 database: libc and the OS only, no
third-party libraries, no build systems beyond one Makefile. Read this
before opening a change.

## License

Every contribution is licensed under the repository's frozen
[LICENSE](LICENSE): Business Source License 1.1 with the Alecto
Additional Use Grant (Change License Apache-2.0, Change Date
2030-12-31). New source files carry the copyright header used across
the tree (see any file under `src/`). Do not add a dependency; the
zero-dependency law is architectural, not a preference.

## Build and test

```sh
make                       # builds bin/ (daemon, sim, jit, bench + batteries)
bin/alecto-sim selftest    # 15/15
bin/test_tx 31337          # byte-identity anchor: 7,859,429 checks
make audit-tests           # every main-bearing test wired into WAVE_TESTS
make audit-knobs           # every getenv knob classified
make gen-check             # errors.src == .inc == errors.json == ERRORS.md
make docs-check            # docs links, fences, paths, runnable commands
make check-v2              # the full battery (selftests + chaos + all wave tests)
```

The Makefile is the wiring authority: a new test source under
`tests/<category>/` gets its mirrored object path and link rule
automatically; add its basename to `WAVE_TESTS` in the Makefile or
`make audit-tests` fails. New test-axis env knobs must be classified in
`scripts/gates/audit-knobs.sh`; new semantic rules go in
`scripts/coccinelle/` with dispositions in
`docs/reports/h2-static-analysis.md` (and the census regenerated).

The C build is strict: `-std=c17 -Wall -Wextra -Wshadow -pedantic
-Werror -Wno-unused-parameter -Wconversion -Wsign-conversion`. Zero
warnings in both release and sanitizer profiles. `make debug` builds
the ASan+UBSan tree (`build/`); `make aarch64-check` runs the
qemu-aarch64 JIT differential.

## The laws a change must respect

- **Behavior-neutral means byte-identical.** The behavior-neutrality
  anchor is `bin/test_tx 31337`: 7,859,429/7,859,429 checks, output md5
  `843ecaa52a3e5bfb660c5702400192dd`. Refactors, comment sweeps,
  renames, and header edits must not move it. The wire anchors
  `test_pgwire` (251,147) and `test_pgwire_prod` (4,857) are also
  frozen.
- **Format law.** Every on-disk structure carries a magic + version
  field; old readers refuse foreign/new bytes loudly
  (`A_ERR_CORRUPT`/`A_ERR_TOOBIG`), never read wrong. Never silently
  change a frozen format; add a version tag and a verifier law.
- **Error style.** Stable ids never renumber; primary messages are
  lowercase, one line, no trailing period, no function names; every
  failure carries a cataloged id and retry class. `make gen` after
  editing `tools/errors.src`; `make gen-check` must pass.
- **The error catalog is single-sourced.** Edit `tools/errors.src`,
  never the generated artifacts (`src/util/error_catalog.inc`,
  `errors.json`, the generated block in `docs/reference/ERRORS.md`).
- **Tests are wired or they do not exist.** `audit-tests` and
  `audit-knobs` are gates, not habits. A test axis behind an env knob
  needs an armed run in `scripts/gates/knob-matrix.sh` or an explicit
  DEFERRED row naming its armer.
- **The machine law.** Builds and gates run nice'd, with per-child VA
  caps and wall timeouts, one heavy process at a time; gate runners
  refuse to start at load >= 3.0. CI on GitHub-hosted runners is exempt
  from the laptop's machine law.
- **Honest attribution.** Measured numbers ship with hardware and date;
  misses carry their measured number and mechanism. The single source
  for benchmarks is `docs/reference/benchmarks.md`.
- **Docs.** Diátaxis structure: getting-started (tutorials), how-to
  (guides), reference (austere description), design (explanation),
  security (threat model/crypto/hardening), waves/history/bug-hunt
  (records, not rewritten). Every number, default, and error id lives
  in exactly one file; link instead of duplicating. `make docs-check`
  gates links, fences, referenced paths, and runnable commands.

## Submitting a change

Keep commits scoped and reviewable; a move or rename lands with its
Makefile/wiring edit in the same commit. Run the relevant battery and
report the numbers (gate counts, byte-identity verdicts, machine-law
compliance). Security issues go through [SECURITY.md](SECURITY.md) /
[security.txt](security.txt), not a public issue.
