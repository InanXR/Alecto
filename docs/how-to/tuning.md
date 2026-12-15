# Tune a node

Directions for the tuning surface that exists — and the honest
statement of the one that mostly doesn't yet.

## The knobs that are product

| Knob | Default | What it does |
| --- | --- | --- |
| `ckpt-ms` | 5000 | checkpoint cadence: more frequent = shorter recovery, more write amplification |
| pool pages (`ADbCfg.pool_pages`) | 4096 | the page cache size in 4 KB slots; bigger = fewer cold reads |
| `retain_versions` | 8 | how many row versions MVCC retains; more = longer `AS OF` windows, more space |
| `ckpt_wal_bytes` | 64 MB | WAL bytes that trigger a checkpoint |

These are the C-side `ADbCfg` fields the daemon constructs; the
[config reference](../reference/config.md) maps the file keys.

## The auto-tuning that already runs

- **The pool's 2Q replacement tunes its own kin fraction** from a
  windowed hit-rate signal (steps, revert, cooldown — the hysteresis
  keeps it out of oscillation). Measured sequential read-ahead hit:
  **96.2%** in the battery's pool-perf leg. You do not tune this.
- **WAL group commit batches writes** into per-barrier batches
  (the current measured row is in [benchmarks.md](../reference/benchmarks.md); 32
  ops/flush shape).

## The honest boundary

The `ALECTO_*` environment variables are test instruments
(classified in `scripts/gates/audit-knobs.sh` — the `make audit-knobs` gate
fails any unclassified knob). Two of them are operator-facing in
production today:

- `ALECTO_POOL_COMPRESS=1` arms page compression — 2× on-disk
  density on compressible corpora, refused (never worse) on random
  content, decode never gated. The measured-ratios table is in the
  P3 design note (`docs/design/alpha-p3-page-coding.md`).
- Everything else starting `ALECTO_` or `W1D_` is simulation,
  debug, or battery plumbing.

## When you actually need to tune

The benchmark table (`docs/reference/benchmarks.md`) states where the
current numbers sit on this hardware and why — read it before
turning knobs; most "slow" findings there are storage-class
mechanisms, not tuning gaps.
