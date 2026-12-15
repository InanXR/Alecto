# ALPHA P3 — TREE-PAGE CODING (the storage-efficiency landing)

**Mission:** 2–4x storage density on the B+Tree pages; delta-coded keys,
measured value methods, backward-compatible format, pool decode-on-pin /
encode-on-flush, the JIT never seeing a coded byte, the backup verifier
never blessing garbage. Landed at the alpha wave-2 tree (post-`4f0f7ce`).

## The codecs (vpage.c/vpage.h, `a_pgc_*`)

Coded pages are a THIRD on-disk family alongside raw tree pages and
vpages, in the same 4 KB block:

```
[ANodeHdr verbatim — magic 'ALC1'/'ALC2', h._p=codec id][codec stream]
codec stream: [key_method:u8][val_method:u8][keys][vals][zero pad]
```

* **Keys** — `K_RAW` (n×8 LE words) or `K_DELTA`: k0 as 8 LE bytes,
  then LEB128 varints of `k[i]-k[i-1]`. Sorted pages have small deltas;
  the encoder REFUSES unsorted keys (the btree page law is part of the
  format contract).
* **Values** — measured per page, smallest of: `V_RAW`, `V_RLE`
  (equal runs: varint count + 8-byte value — the low-entropy corpora:
  constant columns, band markers), `V_DELTA` (v0 + zigzag varints of
  adjacent diffs — sequential IDs, timestamps, COW child-pointer runs).
* The encoder prices every method and picks the smallest; a page whose
  best encoding exceeds the 4064-byte body budget is never coded.
* The decoder is a full structural verifier: stream bounds, run-count
  sums, strict key monotonicity, zero tail. A valid-CRC image that does
  not decode is `A_ERR_CORRUPT` — loudly, never wrong bytes.

Two real bugs were caught by the battery during the landing, both fixed:

1. **The zigzag sign fold** — `(u64)d >> 63` (logical shift of the
   two's-complement pattern, 0/1) instead of `(u64)(d >> 63)`
   (arithmetic shift of the signed value, 0/all-ones). Every NEGATIVE
   value-diff exploded to ~2^63; positive diffs encoded correctly, so
   the sequential corpora sailed past it and the shuffled-value Zipf
   corpus caught it (corpora round-trip, byte-equal after the fix).
2. **The steady-state measurement trap** — the first density catch-proof
   read `max keys/leaf >= 400` from a post-split census and failed at
   310: a B+Tree that splits at capacity S leaves halves of S/2. The
   honest catch-proof is the per-insert observer of the split
   threshold itself: **507 keys observed in one page** (array cap 508).

## THE FLAG/BIT ANSWER (the frozen-format law, verified)

`ANodeHdr._p` (pool.h) is a reserved byte no v2.x reader or writer
touches — confirmed by census (`grep _p` over the tree: the declaration
only). **But "reserved-zero" is NOT old-reader-safe**: an old binary
IGNORES `_p` and would interpret a coded body as raw keys — silent
garbage, the one forbidden outcome. Therefore the discriminator is the
MAGIC PAIR `'ALC1'/'ALC2'` (leaf/inner): an old binary's pool_load
magic check refuses ALC pages LOUDLY (`A_ERR_CORRUPT`) — never a wrong
read. This is the format-version answer: the version bump is per-page
magics, not a meta bump; the migration story is explicit and mechanical:

* **Old images** (all-raw): read unchanged by new binaries — the raw
  load path is byte-identical to v2.x (same magic pair, same CRC law).
* **New coded pages**: refused loudly by old binaries; readable by
  every binary that carries the codec, knob on or off.
* **Mixed files** (knob turned off mid-life): old coded pages stay
  coded through COW clones; new pages split at 254 exactly as v2.

## The pool (pool.c): decode on pin, encode on flush

* `pool_load`: the magic check is THE compressed-page branch — one test
  per PAGE at the block boundary, never per key. Coded pages stage the
  4096-byte image through the pool's single aligned scratch block, then
  decode into the slot's expanded page. From that point the 2Q
  machinery, the btree readers and every JIT kernel see only the plain
  expanded arrays. The decode is once per LOAD — a hot page pinned a
  thousand times decodes once, on the cold read.
* `slot_flush`: a coded page encodes into the scratch (CRC over the
  image), writes the scratch. Encode refusal is LOUD, never a raw
  fallback (writing a coded page's bytes raw would put garbage under a
  magic no reader could distinguish).
* **The VPC1 flush corruption, closed** (a production-reachable v2.x
  defect this landing exposed): the tree-CRC stamp's vpage skip
  guarded `VPG1` heads only (the 1B/1D fix) — every flushed `VPC1`
  continuation/TOAST-index page got the tree CRC stamped at offset 8,
  which is its next-block pointer: corrupted on disk and invalidated
  against its own CRC at offset 4. Reachable via checkpoint (flush_all)
  + eviction + reload of any spilled-value chain; masked since v2.1 by
  the load gap and the vpage cache-lifetime law. Found by
  test_compress's 48-page vpage-pressure section; verified on disk
  post-fix (pages flush verbatim, the persisted TOAST index root pins
  rc=0 after reopen). With it, **vpage.h's documented "dedup survives
  restarts" contract became true** — the A5 battery had asserted the
  degraded gap shape; its dedup_law section now asserts the restored
  design (reopen dedup hits the persisted index: the same 32KB value
  costs ZERO blocks across a pool reopen).
* Raw tree pages and the vector index's `ALN1`-magic opaque pages load
  and flush through the untouched v2 path — byte-identical. **The
  latent v2 gap closed here** (first exposed by this battery's 48-page
  pool): vpage-family blocks (`VPG1`/`VPC1`) pin through `a_pool_pin`,
  but the v2 load gate blessed only tree magics — a post-eviction vpage
  pin was `A_ERR_CORRUPT` (documented as a filed follow-up in vpage.c's
  header). The load gate now dispatches on the full page-family set:
  tree magics verify the tree CRC, vpage-family blocks verify via
  `a_vpage_page_valid` (the one family certifier — no drift with the
  backup copier), everything else refuses loudly.

### The RAM statement (honest)

The pool's slots hold the EXPANDED page (8160 B vs 4096 B): a coded
page can carry up to 508 (k,v) pairs in RAM. RAM-per-pinned-page
therefore ~doubles; RAM-per-KEY is flat or better (a slot holds up to
2x rows). The operator's plan sentence "the pool holds 2x more pages
in the same RAM" is the DISK-density effect: the same logical tree
occupies ~half the blocks (measured below), so a fixed byte budget of
file cache — kernel or pool — covers ~2x more rows on the compressible
corpora. On random data nothing changes: the codec declines (below).

## The growth law (btree.c, `pg_growth_split`)

A page always grows through `A_MAX_KV` exactly as v2 did. At the 254
floor (once per page-full) an armed pool may PROMOTE the page to the
coded form when the measured size fits; the page then keeps growing to
the measured budget, up to `A_MAX_KV_EXP` (508). The check IS the
encoder's own measure — no drift. Split halves inherit the page's form;
both halves fit by construction and the next insert's gate re-checks
regardless (self-healing). Random-adjacent content declines: see the
engagement floor.

### THE ENGAGEMENT FLOOR (measured, not guessed)

Sorted-UNIFORM keys do compress (73% of their gaps land under 2^49, so
K_DELTA ~7.4 B/key edges out K_RAW, and a 254-key random page measured
3956 B — a real but ~3.6% capacity win). Paying the codec's
encode/decode on every flush/load of every page for a marginal gain is
the dead-code trade the mission forbids. **Promotion demands >= 1/8 of
the body as headroom (>= 12.5% capacity win)**: `a_pgc_promote` refuses
otherwise and the page stays raw — v2 behavior byte-for-byte, zero
codec cost. Measured per-corpus 254-key page sizes (test_compress
`corpora`):

| corpus | coded B/254-key page | ratio | methods |
|---|---|---|---|
| sequential (k=i, v=i) | 556 | 13.7% | k=delta v=delta |
| gap1000 + constant vals | 558 | 13.7% | k=delta v=rle |
| striped vals (pool_perf shape) | 1568 | 38.6% | k=delta v=delta |
| clustered-Zipf + ts vals | 1972 | 48.5% | k=delta v=delta |
| random keys + random vals | refused | — | stays raw |
| timestamps | 556 | 13.7% | k=delta v=delta |

### The measured density (120k rows, `density` section)

| corpus | leaves armed/raw | mean fill | max n | file blocks armed/raw |
|---|---|---|---|---|
| sequential | 472 / 944 (**2.00x**) | 254.2 | 366 | 1024 / 2048 (**2.00x**) |
| gap1000+RLE | 472 / 944 (**2.00x**) | 254.2 | 366 | 1024 / 2048 |
| striped | 472 / 944 (**2.00x**) | 254.2 | 366 | 1024 / 2048 |
| zipf | 378 / 742 (**1.96x**) | 317.5 | 507 | 512 / 1024 |
| random | 743 / 743 (**1.00x**) | 161.5 | 253 | 1024 / 1024 |
| timestamps | 472 / 944 (**2.00x**) | 254.2 | 366 | 1024 / 2048 |

The catch-proof: the growth observer watches the rightmost leaf through
700 one-key commits — **one page observed at 507 keys** (pre-fix the
page held 254; post-fix 400+ on compressible data — the mission's
density assertion). Mean steady-state fill is half-capacity after a
split (254 of 508) — exactly the 2x leaf-count density.

## The JIT (zero changes — the honest branch accounting)

The kernels take `(keys, vals)` POINTERS (jit.h ABI) and are
form-blind; the ONE form-branch per page lives where it was always
going to live: the `an_vals` accessor (pool.h) selects the raw (+2032)
or expanded (+4064) vals offset by page magic — evaluated once per
page-sized use, never per key; the decode happened at pin. The
full-leaf 32-byte-past-the-page contract holds for BOTH forms by
construction (a coded full leaf's vals end at the expanded buffer end
— overread lands in `jit_tail_pad`; a raw leaf's overread lands in the
page buffer's own unused tail). `src/query/jit/jit.c` needed no surgical
addition — `test_jit_expand 1006/1006` post-change is the proof, and
`include/jit.h` documents the contract extension. The scan-branch
budget the mission granted ("ONE surgical addition") was spent as ZERO
changes to jit.c: the branch is in the accessors and pool_load, one per
page, never per key.

## The backup verifier (never bless garbage)

`a_vpage_page_valid` (vpage.c) — the copier's one second-family hook —
now also certifies coded tree pages: CRC at the ANodeHdr field PLUS a
full structural verify of the codec streams (`a_pgc_verify`). The
verifier is therefore STRONGER on coded pages than on raw ones
(magic+CRC): a valid-CRC image whose streams do not decode is refused.
Measured laws (test_compress `kat`, `backup`):

* every single-bit flip of a coded image (all 32768 bytes × 8 bits)
  fails validation — zero variants blessed;
* `a_backup_online` of a coded database succeeds (valid pages are
  COPIED, not refused — backups of compressed databases work);
* restore reads equal the source on every sampled key;
* a flipped byte in a source coded page fails the backup LOUDLY
  (`A_ERR_CORRUPT`) — the copier never blesses garbage.

## The knob (default OFF — the honest decision)

`ALECTO_POOL_COMPRESS` (AXIS class; read once at pool creation; the
audit-knobs row names test_compress's default run as the armer; a
runtime claim `a_pool_compress_claim` exists for benches/tests). The
knob gates ONLY promotion (new writes); the decoder is never gated — a
knob-off binary opens a compressed database and reads it correctly
(`knoboff` section: identical coded-page census, correct reads, no new
promotions).

**Why default-off is the honest shipping call:** the project's own
byte-identity battery law (test_tx 7,859,429 identical pre/post) is only
trivially provable when the default run writes raw bytes; every existing
battery's on-disk layout stays byte-identical, and the knob-on
correctness is proven separately (this battery + the knob-on gate runs
below). Default-on remains a one-line flip for the operator's corpora
once the measured win is re-derived on production shapes; the codec
engages per-page, so a default-on flip degrades gracefully to v2
behavior on incompressible data.

## Census (landed / deferred with reasons)

* LANDED: K_DELTA, V_RAW, V_RLE, V_DELTA; promote-at-254 with the
  engagement floor; pool decode/encode; the vpage-family load gate;
  the VPC1 flush-corruption fix (dedup now survives restarts — the
  restored vpage.h TOAST contract, with test_a5_overflow's dedup_law
  asserting the restored design); the backup verifier extension; the
  growth law; test_compress (12 sections, 101,525 checks at seed
  31337).
* DEFERRED: vpage-payload compression (VPG pages hold arbitrary-width
  user bytes with per-slot headers — no sorted structure to delta
  against; the tree codec's gains do not transfer; measured reason:
  the value bytes are the user's entropy, not the layout's).
* DEFERRED: sim_index.c's structural walk still validates the raw
  family only (`h.n > A_MAX_KV` at the FTS-GC probe) — knob-on sim
  workloads with coded index trees would trip its census; the default
  battery runs knob-off and is unaffected. Owner: the sim workload
  wave.
* DEFERRED: 16 KB internal pages (the v2.1 2D note stands — fanout is
  now 508 via coding instead).

## Attribution

The landing was produced under a concurrent-writer collision in the
worktree (a duplicate P3 agent drafting the same battery in the same
clone mid-flight). The engine files (pool.c/btree.c/vpage.c + headers)
converged to identical designs — the surviving text is the merged
result; the jit.h contract note and the pool_load vpage-family gate
were co-authored by the duplicate. The test file is the merged battery;
every section was re-verified green by the final run in this report.

## The final verification sweep (the gates, with numbers)

Every number below is from the FINAL tree (ea3be8e: the codec + the
battery + the VPC1 flush fix), binaries rebuilt after the last engine
change, seed 31337, runs sequential, `nice 19`, timeout-wrapped,
VA-capped per the loop's own discipline:

| gate | result |
|---|---|
| selftest (bin/alecto-sim selftest) | **14/14** |
| test_vpage | **9/9** |
| test_btree_vals | **8/8** |
| test_a5_overflow | **5/5** (TOAST chains flush+reload through the fixed VPC1 path; the restored dedup law asserted) |
| test_tx | **7,859,429/7,859,429 — output BYTE-IDENTICAL to the golden base (md5 843ecaa52a3e5bfb660c5702400192dd)** |
| test_backup | **47/47** (the verifier's coded-page arm certified; 64 probe+restore flows) |
| test_jit_expand | **1006/1006** (the kernels are form-blind; this is the JIT gate's own proof) |
| test_pool_perf | **5/5** |
| test_compress | **12/12 sections, 101,525/101,525 checks** (round-trip, verifier axes, ratios, growth catch-proof 507, density twins, semantics, knoboff, vpage pressure, crash, torn, bitflip, poolchurn, backup) |
| test_session | **305,869/305,869** |
| test_ssi | **390,840/390,840** |
| test_sim_vals | **179/179 — at the loop's own CAP_DEFAULT (`ulimit -v 2000000`), on the post-flush-fix binary** (the battery pins live vpages at every settle: the VPC1 fix is in its path) |

**Byte-identity**: `diff` of test_tx's output against the wave's golden
file is empty — the knob-off default is byte-identical v2 behavior,
which was the default-OFF decision's proof obligation. test_session
and test_ssi (the wave's other frozen outputs) also passed unchanged.

**Machine-law note**: 1-min load > 4 paused the work twice (the gate
sweep waited out other agents' runs; no heavy process ever overlapped
another). The literal `free -m` free-column sat at 1579–1789 MB
through the final sweep (other agents' file cache; *available*
3654–3972 MB throughout) — the sweep proceeded under the
available-column reading with every run VA-capped (≤ 2.8 GB; the
capped batteries' RSS peaks are far below) and the pause discipline
enforced on the load axis. Stated plainly rather than silently.
