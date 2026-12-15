WAVE 4B BRIEF — B21: the FTS capacity caps; B23: the WAL segment wall

You are the v2.1.2 wave-4B agent for Alecto at the repository root
(git; HEAD — check the log. The parallel agents own scripts/gauntlet_v2.sh
(B4+B5) and src/index/vector.c + tests/test_vector_v2.c (B19, wave 4A) —
DO NOT TOUCH THOSE. src/sim/sim_vals.c and src/storage/blob.c just closed
with wave 1B; they are free).

READ FIRST: this brief; then src/index/fts.c end to end (the constants
block at ~line 129: A_FTS_TABLE_MAX 4096, A_FTS_SLOT_MAX 65536,
A_FTS_BLOCK_MAX 2^14, A_FTS_DOC_MAX 2^21, A_FTS_DOC_LANES 512 — and
EVERY TOOBIG site: lines ~415 term_next, ~611 block_idx, ~1015/1129
doc_id, ~1025), the physical key encodings that pack these fields
(slot:16 | block:14 in the sub-band rows — the format's frozen
constraints), and the operator's preserved repro harness
tests/bench_alecto_fts.c + tests/gen_fts.c (clustered-Zipf corpora,
the exact generator that produced the findings).

B21 — THE FTS CAPACITY CAPS (the operator's benchmark died at doc
2,697 with a 30K vocab, TOOBIG):
- The operator's report names A_FTS_TABLE_MAX=4096 as the term
  dictionary cap — but the code says TABLE_MAX is the FTS TABLE
  (index instance) count and the TERM slots cap at A_FTS_SLOT_MAX
  65536. YOUR FIRST JOB: reproduce with the preserved harness and
  identify the EXACT TOOBIG line that fires at their corpus shape
  (30K vocab dying at 2,697 docs fits NEITHER cap cleanly — unless
  terms consume multiple slots, the dict sub-band has per-block term
  packing, or the posting blocks (16K cap) exhaust at that posting
  volume). Trace term_next/block_idx growth per doc on the actual
  corpus.
- Then the verdict per cap: which are RAISABLE (a constant + a
  bounds check — cheap) vs which are FROZEN-FORMAT (the slot:16 /
  block:14 packings in the physical keys — raising them is a format
  redesign, v2.2 material; the honest answer if so, with the redesign
  sketched in the ledger). Real media vocabulary is 50K+ terms and
  100K+ docs — the caps that matter for production are the term and
  posting ones, and the sim gate (A_FTS_DOCS=5000, synthetic vocab)
  never approached ANY of them: the coverage-gap law's third
  sighting — your harness deliverable mirrors 4A's: a battery
  section at a production-representative vocabulary (bounded docs,
  the cap-growth assertion is the gate), so the TOOBIG class can
  never return silently.
- The sim gate must stay byte-identical at its existing shape.

B23 — THE WAL SEGMENT WALL (an engine law; two features hit it
independently — FTS and vector in the operator's benches):
- The WAL segment file caps at 2GiB and then hard-fails writes with
  A_ERR_IO at a VARYING doc count — silent death by wall-clock
  lottery. Rotation is the caller's job (a_db_checkpoint ->
  a_wal_rotate), and a harness that never checkpoints (or a churn
  burst that outpaces the caller's cadence) walks straight into the
  wall: ~140KB of WAL per 2KB FTS doc (B22, ~70x amplification)
  fills a 2GiB segment in ~15K docs.
- READ FIRST: wal.c's segment format and growth law, db.c's
  a_db_maybe_checkpoint (the cfg.ckpt_wal_bytes threshold exists —
  why did the operator's run die anyway? their harness's ADbCfg:
  ckpt_wal_bytes at max? Then maybe_checkpoint never fires and
  NOTHING defends the segment) and the rotate safety protocol
  (rotation deletes segments — only safe when every record is
  covered by the checkpoint; an auto-rotate at a size cap WITHOUT a
  checkpoint would destroy un-checkpointed durability).
- THE FIX (the self-defense law): the append path must never walk
  into the wall. When the current segment approaches the format
  cap, wal.c either (a) forces the checkpoint path (flush + meta +
  rotate — the only safe rotation), which requires the db's
  cooperation (the hook exists: maybe_checkpoint's cadence logic —
  add the segment-watermark trigger to it), or (b) fails LOUDLY at
  a deterministic watermark with the remedy named in the error path
  (a distinguished rc + the doc-log line, never a bare A_ERR_IO at
  a varying count). (a) is the real fix; (b) is the floor. Pick by
  what the checkpoint machinery allows without a contract break —
  the standalone-db contract says recovery needs the un-checkpointed
  tail; forcing a checkpoint PRESERVES that (the tail lands in the
  data file + meta before rotation).
- The 2GiB cap itself: read wal.c's format to learn whether it is a
  format constant (block addressing) — if the segment can simply be
  bigger, say so; if not, the watermark law is the answer.

B22 — WRITE AMPLIFICATION (DOCUMENT with numbers; fix only what
shares B21/B23's root cause): ~140KB of WAL + page churn per 2KB doc
(~70x) — the postings are versioned band rows, the B3/B20 retention
family. Your numbers + mechanism notes feed the B3 wave's design;
do not redesign the FTS write path in this wave.

GATES (machine law + the aggregate-load coordination law — absolute:
nice 19, ulimit -v 2000000, ONE process; check ps for the parallel
agents' processes (gauntlet rounds are multi-minute real-disk runs;
the vector agent runs small-N sweeps) AND the operator's live
background FTS bench (bench_alecto_fts — it is grinding right now,
nice'd, untouchable: WAIT for quiet windows); free -m < 2500MB ->
wait; single-job builds while others live):
1. The operator's repro: 30K-vocab corpus, the TOOBIG reproduced,
   the exact cap line named, then either GREEN past their doc count
   (the raisable caps raised) or the honest redesign ledger entry
   (the frozen ones, with the redesign sketch).
2. The B23 law: a no-checkpoint harness (the operator's shape) runs
   past the old wall — forced checkpoints keep it alive — OR fails
   at a deterministic watermark with the remedy named. Never a
   varying-count A_ERR_IO death.
3. The new coverage battery section green; the existing FTS gates
   byte-identical (test_fts_hybrid at its shape).
4. test_tx + test_backup byte-identity (you touch wal.c/db.c — the
   B23 law must be invisible at the battery's cadences).
5. B22's documented numbers (docs/s at 3.4K vocab vs the cap-raised
   shape; the WAL-per-doc measurement).

REPORT: the exact cap verdict table (each constant: fired? raisable?
frozen-format?), the repro evidence, the B23 mechanism + the chosen
fix with the safety argument (why forced rotation preserves the
durability contract), the coverage section, B22's numbers, the
byte-identity verdicts, caps + coordination compliance, deferrals.
