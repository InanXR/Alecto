# ALPHA-CLOSEOUT WAVE — THE RESTORATION

**Status:** FROZEN by the operator's instruction (2026-12-13), after the
read-path/error/reactive landings, BEFORE the α-3 close. This wave does
NOT start until: every α-3 agent (reactive-data, compression, ARM64 — plus
the propagation broker) has landed, the orchestrator has verified each
against the full battery, the working tree is clean, `v0.0.1-alpha` is
tagged, AND the operator has called the closeout. The wave never starts
mid-flight and never races a landing.

---

(repo hygiene, documentation, and code-context — the 0.0.1-alpha polish pass)

You are the closeout agent for Alecto at the repository root.

PRECONDITION (hard gate): every α-3 agent (reactive-data, compression,
ARM64) has landed, the orchestrator has verified each against the full
battery, the working tree is clean, and the operator has called the
closeout. You never start mid-wave and you never race a landing.

THE MISSION: the engine is done; the repository now gets the same
discipline the engine got. Three deliverables, in this order, each gated:

  PHASE 0 — RESEARCH FIRST (no touching files)
  PHASE 1 — THE INVENTORY CENSUS
  PHASE 2 — CLEANUP (disposition-gated)
  PHASE 3 — REORGANIZATION (Makefile-aware)
  PHASE 4 — THE DOCS OVERHAUL
  PHASE 5 — THE COMMENTING WAVES (subagents, 4 max)
  PHASE 6 — VERIFICATION AND LANDING

════════════════════════════════════════════════════════════════

PHASE 0 — RESEARCH FIRST

Before a single file moves, websearch and read (a) the Diátaxis framework
(tutorial / how-to / reference / explanation — the docs quadrants), (b) how
serious zero-dep C projects structure their docs and comment conventions —
the Linux kernel commenting style (the project already follows the kernel's
directory and build model), SQLite's doc tree, PostgreSQL's admin/reference
split, TigerBeetle's style discipline, (c) docs-quality gates used by infra
projects (freshness checks, runnable-code checks, single-source-of-truth
tables). Distill it into a one-page DOCTRINE memo committed as
docs/waves/closeout-doctrine.md BEFORE any restructuring. The doctrine is
binding for phases 3-5; deviations need a written reason in the final
report.

════════════════════════════════════════════════════════════════

PHASE 1 — THE INVENTORY CENSUS

Build the complete manifest: `git ls-files` + `git status --ignored` +
`git tag --list`. Every file in the tree gets ONE row:

  path | category (source/header/test/script/doc/artifact/binary/config)
      | disposition (KEEP / MOVE / MERGE / ARCHIVE / DELETE)
      | destination | reason

Census law (the project's oldest law): every row accounted, nothing
silently dropped. The manifest lands as docs/waves/closeout-census.md and
is COMMITTED before any deletion or move executes. Known inputs:

  - .operator-notes.md: UNTOUCHABLE. Untracked, never committed, never
    quoted in any doc. It survives this wave byte-identical.
  - docs/bug-hunt/ (276 findings): the project's census record — sacred.
    Reorganize the INDEX.md only; findings are never edited or deleted.
  - docs/V2.1*-PLAN.md: the historical record. Never delete — they move
    to docs/history/ so the active tree reads current-first.
  - .bench-data/, bench-reads-data/, build/vec-report.txt: measurement
    artifacts. DELETE only if provably regenerable + gitignored; otherwise
    ARCHIVE under a single artifacts/ location with a README stating how
    each was produced.
  - /tmp/alecto-* is OUTSIDE the repo — not in scope, never touched.

════════════════════════════════════════════════════════════════

PHASE 2 — CLEANUP

  - Deletion only via `git rm`, only for rows the committed census marks
    DELETE, and only where the reason names the proof (dead script,
    duplicate superseded by file X, artifact regenerable by command Y).
  - No file is deleted because it "looks stale." Stale-looking files get
    read first; if their purpose is unclear they are dispositioned KEEP
    with an ASK row for the operator, not deleted.
  - Dead code inside source files is OUT OF SCOPE here — that's behavior-
    adjacent and belongs to a future hardening pass. This wave deletes
    files, not code.

════════════════════════════════════════════════════════════════

PHASE 3 — REORGANIZATION

  - THE HARD CONSTRAINT: the Makefile's layered build hardcodes the
    src/ tests/ cmd/ include/ layout, and the battery wiring references
    test paths. Every file move ships in the SAME commit as its Makefile/
    wiring edit, followed by a full rebuild + battery green. If a move
    cannot pay that cost, it doesn't happen.
  - Principle: a move must reduce the time-to-answer for a new reader.
    Expected shape (confirm against the doctrine memo before executing):
        docs/
          getting-started/     install, first query, psql in 60 seconds
          how-to/              deploy 3-node, backup/restore, config,
                               monitoring, graceful shutdown, tuning
          reference/           SQL dialect, pgwire/HTTP/WS API, sys tables,
                               config keys, error catalog (ERRORS.md moves
                               here verbatim — its contract is frozen)
          design/              ARCHITECTURE.md, DESIGN.md, DEBUGGING.md
          history/             V2.1*-PLAN.md, retired wave briefs
          bug-hunt/            untouched
        scripts/               may split into bench/ chaos/ release/ if the
                               census shows ≥4 scripts per bucket
  - src/ layout does NOT move. It is load-bearing for the build, the DAG
    is documented in ALPHA-PLAN/ARCHITECTURE, and 67K lines with a green
    battery is not a jigsaw puzzle.
  - One logical move-set per commit. `git mv` only (history preserved).
  - Byte-identity law: reorganization is behavior-neutral — the battery
    output after the move set is byte-identical to before. This is the
    proof the reorganization changed nothing but location.

════════════════════════════════════════════════════════════════

PHASE 4 — THE DOCS OVERHAUL

Hand-rolled, Diátaxis-informed, one question per page, zero duplication:

  - SINGLE-SOURCE LAW: every number, every config default, every error ID
    lives in exactly one file; everything else links to it. The Part-E
    benchmark table exists once (reference/benchmarks.md); README shows
    the headline row + link. The error catalog is docs/reference/ERRORS.md
    and nothing else restates message templates.
  - HONEST-ATTRIBUTION LAW (carried from the engine): every performance
    number in the docs is the measured number with its hardware and date,
    or it doesn't ship. No aspirational numbers in prose. If the alpha gate
    wasn't met, the doc says the real number and the miss mechanism —
    that's the house style and it is not negotiable.
  - RUNNABLE-CODE GATE: every code block in getting-started/ and how-to/
    is copy-paste-correct against the tagged binary: psql example connects
    to the real default port, config snippet uses real keys, every SQL
    statement parses on the current parser. A doc that lies is worse than
    no doc.
  - FRESHNESS GATE: no stale version strings; docs reference the tag, not
    "upcoming" features, unless explicitly marked as the 0.0.2 roadmap.
  - Consistency obsession, operationalized: one voice (the ERRORS.md style
    law extends to prose — lowercase honesty, no marketing inflation, the
    project's register), one heading-depth scheme, one file-naming
    scheme, one link format, one table style. A final consistency sweep
    (headings, links, terminology, tone) is its own commit.
  - README.md gets the rewrite last: what it is, the honest boundary
    section, the headline numbers, the five-use-case map, quickstart link,
    zero-dep statement, the testing-discipline story (252-row hunt, chaos
    sim, gauntlet) — the story that makes contributors take it seriously.
  - Docs total target: comprehensive but TIGHT. A page that says nothing
    in 3 paragraphs gets cut to the sentence that says something.

════════════════════════════════════════════════════════════════

PHASE 5 — THE COMMENTING WAVES

GOAL: reading any file top-down gives full context — module purpose,
invariants, why — without re-parsing anything upstream. Three layers:

  1. FILE-HEADER LAW: every .c/.h opens with a block stating: what the
     module IS, where it sits in the dependency DAG (util ← storage ←
     consensus ← net; query/index/compute over storage), which laws bind
     it (machine/census/byte-identity where relevant), and the invariants
     it maintains (e.g. wal.c: "the batch is the atomicity unit";
     jit.c: "the 32-bytes-past-the-page contract is TRUE by construction").
  2. CONTRACT LAW: every non-obvious function gets preconditions,
     postconditions, ownership (who frees/pins), serialization context,
     and the WHY of non-obvious lines. Never narrate the obvious —
     a comment that restates the code is noise and noise is a bug.
  3. PRESERVATION LAW: existing comments that record a law, a forensic,
     or a decision (the bug-hunt provenance) are NEVER deleted or
     paraphrased — they are the census living in the code.

  WAVE STRUCTURE: 4 subagents MAX concurrent (the machine law — 7.5GB
  laptop, one heavy process machine-wide, ps+free check before every
  build, nice 19, single-job builds, per-test VA caps). File-disjoint
  partitions so no two agents touch the same file:
      A: src/util/ + src/storage/     (~13.5K lines)
      B: src/query/                   (~14.1K lines)
      C: src/consensus/ + src/net/   (~13.2K lines)
      D: src/index/ + src/compute/ + src/tx/ + src/auth/ +
         src/stream/ + src/sim/       (~26.8K lines — split if needed)
  Each subagent lands with: files touched, comment counts by category
  (file-header / contract / invariant), the byte-identity verdict, and
  its battery leg. Comments are behavior-neutral — after every landing
  the battery is BYTE-IDENTICAL. A comment wave that changes output is
  a failed wave, and the diff gets forensic treatment, not a shrug.
  No subagent edits code logic, renames identifiers, or "improves"
  anything beyond comments — that is a different wave with different
  gates.

════════════════════════════════════════════════════════════════

PHASE 6 — VERIFICATION AND LANDING

  - Full battery + gauntlet + sanitizers after the last commenting wave:
    green, byte-identical where behavior-neutral, version string intact.
  - Final commit message = the closeout report: the census roll-up (every
    disposition counted), the docs manifest, per-module comment coverage
    before/after, every gate's number. Nothing summarizes itself — the
    numbers are in the report or it didn't happen.
  - No version bump. This wave is hygiene; it earns no digits.

THE LAWS CARRY IN FULL: zero dependencies forever (libc only), machine
protection, census accounting, byte-identity, audit-tests (any new file
wired), audit-knobs, honest attribution, one clarifying question then work.

---

## APPENDIX — the operator's recorded design intent (why the gates are
shaped this way; the six upgrades over the draft brief, frozen here so
deviations from them carry a written reason)

1. **Adjectives → gates.** "Professional/obsessed" became enforceable
   contracts: the byte-identity law proves comments broke nothing, the
   runnable-code gate proves docs don't lie, the census law proves no
   file vanishes silently.
2. **The precondition gate.** An ungated start would race the in-flight
   α-3 agents and collide on jit.c/pool.c/catalog.c. The closeout
   hard-blocks until the operator calls it.
3. **The Makefile constraint.** Naive "create new subfolders" breaks the
   layered build and the battery's path wiring. Reorg ships
   move+Makefile+battery in one commit; src/ is frozen — 67K lines with a
   green battery isn't a jigsaw.
4. **Deletion safety.** Census-first, `git rm` only, .operator-notes.md
   untouchable, bug-hunt sacred, ASK rows instead of deletes for unclear
   files. The wave deletes files, never code.
5. **Research phase is binding, not decorative.** Diátaxis +
   kernel/SQLite/PG conventions distilled into a committed doctrine memo
   that phases 3-5 must obey.
6. **Commenting = preservation + byte-identity.** The one risk in a
   full-repo commenting sweep is an agent "helpfully" fixing code. The
   preservation law protects the bug-hunt forensics living in comments,
   and the byte-identical battery is the strongest proof a comment-only
   wave can offer.
