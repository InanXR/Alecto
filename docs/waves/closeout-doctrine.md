# THE CLOSEOUT DOCTRINE — binding for phases 3–5
**Written:** 2026-12-13, the closeout wave's Phase 0 (research-first; committed
BEFORE any restructuring). Deviations from anything in this memo require a
written reason in the final report. Sources, read not skim: Diátaxis
(diataxis.fr — the four kinds, the map, the compass, tutorials' key
principles), the Linux kernel coding-style §8 + kernel-doc guide
(docs.kernel.org), SQLite's documentation tree + quality-management plan
(sqlite.org/docs.html, sqlite.org/qmplan.html), TigerBeetle's docs-style
guide + TigerStyle (tigerbeetle.com, docs.tigerbeetle.com),
PostgreSQL's admin/reference/internals split (the long-standing
convention, from general knowledge).

## 1. The four quadrants — every doc page serves exactly ONE

Diátaxis: a page that serves two needs serves neither.

- **Tutorial** (getting-started/): a LESSON — the reader DOES something,
  guided, guaranteed to succeed. Action-oriented, serves the acquisition of
  skill. Ruthlessly minimise explanation; no choices, no abstraction, no
  information for later. Repetition is allowed — it is sometimes the only
  teacher.
- **How-to** (how-to/): DIRECTIONS for a competent user's real-world goal.
  Action-oriented, serves the application of skill. Steps and only steps;
  no digression, no teaching — link out instead. The how-to list frames
  what the product can DO.
- **Reference** (reference/): austere DESCRIPTION of the machinery —
  accurate, complete, reliable, free of interpretation. Cognition-oriented,
  serves work. Its architecture mirrors the machinery it describes; it is
  consulted, not read. No tasks, no explanation.
- **Explanation** (design/): DISCOURSE — context, background, the why.
  Cognition-oriented, serves study. May take perspectives and circle the
  subject; this is where opinions and history live.

The compass, applied on every page: informs action + acquisition → tutorial;
action + application → how-to; cognition + application → reference;
cognition + acquisition → explanation. A page that straddles a boundary gets
split or trimmed.

## 2. The comment law (Phase 5's charter)

- **WHAT and WHY, never HOW** (kernel §8): the working should be obvious
  from the code; a comment that narrates the code is noise and noise is a
  bug. The function head states what it does and why it exists; the body
  stays uncommented except for warnings about the clever or the ugly.
- **File headers own the context** (the plan's file-header law): what the
  module IS, its place in the DAG (util ← storage ← consensus ← net;
  query/index/compute over storage), the laws that bind it, the
  invariants it maintains.
- **Data is commented** (kernel §8): one declaration per line where a
  field's use is not self-evident.
- **Say WHY, show your workings** (TigerStyle): code alone is not
  documentation; comments are sentences.
- **The bug-hunt provenance is sacred** (the plan's preservation law):
  existing comments that record a law, a forensic, or a decision are NEVER
  deleted or paraphrased. The census lives in the code.
- **Words are cost, concepts are value** (Dijkstra via TigerBeetle): the
  worth of a comment pass is the number of contexts it makes
  self-contained, not the number of lines added.

## 3. The docs-quality gates (Phase 4's charter)

- **Single source of truth**: every number, default, and error ID lives in
  exactly one file; everything else links. The Part-E table lives in
  reference/benchmarks.md; the README shows the headline row + link.
- **Honest attribution**: a measured number ships with its hardware and
  date, or it does not ship. Misses state the real number and the
  mechanism. The ERRORS.md style law (lowercase honesty, no marketing
  inflation) extends to ALL prose — the project's register.
- **Runnable code**: every code block in getting-started/ and how-to/ is
  copy-paste-correct against the tagged binary — real ports, real keys,
  SQL that parses on the current parser. A doc that lies is worse than no
  doc (SQLite's "concise and useful" bar; TigerBeetle's "docs are part of
  the database").
- **Freshness**: pages reference the tag, never "upcoming" features,
  except inside the explicitly-marked 0.0.2 roadmap.
- **One voice, one shape**: one heading-depth scheme, one file-naming
  scheme, one link format, one table style. The final consistency sweep
  is its own commit.
- **Tight**: a page that says nothing in three paragraphs gets cut to the
  sentence that says something. Every page earns its length or loses it.

## 4. The structure (Phase 3's shape — confirmed against the research)

    docs/
      getting-started/    tutorials (the lesson: install, first query)
      how-to/             guides (deploy, backup/restore, config, monitor,
                          shutdown, tuning, TTL, triggers)
      reference/          the machinery (SQL dialect, pgwire/HTTP/WS APIs,
                          sys tables, config keys, benchmarks, ERRORS.md
                          verbatim — its contract is frozen)
      design/             explanation (ARCHITECTURE, DESIGN, DEBUGGING)
      history/            the record (V2.1*-PLAN, retired wave briefs)
      bug-hunt/           untouched — sacred
      waves/              the wave record (briefs, reports, doctrine,
                          census)
    scripts/              splits only if the census shows ≥4 per bucket

src/ does NOT move (load-bearing for the build; 67K lines with a green
battery is not a jigsaw). Every move ships with its Makefile/wiring edit
in the SAME commit, and the battery is byte-identical after the move set —
location changes nothing else.

## 5. The verification law

Comments are behavior-neutral: after every commenting landing the battery
is BYTE-IDENTICAL, and a comment wave that changes output is a failed wave
(the diff gets forensic treatment, not a shrug). The wave ends with the
full battery + gauntlet + sanitizers green and the closeout report as the
final commit's message — the numbers are in the report or it didn't happen.
