#!/usr/bin/env python3
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
"""bench_sqlite_fts — SQLite FTS5 over the same corpus.
usage: bench_sqlite_fts.py <corpusdir> <dbpath>
"""
import sys, os, time, sqlite3

def pct(v, p):
    v = sorted(v); return v[int(p * (len(v) - 1))]

cd, dbpath = sys.argv[1], sys.argv[2]
for s in ("", "-wal", "-shm"):
    if os.path.exists(dbpath + s): os.remove(dbpath + s)

con = sqlite3.connect(dbpath)
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA synchronous=NORMAL")
con.execute("CREATE VIRTUAL TABLE docs USING fts5(body)")
t0 = time.perf_counter()
with open(f"{cd}/docs.txt") as f:
    con.execute("BEGIN")
    n = 0
    for line in f:
        con.execute("INSERT INTO docs(rowid, body) VALUES (?, ?)", (n, line.rstrip("\n")))
        n += 1
        if n % 20000 == 0:
            con.execute("COMMIT"); con.execute("BEGIN")
    con.execute("COMMIT")
build_s = time.perf_counter() - t0
size_mb = sum(os.path.getsize(dbpath + s) for s in ("", "-wal") if os.path.exists(dbpath + s)) / 1048576

gt = {}
for line in open(f"{cd}/gt.txt"):
    ids = [int(x) for x in line.split()]
    gt[ids[0]] = set(ids[1:])

lats, precision, nq, empty_q, scored = [], 0.0, 0, 0, 0
t0 = time.perf_counter()
for qid, q in enumerate(open(f"{cd}/queries.txt").read().splitlines()):
    t1 = time.perf_counter()
    rows = con.execute(
        "SELECT rowid FROM docs WHERE docs MATCH ? ORDER BY rank LIMIT 10",
        (q,)).fetchall()
    lats.append((time.perf_counter() - t1) * 1e6)
    got = {r[0] for r in rows}
    want = gt.get(qid, set())
    if not got and want: empty_q += 1
    if got and want:
        precision += len(got & want) / len(got); scored += 1
    nq += 1
total_s = time.perf_counter() - t0
con.close()

print(f"sqlite-fts5 N={n} Q={nq}")
print(f"  build: {build_s*1e3:.0f} ms ({n/build_s:.0f} docs/s) | size: {size_mb:.1f} MB")
print(f"  search: {nq/total_s:.0f} QPS, p50={pct(lats,.5):.0f} us p99={pct(lats,.99):.0f} us max={max(lats):.0f} us")
print(f"  precision@10: {precision/max(1,scored):.4f} | empty-result queries: {empty_q}")
