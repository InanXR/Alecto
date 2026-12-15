#!/usr/bin/env python3
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
"""bench_pyvec — sqlite-vec / redis vector sets / usearch over the shared corpus.
usage: bench_pyvec.py <engine:sqlite_vec|redis|usearch> <datadir> <dim> <N> <Q>
"""
import sys, os, time, struct, resource
import numpy as np

def pct(v, p):
    v = sorted(v)
    return v[int(p * (len(v) - 1))]

def load(dd, dim, N, Q):
    vecs = np.fromfile(f"{dd}/v{dim}.f32", dtype=np.float32, count=N*dim).reshape(N, dim)
    qs = np.fromfile(f"{dd}/q{dim}.f32", dtype=np.float32, count=Q*dim).reshape(Q, dim)
    gt = np.fromfile(f"{dd}/gt{dim}.i64", dtype=np.int64).reshape(Q, 10)
    return vecs, qs, gt

def rss_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0

def bench_sqlite_vec(dd, dim, N, Q):
    import sqlite3, sqlite_vec
    vecs, qs, gt = load(dd, dim, N, Q)
    dbpath = f"{dd}/svec{dim}.db"
    if os.path.exists(dbpath): os.remove(dbpath)
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(dbpath + suffix): os.remove(dbpath + suffix)
    con = sqlite3.connect(dbpath)
    con.enable_load_extension(True)
    sqlite_vec.load(con)
    con.enable_load_extension(False)
    con.execute(f"CREATE VIRTUAL TABLE items USING vec0(embedding float[{dim}])")
    t0 = time.perf_counter()
    for i in range(0, N, 1000):
        rows = [(int(j), vecs[j].tobytes()) for j in range(i, min(i+1000, N))]
        con.executemany("INSERT INTO items(rowid, embedding) VALUES (?, ?)", rows)
        con.commit()
    build_ms = (time.perf_counter() - t0) * 1e3
    size_mb = os.path.getsize(dbpath) / 1048576.0
    lats, recall = [], 0.0
    t0 = time.perf_counter()
    for qi in range(Q):
        t1 = time.perf_counter()
        rows = con.execute(
            "SELECT rowid, distance FROM items WHERE embedding MATCH ? AND k = 10 ORDER BY distance",
            (qs[qi].tobytes(),)).fetchall()
        lats.append((time.perf_counter() - t1) * 1e6)
        got = {r[0] for r in rows}
        recall += len(got & set(gt[qi].tolist())) / 10.0
    total = time.perf_counter() - t0
    con.close()
    report("sqlite-vec (vec0, linear scan, f32)", dim, N, Q, build_ms, size_mb,
           total, lats, recall, rss_mb())

def bench_redis(dd, dim, N, Q):
    import redis
    vecs, qs, gt = load(dd, dim, N, Q)
    r = redis.Redis()
    r.execute_command("DEL", "vset")
    t0 = time.perf_counter()
    pipe = r.pipeline(transaction=False)
    for i in range(N):
        pipe.execute_command("VADD", "vset", "FP32", vecs[i].tobytes(), str(i))
        if i % 2000 == 1999:
            pipe.execute()
            pipe = r.pipeline(transaction=False)
    pipe.execute()
    build_ms = (time.perf_counter() - t0) * 1e3
    size_mb = float(r.execute_command("MEMORY", "USAGE", "vset")) / 1048576.0
    lats, recall = [], 0.0
    t0 = time.perf_counter()
    for qi in range(Q):
        t1 = time.perf_counter()
        res = r.execute_command("VSIM", "vset", "FP32", qs[qi].tobytes(),
                                "WITHSCORES", "COUNT", "10")
        lats.append((time.perf_counter() - t1) * 1e6)
        got = set()
        it = iter(res)
        for el in it:
            next(it, None)
            try: got.add(int(el))
            except (ValueError, TypeError): got.add(el)
        recall += len(got & set(gt[qi].tolist())) / 10.0
    total = time.perf_counter() - t0
    r.execute_command("DEL", "vset")
    report("redis vector sets (HNSW, int8 default, M=16)", dim, N, Q, build_ms,
           size_mb, total, lats, recall, rss_mb())

def bench_usearch(dd, dim, N, Q):
    from usearch.index import Index
    vecs, qs, gt = load(dd, dim, N, Q)
    idx = Index(ndim=int(dim), metric="cos", dtype="f32", connectivity=16)
    t0 = time.perf_counter()
    idx.add(np.arange(N, dtype=np.longlong), vecs)
    build_ms = (time.perf_counter() - t0) * 1e3
    size_mb = idx.size * 0  # placeholder replaced below
    try:
        size_mb = idx.memory_usage / 1048576.0 if hasattr(idx, "memory_usage") else 0.0
    except Exception:
        try:
            size_mb = len(idx) and (idx.serialize().nbytes / 1048576.0)
        except Exception:
            size_mb = 0.0
    lats, recall = [], 0.0
    t0 = time.perf_counter()
    for qi in range(Q):
        t1 = time.perf_counter()
        m = idx.search(qs[qi], 10)
        lats.append((time.perf_counter() - t1) * 1e6)
        got = set(int(k) for k in m.keys)
        recall += len(got & set(gt[qi].tolist())) / 10.0
    total = time.perf_counter() - t0
    report("usearch (HNSW f32, M=16)", dim, N, Q, build_ms, size_mb, total,
           lats, recall, rss_mb())

def report(name, dim, N, Q, build_ms, size_mb, total_s, lats, recall, rss):
    qps = Q / total_s
    print(f"{name} dim={dim} N={N} Q={Q}")
    print(f"  build: {build_ms:.0f} ms ({N/build_ms*1e3:.0f} vecs/s)")
    print(f"  size: {size_mb:.1f} MB | peak process RSS: {rss:.0f} MB")
    print(f"  search: {qps:.0f} QPS, latency p50={pct(lats,0.50):.0f} us "
          f"p99={pct(lats,0.99):.0f} us max={max(lats):.0f} us")
    print(f"  recall@10: {recall/Q:.4f}")

if __name__ == "__main__":
    eng, dd, dim, N, Q = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
    if eng == "sqlite_vec":  bench_sqlite_vec(dd, dim, N, Q)
    elif eng == "redis":    bench_redis(dd, dim, N, Q)
    elif eng == "usearch":   bench_usearch(dd, dim, N, Q)
    else: sys.exit(f"unknown engine {eng}")
