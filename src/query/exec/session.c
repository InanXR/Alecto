/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "session.h"

/* ALECTO v2.1.1 wave 3A — server-side transaction sessions.
 * v2.1.2 wave 2B (B7): the session now takes the reader pin.
 *
 * THE READER: REPEATABLE READ is the engine's own MVCC. BEGIN pins ONE
 * u64 — the MAINLINE head snapshot's tx — and every read inside the tx
 * resolves at that asof. v2.1.1 deferred the other half and the
 * deferral was a bug (B7): the u64 alone does not keep the snapshot
 * ALIVE — the engine retains by WINDOW (cfg.retain_versions; db.c's
 * drop loop), and a session in tx across more than that many foreign
 * commits read A_ERR_NOTFOUND at its own pinned asof (snap_at -> NULL,
 * loudly). The fix is the mechanism the engine already had for exactly
 * this (ASnap.pins; branch.c holds its band snaps the same way): BEGIN
 * takes pins++ on the head snap, every exit of the TX state drops it
 * exactly once, and a held tx now holds its snap — the window law
 * stays for every other asof reader. The pin/unpin walk:
 *   BEGIN:    AUTOCOMMIT -> TX          pin taken (the only taker; the
 *                                      BUSY/alloc rejections precede it)
 *   commit:   TX -> AUTOCOMMIT          unpin (unconditional reset: a
 *                                      failed flush is crash-equivalent,
 *                                      the caller retries, never re-flush)
 *   rollback: TX -> AUTOCOMMIT          unpin
 *   close:    the last resort           unpin if in tx (crash-equivalent)
 * Savepoints never touch the pin (they only exist inside TX, whose pin
 * is already held). sess_unpin guards pins>0 (the branch.c b_unpin
 * idiom): the balance is structural — s->snap != NULL iff the state is
 * TX, and it is cleared at the same line the state flips.
 *
 * Read-your-writes rides a DERIVED overlay: the buffer is one op array
 * (A_SESS_MAX_OPS ceiling, TOOBIG loudly beyond), and the overlay view —
 * newest buffered op per key wins, a buffered delete is a tombstone —
 * lives in a small open-addressing hash maintained incrementally on
 * put/del (no per-read buffer re-scan at a 32K-op ceiling) and rebuilt
 * wholesale on the only mutation that reorders history, ROLLBACK-TO's
 * truncation. The hash is 2x the op ceiling at <=50% load, so probes
 * always terminate.
 *
 * BUG-29 (alpha-query-29, fixed): a_sess_scan used to walk ALL OV_CAP
 * slots twice per scan (~131K iterations of the 65536-entry table) — a
 * fixed tax paid by every in-transaction range read regardless of how
 * few ops were buffered, exactly what the incremental hash was built
 * to avoid. The scan now collects its in-range PUT view from the
 * chronological op buffer — O(n_ops), typically tiny, one O(1) overlay
 * probe per op resolving newest-wins — and the collected set is
 * identical by construction (every state-1 overlay entry has at least
 * one in-range PUT op; the probe reads the same slot the merge does).
 * a_sess_debug_scan_steps counts the collection iterations (the
 * battery gates it against the old 2*OV_CAP floor).
 *
 * THE WRITER: COMMIT flushes the buffer as consecutive a_db_commit
 * groups chunked at the WAL record cap (A_MAX_OPS=32) — a <=32-op
 * buffer is exactly ONE group and advances the durable tx by exactly
 * one (the harness gates this); bigger buffers chunk and the engine's
 * auto-GC may fire between chunks exactly as it would between txs.
 * Chronological order is the flush order, so buffered commit ==
 * op-by-op commit byte-for-byte downstream. ROLLBACK drops the buffer;
 * close drops it too (crash-mid-buffer leaves the pre-BEGIN state).
 *
 * THE BRACKET ALGEBRA (savepoints are marks into the op array, kept
 * LIVE-ONLY in creation order — the compact form of the harness's
 * reference model):
 *   savepoint n:  a live n dies (same-key replace); a full table
 *                 FIFO-clobbers the OLDEST live name (pgwire's
 *                 statement-cache rule; the clobbered name is dead and
 *                 errors loudly, its ops splice into the parent);
 *                 then the mark pushes at the current op count.
 *   release n:   the mark dies, its ops splice into the parent
 *                 (brackets above are untouched).
 *   rollback_to n: ops truncate AT the mark (its own bracket's ops
 *                 vanish), every later bracket dies, the named mark
 *                 survives empty and stays usable.
 * Marks dying never touch ops; only truncation and the terminators do.
 * A name resolves to the newest live mark carrying it, byte-exact
 * (case-sensitive). BUG-S5: names up to 63 bytes fit whole (name[64],
 * the pgwire/PostgreSQL identifier limit); longer names are refused
 * loudly (A_ERR_TOOBIG) — the v2.1.1 silent 11-char truncation made
 * two names differing only past byte 11 the SAME savepoint.
 *
 * THE SESSION-ROW CONTRACT (txn.h's replicated idempotency, from this
 * side of the wire): buffered ops are zeroed at client/req
 * (sess_buffer below), so the apply-side session-row dedup never sees
 * or drops a session op — a session commit is indistinguishable from
 * a plain op-array a_db_commit, one group per WAL record cap.
 * Idempotent retransmit is the wire client's layer (sync/cluster),
 * never the session's.
 */

/* ---- overlay hash (derived view over the buffer) ---- */
#define OV_BITS 16
#define OV_CAP  (1u << OV_BITS)      /* 2x the op ceiling: <=50% load */
#define OV_MASK (OV_CAP - 1)

typedef struct { u64 k; u64 v; u8 state; } OvEnt;   /* 0 empty, 1 put, 2 del */

/* BUG-29 gate counter: total op-buffer iterations across all in-tx scans
 * (the old double OV_CAP walk cost 131072 per scan, always; the op walk
 * costs n_ops). Non-static like txn.c's debug counters — the battery
 * asserts the shape. */
u64 a_sess_debug_scan_steps = 0;

/* ---- the read-set hash (session-private, dedup-on-record) ---- */

typedef struct { u64 k; u8 used; } SRS;

struct ASession {
    ADb*        db;
    ASessState  state;
    u64         pin;               /* pinned head tx at BEGIN (0 = head) */
    ASnap*      snap;              /* B7: the pinned snap; pins++ held while
                                    * in tx (NULL iff not in tx)          */
    AWalOp*     ops;               /* buffer; A_SESS_MAX_OPS entries, lazy */
    u32         n_ops;
    OvEnt*      ov;                /* overlay hash; OV_CAP entries, lazy */
    struct { char name[64]; u32 pos; } marks[A_SESS_MAX_SAVEPOINTS];
    u32         n_marks;          /* live marks, creation-ordered */
    /* A3 SSI: the read-set hash (keys the pinned snapshot served) and
     * the arm state. The write set is the op buffer itself, derived at
     * commit. rset_oom latches a recording allocation failure so the
     * commit refuses (A_ERR_NOMEM) instead of checking a partial set. */
    SRS*        rset;
    u32         rset_cap;         /* pow2; <=50% load */
    u32         rset_n;
    u8          rset_oom;
    u8          ssi_armed;        /* knob read at open and at BEGIN */
};

/* =================== A3 SSI (alpha wave-2, scope note 2) ================
 * SERIALIZABLE for the session layer, PostgreSQL's model: REPEATABLE
 * READ (the pinned snapshot) stays the read mechanism; SSI ADDS
 * detection — read-set/write-set tracking plus a commit-time abort that
 * turns a would-be serialization anomaly into the client's retry signal
 * (A_ERR_BUSY; pgwire maps it to SQLSTATE 40001 serialization_failure).
 * SSI never PREVENTS conflicts; it detects and aborts, exactly like
 * PostgreSQL's SSI.
 *
 * SCOPE (ALPHA-PLAN note 2, binding): single-node, session-scoped. The
 * tracked world is the session API on one ADb: buffered BEGIN..COMMIT
 * txns and autocommit single-op puts/dels. Raw a_db_commit writers are
 * invisible to the detector (documented), autocommit READS are not
 * tracked (they run at head, real-time ordered by construction), and a
 * range read records only the keys the snapshot actually yielded — no
 * predicate/gap locks: an insert into a scanned-but-empty gap is the
 * documented beta boundary, like cluster-wide SSI (the distributed
 * design item the plan defers to beta).
 *
 * THE SETS: write set = the op buffer's keys (PUT and DEL both — a
 * delete is a write), read set = every key the pinned snapshot served
 * (a_sess_get overlay-misses — a NOTFOUND is a read too — and every
 * row a_sess_scan's snapshot stream yielded, tombstone-suppressed rows
 * included: the snapshot read happened). Own-overlay reads never
 * record: a session cannot conflict with itself.
 *
 * THE LOG: a per-db ring of recent committed session txns — begin_seq
 * (the committer's pinned tx; == commit_seq for autocommit, whose
 * lifetime is the instant), commit_seq (the db tx the commit produced),
 * and the two sorted-unique key sets. Every durable commit chunk lands
 * one ring entry carrying the chunk's write keys and the txn's full
 * read set (a chunked buffer flush is literally serial commits; the
 * decomposition is conservative and truthful — the reads belong to the
 * session txn as a whole). The ring is created at the first
 * a_sess_open on a db and destroyed at the last a_sess_close, so a
 * recycled ADb address can never inherit a dead db's commit history.
 *
 * THE PREDICATES (Cahill's dangerous-structure theorem: a snapshot-
 * isolation history is serializable iff it contains no T1 -rw-> T2
 * -rw-> T3 with T2 concurrent with both — PostgreSQL's SSI implements
 * exactly this check). For me committing now, C = ring entries of my
 * db with commit_seq > my pin (the concurrent-committed set; the filter
 * IS the me-vs-candidate concurrency half):
 *   (a) ww: some e in C wrote a key I write — first-committer-wins.
 *   (b) two-txn cycle: some e in C overwrote what I read AND read what
 *       I write — the classic write-skew pair.
 *   (d) me as PIVOT: some e1 in C read what I write (in-edge) and some
 *       e3 in C overwrote what I read (out-edge) — T1 -> me -> T3.
 *   (c) me as T3: some committed pivot e2 in C read what I write, and
 *       some ring txn e1 (any epoch, gated only by the e1-e2 overlap)
 *       read what e2 wrote — e1 -> e2 -> me.
 *   (e) me as T1: some e2 in C overwrote what I read, and e2's own
 *       out-edge hit a concurrent committed e3 — me -> e2 -> e3. The
 *       late-reader arm: e3 committed before me, before my read formed
 *       the edge, so only my own commit can catch this structure.
 * The e1-e2 (resp. e2-e3) pair in (c)/(e) is checked for the exact
 * overlap the theorem demands (each began before the other committed).
 *
 * COMPLETENESS (why the ring alone suffices): every dangerous
 * structure whose members all commit is caught at the LAST committer —
 * it sees the other two already in its db's ring: last = T3 -> (c);
 * last = T2 -> (d); last = T1 -> (e). A read-only session never runs
 * the predicates ((a)-(e) all require my write set), so it NEVER
 * aborts — PostgreSQL's read-only-aborts-last rule, held by
 * construction. The one residual shape — a READ-ONLY T1 committing
 * last, its late read forming the structure after T3 already committed
 * — is the documented boundary that rule buys. Ring recency is
 * bounded: more than SSI_RING_N commits after my BEGIN evict the
 * oldest, and conflicts with the evicted may go undetected — the
 * documented 1024-commit detection window.
 *
 * THE ABORT: a_sess_commit returns A_ERR_BUSY, the buffer is dropped
 * and the pin released exactly like ROLLBACK — the txn never touched
 * the log; the client re-BEGINs. ALECTO_SESS_SSI=0 disarms the whole
 * layer (no recording, no checks — pure REPEATABLE READ, the
 * bisection lever; read at open/BEGIN so every txn carries one
 * consistent view). */

#define SSI_RING_N 1024u        /* recent committed session txns per db */

typedef struct {
    u64  begin_seq;             /* db tx pinned at BEGIN (autocommit: == commit) */
    u64  commit_seq;            /* db tx the commit produced (0 = free slot) */
    u64* wk;  u32 n_wk;          /* sorted-unique written keys */
    u64* rk;  u32 n_rk;          /* sorted-unique snapshot-read keys */
} SSIRow;

typedef struct SSIDb {
    ADb*          db;
    u32           n_open;       /* sessions open on this db */
    struct SSIDb* next;
    u32           ring_i;
    SSIRow        ring[SSI_RING_N];
} SSIDb;

static SSIDb* g_ssi_dbs;
u64 a_sess_debug_ssi_aborts = 0;   /* the abort counter (battery gate) */

static int a_sess_ssi_on(void){
    const char* v = getenv("ALECTO_SESS_SSI");
    return !(v && v[0] == '0' && v[1] == '\0');
}

static SSIDb* ssi_db_find(ADb* db){
    for (SSIDb* r = g_ssi_dbs; r; r = r->next)
        if (r->db == db) return r;
    return NULL;
}

/* a_sess_open/a_sess_close bookkeeping: every open session attaches to
 * its db's row (armed or not — the arm flag gates behavior, the row
 * guards db-address recycling); the row dies with the last session on
 * the db, so a recycled ADb address starts clean. */
static SSIDb* ssi_db_attach(ADb* db){
    SSIDb* r = ssi_db_find(db);
    if (r){ r->n_open++; return r; }
    r = (SSIDb*)calloc(1, sizeof *r);
    if (!r) return NULL;
    r->db = db;
    r->n_open = 1;
    r->next = g_ssi_dbs;
    g_ssi_dbs = r;
    return r;
}

static void ssi_db_detach(ASession* s){
    SSIDb* r = ssi_db_find(s->db);
    if (!r) return;                      /* NULL db: nothing attached */
    if (--r->n_open) return;
    if (g_ssi_dbs == r) g_ssi_dbs = r->next;
    else {
        SSIDb* p = g_ssi_dbs;
        while (p->next != r) p = p->next;
        p->next = r->next;
    }
    for (u32 i = 0; i < SSI_RING_N; i++){
        free(r->ring[i].wk);
        free(r->ring[i].rk);
    }
    free(r);
}

static void ssi_ring_push(ASession* s, u64 begin_seq, u64 commit_seq,
                          u64* wk, u32 n_wk, u64* rk, u32 n_rk){
    /* takes ownership of both arrays; the ring never copies-on-insert —
     * the caller builds per-entry (the autocommit path builds the
     * one-key set, the commit path one write set per chunk). */
    SSIDb* r = ssi_db_find(s->db);
    if (!r) return;                      /* unreachable via the session API */
    SSIRow* e = &r->ring[r->ring_i];
    free(e->wk);
    free(e->rk);
    e->begin_seq = begin_seq;
    e->commit_seq = commit_seq;
    e->wk = wk;  e->n_wk = n_wk;
    e->rk = rk;  e->n_rk = n_rk;
    r->ring_i = (r->ring_i + 1) % SSI_RING_N;
}

/* ---- sorted-set helpers (the ring and the commit-time sets are
 *      sorted-unique u64 arrays; intersections are merge scans) ---- */

static int ssi_u64_cmp(const void* a, const void* b){
    u64 x = *(const u64*)a, y = *(const u64*)b;
    return (x < y) ? -1 : (x > y);
}

static u32 ssi_sort_unique(u64* a, u32 n){
    if (!n) return 0;
    qsort(a, n, sizeof(u64), ssi_u64_cmp);
    u32 m = 0;
    for (u32 i = 0; i < n; i++)
        if (!m || a[i] != a[m-1]) a[m++] = a[i];
    return m;
}

static int ssi_overlap(const u64* a, u32 na, const u64* b, u32 nb){
    u32 i = 0, j = 0;
    while (i < na && j < nb){
        if (a[i] < b[j]) i++;
        else if (b[j] < a[i]) j++;
        else return 1;
    }
    return 0;
}

static void ssi_rset_reset(ASession* s){
    s->rset_n = 0;
    if (s->rset) memset(s->rset, 0, s->rset_cap * sizeof(SRS));
}

static int ssi_rset_grow(ASession* s){
    u32 nc = s->rset_cap ? s->rset_cap * 2 : 64;
    SRS* nr = (SRS*)malloc(nc * sizeof(SRS));
    if (!nr) return A_ERR_NOMEM;
    memset(nr, 0, nc * sizeof(SRS));
    u32 nm = nc - 1;
    for (u32 i = 0; i < s->rset_cap; i++){
        if (!s->rset[i].used) continue;
        u32 j = (u32)a_hash_mix64(s->rset[i].k) & nm;
        while (nr[j].used) j = (j + 1) & nm;
        nr[j] = s->rset[i];
    }
    free(s->rset);
    s->rset = nr;
    s->rset_cap = nc;
    return A_OK;
}

static void ssi_rset_add(ASession* s, u64 k){
    if (2 * (s->rset_n + 1) > s->rset_cap){
        if (ssi_rset_grow(s) != A_OK){
            /* NOMEM on a read record: fail-stop is the commit's job
             * (the check refuses without the full set); dropping the
             * record silently would under-detect. Mark the shortfall —
             * the commit then refuses (A_ERR_NOMEM) instead of running
             * on a partial set. */
            s->rset_oom = 1;
            return;
        }
    }
    u32 m = s->rset_cap - 1;
    u32 i = (u32)a_hash_mix64(k) & m;
    while (s->rset[i].used && s->rset[i].k != k) i = (i + 1) & m;
    if (!s->rset[i].used){
        s->rset[i].used = 1;
        s->rset[i].k = k;
        s->rset_n++;
    }
}

/* ---- the commit-time check -------------------------------------------- */

static int ssi_conflict(ASession* s, const u64* wk, u32 n_wk,
                        const u64* rk, u32 n_rk){
    SSIDb* row = ssi_db_find(s->db);
    if (!row) return 0;
    u64 pin = s->pin;
    int any_in = 0, any_out = 0;
    /* one pass over the concurrent-committed set: ww, the two-txn rw
     * cycle, and collection of the in-edge sources / out-edge targets
     * the structure checks need. */
    for (u32 i = 0; i < SSI_RING_N; i++){
        SSIRow* e = &row->ring[i];
        if (e->commit_seq <= pin) continue;      /* free slot or my snapshot */
        if (n_wk && ssi_overlap(wk, n_wk, e->wk, e->n_wk))
            return 1;                                        /* (a) ww */
        if (ssi_overlap(e->rk, e->n_rk, wk, n_wk) &&
            ssi_overlap(rk, n_rk, e->wk, e->n_wk))
            return 1;                                        /* (b) pair */
        if (ssi_overlap(e->rk, e->n_rk, wk, n_wk)) any_in = 1;
        if (ssi_overlap(rk, n_rk, e->wk, e->n_wk)) any_out = 1;
    }
    /* (d) me as the pivot: T1 -> me -> T3 through two concurrent
     * committed endpoints (the candidate filter already is the
     * me-vs-endpoint concurrency half). */
    if (any_in && any_out) return 1;
    /* (c) me as T3: a committed pivot that read what I write, plus a
     * concurrent reader of the pivot's writes. */
    if (any_in){
        for (u32 p = 0; p < SSI_RING_N; p++){
            SSIRow* e2 = &row->ring[p];
            if (e2->commit_seq <= pin) continue;
            if (!ssi_overlap(e2->rk, e2->n_rk, wk, n_wk)) continue;
            for (u32 q = 0; q < SSI_RING_N; q++){
                SSIRow* e1 = &row->ring[q];
                if (e1->commit_seq == 0 || q == p) continue;
                /* e1 -> e2 edge + e1-e2 overlap (the theorem's
                 * pivot-vs-endpoint requirement, both halves) */
                if (e1->begin_seq >= e2->commit_seq) continue;
                if (e2->begin_seq >= e1->commit_seq) continue;
                if (ssi_overlap(e1->rk, e1->n_rk, e2->wk, e2->n_wk))
                    return 1;
            }
        }
    }
    /* (e) me as T1 (the late-reader arm, writer-only): a committed txn
     * I read under, whose own out-edge hit a concurrent committed
     * writer. */
    if (any_out){
        for (u32 p = 0; p < SSI_RING_N; p++){
            SSIRow* e2 = &row->ring[p];
            if (e2->commit_seq <= pin) continue;
            if (!ssi_overlap(rk, n_rk, e2->wk, e2->n_wk)) continue;
            for (u32 q = 0; q < SSI_RING_N; q++){
                SSIRow* e3 = &row->ring[q];
                if (e3->commit_seq == 0 || q == p) continue;
                if (e2->begin_seq >= e3->commit_seq) continue;
                if (e3->begin_seq >= e2->commit_seq) continue;
                if (ssi_overlap(e2->rk, e2->n_rk, e3->wk, e3->n_wk))
                    return 1;
            }
        }
    }
    return 0;
}


/* probe: the entry for k, or the empty slot it would claim. The table
 * holds <= n_ops <= A_SESS_MAX_OPS < OV_CAP/2 keys, so the walk always
 * lands on an empty slot — no full-table spin. */
static OvEnt* ov_find(ASession* s, u64 k){
    u32 i = (u32)a_hash_mix64(k) & OV_MASK;
    while (s->ov[i].state){
        if (s->ov[i].k == k) return &s->ov[i];
        i = (i + 1) & OV_MASK;
    }
    return &s->ov[i];
}

static void ov_upsert(ASession* s, u64 k, u64 v, u8 st){
    OvEnt* e = ov_find(s, k);
    e->k = k; e->v = v; e->state = st;
}

/* truncation reorders history: rebuild the derived view in op order */
static void ov_rebuild(ASession* s){
    memset(s->ov, 0, OV_CAP * sizeof(OvEnt));
    for (u32 i = 0; i < s->n_ops; i++){
        AWalOp* o = &s->ops[i];
        ov_upsert(s, o->k, o->v, o->op == AWAL_DEL ? (u8)2 : (u8)1);
    }
}

static void sess_drop_buffer(ASession* s){
    s->n_ops = 0;
    s->n_marks = 0;
    if (s->ov) memset(s->ov, 0, OV_CAP * sizeof(OvEnt));
    ssi_rset_reset(s);                    /* the read set dies with the txn */
    s->rset_oom = 0;
}

/* B7: drop the snap pin (branch.c's b_unpin idiom — the pins>0 guard
 * makes underflow structurally impossible; the retention drop checks
 * pins==0 and reclaims the snap on the next GC pass). */
static void sess_unpin(ASession* s){
    if (s->snap){
        if (s->snap->pins) s->snap->pins--;
        s->snap = NULL;
    }
}

/* ---- lifecycle ---- */

ASession* a_sess_open(ADb* db){
    if (!db) return NULL;
    ASession* s = (ASession*)calloc(1, sizeof *s);
    if (!s) return NULL;
    s->db = db;
    s->state = A_SESS_AUTOCOMMIT;
    s->ssi_armed = (u8)a_sess_ssi_on();
    if (!ssi_db_attach(db)){ free(s); return NULL; }
    return s;
}

void a_sess_close(ASession* s){
    /* in-tx close is crash-equivalent to ROLLBACK: the buffer is
     * private memory, the disk never saw it — and the pin drops here
     * (the last resort of the TX state machine) */
    if (!s) return;
    sess_unpin(s);
    ssi_db_detach(s);
    free(s->ops);
    free(s->ov);
    free(s->rset);
    free(s);
}

ASessState a_sess_state(const ASession* s){
    return s ? s->state : A_SESS_AUTOCOMMIT;
}

u64 a_sess_asof(const ASession* s){
    return s ? s->pin : 0;
}

int a_sess_begin(ASession* s){
    if (!s) return A_ERR_IO;
    if (s->state != A_SESS_AUTOCOMMIT) return A_ERR_BUSY;
    if (!s->ops){
        s->ops = (AWalOp*)malloc(A_SESS_MAX_OPS * sizeof(AWalOp));
        if (!s->ops) return A_ERR_NOMEM;
    }
    if (!s->ov){
        s->ov = (OvEnt*)malloc(OV_CAP * sizeof(OvEnt));
        if (!s->ov) return A_ERR_NOMEM;
    }
    sess_drop_buffer(s);
    /* A3 SSI: refresh the arm view so one BEGIN..COMMIT bracket carries
     * one consistent view of the knob (the bisection lever is flipped
     * between phases, never mid-txn). */
    s->ssi_armed = (u8)a_sess_ssi_on();
    /* B7: pin the MAINLINE head snap (a_db_commit always bases at the
     * mainline head; the snap-list front may be a branch band). The
     * u64 asof alone was v2.1.1's deferral — the window owned liveness
     * and a long tx lost its snap (B7). */
    ASnap* snap = a_tree_snap_latest_mainline(a_db_tree(s->db));
    if (!snap) return A_ERR_IO;         /* headless db: nothing to pin */
    snap->pins++;
    s->snap = snap;
    s->pin = snap->tx;
    s->state = A_SESS_TX;
    return A_OK;
}

/* A3 SSI: build the committing txn's two sets (write = the buffer's
 * keys sorted-unique; read = the recorded hash extracted, sorted).
 * A_OK or A_ERR_NOMEM — the caller refuses the commit on failure:
 * a partial read set must never run the check. */
static int ssi_sets_build(ASession* s, u64** wk_out, u32* n_wk_out,
                          u64** rk_out, u32* n_rk_out){
    *wk_out = NULL; *n_wk_out = 0;
    *rk_out = NULL; *n_rk_out = 0;
    if (s->rset_oom) return A_ERR_NOMEM;
    u64* wk = NULL; u32 n_wk = 0;
    if (s->n_ops){
        wk = (u64*)malloc(s->n_ops * sizeof(u64));
        if (!wk) return A_ERR_NOMEM;
        for (u32 i = 0; i < s->n_ops; i++) wk[i] = s->ops[i].k;
        n_wk = ssi_sort_unique(wk, s->n_ops);
    }
    u64* rk = NULL; u32 n_rk = 0;
    if (s->rset_n){
        rk = (u64*)malloc(s->rset_n * sizeof(u64));
        if (!rk){ free(wk); return A_ERR_NOMEM; }
        u32 j = 0;
        for (u32 i = 0; i < s->rset_cap; i++)
            if (s->rset[i].used) rk[j++] = s->rset[i].k;
        n_rk = ssi_sort_unique(rk, s->rset_n);
    }
    *wk_out = wk; *n_wk_out = n_wk;
    *rk_out = rk; *n_rk_out = n_rk;
    return A_OK;
}

u64 a_sess_debug_ssi_mistracked = 0;  /* ring-push alloc failures: the
                                       * commit landed but is blind to
                                       * later detectors (documented) */

/* A3 SSI: one ring entry per durable unit — a commit chunk's own write
 * keys, the txn's full read set, the txn's span [pin, chunk tx]. A
 * push that cannot allocate records a degraded entry (counted): the
 * commit is already durable; under-detection is the honest failure
 * mode, never a false abort. */
static void ssi_chunk_push(ASession* s, u64 commit_seq,
                          const u64* rk, u32 n_rk,
                          const AWalOp* ops, u32 n_ops){
    u64* ck = NULL; u32 n_ck = 0;
    if (n_ops){
        ck = (u64*)malloc(n_ops * sizeof(u64));
        if (ck){
            for (u32 i = 0; i < n_ops; i++) ck[i] = ops[i].k;
            n_ck = ssi_sort_unique(ck, n_ops);
        } else a_sess_debug_ssi_mistracked++;
    }
    u64* rk2 = NULL;
    if (n_rk){
        rk2 = (u64*)malloc(n_rk * sizeof(u64));
        if (rk2) memcpy(rk2, rk, n_rk * sizeof(u64));
        else a_sess_debug_ssi_mistracked++;
    }
    ssi_ring_push(s, s->pin, commit_seq, ck, n_ck, rk2,
                  rk2 ? n_rk : 0);
}

int a_sess_commit(ASession* s){
    if (!s || s->state != A_SESS_TX) return A_ERR_IO;
    /* A3 SSI: the SERIALIZABLE detect-abort runs BEFORE any chunk of
     * the buffer fires — an aborted txn never touches the log, exactly
     * like ROLLBACK. A read-only txn (empty buffer) skips the check by
     * construction: every predicate needs my write set. The sets stay
     * alive across the chunk loop (each durable chunk's ring entry
     * carries the txn's full read set). */
    u64 *wk = NULL, *rk = NULL;
    u32 n_wk = 0, n_rk = 0;
    int armed = s->ssi_armed;
    if (armed){
        int brc = ssi_sets_build(s, &wk, &n_wk, &rk, &n_rk);
        if (brc != A_OK) return brc;   /* nothing fired: retry or roll back */
        if (n_wk && ssi_conflict(s, wk, n_wk, rk, n_rk)){
            free(wk); free(rk);
            sess_drop_buffer(s);
            sess_unpin(s);
            s->pin = 0;
            s->state = A_SESS_AUTOCOMMIT;
            a_sess_debug_ssi_aborts++;
            return A_ERR_BUSY;   /* SQLSTATE 40001: the client's retry
                                 * signal — re-BEGIN and replay */
        }
        /* a pure-read txn is still a ring txn (its read set is later
         * committers' e1 data). It advances no db tx, so its commit
         * instant is modeled as the NEXT epoch: every session pinned at
         * the current head overlapped it and must see it (a reader that
         * begins after the next real commit has it in its snapshot and
         * is correctly non-concurrent). An entry pushed at head 0 would
         * collide with the free-slot sentinel and there is nothing to
         * conflict with on an empty db. */
        if (!s->n_ops){
            u64 head = a_db_latest_tx(s->db);
            if (head) ssi_chunk_push(s, head + 1, rk, n_rk, NULL, 0);
        }
    }
    /* one group per WAL record: <= A_MAX_OPS buffers flush as exactly
     * one a_db_commit (tx +1); bigger buffers chunk at the record cap.
     * A failed chunk propagates its rc — the durable prefix is whatever
     * landed (crash-equivalent), and the session resets: retrying the
     * tx is the caller's move, never a silent re-flush. */
    int rc = A_OK;
    for (u32 i = 0; i < s->n_ops && rc == A_OK; i += A_MAX_OPS){
        u32 n = s->n_ops - i;
        if (n > A_MAX_OPS) n = A_MAX_OPS;
        u64 tx = 0;
        rc = a_db_commit(s->db, n, &s->ops[i], &tx);
        if (rc == A_OK && armed)
            ssi_chunk_push(s, tx, rk, n_rk, &s->ops[i], n);
    }
    free(wk);
    free(rk);
    sess_drop_buffer(s);
    sess_unpin(s);                      /* B7: every TX exit drops the pin */
    s->pin = 0;
    s->state = A_SESS_AUTOCOMMIT;
    return rc;
}

int a_sess_rollback(ASession* s){
    if (!s || s->state != A_SESS_TX) return A_ERR_IO;
    sess_drop_buffer(s);
    sess_unpin(s);                      /* B7 */
    s->pin = 0;
    s->state = A_SESS_AUTOCOMMIT;
    return A_OK;
}

/* ---- reads ---- */

int a_sess_get(ASession* s, u64 k, u64* v){
    if (!s || !v) return A_ERR_IO;
    if (s->state == A_SESS_TX){
        OvEnt* e = ov_find(s, k);          /* overlay first: RYw */
        if (e->state == 1){ *v = e->v; return A_OK; }
        if (e->state == 2) return A_ERR_NOTFOUND;
        if (s->ssi_armed) ssi_rset_add(s, k);   /* A3: a snapshot read (a
                                                  * NOTFOUND is a read too) */
        return a_db_get(s->db, k, v, s->pin);
    }
    return a_db_get(s->db, k, v, 0);       /* autocommit: head */
}

/* overlay-aware scan: merge the pinned snapshot's ascending stream with
 * the buffered view. O(scan + overlay): the snapshot drives, the sorted
 * in-range overlay PUT list interleaves, per-key suppression is O(1)
 * hash probes. Key-ascending, inclusive [lo,hi], like a_db_scan. */
typedef struct {
    ASession* s;
    int  (*fn)(void*, u64, u64);
    void* ctx;
    OvEnt* em;                /* sorted in-range PUT entries */
    u32   n_em, i_em;
    int   aborted;
    int   armed;             /* A3: record the snapshot stream as reads */
} MCtx;

static int mc_cmp(const void* a, const void* b){
    const OvEnt* x = (const OvEnt*)a;
    const OvEnt* y = (const OvEnt*)b;
    return (x->k < y->k) ? -1 : (x->k > y->k);
}

static int mc_row(void* ctx, u64 k, u64 v){
    MCtx* m = (MCtx*)ctx;
    /* A3: k,v here IS the pinned-snapshot row (the overlay inserts are
     * emitted below from m->em, never through this path) — a read,
     * tombstone-suppression included: the snapshot read happened. */
    if (m->armed) ssi_rset_add(m->s, k);
    /* buffered inserts strictly below the snapshot key: the snapshot
     * stream is ascending, so these are overlay-only — emit them here
     * to keep the merged stream key-ascending */
    while (m->i_em < m->n_em && m->em[m->i_em].k < k){
        OvEnt* e = &m->em[m->i_em++];
        if (m->fn(m->ctx, e->k, e->v) != 0){ m->aborted = 1; return 1; }
    }
    OvEnt* e = ov_find(m->s, k);
    if (e->state == 2) return 0;                        /* suppressed */
    u64 ev = (e->state == 1) ? e->v : v;                /* replaced    */
    if (m->i_em < m->n_em && m->em[m->i_em].k == k)
        m->i_em++;                                      /* consumed at
                                                         * its snapshot
                                                         * position */
    if (m->fn(m->ctx, k, ev) != 0){ m->aborted = 1; return 1; }
    return 0;
}

int a_sess_scan(ASession* s, u64 lo, u64 hi,
                int (*fn)(void* ctx, u64 k, u64 v), void* ctx){
    if (!s || !fn) return A_ERR_IO;
    if (s->state != A_SESS_TX)
        return a_db_scan(s->db, lo, hi, 0, fn, ctx);    /* head */
    OvEnt* em = NULL;
    u32 cap = 0, n = 0;
    /* BUG-29: collect from the chronological buffer, not the hash table
     * — each in-range PUT op probes the overlay once (O(1), the same
     * newest-wins slot the merge below reads), so cost tracks the op
     * count, not OV_CAP. Duplicate keys (a key put twice in range) carry
     * identical (k,v) — both probes read the one slot AFTER all ops —
     * and dedupe after the sort. */
    for (u32 i = 0; i < s->n_ops; i++){
        a_sess_debug_scan_steps++;
        AWalOp* o = &s->ops[i];
        if (o->op != AWAL_PUT || o->k < lo || o->k > hi) continue;
        OvEnt* e = ov_find(s, o->k);
        if (e->state != 1) continue;      /* newest op for k is a tombstone */
        if (n == cap){
            u32 nc = cap ? cap * 2 : 16;
            OvEnt* nm = (OvEnt*)realloc(em, nc * sizeof(OvEnt));
            if (!nm){ free(em); return A_ERR_NOMEM; }
            em = nm; cap = nc;
        }
        em[n++] = *e;
    }
    if (n){
        qsort(em, n, sizeof(OvEnt), mc_cmp);
        u32 m = 0;
        for (u32 i = 0; i < n; i++)
            if (!m || em[i].k != em[m-1].k) em[m++] = em[i];
        n = m;
    }
    MCtx m = { s, fn, ctx, em, n, 0, 0, s->ssi_armed };
    int rc = a_db_scan(s->db, lo, hi, s->pin, mc_row, &m);
    if (rc == A_OK && !m.aborted){
        /* buffered inserts past the snapshot's last row (all > it, all
         * <= hi by the filter) */
        while (m.i_em < m.n_em){
            OvEnt* e = &m.em[m.i_em++];
            if (fn(ctx, e->k, e->v) != 0) break;
        }
    }
    free(em);
    return rc;
}

/* ---- writes ---- */

static int sess_buffer(ASession* s, u8 op, u64 k, u64 v){
    if (s->n_ops >= A_SESS_MAX_OPS) return A_ERR_TOOBIG;   /* loudly */
    AWalOp* o = &s->ops[s->n_ops++];
    memset(o, 0, sizeof *o);       /* client/req zero: session ops are
                                    * never retry-deduped at apply */
    o->op = op; o->k = k; o->v = v;
    ov_upsert(s, k, v, op == AWAL_DEL ? (u8)2 : (u8)1);
    return A_OK;
}

int a_sess_put(ASession* s, u64 k, u64 v){
    if (!s) return A_ERR_IO;
    if (s->state != A_SESS_TX){
        AWalOp o; u64 tx = 0;
        memset(&o, 0, sizeof o);
        o.op = AWAL_PUT; o.k = k; o.v = v;
        int rc = a_db_commit(s->db, 1, &o, &tx);  /* immediate */
        if (rc == A_OK && s->ssi_armed){
            /* A3: an autocommit write is a ring txn with the instant
             * span [tx, tx] and no read set (autocommit reads run at
             * head and are real-time ordered by construction). */
            u64* ck = (u64*)malloc(sizeof(u64));
            if (ck){ *ck = k; ssi_ring_push(s, tx, tx, ck, 1, NULL, 0); }
            else a_sess_debug_ssi_mistracked++;
        }
        return rc;
    }
    return sess_buffer(s, AWAL_PUT, k, v);
}

int a_sess_del(ASession* s, u64 k){
    if (!s) return A_ERR_IO;
    if (s->state != A_SESS_TX){
        AWalOp o; u64 tx = 0;
        memset(&o, 0, sizeof o);
        o.op = AWAL_DEL; o.k = k; o.v = 0;
        int rc = a_db_commit(s->db, 1, &o, &tx);
        if (rc == A_OK && s->ssi_armed){
            u64* ck = (u64*)malloc(sizeof(u64));   /* a delete is a write */
            if (ck){ *ck = k; ssi_ring_push(s, tx, tx, ck, 1, NULL, 0); }
            else a_sess_debug_ssi_mistracked++;
        }
        return rc;
    }
    return sess_buffer(s, AWAL_DEL, k, 0);
}

/* ---- savepoints: brackets over the buffer ---- */

static int mark_find(ASession* s, const char* name, u32* out){
    for (u32 i = s->n_marks; i-- > 0;)
        if (s->marks[i].name[0] && !strcmp(s->marks[i].name, name)){
            *out = i;
            return 1;
        }
    return 0;
}

static void mark_remove(ASession* s, u32 i){
    memmove(&s->marks[i], &s->marks[i + 1],
            (s->n_marks - i - 1) * sizeof s->marks[0]);
    s->n_marks--;
}

int a_sess_savepoint(ASession* s, const char* name){
    if (!s || !name || !name[0]) return A_ERR_IO;
    if (s->state != A_SESS_TX) return A_ERR_IO;
    /* BUG-S5: the name is stored whole or refused, never truncated —
     * name[64] holds the 63-byte pgwire identifier limit plus NUL */
    if (strlen(name) >= sizeof s->marks[0].name) return A_ERR_TOOBIG;
    u32 old;
    if (mark_find(s, name, &old))
        mark_remove(s, old);                 /* same-key replace */
    if (s->n_marks >= A_SESS_MAX_SAVEPOINTS)
        mark_remove(s, 0);                   /* full: FIFO-clobber the
                                              * oldest live name */
    u32 i = s->n_marks++;
    s->marks[i].pos = s->n_ops;
    snprintf(s->marks[i].name, sizeof s->marks[i].name, "%s", name);
    return A_OK;
}

int a_sess_rollback_to(ASession* s, const char* name){
    if (!s || !name) return A_ERR_IO;
    if (s->state != A_SESS_TX) return A_ERR_IO;
    u32 i;
    if (!mark_find(s, name, &i)) return A_ERR_NOTFOUND;
    s->n_ops = s->marks[i].pos;              /* truncate AT the mark: its
                                              * own bracket's ops vanish */
    s->n_marks = i + 1;                      /* later brackets die; the
                                              * named mark survives empty */
    ov_rebuild(s);
    return A_OK;
}

int a_sess_release(ASession* s, const char* name){
    if (!s || !name) return A_ERR_IO;
    if (s->state != A_SESS_TX) return A_ERR_IO;
    u32 i;
    if (!mark_find(s, name, &i)) return A_ERR_NOTFOUND;
    mark_remove(s, i);                       /* ops splice into the parent */
    return A_OK;
}
