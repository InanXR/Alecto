/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* check.c — the bounded linearizability checker (the DST's ground truth).
 *
 * WHAT THIS IS: the verdict engine of the sim harness. Clients record
 * every operation here — PUT/GET/DEL with their [start, end] virtual-
 * time intervals and observed results — and this file decides whether
 * a serial (register-semantics) history exists that satisfies every
 * resolved observation. sim.c's battery gates read the violation,
 * lost-acked and unverified counters.
 *
 * THE OP CLASSES (the search's contract):
 *   - resolved writes and reads (ok==1) are REQUIRED: each must place
 *     inside its own interval with its observed effect;
 *   - maybe-writes (ok==2: outcome unknown — the op timed out or its
 *     node died) are OPTIONAL under Wing-Gong completion semantics:
 *     placeable anywhere after invoke, or never; pruning keeps only
 *     those whose effect something DEMANDS (a resolved read's return,
 *     the final register, a resolved absence);
 *   - unresolved reads carry no information and never constrain.
 *
 * THE SEARCH: per key, a memoized depth-first walk over the event
 * timeline that only ever moves forward in real time; intervals are
 * enforced per op, per read. Budget-bounded by a SHARED visit pool
 * (per fold, and a bigger one for the final pass): exhaustion is
 * CHEAP by design — the history is counted g_unverified, never
 * reported as a violation; truncated per-key histories flag
 * truncated_history loudly. a_check_tick folds quiet keys mid-run
 * (every record resolved) and compacts them into synthetic PSynBlock
 * records with REAL intervals — the 6A time-scoping law: folded
 * ACKED writes place per read; only DROPPED maybe values/absences
 * ride the unscoped poss/poss_absent excusal maps (sound for maybes
 * exactly because they linearize unboundedly late).
 *
 * Records are pointer-stable for the whole run (chunked arena —
 * clients keep ChkOpRec* across ticks); the op list only grows at the
 * tail. Single-threaded like the rest of the sim; the DFS state rides
 * file-scope g_chunk/g_kops, one key at a time.
 */
#include "check.h"
#include "probe.h"
#include <stdlib.h>
#include <stdio.h>

/* stable chunked arena: records never move (clients keep pointers) */
typedef struct ChkArena {
    struct ChkArena* next;
    ChkOpRec rec[512];
    u32 used;
} ChkArena;

u64 g_unverified = 0;   /* histories too complex for the bounded DFS */
static u64 g_dfs_pool;  /* shared visit budget: exhaustion must be CHEAP */

static u64 poss_hash(u64 k, u64 v){
    return (k*0x9E3779B97F4A7C15ull) ^ v ^ (k>>32);
}

/* 6A (sim-index-02/03): poss records the values of DROPPED *MAYBE*
 * writes only. A maybe (ok==2, outcome unknown, end=run-infinity)
 * linearizes unboundedly late, so its value — or, for a maybe-DEL,
 * absence — remains reachable by ANY later read and by the final state:
 * the unscoped excusal is sound for maybes and only for maybes.
 * Folded ACKED writes used to feed these maps too, unscoped in time: a
 * stale value or an old absence then excused reads that the real-time
 * order placed strictly after a newer acked write. Acked writes now
 * fold into PSynBlock synthetic records with their REAL intervals (the
 * DFS enforces the time scoping exactly, per read, per window). */
static int poss_has(AChecker* c, u64 k, u64 v){
    return a_hmap_get(c->poss, poss_hash(k, v), NULL)==A_OK;
}

static void poss_add(AChecker* c, u64 k, u64 v){
    a_hmap_put(c->poss, poss_hash(k, v), 1);
}

/* a DROPPED MAYBE DEL: its absence stays reachable by any later absent
 * read and by an absent final state (same unbounded-late argument). */
static void poss_absent_add(AChecker* c, u64 k){
    a_hmap_put(c->poss_absent, k ^ 0xC0FFEE11C0FFEE11ull, 1);
}

static int poss_absent_has(AChecker* c, u64 k){
    return a_hmap_get(c->poss_absent, k ^ 0xC0FFEE11C0FFEE11ull, NULL)==A_OK;
}

/* 6A: the per-key fold summary. One block of SYN_KEEP reusable records
 * per key; each fold writes the currently-possibly-final folded writes
 * into slots [0, n) with their real [start, end] intervals and values,
 * and the DFS of every later window places them like ordinary writes —
 * the real-time order that scopes the excusal is enforced per read
 * instead of approximated by a global (key,val) set. */
#define SYN_KEEP 16
typedef struct PSynBlock {
    struct PSynBlock* next;   /* ownership list (teardown)          */
    ChkOpRec rec[SYN_KEEP];
    int n;      /* active slots after the last fold of this key     */
    int live;   /* slots [0, live) are currently in c->ops          */
} PSynBlock;

/* 0.0.2 β-3 (item 52): the checker-2.0 exact-map type is defined in
 * the block below; the free path needs it first (forward decl + a
 * late-defined static helper — same single-file discipline). */
struct ChkSessMap;
static void chk_map_free(struct ChkSessMap* m);

AChecker* a_check_new(void){
    AChecker* c = (AChecker*)calloc(1,sizeof(AChecker));
    c->ops = (ChkOpRec**)malloc(4096*sizeof(ChkOpRec*));
    c->cap = 4096;
    c->arena = (ChkArena*)calloc(1,sizeof(ChkArena));
    c->synth = a_hmap_new(256);
    c->poss = a_hmap_new(1024);
    c->poss_absent = a_hmap_new(256);
    c->final_by_key = a_hmap_new(256);
    c->psyn = a_hmap_new(256);
    return c;
}
void a_check_free(AChecker* c){
    if(!c) return;
    ChkArena* a = c->arena;
    while (a){ ChkArena* nx = a->next; free(a); a = nx; }
    while (c->psyn_blocks){
        PSynBlock* nx = c->psyn_blocks->next;
        free(c->psyn_blocks);
        c->psyn_blocks = nx;
    }
    free(c->ops); a_hmap_free(c->synth); a_hmap_free(c->poss);
    a_hmap_free(c->poss_absent); a_hmap_free(c->final_by_key);
    a_hmap_free(c->psyn);
    /* 0.0.2 β-3 (item 52): the checker-2.0 state */
    chk_map_free(c->sess);
    chk_map_free(c->pair_seq);
    a_hmap_free(c->scan_seen);
    free(c);
}
static ChkOpRec* arena_take(AChecker* c){
    ChkArena* a = c->arena;
    while (a->used == 512){
        if (!a->next) a->next = (ChkArena*)calloc(1,sizeof(ChkArena));
        a = a->next;
    }
    return &a->rec[a->used++];
}
size_t a_check_ops(AChecker* c){ return c->n; }
u64 a_check_violations(AChecker* c){ return c->violations; }
u64 a_check_lost_acked(AChecker* c){ return c->lost_acked; }
void a_check_set_phantom(AChecker* c, int possible){ c->phantom_possible = possible; }
int a_check_phantom(AChecker* c){ return c->phantom_possible; }
u64 a_check_silent(AChecker* c){ return c->silent_corruptions; }
u64 a_check_unverified(AChecker* c){ (void)c; return g_unverified; }
int a_check_truncated(AChecker* c){ return c->truncated_history; }

/* ---- 0.0.2 β-3 (item 52): the checker-2.0 honest-accounting readers ---- */
u64 a_check_sess_mr(AChecker* c){ return c ? c->sess_mr_violations : 0; }
u64 a_check_sess_ryw(AChecker* c){ return c ? c->sess_ryw_violations : 0; }
u64 a_check_scan_violations(AChecker* c){ return c ? c->scan_violations : 0; }
u64 a_check_scan_dups(AChecker* c){ return c ? c->scan_dups : 0; }

/* =================== 0.0.2 β-3 (item 52): checker 2.0 =====================
 * Predicate-safety (Jepsen '26-informed) + the WG-generalized session
 * guarantees. Every counter here is a NEW class; the linearizability
 * verdict above is untouched. All state is built INCREMENTALLY at op
 * completion / commit observation, so the 6A fold's compaction of the
 * op history cannot break it (the fold rewrites the op LIST; the
 * session state lives in its own maps keyed by content, not position).
 *
 * THE EXACT-MAP: the two lookup tables need (u64,u64)->(u64,u64) with
 * EXACT key compare — a mixed-hash key over AHMap could collide two
 * distinct pairs into one entry and manufacture phantom violations.
 * Open addressing with linear probing, storing both key halves. */

typedef struct ChkEnt {
    u64 a, b;          /* the exact key: (client,key) or (k,v) */
    u64 seq;          /* commit seq (pair map) / last observed (sess) */
    u64 flr;          /* the session map's RYW floor (0 = none) */
    int used;
} ChkEnt;

typedef struct ChkSessMap {
    ChkEnt* e;
    u32 cap, n;
} ChkSessMap;

static u64 chk_pair_hash(u64 a, u64 b){
    u64 x = (a * 0x9E3779B97F4A7C15ull) ^ (b * 0xC2B2AE3D27D4EB4Full);
    x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ull; x ^= x >> 32;
    return x;
}

static ChkSessMap* chk_map_new(void){
    ChkSessMap* m = (ChkSessMap*)calloc(1, sizeof *m);
    if (!m) return NULL;
    m->cap = 256;
    m->e = (ChkEnt*)calloc(m->cap, sizeof(ChkEnt));
    if (!m->e){ free(m); return NULL; }
    return m;
}

static int chk_map_grow(ChkSessMap* m){
    u32 ncap = m->cap * 2;
    ChkEnt* ne = (ChkEnt*)calloc(ncap, sizeof(ChkEnt));
    if (!ne) return A_ERR_NOMEM;
    for (u32 i = 0; i < m->cap; i++){
        if (!m->e[i].used) continue;
        u32 j = (u32)(chk_pair_hash(m->e[i].a, m->e[i].b) & (ncap - 1));
        while (ne[j].used) j = (j + 1) & (ncap - 1);
        ne[j] = m->e[i];
    }
    free(m->e);
    m->e = ne; m->cap = ncap;
    return A_OK;
}

/* find or create; returns the entry (NULL on OOM). *created != 0 when
 * the entry is fresh (seq/flr zeroed). */
static ChkEnt* chk_map_at(ChkSessMap* m, u64 a, u64 b, int* created){
    if (m->n * 10 >= m->cap * 7 && chk_map_grow(m) != A_OK){
        *created = 0;
        return NULL;
    }
    u32 j = (u32)(chk_pair_hash(a, b) & (m->cap - 1));
    for (;;){
        if (!m->e[j].used){
            m->e[j].used = 1; m->e[j].a = a; m->e[j].b = b;
            m->e[j].seq = 0; m->e[j].flr = 0;
            m->n++;
            *created = 1;
            return &m->e[j];
        }
        if (m->e[j].a == a && m->e[j].b == b){
            *created = 0;
            return &m->e[j];
        }
        j = (j + 1) & (m->cap - 1);
    }
}

static ChkEnt* chk_map_find(ChkSessMap* m, u64 a, u64 b){
    if (!m) return NULL;
    u32 j = (u32)(chk_pair_hash(a, b) & (m->cap - 1));
    for (;;){
        if (!m->e[j].used) return NULL;
        if (m->e[j].a == a && m->e[j].b == b) return &m->e[j];
        j = (j + 1) & (m->cap - 1);
    }
}

static void chk_map_free(struct ChkSessMap* m){
    if (!m) return;
    free(m->e);
    free(m);
}

/* ---- pair ingestion: commit observation -> (k,v) -> commit seq ----
 * The seq is the COMMITS ARRAY ORDER (the observed apply order), which
 * is exactly the version order reads can observe on any one node. The
 * commits table caps at 1<<16 entries; later commits are dropped by
 * a_check_commit and simply never appear here — lookups for them miss
 * and the session checks sound-skip (an unverifiable read asserts
 * nothing; a VIOLATION is only counted on locatable evidence). */
static void chk_pair_ingest(AChecker* c, size_t seq, u8 op, u64 k, u64 v){
    if (op != CHK_PUT) return;         /* DELs have no value to track */
    if (!c->pair_seq && !(c->pair_seq = chk_map_new())) return;
    int created = 0;
    ChkEnt* e = chk_map_at(c->pair_seq, k, v, &created);
    if (e) e->seq = (u64)seq;
}

/* ---- session accounting at op completion ----
 * MONOTONIC READS: a resolved GET's returned value identifies the
 * committed write it observed (the workloads' value bijection). For
 * each (client,key), the observed commit seq must never go backwards
 * across that client's successive reads — failover included: this is
 * the guarantee a linearizable store owes every session, and its
 * violation is a stale-read class the per-key DFS cannot name (the
 * DFS checks per-key linearizability, not per-client visibility).
 * READ-YOUR-WRITES: after a client's own ACKED PUT, a later GET on
 * the same key must observe that write or a LATER one (seq >= floor).
 * MAYBE writes (ok==2) set no floor (outcome unknown — WG semantics). */
static void chk_sess_on_complete(AChecker* c, ChkOpRec* r){
    if (r->op == CHK_PUT && r->ok == 1){
        if (!c->sess && !(c->sess = chk_map_new())) return;
        int created = 0;
        ChkEnt* f = chk_map_at(c->sess, r->client, r->key, &created);
        if (!f) return;
        /* the floor is the write's own commit seq, locatable once the
         * commit observation arrives (ingestion precedes completion in
         * the kernel's ordering; a phantom/lost ack stays unlocatable
         * and the floor keeps its previous value — sound-skip) */
        ChkEnt* p = chk_map_find(c->pair_seq, r->key, r->val);
        if (p) f->flr = p->seq;
        return;
    }
    if (r->op != CHK_GET || r->ok != 1) return;
    ChkEnt* p = chk_map_find(c->pair_seq, r->key, r->ret);
    if (!p) return;                     /* not (yet) locatable: skip */
    if (!c->sess && !(c->sess = chk_map_new())) return;
    int created = 0;
    ChkEnt* s = chk_map_at(c->sess, r->client, r->key, &created);
    if (!s) return;
    if (created){
        s->seq = p->seq;               /* first observation sets the bar */
        return;
    }
    if (p->seq < s->seq)
        c->sess_mr_violations++;       /* monotonic reads broken */
    else
        s->seq = p->seq;
    if (s->flr && p->seq < s->flr)
        c->sess_ryw_violations++;      /* own acked write not visible */
}

ChkOpRec* a_check_record(AChecker* c, u64 start, u64 end, ChkOp op, u64 key, u64 val,
                          int ok, u64 ret, u64 client, u64 req_id){
    if (c->n == c->cap){
        size_t nc = c->cap*2;
        ChkOpRec** no = (ChkOpRec**)realloc(c->ops, nc*sizeof(ChkOpRec*));
        if (!no) return NULL;
        c->ops = no; c->cap = nc;
    }
    ChkOpRec* r = arena_take(c);
    r->start = start; r->end = end; r->op = op;
    r->key = key; r->val = val; r->ok = ok; r->ret = ret;
    r->client = client; r->req_id = req_id;
    c->ops[c->n++] = r;
    return r;
}

void a_check_update(AChecker* c, ChkOpRec* r, u64 end, int ok, u64 ret){
    r->end = end; r->ok = ok; r->ret = ret;
    /* 0.0.2 β-3 (item 52): session-guarantee accounting at completion
     * time — incremental, fold-proof, never touches the WG verdict. */
    chk_sess_on_complete(c, r);
}

/* 6A: append an EXISTING record (a PSynBlock slot re-activated by a
 * later fold) to the op list — the arena/pointer-stability twin of
 * a_check_record's tail. */
static int check_append(AChecker* c, ChkOpRec* r){
    if (c->n == c->cap){
        size_t nc = c->cap*2;
        ChkOpRec** no = (ChkOpRec**)realloc(c->ops, nc*sizeof(ChkOpRec*));
        if (!no) return A_ERR_NOMEM;
        c->ops = no; c->cap = nc;
    }
    c->ops[c->n++] = r;
    return A_OK;
}

void a_check_commit(AChecker* c, u32 group, u64 index, u64 commit_t,
                    u8 op, u64 k, u64 v){
    if (c->n_commits >= (1u<<16)) return;
    size_t ix = c->n_commits++;
    c->commits[ix].commit_t = commit_t;
    c->commits[ix].n_ops = 1;
    c->commits[ix].ops[0].op = op;
    c->commits[ix].ops[0].k = k;
    c->commits[ix].ops[0].v = v;
    c->commits[ix].group = group;
    c->commits[ix].index = index;
    /* 0.0.2 β-3 (item 52): the pair map ingests at observation time */
    chk_pair_ingest(c, ix, op, k, v);
}

void a_check_final_state_quorum(AChecker* c, u32 group, u64 k, int present, u64 v,
                                u32 members_with, u32 quorum){
    (void)group;
    ChkOpRec* last = NULL;      /* latest write overall (acked or maybe) */
    ChkOpRec* last_acked = NULL;
    for (size_t i=0;i<c->n;i++){
        ChkOpRec* r = c->ops[i];
        if ((r->op==CHK_PUT || r->op==CHK_DEL) && r->key==k){
            if (r->ok==1 && (!last_acked || r->end > last_acked->end)) last_acked = r;
            if ((r->ok==1 || r->ok==2) && (!last || r->end > last->end)) last = r;
        }
    }
    if (!last) return;
    if (last->ok == 2){
        /* maybe-writes with unknown outcome: the final state is legal if it
         * reflects ANY of the maybe-writes (any could have committed last)
         * or the last acked write (if none committed). */
        int any_put_maybe = 0, matched = 0;
        for (size_t i=0;i<c->n;i++){
            ChkOpRec* r = c->ops[i];
            if (r->key != k || r->ok != 2) continue;
            if (r->op==CHK_PUT){
                any_put_maybe = 1;
                if (present && v == r->val) matched = 1;
            } else {
                if (!present) matched = 1;
            }
        }
        if (last_acked){
            if (last_acked->op==CHK_PUT)  { any_put_maybe = 1; if (present && v==last_acked->val) matched = 1; }
            else                           { if (!present) matched = 1; }
        } else if (!present) {
            matched = 1;   /* no mandatory write: absence = the maybe-write never committed */
        }
        if (present && !any_put_maybe) matched = 0;   /* nothing could have written it */
        if (!matched && present){
            /* a DROPPED maybe-write (bounded checking) could have written it */
            u64 ph = (k*0x9E3779B97F4A7C15ull) ^ v ^ (k>>32);
            if (a_hmap_get(c->poss, ph, NULL)==A_OK){ matched = 1; g_unverified++; }
        }
        if (!matched){
            c->silent_corruptions++;
            if (getenv("CHQDBG")){
                fprintf(stderr, "[maybe] k=%llu state=%s%llu lastacked=%llu retained:",
                    (unsigned long long)k, present?"":"ABSENT ",
                    (unsigned long long)v,
                    last_acked ? (unsigned long long)last_acked->val : 0ull);
                for (size_t i=0;i<c->n;i++){
                    ChkOpRec* r = c->ops[i];
                    if (r->key==k && r->ok==2)
                        fprintf(stderr, " %llu@%d", (unsigned long long)r->val, r->op);
                }
                fprintf(stderr, "\n");
            }
        }
        return;
    }
    /* latest write is acked: it defines the final state exactly */
    if (last->op==CHK_DEL && present && members_with >= quorum) c->lost_acked++;
    if (last->op==CHK_PUT){
        if (members_with >= quorum && (!present || last->val != v)) c->lost_acked++;
        if (present && last->val != v) c->silent_corruptions++;
        if (getenv("CHQDBG") && present && last->val != v)
            fprintf(stderr, "[quorum] k=%llu state=%llu lastacked=%llu (end=%llu) with=%u\n",
                (unsigned long long)k, (unsigned long long)v,
                (unsigned long long)last->val, (unsigned long long)last->end, members_with);
    }
}

void a_check_final_state(AChecker* c, u32 group, u64 k, int present, u64 v){
    /* the LAST acked write per key defines the final state */
    (void)group;
    ChkOpRec* last = NULL;
    for (size_t i=0;i<c->n;i++){
        ChkOpRec* r = c->ops[i];
        if ((r->op==CHK_PUT || r->op==CHK_DEL) && r->ok==1 && r->key==k){
            if (!last || r->end > last->end) last = r;
        }
    }
    if (!last) return;
    if (last->op==CHK_DEL && present) c->lost_acked++;
    if (last->op==CHK_PUT && (!present || last->val != v)) c->lost_acked++;
}

void a_check_scan_result(AChecker* c, u64 start, u64 end, u64 k, u64 v, int present){
    (void)v;
    /* 0.0.2 β-3 (item 52): PREDICATE SAFETY — the per-key register
     * histories above prove point semantics; they cannot see a scan
     * returning rows OUTSIDE its own range, or the same row twice in
     * one window. Both are unconditional corruption classes (any
     * concurrency state): counted here, gated by the checker-2.0
     * readers, never folded into the linearizability verdict.
     *
     * The scan protocol: consecutive calls with the same (start,end)
     * belong to one scan window; a changed window (or a zero-width
     * reset call) closes the previous one and clears the seen-set. */
    if (start > end || !present){
        if (!present) return;    /* an absence row carries nothing to check */
        /* start > end: an inverted window is itself a protocol violation */
        c->scan_violations++;
        return;
    }
    if (start != c->scan_lo || end != c->scan_hi){
        /* a new window opens */
        if (c->scan_seen) a_hmap_free(c->scan_seen);
        c->scan_seen = a_hmap_new(64);
        c->scan_lo = start; c->scan_hi = end;
    }
    /* predicate conformance: the row's key must sit inside the window */
    if (k < start || k > end){
        c->scan_violations++;
        return;
    }
    /* duplicate detection inside the window */
    if (c->scan_seen){
        u64 dummy;
        if (a_hmap_get(c->scan_seen, k, &dummy) == A_OK){
            c->scan_dups++;
            return;
        }
        (void)a_hmap_put(c->scan_seen, k, 1);
    }
}

/* ---------------- Wing-Gong DFS ----------------
 * Per key: ops = PUT/DEL (writes with ack) and GET (reads with ret+found).
 * Register semantics: value v or ABSENT. A write sets; DEL sets ABSENT.
 * Linearization: each op's linearization point within [start,end].
 * Algorithm: event-ordered DFS with memoization on (position, pending-mask,
 * value-state) — the classic Wing & Gong search. Chunks split at quiescent
 * points (no in-flight ops); chunk size capped for bounded search. */

typedef struct Ev {
    u64 t;
    u32 seq;          /* tie-break */
    int kind;         /* 0=call 1=return */
    int op_idx;       /* index into per-key op list */
} Ev;

typedef struct Chunk {
    Ev ev[128];
    int nev;
    int ops[64];     /* local op index -> global-ish semantics below */
    int nops;
} Chunk;

typedef struct RegHist {
    /* value domain: ABSENT, or one of the written values */
    int op_of_val[64];     /* local op index that wrote the value */
    int nvals;
} RegHist;

/* DFS state: linearized bitset (u64), value id */
typedef struct MemoEnt { u64 a, b, c; } MemoEnt;
typedef struct DFS {
    Chunk* ch;
    RegHist* rh;
    /* memo table: open-addressed hash set of (pos, mask, val) -> seen */
    MemoEnt* memo;
    size_t memo_n, memo_cap;
    u64 fails;
    u64 visits;        /* bounded search: not an exponential one */
    u64 budget;
    int exhausted;
    /* terminal constraint (end-of-run): the linearization must leave the
     * register equal to the OBSERVED final state. -2 = unconstrained. */
    int final_val;    /* register value the search must end at */
    int final_maybe;  /* a retained maybe-write could have written it last */
    u64 required;     /* bits of ops that MUST be placed (resolved ops) */
    /* demanded observations: the values (and absence) that placing an
     * optional maybe-write can help explain. Values are op-local wvals;
     * demanded_absent covers DEL-observability (a nil read / absent final). */
    u64 demand[64];
    int n_demand;
    int demanded_absent;
    AChecker* chk;   /* for poss (folded-write value) lookups */
    u64 key;         /* the key being checked */
    int poss_ok;     /* poss map in use (nonempty) */
} DFS;

/* is this maybe-write's effect observable by any demanded read/final? */
static int op_value_demanded(DFS* d, int is_del, u64 wval){
    if (is_del) return d->demanded_absent;
    for (int i=0;i<d->n_demand;i++)
        if (d->demand[i] == wval) return 1;
    return 0;
}

static void memo_init(DFS* d){
    /* 6A: an open-addressed memo. The old linear scan made budget
     * EXHAUSTION cost ~visits^2/2 comparisons — 200K visits meant
     * 2x10^10 scans and minutes of wall time on exactly the concurrent
     * histories the budget exists to bound, violating the file's own
     * law ("exhaustion must be CHEAP") and making big-concurrency
     * windows un-affordable in every gate. Hash set: insert/lookup O(1),
     * exhaustion ~200K probes — milliseconds.
     * Empty-slot marker: c==0 (the stored c is val+2, never 0).        */
    d->memo_cap = 1u<<13;
    d->memo = calloc(d->memo_cap, sizeof *d->memo);
    d->memo_n = 0;
}
static void memo_grow(DFS* d){
    size_t nc = d->memo_cap * 2;
    MemoEnt* nm = calloc(nc, sizeof *nm);
    if (!nm) return;                    /* keep the old table: correct,
                                         * just slower — never wrong */
    for (size_t i=0;i<d->memo_cap;i++){
        if (!d->memo[i].c) continue;
        u64 h = d->memo[i].a*0x9E3779B97F4A7C15ull
              ^ d->memo[i].b*0xC2B2AE3D27D4EB4Full
              ^ d->memo[i].c*0x165667B19E3779F9ull;
        size_t j = h & (nc-1);
        while (nm[j].c) j = (j+1) & (nc-1);
        nm[j] = d->memo[i];
    }
    free(d->memo);
    d->memo = nm;
    d->memo_cap = nc;
}
static int memo_hit(DFS* d, u64 a, u64 b, u64 c){
    if (!d->memo) return 0;             /* alloc failed: no memoization,
                                         * only slower — never wrong */
    if (d->memo_n * 2 >= d->memo_cap) memo_grow(d);
    u64 h = a*0x9E3779B97F4A7C15ull
          ^ b*0xC2B2AE3D27D4EB4Full
          ^ c*0x165667B19E3779F9ull;
    size_t i = h & (d->memo_cap-1);
    for (;;){
        if (!d->memo[i].c){
            d->memo[i].a=a; d->memo[i].b=b; d->memo[i].c=c;
            d->memo_n++;
            return 0;
        }
        if (d->memo[i].a==a && d->memo[i].b==b && d->memo[i].c==c) return 1;
        i = (i+1) & (d->memo_cap-1);
    }
}

/* apply op semantics on register value (-1 = ABSENT)
 * returns: 0 reject, 1 accept; new value in *val_out */

/* The full DFS is implemented in check_key below; op_effect is folded in. */

typedef struct KeyOps {
    /* per-key flattened ops */
    struct { u64 start, end; int is_write; int is_del; u64 wval; int ok; u64 ret; int found; u32 seq; } o[64];
    int n;
} KeyOps;

static int keyops_cmp_ev(const void* A, const void* B){
    const Ev* a = (const Ev*)A; const Ev* b = (const Ev*)B;
    if (a->t != b->t) return a->t < b->t ? -1 : 1;
    return (int)((i64)a->seq - (i64)b->seq);
}

static int try_linearize(DFS* d, int pos, u64 mask, int val, int depth);

static int dfs_explore(DFS* d, int pos, u64 mask, int val){
    /* memo */
    if (memo_hit(d, (u64)pos, mask, (u64)(val+2))) return 0;
    if (++d->visits > d->budget){
        d->exhausted = 1;
        return 0;
    }
    return try_linearize(d, pos, mask, val, 0);
}

static Chunk* g_chunk;
static KeyOps* g_kops;

/* At each event boundary we may: (a) linearize any in-flight op whose
 * observed result matches, then re-explore; (b) advance to next event. */
static int try_linearize(DFS* d, int pos, u64 mask, int val, int depth){
    Chunk* ch = g_chunk;
    KeyOps* ko = g_kops;
    if ((mask & d->required) == d->required){
        /* all REQUIRED (resolved) ops linearized; maybe-writes are optional
         * and may or may not have happened. End state must match reality. */
        if (d->final_val != -2){
            if (val == d->final_val) return 1;
            if (d->final_maybe) return 1;   /* an unresolved write could be last */
            return 0;
        }
        return 1;
    }
    if (pos >= ch->nev) return 0;
    Ev* e = &ch->ev[pos];

    /* events only bound time; availability is enforced by the interval checks */

    /* try linearizing any op that is OPEN at this boundary (called, not yet
     * returned, not yet linearized) and whose result matches current val */
    for (int i=0;i<ch->nops;i++){
        if ((mask>>i)&1) continue;
        /* op i must be in-flight at pos: its call event index <= pos-? — we
         * approximate precisely by checking times against current event */
        u64 now = e->t;
        if (ko->o[i].start > now || ko->o[i].end < now) continue;
        /* effect + result check */
        if (ko->o[i].is_write){
            if (ko->o[i].ok <= 0) continue;       /* failed/unknown writes don't count */
            /* maybe-write (ok==2): optional — place it only when its effect
             * is OBSERVED by something (a resolved GET's return value, the
             * final register state, or a resolved nil/absent read for DELs).
             * An unobserved maybe is indistinguishable from one that never
             * happened, so skipping placement is always sound. (Wing-Gong
             * completion semantics: the search ends when every known-return
             * op is placed; maybes go anywhere after invoke — or never.) */
            if (ko->o[i].ok == 2 && !op_value_demanded(d, ko->o[i].is_del, ko->o[i].wval)) continue;
            int nv = (ko->o[i].is_del) ? -1 : i;  /* DEL -> ABSENT */
            if (dfs_explore(d, pos, mask | (1ull<<i), nv)) return 1;
        } else {
            if (ko->o[i].ok < 0) continue;        /* unresolved reads don't constrain */
            /* GET: result must match current register state. A value written
             * by a FOLDED (retired) MAYBE write is always legal: maybes
             * linearize unboundedly late, so the read may have linearized
             * after the maybe's commit — at any interval. (6A: folded
             * ACKED writes no longer feed poss; they are retained as
             * synthetic records with real intervals and the real-time
             * order below places them per read — the time-scoped law
             * replaces the old key-global excusal.) */
            int expect_found = (val >= 0);
            int poss_val = ko->o[i].found && poss_has(d->chk, d->key, ko->o[i].ret);
            int poss_del = !ko->o[i].found && poss_absent_has(d->chk, d->key);
            if (expect_found != ko->o[i].found && !poss_val && !poss_del) continue;
            if (expect_found && ko->o[i].ret != ko->o[val].wval && !poss_val) continue;
            if (dfs_explore(d, pos, mask | (1ull<<i), val)) return 1;
        }
    }
    /* advance past this event; a REQUIRED op may never be skipped past its
     * own return event — it must be placed within its interval */
    if (dfs_explore(d, pos+1, mask, val)) return 1;
    return 0;
}

static u64 check_key_impl(AChecker* c, ChkOpRec** recs, int n, int allow_lost_ack){
    if (n > 64){
        /* 6A (sim-index-04): direct callers must chunk to the loader's
         * KeyOps.o[64] bound; the chunker enforces it. Counted, never
         * silent — truncated_history gets its reader on every gate. */
        c->truncated_history = 1;
        g_unverified++;
    }

    KeyOps ko; memset(&ko, 0, sizeof ko);
    /* value domain: -1 ABSENT; else index of the writing op.
     * Ops entering the search:
     *   - resolved writes (ok==1): REQUIRED to place
     *   - maybe-writes (ok==2):   OPTIONAL — placeable anywhere after their
     *     invocation or never (Wing-Gong completion semantics; their return
     *     time is infinity). Pruned to those whose effect is demanded.
     *   - resolved reads (ok==1): REQUIRED, result must match
     *   - unresolved reads (ok<0): dropped — they carry no information
     *   - failed writes (ok==0):   dropped — they provably never happened */
    int j = 0;
    u64 required = 0;
    u64 demand[64]; int n_demand = 0; int demanded_absent = 0;
    for (int i=0;i<n && j<64;i++){
        ChkOpRec* r = recs[i];
        int is_write = (r->op != CHK_GET);
        if (is_write && r->ok <= 0) continue;
        if (!is_write && r->ok < 0) continue;
            /* reads with ok==0 are NOT-FOUND results (the server replies
             * granted=0 for absent keys): they constrain the register to
             * ABSENT at their linearization point. */
        ko.o[j].start = r->start;
        ko.o[j].end = r->end ? r->end : r->start+1;
        ko.o[j].is_write = is_write;
        ko.o[j].is_del = (r->op == CHK_DEL);
        ko.o[j].ok = r->ok;
        ko.o[j].wval = r->val;
        ko.o[j].ret = r->ret;
        ko.o[j].found = r->ok;
        ko.o[j].seq = (u32)j;
        if (r->ok != 2) required |= (1ull<<j);
        else {
            /* maybe: its effect is demanded only if something observed it */
            if (is_write && !ko.o[j].is_del && n_demand < 42){
                /* value demand filled below from GET rets + final */
            }
        }
        if (!is_write && r->ok == 1 && !ko.o[j].found) demanded_absent = 1;
        if (!is_write && r->ok == 1 && ko.o[j].found){
            if (n_demand < 64) demand[n_demand++] = ko.o[j].ret;
        }
        j++;
    }
    if (j==0) return 0;
    ko.n = j;

    /* build event list (calls and returns, time-ordered; tie: seq) */
    Chunk ch; memset(&ch, 0, sizeof ch);
    int nev = 0;
    for (int i=0;i<ko.n;i++){
        ch.ev[nev].t = ko.o[i].start; ch.ev[nev].seq=(u32)i*2; ch.ev[nev].kind=0; ch.ev[nev].op_idx=i; nev++;
        if (ko.o[i].end) { ch.ev[nev].t = ko.o[i].end; ch.ev[nev].seq=(u32)i*2+1; ch.ev[nev].kind=1; ch.ev[nev].op_idx=i; nev++; }
    }
    qsort(ch.ev, (size_t)nev, sizeof(Ev), keyops_cmp_ev);
    ch.nev = nev;
    ch.nops = ko.n;
    /* file-scope storage: the DFS walks these through the whole search;
     * stack addresses here trip -Wdangling-pointer and would dangle for
     * any recursive use */
    static Chunk s_ch; static KeyOps s_ko;
    s_ch = ch; s_ko = ko;
    g_chunk = &s_ch; g_kops = &s_ko;

    if (g_dfs_pool < 4096){
        /* pool drained: mark unverified without paying for another DFS */
        g_unverified++;
        return 0;
    }
    DFS d; memset(&d, 0, sizeof d);
    d.budget = g_dfs_pool < 200000 ? g_dfs_pool : 200000;
    d.required = required;
    d.final_val = -2;   /* unconstrained (mid-run folds) */
    memcpy(d.demand, demand, sizeof demand);
    d.n_demand = n_demand;
    d.demanded_absent = demanded_absent;
    d.chk = c;
    d.key = recs[0]->key;
    if (c->final_active){
        /* terminal constraint: the search must end at the observed state */
        u64 k = recs[0]->key;
        u64 fv = 0;
        int absent = 0;
        if (a_hmap_get(c->final_by_key, k ^ 0xA5A5A5A5A5A5A5A5ull, NULL)==A_OK) absent = 1;
        if (a_hmap_get(c->final_by_key, k, &fv)!=A_OK) absent = 1;   /* unobserved: treat absent */
        d.final_val = -1;   /* ABSENT unless a write's value matches */
        if (!absent){
            for (int i=0;i<j;i++){
                if (ko.o[i].is_write && !ko.o[i].is_del && ko.o[i].wval == fv){
                    d.final_val = i;
                    break;
                }
            }
        }
        /* the observed final value is itself a demand: a maybe that wrote
         * it can be placed last */
        if (!absent && d.n_demand < 64) d.demand[d.n_demand++] = fv;
        if (absent) d.demanded_absent = 1;
        /* unresolved (maybe) writes are legal last writers */
        d.final_maybe = 0;
        for (int i=0;i<n;i++){
            if (recs[i]->ok==2 && recs[i]->op==CHK_PUT && recs[i]->val==fv && !absent)
                d.final_maybe = 1;
            if (recs[i]->ok==2 && recs[i]->op==CHK_DEL && absent)
                d.final_maybe = 1;   /* an unresolved DEL could have removed it */
        }
        if (absent && poss_absent_has(c, k))
            d.final_maybe = 1;   /* a DROPPED MAYBE DEL could still have
                                   * committed last (6A: acked DELs fold
                                   * into psyn slots instead — real inter-
                                   * vals, placed by this same search) */
        if (!d.final_maybe && !absent){
            u64 ph = (k*0x9E3779B97F4A7C15ull) ^ fv ^ (k>>32);
            if (a_hmap_get(c->poss, ph, NULL)==A_OK) d.final_maybe = 1;
        }
        /* absent final + a maybe DEL... a maybe DEL could have removed it */
        for (int i=0;i<n && absent;i++){
            if (recs[i]->ok==2 && recs[i]->op==CHK_DEL) d.final_maybe = 1;
        }
    }
    memo_init(&d);
    int ok = dfs_explore(&d, 0, 0, -1);
    g_dfs_pool -= d.visits < g_dfs_pool ? d.visits : g_dfs_pool;
    free(d.memo);
    if (d.exhausted){
        g_unverified++;
        return 0;
    }
    if (!ok && allow_lost_ack && c->phantom_possible){
        /* Phantom-commit reclassification (Jepsen lost-ack semantics).
         * A lying-drive quorum can fabricate an ack the system can never
         * honor; when the cluster later truncates the phantom entry the
         * acknowledged write is gone and NO linearization of the recorded
         * history exists. That is a DURABILITY loss (the fault model's
         * designed cost), not a consistency failure — iff the history
         * becomes consistent when the phantom's acks are excused.
         *
         * engine-54 residue (the seed-10 pair): one lying flush fabricates
         * a whole BATCH of acks — every entry it claimed to persist. A key
         * whose retained history holds several acked writes from the same
         * phantom window stays inconsistent after excusing only the last
         * one, and the reclassification reported that durability loss as a
         * linearizability violation. Demote successively earlier acked
         * writes (latest end first) and re-search after each: the first k
         * demotions that restore consistency classify the key as k lost
         * acks; a key that stays inconsistent after EVERY acked write is
         * excused is a true linearizability violation (a read that
         * observed a value nothing wrote cannot be rescued by excusing
         * writes — demotion makes an ack optional, it never invents a
         * value). */
        int dempos[64]; int ndem = 0;
        for (int i=0;i<n;i++){
            ChkOpRec* r = recs[i];
            if ((r->op==CHK_PUT || r->op==CHK_DEL) && r->ok==1
                && ndem < 64) dempos[ndem++] = i;
        }
        for (int i=1;i<ndem;i++){         /* end-descending insertion sort */
            int kp = dempos[i], jx = i-1;
            while (jx>=0 && recs[dempos[jx]]->end < recs[kp]->end){
                dempos[jx+1] = dempos[jx]; jx--;
            }
            dempos[jx+1] = kp;
        }
        if (ndem){
            ChkOpRec* mod[64];
            ChkOpRec demoted[64];
            memcpy(mod, recs, (size_t)n * sizeof(ChkOpRec*));
            for (int k=1;k<=ndem;k++){
                demoted[k-1] = *recs[dempos[k-1]];
                demoted[k-1].ok = 2;
                mod[dempos[k-1]] = &demoted[k-1];
                if (check_key_impl(c, mod, n, 0)==0){
                    c->lost_acked += (u64)k;
                    if (getenv("CHQDBG"))
                        fprintf(stderr, "[lostack] key=%llu: %d acked write(s) lost to a phantom commit — classified lost-ack\n",
                            (unsigned long long)recs[0]->key, k);
                    return 0;
                }
            }
        }
    }
    if (!ok){
        if (getenv("CHQDBG")){
            fprintf(stderr, "[viol] key=%llu: NO linearization (final_val=%d maybe=%d) ops:",
                (unsigned long long)recs[0]->key, d.final_val, d.final_maybe);
            for (int i=0;i<n;i++){
                ChkOpRec* r = recs[i];
                int isw = (r->op != CHK_GET);
                fprintf(stderr, " [%c s=%llu e=%llu ok=%d v=%llu ret=%llu c%llu r%llu%s]",
                    r->op==CHK_PUT?'P':(r->op==CHK_DEL?'D':'G'),
                    (unsigned long long)r->start, (unsigned long long)r->end,
                    r->ok, (unsigned long long)r->val, (unsigned long long)r->ret,
                    (unsigned long long)r->client, (unsigned long long)r->req_id,
                    (!isw && r->ok==1 && !poss_has(c, recs[0]->key, r->ret)) ? " POSSMISS" :
                    (!isw && r->ok==0 && !poss_absent_has(c, recs[0]->key)) ? " POSSDELMISS" : "");
            }
            fprintf(stderr, "\n");
        }
        return 1;
    }
    return 0;
}

static u64 check_key(AChecker* c, ChkOpRec** recs, int n);
static u64 check_key_chunked(AChecker* c, ChkOpRec** recs, int n);

static u64 check_key(AChecker* c, ChkOpRec** recs, int n){
    return check_key_impl(c, recs, n, 1);
}

/* retire quiet keys: the fold's own DFS runs on the complete history of
 * the key (exact for its window); the summary it leaves behind is
 * time-scoped (6A). */
static u64 fold_probe = 0;
#define MAYBE_KEEP 8   /* retained unresolved writes per key (bounded checking) */

/* deterministic per-key order: start/end/op/val — the synthetic fold
 * records enter c->ops at fold time with older starts, so every bucket
 * is sorted before the chunker (whose straddle split assumes it). */
static int chkrec_cmp(const void* A, const void* B){
    const ChkOpRec* a = *(ChkOpRec* const*)A;
    const ChkOpRec* b = *(ChkOpRec* const*)B;
    if (a->start != b->start) return a->start < b->start ? -1 : 1;
    if (a->end != b->end) return a->end < b->end ? -1 : 1;
    if (a->op != b->op) return (int)a->op - (int)b->op;
    if (a->val != b->val) return a->val < b->val ? -1 : 1;
    if (a->ret != b->ret) return a->ret < b->ret ? -1 : 1;
    if (a->client != b->client) return a->client < b->client ? -1 : 1;
    if (a->req_id != b->req_id) return a->req_id < b->req_id ? -1 : 1;
    return 0;
}

/* 6A: can this folded ACKED write still be the FINAL write of the folded
 * prefix? Real-time sufficiency:
 *   (i)  no folded acked write starts after w's end — w can be last in
 *        some linearization of the folded writes (always true for the
 *        end-time-last write);
 *   (ii) no folded RESOLVED read starts after w's end unless it observes
 *        exactly w (found: w's value; absent: w is a DEL) or is
 *        explainable by a maybe (a maybe is optional and linearizes
 *        unboundedly late — it pins nothing).
 * A read that started after w's end and saw something else pins a write
 * after w, so w can no longer be final and no later read may reach its
 * value through it.
 *
 * A1 alpha wave-1: pf_final now gates ONLY the baseline synth (the
 * end-time-last write). The candidate set keeps every acked write —
 * this test's "no later read may reach its value" premise is unsound
 * under possibly-phantom successors (see the candidate loop below). */
static int pf_final(AChecker* c, u64 k, ChkOpRec** recs, int n, u64 max_start,
                    ChkOpRec** km, int nkm, ChkOpRec* w){
    if (max_start > w->end) return 0;              /* (i) */
    for (int i=0;i<n;i++){                         /* (ii) */
        ChkOpRec* r = recs[i];
        if (r->op != CHK_GET || r->ok < 0) continue;
        if (r->start <= w->end) continue;
        if (r->ok == 1){                    /* found read */
            if (w->op == CHK_PUT && r->ret == w->val) continue;
            if (poss_has(c, k, r->ret)) continue;       /* evicted maybe */
            int explained = 0;
            for (int j=0;j<nkm && !explained;j++)
                if (km[j]->op == CHK_PUT && km[j]->val == r->ret) explained = 1;
            if (explained) continue;                   /* retained maybe */
            return 0;
        } else {                            /* absent read */
            if (w->op == CHK_DEL) continue;
            if (poss_absent_has(c, k)) continue;       /* evicted maybe-DEL */
            int explained = 0;
            for (int j=0;j<nkm && !explained;j++)
                if (km[j]->op == CHK_DEL) explained = 1;
            if (explained) continue;                   /* retained maybe-DEL */
            return 0;
        }
    }
    return 1;
}

void a_check_tick(AChecker* c){
    g_dfs_pool = 4000000;   /* per-fold budget: worst case ~10ms, not per-key 0.5s */
    /* find quiet keys: every record resolved (ok != -1, treating -1 as the
     * in-flight marker used by a_check_record) */
    AHMap* quiet = a_hmap_new(64);
    for (size_t i=0;i<c->n;i++){
        ChkOpRec* r = c->ops[i];
        if (r->ok == -1) a_hmap_put(quiet, r->key, (u64)&r->key);   /* block key */
    }
    /* single pass: bucket the ops per key (the old two-level scan was
     * O(n x #keys) per tick and dominated the whole run) */
    AHMap* kmap = a_hmap_new(256);
    u64* keys = (u64*)malloc((c->n ? c->n : 1) * 8);
    ChkOpRec*** buckets = (ChkOpRec***)malloc((c->n ? c->n : 1) * sizeof(ChkOpRec**));
    int* bn = (int*)malloc((c->n ? c->n : 1) * sizeof(int));
    size_t nkeys = 0;
    for (size_t i=0;i<c->n;i++){
        u64 k = c->ops[i]->key;
        u64 bi;
        if (a_hmap_get(kmap, k, &bi)!=A_OK){
            bi = nkeys++;
            a_hmap_put(kmap, k, bi);
            keys[bi] = k;
            buckets[bi] = NULL; bn[bi] = 0;
        }
        size_t b = (size_t)bi;
        if ((size_t)bn[b] % 16 == 0){
            buckets[b] = (ChkOpRec**)realloc(buckets[b],
                ((size_t)bn[b] + 16) * sizeof(ChkOpRec*));
        }
        buckets[b][bn[b]++] = c->ops[i];
    }
    a_hmap_free(kmap);
    if (a_debug && (fold_probe++ & 31)==0){
        int mx = 0;
        for (size_t ki2=0;ki2<nkeys;ki2++) if (bn[ki2] > mx) mx = bn[ki2];
        fprintf(stderr, "[fold] ops=%zu keys=%zu maxbucket=%d\n", c->n, nkeys, mx);
    }
    for (size_t ki=0;ki<nkeys;ki++){
        u64 k = keys[ki];
        ChkOpRec** recs = buckets[ki];
        int n = bn[ki];
        if (a_hmap_get(quiet, k, NULL)==A_OK){ free(recs); continue; }  /* in-flight */
        if (n < 2){ free(recs); continue; }                              /* nothing to fold */
        /* the fold's own DFS: exact over the complete window, sorted
         * (synthetic records from earlier folds carry older starts) */
        qsort(recs, (size_t)n, sizeof(ChkOpRec*), chkrec_cmp);
        if (getenv("KWATCH")){
            static u64 kw; static int kw_init;
            if (!kw_init){ kw = strtoull(getenv("KWATCH"),NULL,10); kw_init = 1; }
            if (k == kw){
                fprintf(stderr, "[foldwin] key=%llu n=%d folded_so_far=%llu:", (unsigned long long)k, n, (unsigned long long)c->violations);
                for (int i=0;i<n;i++){
                    ChkOpRec* r = recs[i];
                    fprintf(stderr, " [%c s=%llu e=%llu ok=%d v=%llu ret=%llu c%llu r%llu]",
                        r->op==CHK_PUT?'P':(r->op==CHK_DEL?'D':'G'),
                        (unsigned long long)r->start, (unsigned long long)r->end,
                        r->ok, (unsigned long long)r->val, (unsigned long long)r->ret,
                        (unsigned long long)r->client, (unsigned long long)r->req_id);
                }
                fprintf(stderr, "\n");
            }
        }
        c->violations += check_key_chunked(c, recs, n);

        /* the write skeleton of the window: last acked write by end
         * time (ok==2 "maybe-happened" writes stay in the history:
         * they constrain linearizability until the end of the run) */
        ChkOpRec* last = NULL;
        u64 max_start = 0;
        for (int i=0;i<n;i++){
            ChkOpRec* r = recs[i];
            if ((r->op==CHK_PUT || r->op==CHK_DEL) && r->ok == 1){
                if (!last || r->end > last->end) last = r;
                if (r->start > max_start) max_start = r->start;
            }
        }
        u64 acked_start = last ? last->start : 0;

        /* maybe retention. Gave-up writes can commit at ANY point after
         * their start (end is run-infinity), so none are semantically
         * prunable mid-run — but an unbounded maybe list makes every
         * fold's DFS grow without limit. Bounded verification: retain
         * the newest MAYBE_KEEP maybes; evicting one is reported
         * through g_unverified and its effect (value for a PUT,
         * absence for a DEL — 6A) stays reachable through poss. */
        ChkOpRec* keep_maybe[MAYBE_KEEP];
        int nkeep = 0;
        for (size_t i=0;i<c->n;i++){
            ChkOpRec* r = c->ops[i];
            if (r->key != k || r->ok != 2) continue;
            if (last && r->end <= acked_start){
                /* subsumed by the later acked write: a PUT's value stays
                 * observable (the excusal is permissive but sound: a
                 * maybe commits unboundedly late); a DEL's absence was
                 * overwritten — no feed. */
                if (r->op == CHK_PUT) poss_add(c, k, r->val);
                continue;
            }
            if (nkeep < MAYBE_KEEP) keep_maybe[nkeep++] = r;
            else {
                /* shift: drop the OLDEST retained, add this newer one */
                int oldest = 0;
                for (int j=1;j<nkeep;j++)
                    if (keep_maybe[j]->start < keep_maybe[oldest]->start) oldest = j;
                ChkOpRec* ev = keep_maybe[oldest];
                if (ev->op == CHK_PUT) poss_add(c, ev->key, ev->val);
                else poss_absent_add(c, ev->key);   /* 6A: an evicted
                                        * maybe-DEL can still be the last
                                        * writer — absence stays reachable */
                g_unverified++;
                keep_maybe[oldest] = r;
            }
        }

        /* 6A: the folded ACKED writes. A1 alpha wave-1 (the seed-2
         * forensic): every ACKED write of the window survives as a
         * synthetic record with its real interval — the old
         * possibly-final filter (pf_final) dropped any write whose
         * end-time successor "forced it under every later write, so no
         * post-fold read could legally reach it". That premise treats an
         * ack as a hard fact; in the lying-drive fault model the
         * successor itself can be a phantom ack that the lost-ack
         * demotion later excuses — and once the successor is demoted,
         * the dropped write is the ONLY justification for reads that
         * legitimately observed its value. The demote machinery could
         * then no longer rescue the window and one durability loss
         * (the phantom) was miscounted as N linearizability violations
         * (seed 2: 3 violations, 0 lost acks; the fold had discarded
         * the 44.13s acked write whose value all three reads lawfully
         * returned). Retaining all acked values keeps the demote loop's
         * evidence intact; the phantom is still excused (lost ack) and
         * the reads are classified as its designed cost. Bounded as
         * before: value-deduped, SYN_KEEP cap, overflow reported
         * through g_unverified — never silent. */
        ChkOpRec** cand = (ChkOpRec**)malloc((size_t)n * sizeof(ChkOpRec*));
        int ncand = 0;
        int last_final = last ? pf_final(c, k, recs, n, max_start,
                                         keep_maybe, nkeep, last) : 0;
        int base_covered = (last && last->op==CHK_PUT && last_final);
        {
            ChkOpRec* del_rep = NULL;
            for (int i=0;i<n;i++){
                ChkOpRec* r = recs[i];
                if (r->op != CHK_PUT && r->op != CHK_DEL) continue;
                if (r->ok != 1) continue;
                if (base_covered && r->op == CHK_PUT && r->val == last->val)
                    continue;               /* the baseline covers it */
                if (r->op == CHK_DEL){
                    if (!del_rep || r->end > del_rep->end) del_rep = r;
                    continue;
                }
                int f = -1;
                for (int j=0;j<ncand;j++) if (cand[j]->val == r->val){ f = j; break; }
                if (f < 0) cand[ncand++] = r;
                else if (r->end > cand[f]->end) cand[f] = r;
            }
            if (del_rep) cand[ncand++] = del_rep;
            /* newest first, capped: an overflow is bounded verification,
             * reported — never silent */
            for (int i=1;i<ncand;i++){
                ChkOpRec* key_r = cand[i]; int j = i-1;
                while (j >= 0 && cand[j]->end < key_r->end){ cand[j+1] = cand[j]; j--; }
                cand[j+1] = key_r;
            }
            if (ncand > SYN_KEEP){
                g_unverified += (u64)(ncand - SYN_KEEP);
                ncand = SYN_KEEP;
            }
        }

        /* A1 alpha wave-1 (the seed-7 forensic): the psyn slots MUST be
         * filled BEFORE the baseline's in-place update. The old
         * baseline record is itself a live candidate whenever it stops
         * being possibly-final (base_covered flips false, or a later
         * write supersedes it) — and the baseline update
         * (keep_synth->val/end = last's) used to run first, mutating
         * that record UNDER cand[]'s feet: the slot meant to preserve
         * the old value received a duplicate of the new last write
         * instead, and the old acked value left the retained history
         * entirely (seed 7 key 18: the 344.89s acked write vanished at
         * the fold that promoted the 346.09s pair; the orphaned read
         * 3s later was counted a violation, POSSMISS). Fill first from
         * the pristine cand, then mutate. */

        /* the psyn slots: candidates in, newest first. The block is
         * fetched UNCONDITIONALLY (created only when there are
         * candidates): a fold with no candidates must still recognize
         * and drop the key's stale slot records below. */
        if (getenv("KWATCH")){
            static u64 kw3; static int kw3_init;
            if (!kw3_init){ kw3 = strtoull(getenv("KWATCH"),NULL,10); kw3_init = 1; }
            if (k == kw3){
                fprintf(stderr, "[foldcand] key=%llu base_covered=%d last=%s "
                    "ncand=%d:", (unsigned long long)k, base_covered,
                    last ? "yes" : "no", ncand);
                for (int i=0;i<ncand;i++)
                    fprintf(stderr, " [%c e=%llu v=%llu]",
                        cand[i]->op==CHK_PUT?'P':'D',
                        (unsigned long long)cand[i]->end,
                        (unsigned long long)cand[i]->val);
                fprintf(stderr, "\n");
            }
        }
        PSynBlock* blk = NULL;
        {
            u64 bv = 0;
            if (a_hmap_get(c->psyn, k, &bv)==A_OK) blk = (PSynBlock*)bv;
            if (ncand > 0 && !blk){
                blk = (PSynBlock*)calloc(1, sizeof(PSynBlock));
                if (blk){
                    blk->next = c->psyn_blocks;
                    c->psyn_blocks = blk;
                    a_hmap_put(c->psyn, k, (u64)blk);
                }
            }
        }
        if (blk){
            /* A1 alpha wave-1 (the seed-7 forensic, root 2): the refill
             * MUST NOT alias its sources. cand[] may itself point INTO
             * blk->rec[] (the previous fold's retained slots are this
             * fold's candidates again) — writing blk->rec[0] from
             * cand[0] used to overwrite cand[1]'s storage mid-loop and
             * every slot filled with copy 0 (observed: three identical
             * c44 clones where c47 and the 344.89s write should be;
             * the orphaned read became the violation). Snapshot the
             * candidates first — bounded by the cap — then refill. */
            ChkOpRec cand_snap[SYN_KEEP];
            int nsnap = ncand < SYN_KEEP ? ncand : SYN_KEEP;
            for (int i=0;i<nsnap;i++) cand_snap[i] = *cand[i];
            blk->n = 0;
            for (int i=0;i<nsnap;i++){
                ChkOpRec* s = &blk->rec[blk->n++];
                s->start = cand_snap[i].start;
                s->end   = cand_snap[i].end;
                s->op    = cand_snap[i].op;
                s->key   = k;
                s->val   = (s->op == CHK_DEL) ? 0 : cand_snap[i].val;
                s->ok    = 1;
                s->ret   = 0;
                s->client = 0;
                s->req_id = 0;
            }
        }

        /* the baseline: the last acked PUT, updated in place. 6A: it is
         * retained ONLY while possibly-final — the register provably
         * moved past a non-final last write (a newer write started
         * after its end, or a later read observed something else), and
         * an unconditionally retained baseline was the last unscoped
         * excusal (it masked the lost-write class of sim-index-03). */
        u64 hv = 0;
        int have_synth = a_hmap_get(c->synth, k, &hv)==A_OK;
        ChkOpRec* keep_synth = have_synth ? (ChkOpRec*)hv : NULL;
        if (last){
            if (base_covered){
                if (keep_synth){
                    keep_synth->val = last->val;
                    keep_synth->end = last->end;
                } else {
                    /* synthetic baseline with the REAL interval: the old
                     * s=0 under-constraint belonged to the excusal model
                     * this replaces; the DFS places it exactly */
                    ChkOpRec* b = a_check_record(c, last->start, last->end, CHK_PUT, k, last->val, 1, 0, 0, 0);
                    if (b) a_hmap_put(c->synth, k, (u64)b);
                    keep_synth = b;
                }
            } else if (have_synth){
                /* the register moved past it: no baseline this fold */
                a_hmap_del(c->synth, k);
                keep_synth = NULL;
            }
        }
        /* NOTE (6A): the baseline keeps the real write's START. The old
         * s=0 "safe under-constraint" belonged to the unscoped-excus­
         * al model it replaced; with real intervals the DFS enforces the
         * true order, and a masked start would hide the baseline's
         * blocking contribution to max_start at every later fold. */
        if (keep_synth && last) keep_synth->start = last->start;

        free(cand);

        /* compaction: keep the baseline and the retained maybes. ALL slot
         * records are dropped here and re-appended from [0, blk->n) below —
         * one definition of "a slot is in c->ops", self-healing by
         * construction.
         *
         * engine-54 (the 41-violation class): the old prev_live delta
         * (append [prev_live, blk->n)) assumed slots [0, live) were still
         * in c->ops — but a fold that retained NOTHING (ncand==0) never
         * fetched blk, dropped the stale slot records from c->ops (they
         * are ordinary ok==1 records to that fold's compaction) and left
         * blk->live untouched. The next retaining fold then rewrote slot
         * 0 with a NEW possibly-final acked write, skipped appending it
         * ([live=1, n=1) is empty), and the write silently left the
         * retained history: a read that later observed its value became
         * POSSMISS — a false linearizability violation against a correct
         * engine (the retained write was the cluster's actual last
         * committed write; the DFS that retained it had proven the
         * history legal one fold earlier). */
        size_t w = 0;
        for (size_t i=0;i<c->n;i++){
            ChkOpRec* r = c->ops[i];
            if (r->key != k) { c->ops[w++] = r; continue; }
            if (keep_synth && r == keep_synth) { c->ops[w++] = r; continue; }
            if (blk && r >= &blk->rec[0] && r < &blk->rec[SYN_KEEP])
                continue;   /* slot record: rewritten above, re-appended below */
            if (r->ok == 2){
                int kept = 0;
                for (int j=0;j<nkeep;j++) if (keep_maybe[j]==r){ kept=1; break; }
                if (kept) c->ops[w++] = r;
                /* else dropped — the poss feeds happened above */
                continue;
            }
            /* folded resolved op: reads and non-final acked writes */
        }
        c->n = w;

        /* every active slot enters the op list — ALL slot records were
         * dropped by the compaction above, so [0, blk->n) is appended
         * whole. Pointer-stable (blk->rec never moves); the set in
         * c->ops after this loop is EXACTLY the active slots. */
        if (blk){
            for (int i = 0; i < blk->n; i++)
                if (check_append(c, &blk->rec[i]) != A_OK)
                    g_unverified++;   /* the slot's value left unchecked */
            blk->live = blk->n;
        }
        free(recs);
    }
    if (getenv("KWATCH")){
        static u64 kw2; static int kw2_init;
        if (!kw2_init){ kw2 = strtoull(getenv("KWATCH"),NULL,10); kw2_init = 1; }
        if (kw2 != (u64)-1){
            fprintf(stderr, "[foldret] key=%llu ops:", (unsigned long long)kw2);
            for (size_t i=0;i<c->n;i++){
                ChkOpRec* r = c->ops[i];
                if (r->key != kw2) continue;
                fprintf(stderr, " [%c s=%llu e=%llu ok=%d v=%llu c%llu r%llu]",
                    r->op==CHK_PUT?'P':(r->op==CHK_DEL?'D':'G'),
                    (unsigned long long)r->start, (unsigned long long)r->end,
                    r->ok, (unsigned long long)r->val,
                    (unsigned long long)r->client, (unsigned long long)r->req_id);
            }
            fprintf(stderr, "\n");
        }
    }
    free(keys); free(buckets); free(bn);
    a_hmap_free(quiet);
}

/* check a key's ops in causally self-contained pieces (6A).
 *
 * TWO defects lived here. sim-index-04: the overlap extension could
 * hand the DFS up to 80 records while the loader read 40 — records
 * 41..80 were silently unchecked. And its sibling, found by the 6A
 * make-to-fail vectors: a split SEVERED sequential write->read links —
 * a tail chunk of reads whose (non-overlapping) acked write stayed in
 * the previous chunk had no legal placement and the checker COUNTED A
 * FALSE VIOLATION for a legal history (probe: 20 absent reads + PUT +
 * 55 found reads = 1 fabricated violation pre-fix). The old unscoped
 * poss excusal had been papering over exactly these fabrications —
 * remove one bug and the other surfaces: the "0 violations" headline
 * survived because two wrongs cancelled.
 *
 * The new rule: a chunk is a maximal causally-connected component —
 * records chain while their intervals overlap (union of intervals has
 * no gap); a gap is a quiescent point and the only sound split. Across
 * a split the LAST acked write carries (the register state entering the
 * next window) plus up to CARRY_MAYBE hovering maybes (unbounded ends:
 * they chain everything after them and cannot be quiescently split).
 * A component wider than the loader's KeyOps.o[64] bound is a forced
 * split — reported through g_unverified and truncated_history, never
 * silent; a maybe beyond the carry budget compresses into poss (sound
 * for maybes: unbounded linearization) and is reported the same way. */
#define CARRY_MAYBE 8

static u64 check_key_chunked(AChecker* c, ChkOpRec** recs, int n){
    u64 v = 0;
    if (n <= 64) return check_key(c, recs, n);
    /* The final-state terminal constraint applies to the LAST chunk only:
     * intermediate chunks end mid-history and can never terminate at the
     * observed end state. */
    int saved_active = c->final_active;
    ChkOpRec* sub[64];
    ChkOpRec* carrym[CARRY_MAYBE];   /* maybes carried forward   */
    int ncm = 0;                     /* current carry population */
    ChkOpRec* lastw = NULL;          /* last acked write so far  */
    int base = 0;
    while (base < n){
        int cinc = (lastw ? 1 : 0) + ncm;
        int budget = 64 - cinc;
        int head = base, end = head;
        u64 max_end = 0;
        while (end < n){
            if (end > head && recs[end]->start > max_end) break;   /* gap */
            if (recs[end]->end > max_end) max_end = recs[end]->end;
            end++;
            if (end - head >= budget) break;                        /* cap */
        }
        if (end == head) end = head + 1;      /* degenerate guard */
        int forced = (end < n) && (recs[end]->start <= max_end);
        if (forced){
            g_unverified++;
            c->truncated_history = 1;
        }
        /* build the sub-chunk: carry-ins, then the fresh records */
        int m = 0;
        if (lastw) sub[m++] = lastw;
        for (int i = 0; i < ncm; i++) sub[m++] = carrym[i];
        for (int i = head; i < end; i++) sub[m++] = recs[i];
        /* advance the carry: newest writes/maybes, overflow to poss */
        for (int i = head; i < end; i++){
            ChkOpRec* r = recs[i];
            if ((r->op == CHK_PUT || r->op == CHK_DEL) && r->ok == 1){
                if (!lastw || r->end >= lastw->end) lastw = r;
            } else if (r->ok == 2){
                /* newest-CARRY_MAYBE by start: evict the oldest */
                int slot = -1;
                for (int j = 0; j < ncm; j++)
                    if (carrym[j] == r){ slot = -2; break; }
                if (slot == -2) continue;
                if (ncm < CARRY_MAYBE) carrym[ncm++] = r;
                else {
                    int oldest = 0;
                    for (int j = 1; j < ncm; j++)
                        if (carrym[j]->start < carrym[oldest]->start) oldest = j;
                    if (r->start > carrym[oldest]->start){
                        ChkOpRec* ev = carrym[oldest];
                        if (ev->op == CHK_PUT) poss_add(c, ev->key, ev->val);
                        else poss_absent_add(c, ev->key);
                        g_unverified++;
                        carrym[oldest] = r;
                    } else {
                        if (r->op == CHK_PUT) poss_add(c, r->key, r->val);
                        else poss_absent_add(c, r->key);
                        g_unverified++;
                    }
                }
            }
        }
        /* maybes carried from EARLIER chunks that this chunk's window
         * has passed by: they stay carried (unbounded ends) — no action */
        c->final_active = saved_active && (end >= n);
        v += check_key(c, sub, m);
        base = end;
    }
    c->final_active = saved_active;
    return v;
}

void a_check_final_set(AChecker* c, u64 k, int present, u64 v){
    /* observed end state: absent keys are recorded as present=0 */
    a_hmap_put(c->final_by_key, k, present ? v : 0);
    if (!present) a_hmap_put(c->final_by_key, k ^ 0xA5A5A5A5A5A5A5A5ull, 1);
    c->final_active = 1;
}

u64 a_check_run(AChecker* c){
    g_dfs_pool = 32000000ull;   /* final pass: bounded but thorough */
    /* 6A (sim-index-01): the mid-run folds already verdicted the compacted
     * windows and ERASED the evidence — their counts are evidence too.
     * Keep them; the final pass adds the retained-history verdicts. */
    u64 folded = c->violations;
    c->violations = 0;
    /* group ops by key (ids assigned in first-appearance order) */
    AHMap* bykey = a_hmap_new(1024);
    u64 next_id = 0, maxid = 0;
    for (size_t i=0;i<c->n;i++){
        u64 v;
        if (a_hmap_get(bykey, c->ops[i]->key, &v)!=A_OK){
            v = ++next_id;
            a_hmap_put(bykey, c->ops[i]->key, v);
        }
        if (v > maxid) maxid = v;
    }
    /* 6A (sim-index-05): the 256-record bucket cap silently truncated
     * long per-key histories — a busy key is collected WHOLE here. */
    ChkOpRec** recs = (ChkOpRec**)malloc((c->n ? c->n : 1) * sizeof(ChkOpRec*));
    for (u64 kid=1; kid<=maxid; kid++){
        int n=0;
        for (size_t i=0;i<c->n;i++){
            u64 v; a_hmap_get(bykey, c->ops[i]->key, &v);
            if (v==kid) recs[n++] = c->ops[i];
        }
        if (n==0) continue;
        qsort(recs, (size_t)n, sizeof(ChkOpRec*), chkrec_cmp);
        c->violations += check_key_chunked(c, recs, n);
    }
    free(recs);
    a_hmap_free(bykey);
    c->violations += folded;
    return c->violations;
}
