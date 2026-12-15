/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* sim.c — the deterministic simulation kernel (Wave 1/4 DST harness).
 *
 * WHAT THIS IS: the virtual-time discrete-event loop that hosts a
 * whole cluster of REAL ANode instances — genuine raft, genuine
 * storage stacks over the sim env's RAM disk (src/storage/env.c) —
 * plus real clients and the linearizability checker (check.c). The
 * workload plugins (sim_ext.h) attach as step hooks; this file is the
 * harness over everything.
 *
 * THE DETERMINISTIC-SIMULATION LAW (binding on every line here):
 *   - virtual time s->now is the ONLY clock any node ever sees — each
 *     env's now_us is set to now (+ a deterministic per-node skew)
 *     just before the node is driven; wall time exists solely for
 *     debug printouts, never for engine input;
 *   - the event heap is a total order on (t, seq): equal-time events
 *     fire in insertion order, so one run has exactly one history;
 *   - ALL randomness flows through the four named streams — krng
 *     (kernel), nrng (net), crng (clients), frng (faults) — each seeded
 *     once from the cfg seed; anything else breaks the same-seed =>
 *     byte-identical-run contract the whole battery rests on;
 *   - the network is sim_send_hook: partitions (the part matrix),
 *     loss %, a latency window and duplication-with-reorder are the
 *     entire wire. Drops are silent to the sender (A_OK) — the
 *     client/raft retransmit paths are the ones under test.
 *
 * CHAOS BUDGET: kills (power-cut: the env's unflushed caches drop or
 * tear per the fault flags), partitions, clock-lie bit flips (a
 * minority — quorum integrity demands an honest majority, at most 2 of
 * 5), skews, membership churn (the spare node) and heals. Heals and
 * lying-clears are lifecycle ends and never schedule new chaos.
 *
 * RUN SHAPE: issue until quit_at -> classify every unresolved op
 * (maybe-happened for writes, skip for reads) -> bounded convergence
 * drain (live members catch up to the max commit index) -> final-state
 * comparison over caught-up members only, with acked writes required
 * on a quorum of them. The commit observer counts new commits via
 * dense per-group indices; the checker owns every legality verdict.
 */
#include "sim.h"
#include "probe.h"
#include "rng.h"
#include <stdio.h>
#include "twheel.h"
#include <stdlib.h>
#include <time.h>
#include <sys/resource.h>

int a_debug = 0;   /* SIMPROG cached: probe output on/off */

/* ---------------- events ---------------- */
enum { EV_PKT, EV_TICK, EV_CHAOS, EV_CLIENT, EV_TIMEOUT, EV_RESTART, EV_QUIT };

typedef struct Ev {
    u64 t; u64 seq;
    u8 kind;
    /* EV_PKT */ u8* buf; u32 len; u32 dst; u32 src;
    /* others */ u32 a;
} Ev;

typedef struct Client {
    u32 id;                 /* >= 32 */
    ATransport* xport;
    int inflight;
    u64 req_id;
    u64 start_t;
    u8 op; u64 k, v;
    u32 target;             /* node last tried */
    u32 retries;
    ChkOpRec* rec;
    u64 next_due;
} Client;

struct ASim {
    ASimCfg cfg;
    ARng krng, nrng, crng, frng;   /* kernel, net, clients, faults */
    u64 now;
    u64 seq_ctr;
    Ev* heap; size_t hn, hcap;
    AEnv* envs[A_MAX_NODES];
    ANode* nodes[A_MAX_NODES];
    int up[A_MAX_NODES];
    u64 skew_us[A_MAX_NODES];
    u8 part[A_MAX_NODES][A_MAX_NODES];
    int lying_nodes;
    int spare_up;                  /* spare node (id = n_nodes) exists for churn */
    Client* clients; u32 nclients;
    AEnv* cenvs[32];
    AChecker* chk;
    u64 commit_hwm[A_MAX_GROUPS]; /* per-group applied high-water mark */
    ASimStats st;
    u64 quit_at;
    u64 next_client_ev;
    u64 member_added;
    /* 0.0.2 amendment A1: the rejoin scenario's scripted-fault state
     * (cfg.scenario == 1). The classic chaos engine is bypassed entirely;
     * this state machine owns the partition matrix and the phase clock. */
    u32 sc_phase;         /* SC_* below */
    u64 sc_deadline;
    u32 sc_victim;
    u64 sc_victim_campaigns;
    u32 sc_base_leader[A_MAX_GROUPS];
    u64 sc_base_term[A_MAX_GROUPS];
    int sc_stable_polls;
    int sc_grace;
    /* network latency cache */
    u64 drop_pct, dup_pct;
    /* A1 read-path knobs (env-read once, classified in
     * scripts/audit-knobs.sh): lease_ttl passes through to every node's
     * AClusterCfg (0 = engine default per the A1 chaos-gate verdict,
     * 1 = lease OFF); ri_batch caps the per-group confirm-round queue. */
    u64 knob_lease_ttl;
    u32 knob_ri_batch;
};

/* ---------------- heap ---------------- */
static int ev_less(const Ev* a, const Ev* b){
    if (a->t != b->t) return a->t < b->t;
    return a->seq < b->seq;
}
static void ev_push(ASim* s, Ev* e){
    if (s->hn == s->hcap){
        size_t nc = s->hcap ? s->hcap*2 : 4096;
        Ev* nh = (Ev*)realloc(s->heap, nc*sizeof(Ev));
        if (!nh) return;
        s->heap = nh; s->hcap = nc;
    }
    size_t i = s->hn++;
    s->heap[i] = *e;
    e->seq = ++s->seq_ctr;
    s->heap[i].seq = e->seq;
    while (i){
        size_t p = (i-1)/2;
        if (ev_less(&s->heap[i], &s->heap[p])){
            Ev tmp = s->heap[i]; s->heap[i] = s->heap[p]; s->heap[p] = tmp;
            i = p;
        } else break;
    }
}
static Ev ev_pop(ASim* s){
    Ev top = s->heap[0];
    s->heap[0] = s->heap[--s->hn];
    size_t i = 0;
    for (;;){
        size_t l = 2*i+1, r = l+1, m = i;
        if (l < s->hn && ev_less(&s->heap[l], &s->heap[m])) m = l;
        if (r < s->hn && ev_less(&s->heap[r], &s->heap[m])) m = r;
        if (m==i) break;
        Ev tmp = s->heap[i]; s->heap[i] = s->heap[m]; s->heap[m] = tmp;
        i = m;
    }
    return top;
}

/* ---------------- node env plumbing ---------------- */
static ASim* g_sim;   /* send hook context (one sim per process run) */

static int sim_send_hook(AEnv* env, u32 dst, const void* buf, u32 len){
    ASim* s = g_sim;
    u32 src = env->self_id;
    if (getenv("SIMDBG")) fprintf(stderr, "[sim t=%llu] send %u->%u len=%u\n", (unsigned long long)s->now, src, dst, len);
    /* partition? */
    if (src < A_MAX_NODES && dst < A_MAX_NODES && s->part[src][dst]){
        s->st.pkt_dropped++;
        return A_OK;
    }
    if (s->cfg.pkt_drop_pct && a_rng_below32(&s->nrng, 100) < s->cfg.pkt_drop_pct){
        s->st.pkt_dropped++; if(getenv("SIMDBG")) fprintf(stderr, "[sim] DROP pct %u->%u\n", src, dst);
        return A_OK;
    }
    u64 lat = s->cfg.net_latency_min_us;
    if (s->cfg.net_latency_max_us > s->cfg.net_latency_min_us)
        lat += a_rng_next(&s->nrng) % (s->cfg.net_latency_max_us - s->cfg.net_latency_min_us);
    int copies = 1;
    if (s->cfg.pkt_dup_pct && a_rng_below32(&s->nrng, 100) < s->cfg.pkt_dup_pct){
        copies = 2;
        s->st.pkt_duplicated++;
    }
    for (int c=0;c<copies;c++){
        Ev e = { .t = s->now + lat, .seq = 0, .kind = EV_PKT,
                 .buf = (u8*)malloc(len), .len = len, .dst = dst, .src = src };
        if (!e.buf) return A_OK;
        memcpy(e.buf, buf, len);
        /* slight reorder on the duplicate */
        if (c==1) e.t += lat/2 + 1;
        ev_push(s, &e);
        s->st.pkt_delivered++;   /* queued for delivery (duplicates count) */
    }
    return A_OK;
}

/* ---------------- ground truth observer ---------------- */
static void apply_obs(void* ctx, u32 group, u64 index, u8 op, u64 k, u64 v);

/* ---------------- node lifecycle ---------------- */
static void node_open_at(ASim* s, u32 id){
    if (s->up[id]) return;
    struct timespec ro0, ro1; clock_gettime(CLOCK_MONOTONIC, &ro0);
    char dir[64];
    snprintf(dir, sizeof dir, "/simnode-%u", id);
    AClusterCfg cc = { .self_id = id, .n_nodes = s->cfg.n_nodes + (s->member_added?1:0),
                       .n_groups = s->cfg.n_groups,
                       .election_us = s->cfg.election_us, .heartbeat_us = s->cfg.heartbeat_us,
                       .snap_threshold = s->cfg.snap_threshold,
                       .lease_ttl_us = s->knob_lease_ttl,
                       .ri_batch = s->knob_ri_batch,
                       .db = { .pool_pages = s->cfg.pool_pages, .retain_versions = 32,
                               .ckpt_wal_bytes = 1ull<<30 } };
    s->nodes[id] = a_node_open(s->envs[id], dir, &cc);
    clock_gettime(CLOCK_MONOTONIC, &ro1);
    if (a_debug)
        fprintf(stderr, "[restart] node %u open took %lld ms\n", id,
            (long long)((ro1.tv_sec-ro0.tv_sec)*1000 + (ro1.tv_nsec-ro0.tv_nsec)/1000000));
    if (!s->nodes[id]) return;
    a_node_set_observer(s->nodes[id], s, apply_obs);
    s->up[id] = 1;
    s->st.restarts++;
}

static void node_kill(ASim* s, u32 id){
    if (!s->up[id]) return;
    a_node_close(s->nodes[id]);
    s->nodes[id] = NULL;
    s->up[id] = 0;
    /* power cut: unflushed write-back caches drop or tear (per fault flags) */
    a_sim_crash_all(s->envs[id]);
    s->st.crashes++;
}

/* ---------------- ground truth observer ---------------- */
static void apply_obs(void* ctx, u32 group, u64 index, u8 op, u64 k, u64 v){
    ASim* s = (ASim*)ctx;
    (void)op; (void)k; (void)v;
    /* per-group indices are dense and monotonically increasing: a commit is
     * new iff its index passes the group's high-water mark (O(1) memory) */
    if (index > s->commit_hwm[group]){
        s->st.commits_observed += index - (s->commit_hwm[group] ? s->commit_hwm[group] : 0);
        s->commit_hwm[group] = index;
        if (a_debug && (s->st.commits_observed & 63) == 0)
            fprintf(stderr, "[commitline] vtime=%llu total=%llu\n",
                (unsigned long long)s->now, (unsigned long long)s->st.commits_observed);
    }
}

/* ---------------- clients ---------------- */
static void client_recv(void* ctx, u32 src, u32 stream, u16 mtype, const u8* payload, u32 len);

static void client_next(ASim* s, Client* c){
    c->next_due = s->now + s->cfg.think_us;
    c->inflight = 0;
    if (c->next_due <= s->quit_at){
        Ev e = { .t = c->next_due, .seq = 0, .kind = EV_CLIENT, .a = (u32)(c - s->clients) };
        ev_push(s, &e);
    }
}

static const char* scan_queries[] = {
    "SELECT COUNT(*) WHERE k >= 0",
    "SELECT SUM(v), MIN(v), MAX(v) WHERE k >= 0",
    "SELECT COUNT(*) WHERE k >= 0 AND (v % 3 == 0)",
};

static void client_resend(ASim* s, Client* c, u32 quick_attempt);

static void client_fire(ASim* s, Client* c){
    if (getenv("SIMDBG")) fprintf(stderr, "[sim t=%llu] client %u fire op=%d\n", (unsigned long long)s->now, c->id, c->inflight);
    /* new op */
    c->req_id++;
    u32 r = (u32)a_rng_next(&s->crng) % 100;
    if (r < 65) c->op = CL_OP_PUT;
    else if (r < 90) c->op = CL_OP_GET;
    else if (s->cfg.allow_scans) c->op = CL_OP_SCAN;
    else c->op = CL_OP_GET;
    c->k = a_rng_next(&s->crng) % s->cfg.key_space;
    c->v = a_rng_next(&s->crng);
    c->target = (u32)a_rng_next(&s->crng) % (s->cfg.n_nodes + (s->spare_up?1:0));
    c->retries = 0;
    c->start_t = s->now;
    c->inflight = 1;
    c->rec = NULL;

    ChkOp op = (c->op==CL_OP_PUT) ? CHK_PUT : CHK_GET;
    /* SCAN results (nmatch/agg) are not register reads: they must not
     * constrain the linearizability search. */
    int ok0 = (c->op==CL_OP_SCAN) ? -2 : -1;
    c->rec = a_check_record(s->chk, c->start_t, 0, op, c->k, c->v, ok0, 0, c->id, c->req_id);

    ARMsg m; memset(&m, 0, sizeof m);
    m.type = PM_CLIENT_REQ;
    m.client_id = c->id; m.req_id = c->req_id;
    m.op = c->op; m.k = c->k; m.v = c->v;
    if (c->op==CL_OP_SCAN){
        const char* q = scan_queries[a_rng_below32(&s->crng, 3)];
        m.qlen = (u16)strlen(q);
        memcpy(m.qtext, q, m.qlen);
    }
    client_resend(s, c, 0);

    Ev e = { .t = s->now + s->cfg.op_timeout_us, .seq = 0, .kind = EV_TIMEOUT,
             .a = (u32)(c - s->clients) };
    ev_push(s, &e);
    s->st.client_ops++;
}

/* (re)send the client's inflight op; on transport congestion schedule a
 * quick resend instead of silently losing the frame for a full op timeout —
 * real client libraries retry congested sends, they don't drop the op. */
static void client_resend(ASim* s, Client* c, u32 quick_attempt){
    ARMsg m; memset(&m, 0, sizeof m);
    m.type = PM_CLIENT_REQ;
    m.client_id = c->id; m.req_id = c->req_id;
    m.op = c->op; m.k = c->k; m.v = c->v;
    u8 buf[A_HDR + A_MAX_PAYLOAD];
    u32 len = a_rmsg_encode(buf + A_HDR, A_MAX_PAYLOAD, &m);
    int rc = A_ERR_IO;
    if (len) rc = a_transport_send(c->xport, c->target, 0, PM_CLIENT_REQ, buf + A_HDR, len);
    if (rc!=A_OK && quick_attempt < 12 && s->now <= s->quit_at){
        Ev e = { .t = s->now + 25000, .dst = 1, .kind = EV_TIMEOUT,
                 .a = (u32)(c - s->clients) };
        ev_push(s, &e);
        (void)quick_attempt;
    }
}

static void client_retry(ASim* s, Client* c){
    c->retries++;
    s->st.client_retries++;
    c->target = (u32)a_rng_next(&s->crng) % (s->cfg.n_nodes + (s->spare_up?1:0));
    ARMsg m; memset(&m, 0, sizeof m);
    m.type = PM_CLIENT_REQ;
    m.client_id = c->id; m.req_id = c->req_id;
    m.op = c->op; m.k = c->k; m.v = c->v;
    client_resend(s, c, 0);
    Ev e = { .t = s->now + s->cfg.op_timeout_us, .seq = 0, .kind = EV_TIMEOUT,
             .a = (u32)(c - s->clients) };
    ev_push(s, &e);
}

static void client_recv(void* ctx, u32 src, u32 stream, u16 mtype, const u8* payload, u32 len){
    ASim* s = (ASim*)ctx;
    if (mtype != PM_CLIENT_RSP) return;
    /* find the client by id */
    ARMsg m;
    if (a_rmsg_decode(payload, len, &m)!=A_OK) return;
    if (a_debug) fprintf(stderr, "[clrecv] cid=%u req=%llu granted=%u v=%llu\n",
        m.client_id, (unsigned long long)m.req_id, m.granted, (unsigned long long)m.v);
    for (u32 i=0;i<s->nclients;i++){
        Client* c = &s->clients[i];
        if (c->id != m.client_id) continue;
        if (c->req_id != m.req_id || !c->inflight) continue;
        if (m.granted == 2){
            /* NOT_LEADER redirect: retry at once (following the hint when
             * valid) instead of burning the full op timeout — a real client
             * library chases the leader, it doesn't nap between guesses. */
            if (c->retries < 24 && s->now <= s->quit_at){
                c->retries++;
                s->st.client_retries++;
                if (getenv("SIMPROG")) fprintf(stderr, "[redirect] cid=%u req=%llu retries=%u target=%u hint=%llu\n",
                    c->id, (unsigned long long)c->req_id, c->retries, c->target, (unsigned long long)m.v);
                u32 nn = s->cfg.n_nodes + (s->spare_up?1:0);
                u32 t = (m.v < nn) ? (u32)m.v
                      : (u32)a_rng_next(&s->crng) % nn;
                if (t == c->target) t = (t + 1) % nn;
                c->target = t;
                client_resend(s, c, 0);
                Ev e = { .t = s->now + s->cfg.op_timeout_us, .seq = 0, .kind = EV_TIMEOUT,
                         .a = (u32)(c - s->clients) };
                ev_push(s, &e);
            } else {
                s->st.client_timeouts++;
                c->inflight = 0;
                if (c->rec && (c->op==CL_OP_PUT || c->op==CL_OP_DEL))
                    a_check_update(s->chk, c->rec, s->quit_at + 1, 2, 0);
                else if (c->rec)
                    a_check_update(s->chk, c->rec, s->quit_at + 1, -2, 0);
                if (a_debug && c->op==CL_OP_PUT)
                    fprintf(stderr, "[giveupR] cid=%u req=%llu k=%llu v=%llu rec=%d\n",
                        c->id, (unsigned long long)c->req_id, (unsigned long long)c->k,
                        (unsigned long long)c->v, c->rec!=NULL);
                client_next(s, c);
            }
            return;
        }
        /* completed */
        if (m.granted == 1) s->st.client_acked++;
        if (c->rec){
            if (getenv("CHQDBG"))
                fprintf(stderr, "[recdone] t=%llu cid=%u req=%llu op=%d k=%llu v=%llu start=%llu end=%llu ok=%d ret=%llu\n",
                    (unsigned long long)s->now, c->id, (unsigned long long)c->req_id,
                    (int)c->op, (unsigned long long)c->k, (unsigned long long)c->v,
                    (unsigned long long)c->start_t, (unsigned long long)s->now,
                    m.granted==1 ? 1 : 0, (unsigned long long)m.v);
            if (c->op==CL_OP_GET)
                a_check_update(s->chk, c->rec, s->now, m.granted==1 ? 1 : 0, m.v);
            else if (c->op==CL_OP_PUT || c->op==CL_OP_DEL)
                a_check_update(s->chk, c->rec, s->now, m.granted==1 ? 1 : 0, 0);
            /* SCAN: stays ok=-2 (nmatch/agg are not register reads) */
        }
        client_next(s, c);
        return;
    }
}

/* ---------------- chaos ---------------- */
static void chaos_step(ASim* s){
    ASimCfg* c = &s->cfg;
    u64 r = a_rng_next(&s->frng) % 100;

    if (r < 25 && c->kill_interval){
        /* kill a random up node */
        u32 cand[A_MAX_NODES]; u32 n=0;
        u32 maxn = c->n_nodes + (s->spare_up?1:0);
        for (u32 i=0;i<maxn;i++) if (s->up[i]) cand[n++]=i;
        if (n){
            u32 victim = cand[a_rng_below32(&s->frng, n)];
            node_kill(s, victim);
            /* mid-fsync kill: drop or tear unflushed buffers (set in env) */
            u64 delay = c->restart_min + a_rng_next(&s->frng) % (c->restart_max - c->restart_min);
            Ev e = { .t = s->now + delay, .seq = 0, .kind = EV_RESTART, .a = victim };
            ev_push(s, &e);
        }
    } else if (r < 50 && c->part_interval){
        /* asymmetric partition: random directed edges */
        u32 maxn = c->n_nodes;
        for (u32 a=0;a<maxn;a++)
            for (u32 b=0;b<maxn;b++)
                if (a!=b && a_rng_below32(&s->frng,100) < 30)
                    s->part[a][b] = 1;
        s->st.partitions++;
        u64 dur = c->part_min + a_rng_next(&s->frng) % (c->part_max - c->part_min);
        Ev e = { .t = s->now + dur, .seq = 0, .kind = EV_CHAOS, .a = 0xFEED };  /* heal */
        ev_push(s, &e);
    } else if (r < 62 && c->flip_interval){
        /* silent bit rot on a random node's stable storage. The block id is
         * drawn from the file's real block range: the old full-range u64
         * never matched a sequential block id, so the bitflip fault NEVER
         * FIRED (flipstat hits=0 across every historical run) and all
         * corruption ever seen was tears/lies. */
        u32 maxn = c->n_nodes;
        u32 victim = a_rng_below32(&s->frng, maxn);
        u32 nfiles = a_sim_file_count(s->envs[victim]);
        u64 blk = a_rng_next(&s->frng);
        u32 byte = (u32)a_rng_next(&s->frng);
        u8 mask = (u8)(1u << a_rng_below32(&s->frng,8));
        if (nfiles){
            ASimFile* sf = a_sim_file_at(s->envs[victim], (u32)(blk % nfiles));
            blk = (sf && sf->nblocks) ? (blk % sf->nblocks) : blk;
        }
        a_sim_bitflip(s->envs[victim], blk, byte, mask);
        s->st.bitflips++;
    } else if (r < 74 && c->lie_interval && s->lying_nodes < 2){
        /* lying drive cache on a minority of nodes (quorum integrity demands
         * an honest majority: at most 2 of 5) */
        u32 maxn = c->n_nodes;
        u32 victim = a_rng_below32(&s->frng, maxn);
        u32 nfiles = a_sim_file_count(s->envs[victim]);
        for (u32 f=0;f<nfiles;f++){
            ASimFile* sf = a_sim_file_at(s->envs[victim], f);
            if (sf) sf->lie_pct = 100;
        }
        s->lying_nodes++;
        s->st.lies++;
        /* A1 alpha wave-1 (the seed-10 forensic): arm the checker's
         * phantom accounting NOW, not at the end-of-run check — the
         * lost-ack demotion runs inside the mid-run folds (the fold
         * compacts the very evidence the demotion needs), and a window
         * that needs a phantom excision was being counted as a
         * violation before the phantom machinery could classify it.
         * Armed the moment the first lie is injected, the semantics
         * stay exact: an honest run (no lies) never arms, so a real
         * lost ack there still fails the strict gate. */
        a_check_set_phantom(s->chk, 1);
        u64 dur = c->lie_min + a_rng_next(&s->frng) % (c->lie_max - c->lie_min);
        Ev e = { .t = s->now + dur, .seq = 0, .kind = EV_CHAOS, .a = 0xBEEF + victim };
        ev_push(s, &e);
    } else if (r < 84 && c->skew_interval){
        /* per-node clock skew: virtual-time offsets drift */
        u32 victim = a_rng_below32(&s->frng, c->n_nodes);
        /* 0.0.2 item 42: the range is config (default the alpha's
         * +/-2 ms; the lease-formalization gate drives +/-500 ms) */
        u64 range = s->cfg.skew_range_us ? s->cfg.skew_range_us : 2000;
        /* the conversion sweep's union form: the signed offset wraps
         * into the u64 slot explicitly (line 1020 adds it back in u64
         * arithmetic — the two's-complement round trip is the design) */
        s->skew_us[victim] = range
            ? (u64)((i64)(a_rng_next(&s->frng) % (2*range)) - (i64)range)
            : 0;
        s->st.skew_events++;
    } else if (r < 92 && c->member_interval){
        /* 0.0.2 item 39: the churn drive exercises the LEARNER PATH —
         * the online add's catch-up law. Per-group phase state (the
         * all-groups-in-one-tick shape never completed under kill churn:
         * a leader change wipes the VOLATILE learner list mid-catch-up,
         * so each group independently re-registers and re-promotes
         * until it lands; the drive only counts the change complete
         * when every group's spare is an in-config VOTER):
         *   phase 0: unregistered -> add_learner at the group's leader
         *   phase 1: learner catching up -> promote (BUSY = retry next
         *            churn tick; the registration is idempotent)
         *   phase 2: voter (a_node_in_config_group says so) -> done */
        if (!s->member_added && s->spare_up){
            int all_voters = 1;
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = UINT32_MAX;
                for (u32 id=0; id<s->cfg.n_nodes; id++){
                    if (s->up[id] && a_node_is_leader_of(s->nodes[id], g)){
                        lead = id; break;
                    }
                }
                if (lead == UINT32_MAX){ all_voters = 0; continue; }
                ANode* ln = s->nodes[lead];
                if (a_node_in_config_group(ln, g, s->cfg.n_nodes)) continue;
                (void)a_node_add_learner_group(ln, g, s->cfg.n_nodes);
                (void)a_node_promote_learner_group(ln, g, s->cfg.n_nodes);
                all_voters = 0;   /* not in config yet: next churn tick
                                   * retries the (idempotent) pair */
            }
            if (all_voters && s->cfg.n_groups){
                s->member_added = 1;
                s->st.member_changes++;
            }
        } else if (s->member_added){
            int all_strangers = 1;
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = UINT32_MAX;
                for (u32 id=0; id<=s->cfg.n_nodes; id++){
                    if (s->up[id] && a_node_is_leader_of(s->nodes[id], g)){
                        lead = id; break;
                    }
                }
                if (lead == UINT32_MAX){ all_strangers = 0; continue; }
                if (a_node_in_config_group(s->nodes[lead], g, s->cfg.n_nodes)){
                    (void)a_node_change_member_group(s->nodes[lead], g,
                                                    s->cfg.n_nodes, 0);
                    all_strangers = 0;
                }
            }
            if (all_strangers){
                s->member_added = 0;
                s->st.member_changes++;
            }
        }
    } else {
        /* torn-write flags: next crash on a node tears sectors */
        u32 victim = a_rng_below32(&s->frng, c->n_nodes);
        u32 nfiles = a_sim_file_count(s->envs[victim]);
        for (u32 f=0;f<nfiles;f++){
            ASimFile* sf = a_sim_file_at(s->envs[victim], f);
            if (sf) sf->tear_on_crash = (a_rng_below32(&s->frng,100) < 50);
        }
    }

    /* schedule next chaos event: mean over the fault-type intervals.
     * Heals and lying-clears are lifecycle events of their fault and NEVER
     * schedule new chaos (that made the chaos population grow without
     * bound — a partition had a 25% chance per step of spawning a heal,
     * and each heal spawned another chaos: 1.25x per generation). */
    u64 mean = (c->kill_interval + c->part_interval + c->flip_interval +
                c->lie_interval + c->skew_interval + c->member_interval) / 6;
    if (mean < 1000) mean = 1000;
    u64 dt = (u64)(a_rng_next(&s->frng) % mean) + mean/2;
    Ev e = { .t = s->now + dt, .seq = 0, .kind = EV_CHAOS, .a = 0 };
    ev_push(s, &e);
}

static void snapwalk_cb(void* ctx, u64 tx, u64 root, int present, u64 v){
    u32 ni = *(u32*)ctx;
    fprintf(stderr, "    [snap] node%u tx=%#llx root=%llu present=%d v=%llu\n",
        ni, (unsigned long long)tx, (unsigned long long)root,
        present, (unsigned long long)(present ? v : 0));
}

static void lying_clear(ASim* s, u32 victim){
    u32 nfiles = a_sim_file_count(s->envs[victim]);
    for (u32 f=0;f<nfiles;f++){
        ASimFile* sf = a_sim_file_at(s->envs[victim], f);
        if (sf) sf->lie_pct = 0;
    }
    if (s->lying_nodes) s->lying_nodes--;
}

/* ---------------- 0.0.2 amendment A1: the REJOIN scenario ----------------
 * THE GATE the plan's amendment row names, made executable: "a rejoining
 * server never unseats a healthy leader; the election-storm counter is
 * zero across the seed matrix". All random faults are suppressed; one
 * deterministic script drives the two rejoin classes the pre-amendment
 * code fails:
 *
 *   PHASE A (the follower bomb): a healthy, settled cluster; one
 *     FOLLOWER is hard-partitioned for 30 v-seconds (60 election
 *     timeouts — the pre-amendment code inflates its term dozens of
 *     times in exactly this window). Heal; settle. GATE: the victim's
 *     campaign counter is FLAT across the partition (pre-vote held the
 *     term: the storm counter), and no group's leader or term moved
 *     across the heal (the unseat counter).
 *
 *   PHASE B (the leader bomb): the group-0 leader is partitioned.
 *     CheckQuorum must step it down inside election_us; the healthy
 *     majority elects a replacement; on heal the deposed leader — its
 *     log carrying every uncommitted client op it accepted while
 *     isolated — must rejoin as a FOLLOWER and never displace the
 *     replacement. GATE: its campaign counter is flat across the
 *     isolation, and the post-heal leadership is stable through the
 *     settle window.
 *
 * The verdicts land in st.election_storms / st.rejoin_unseats; the test
 * battery (tests/test_rejoin.c) runs all 13 seeds and demands zero of
 * both plus st.scenario_done (a stalled script may not read as a pass). */
enum { SC_LEADER_WAIT, SC_ISO_FOLLOWER, SC_SETTLE_F, SC_ISO_LEADER,
       SC_GRACE_L, SC_SETTLE_L, SC_DONE };

static u64 node_campaign_sum(ASim* s, u32 id){
    u64 sum = 0;
    for (u32 g=0; g<s->cfg.n_groups; g++)
        if (s->up[id] && s->nodes[id])
            sum += a_node_group_campaigns(s->nodes[id], g);
    return sum;
}
static u64 cluster_prevote_sum(ASim* s){
    u64 sum = 0;
    for (u32 i=0; i<s->cfg.n_nodes; i++)
        if (s->up[i] && s->nodes[i])
            for (u32 g=0; g<s->cfg.n_groups; g++)
                sum += a_node_group_prevotes(s->nodes[i], g);
    return sum;
}
static int group_leader_ready(ASim* s, u32 g, u32* out){
    for (u32 i=0; i<s->cfg.n_nodes; i++){
        if (s->up[i] && s->nodes[i] && a_node_leader_ready(s->nodes[i], g)){
            if (out) *out = i;
            return 1;
        }
    }
    return 0;
}
static void sc_partition(ASim* s, u32 victim){
    for (u32 j=0; j<A_MAX_NODES; j++){
        if (j==victim) continue;
        s->part[victim][j] = 1;
        s->part[j][victim] = 1;
    }
    s->st.partitions++;
}
static void sc_heal(ASim* s){
    memset(s->part, 0, sizeof s->part);
}

static void scenario_step(ASim* s){
    switch (s->sc_phase){
        case SC_LEADER_WAIT: {
            /* settled leadership on every group, twice consecutively:
             * the baseline is only meaningful on a quiet cluster */
            int all = 1;
            for (u32 g=0; g<s->cfg.n_groups && all; g++){
                u32 lead = 0;
                if (!group_leader_ready(s, g, &lead)) all = 0;
            }
            if (!all){ s->sc_stable_polls = 0; break; }
            if (++s->sc_stable_polls < 2) break;
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = 0;
                (void)group_leader_ready(s, g, &lead);
                s->sc_base_leader[g] = lead;
                s->sc_base_term[g] = a_node_group_term(s->nodes[lead], g);
            }
            /* PHASE A victim: the lowest voter id that leads no group */
            u32 victim = UINT32_MAX;
            for (u32 i=0; i<s->cfg.n_nodes; i++){
                if (!s->up[i]) continue;
                int leads = 0;
                for (u32 g=0; g<s->cfg.n_groups; g++)
                    if (group_leader_ready(s, g, NULL) &&
                        s->sc_base_leader[g]==i) leads = 1;
                if (!leads){ victim = i; break; }
            }
            if (victim == UINT32_MAX) victim = 0;   /* degenerate config:
                                                     * lead-everything node
                                                     * sets cannot exist
                                                     * (groups < nodes) */
            s->sc_victim = victim;
            s->sc_victim_campaigns = node_campaign_sum(s, victim);
            s->st.prevote_rounds = cluster_prevote_sum(s);  /* baseline */
            sc_partition(s, victim);
            s->sc_phase = SC_ISO_FOLLOWER;
            s->sc_deadline = s->now + 30000000ull;   /* 30 v-sec: ~60
                                                      * election timeouts
                                                      * of pure isolation */
            if (a_debug)
                fprintf(stderr, "[scen] t=%llu PHASE A: follower %u isolated (campaigns=%llu)\n",
                    (unsigned long long)s->now, victim,
                    (unsigned long long)s->sc_victim_campaigns);
            break;
        }
        case SC_ISO_FOLLOWER: {
            if (s->now < s->sc_deadline) break;
            /* THE STORM GATE: the isolated node ran REAL campaigns or
             * it did not. Pre-vote's whole claim is that it did not. */
            u64 now_camps = node_campaign_sum(s, s->sc_victim);
            s->st.election_storms += now_camps - s->sc_victim_campaigns;
            s->sc_victim_campaigns = now_camps;
            sc_heal(s);
            /* AT-HEAL snapshot: the rejoiner's causal window opens here.
             * Leadership moves during the ISOLATION are not rejoiner-
             * attributable (it was cut off; the transport's congestion
             * crawls can legitimately re-elect among the healthy — the
             * a_debug poll prints those as diagnostics). What the
             * amendment's gate demands is that the REJOINER's return
             * moves nothing. */
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = 0;
                if (group_leader_ready(s, g, &lead)){
                    s->sc_base_leader[g] = lead;
                    s->sc_base_term[g] = a_node_group_term(s->nodes[lead], g);
                } else {
                    s->sc_base_leader[g] = UINT32_MAX;
                    s->sc_base_term[g] = 0;
                }
            }
            s->sc_phase = SC_SETTLE_F;
            s->sc_deadline = s->now + 5000000ull;
            if (a_debug)
                fprintf(stderr, "[scen] t=%llu PHASE A heal: victim %u campaigns %llu (storms=%llu)\n",
                    (unsigned long long)s->now, s->sc_victim,
                    (unsigned long long)now_camps,
                    (unsigned long long)s->st.election_storms);
            break;
        }
        case SC_SETTLE_F: {
            if (s->now < s->sc_deadline) break;
            /* THE UNSEAT GATE: across the settle window the rejoiner's
             * messages flowed again — leadership (id and term) must be
             * frozen at the at-heal snapshot. A change here is a
             * rejoining server unseating a healthy leader: the
             * amendment's named failure. */
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = 0;
                if (s->sc_base_leader[g] == UINT32_MAX){
                    if (group_leader_ready(s, g, &lead))
                        s->st.rejoin_unseats++;   /* leaderless-at-heal group
                                                   * elected INSIDE the window:
                                                   * the rejoiner's return
                                                   * perturbed the election */
                } else if (!group_leader_ready(s, g, &lead) ||
                    lead != s->sc_base_leader[g] ||
                    a_node_group_term(s->nodes[lead], g) != s->sc_base_term[g]){
                    s->st.rejoin_unseats++;
                }
            }
            /* and the rejoiner itself ran no campaigns in the window */
            s->st.election_storms += node_campaign_sum(s, s->sc_victim) - s->sc_victim_campaigns;
            /* PHASE B victim: the CURRENT group-0 leader */
            u32 lead0 = 0;
            if (!group_leader_ready(s, 0, &lead0)) lead0 = 0;
            s->sc_victim = lead0;
            s->sc_victim_campaigns = node_campaign_sum(s, lead0);
            sc_partition(s, lead0);
            s->sc_phase = SC_ISO_LEADER;
            s->sc_deadline = s->now + 30000000ull;
            if (a_debug)
                fprintf(stderr, "[scen] t=%llu PHASE B: leader %u isolated (unseats=%llu)\n",
                    (unsigned long long)s->now, lead0,
                    (unsigned long long)s->st.rejoin_unseats);
            break;
        }
        case SC_ISO_LEADER: {
            if (s->now < s->sc_deadline) break;
            sc_heal(s);
            s->sc_phase = SC_GRACE_L;
            s->sc_deadline = s->now + 2000000ull;   /* 2 v-sec grace: the
                                                     * healthy majority's
                                                     * legitimate replacement
                                                     * election settles */
            break;
        }
        case SC_GRACE_L: {
            if (s->now < s->sc_deadline) break;
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = 0;
                if (group_leader_ready(s, g, &lead)){
                    s->sc_base_leader[g] = lead;
                    s->sc_base_term[g] = a_node_group_term(s->nodes[lead], g);
                } else {
                    s->sc_base_leader[g] = UINT32_MAX;  /* unresolved group:
                                             * any later leader is a change */
                    s->sc_base_term[g] = 0;
                }
            }
            s->sc_phase = SC_SETTLE_L;
            s->sc_deadline = s->now + 3000000ull;
            break;
        }
        case SC_SETTLE_L: {
            if (s->now < s->sc_deadline) break;
            /* the deposed leader must have rejoined as a FOLLOWER (its
             * CheckQuorum stepdown stands; the healthy replacement
             * holds the seat), run zero real campaigns across the
             * isolation, and the post-grace leadership must be frozen */
            u64 now_camps = node_campaign_sum(s, s->sc_victim);
            s->st.election_storms += now_camps - s->sc_victim_campaigns;
            for (u32 g=0; g<s->cfg.n_groups; g++){
                int v_leads = s->up[s->sc_victim] && s->nodes[s->sc_victim] &&
                              a_node_is_leader_of(s->nodes[s->sc_victim], g);
                if (v_leads) s->st.rejoin_unseats++;   /* the old leader took
                                                        * a seat back */
                u32 lead = 0;
                if (s->sc_base_leader[g] != UINT32_MAX){
                    if (!group_leader_ready(s, g, &lead) ||
                        lead != s->sc_base_leader[g] ||
                        a_node_group_term(s->nodes[lead], g) != s->sc_base_term[g])
                        s->st.rejoin_unseats++;
                }
            }
            s->st.prevote_rounds = cluster_prevote_sum(s) - s->st.prevote_rounds;
            s->st.scenario_done = 1;
            s->sc_phase = SC_DONE;
            s->quit_at = s->now;   /* end the run: clients stop, the
                                    * generic drain + checker finish it */
            if (a_debug)
                fprintf(stderr, "[scen] t=%llu DONE: storms=%llu unseats=%llu prevotes=%llu\n",
                    (unsigned long long)s->now,
                    (unsigned long long)s->st.election_storms,
                    (unsigned long long)s->st.rejoin_unseats,
                    (unsigned long long)s->st.prevote_rounds);
            break;
        }
        default: break;   /* SC_DONE: no further events (the run drains) */
    }
    if (s->sc_phase != SC_DONE){
        /* the scenario's own clock: poll fast while waiting, land
         * exactly on phase deadlines otherwise. The 50ms poll also
         * drives the ISO-phase forensics: each poll re-checks the
         * healthy side's leadership against the baseline (a move is
         * printed the moment it happens, not reconstructed after). */
        u64 next = s->now + 50000;
        if (s->sc_deadline && s->sc_deadline > s->now && s->sc_deadline < next)
            next = s->sc_deadline;
        if (a_debug && s->sc_phase == SC_ISO_FOLLOWER){
            for (u32 g=0; g<s->cfg.n_groups; g++){
                u32 lead = 0;
                if (group_leader_ready(s, g, &lead) &&
                    (lead != s->sc_base_leader[g] ||
                     a_node_group_term(s->nodes[lead], g) != s->sc_base_term[g]))
                    fprintf(stderr, "[scen] t=%llu POLL g%u moved: base %u@%llu now %u@%llu (victim=%u isolated)\n",
                        (unsigned long long)s->now, g,
                        s->sc_base_leader[g], (unsigned long long)s->sc_base_term[g],
                        lead, (unsigned long long)a_node_group_term(s->nodes[lead], g),
                        s->sc_victim);
            }
            /* the freeze forensics: once per virtual second, the whole
             * topology — who leads, who is ready, where the watermarks
             * sit. A commit stall shows as frozen commit lines here. */
            if ((s->now / 1000000ull) != ((s->now - 50000ull) / 1000000ull)){
                for (u32 i=0; i<s->cfg.n_nodes; i++){
                    if (!s->up[i] || !s->nodes[i]) continue;
                    for (u32 g=0; g<s->cfg.n_groups; g++)
                        fprintf(stderr, "[scenpoll] t=%llu n%u g%u lead=%d ready=%d term=%llu commit=%llu applied=%llu\n",
                            (unsigned long long)s->now, i, g,
                            a_node_is_leader_of(s->nodes[i], g),
                            a_node_leader_ready(s->nodes[i], g),
                            (unsigned long long)a_node_group_term(s->nodes[i], g),
                            (unsigned long long)a_node_group_commit(s->nodes[i], g),
                            (unsigned long long)a_node_group_applied(s->nodes[i], g));
                }
            }
        }
        Ev e = { .t = next, .seq = 0, .kind = EV_CHAOS, .a = 0 };
        ev_push(s, &e);
    }
}

/* ---------------- lifecycle ---------------- */
ASim* a_sim_new(const ASimCfg* cfg){
    ASim* s = (ASim*)calloc(1,sizeof(ASim));
    if (!s) return NULL;
    s->cfg = *cfg;
    s->krng = a_rng_seed(cfg->seed, 1);
    s->nrng = a_rng_seed(cfg->seed, 2);
    s->crng = a_rng_seed(cfg->seed, 3);
    s->frng = a_rng_seed(cfg->seed, 4);
    s->chk = a_check_new();
    g_sim = s;
    /* A1 read-path knobs (the A/B axes for the chaos gate; classified in
     * scripts/audit-knobs.sh):
     *   ALECTO_LEASE_READS  "0" = lease OFF explicitly (the ReadIndex-
     *                       only leg of the battery's A/B), "1" = lease
     *                       ON at the standard TTL
     *   ALECTO_LEASE_TTL_US N  = explicit TTL override (margin sweeps)
     *   ALECTO_RI_BATCH     N  = per-group confirm-round queue cap
     * Unset: every node runs the engine default — the A1 chaos-gate
     * verdict (raft.c): lease reads ON at election_us - margin, both
     * legs of the 13-seed battery at zero violations. */
    {
        const char* lr = getenv("ALECTO_LEASE_READS");
        const char* lt = getenv("ALECTO_LEASE_TTL_US");
        const char* rb = getenv("ALECTO_RI_BATCH");
        if (lt && *lt) s->knob_lease_ttl = strtoull(lt, NULL, 10);
        if (lr && lr[0]=='0' && !lr[1]) s->knob_lease_ttl = 1;  /* OFF */
        if (lr && lr[0]=='1' && !lr[1]){
            /* ON at the standard TTL: election_us - margin (clamped
             * again inside the raft resolve; if the election window is
             * too small to hold a provable lease, this stays 0/OFF) */
            s->knob_lease_ttl = cfg->election_us > A_RAFT_LEASE_MARGIN_US
                              ? cfg->election_us - A_RAFT_LEASE_MARGIN_US : 1;
        }
        if (rb && *rb){
            long v = atol(rb);
            if (v >= 1 && v <= 512) s->knob_ri_batch = (u32)v;
        }
    }

    for (u32 i=0;i<cfg->n_nodes + 1;i++){   /* +1: spare for membership churn */
        s->envs[i] = a_env_sim_new(cfg->seed, 100 + i);
        s->envs[i]->self_id = i;
        s->envs[i]->send = sim_send_hook;
        s->envs[i]->sim_lat.read_us = 10;
        s->envs[i]->sim_lat.write_us = 20;
        s->envs[i]->sim_lat.flush_us = 100;
    }
    /* per-client transport envs (distinct self ids; no disk state) */
    for (u32 i=0;i<32;i++){
        s->cenvs[i] = a_env_sim_new(cfg->seed, 800 + i);
        s->cenvs[i]->self_id = 32 + i;
        s->cenvs[i]->send = sim_send_hook;
    }
    for (u32 i=0;i<cfg->n_nodes;i++)
        node_open_at(s, i);
    s->spare_up = 1;
    node_open_at(s, cfg->n_nodes);   /* spare joins later via joint consensus */

    s->quit_at = cfg->vduration_us;
    s->clients = (Client*)calloc(cfg->n_clients, sizeof(Client));
    s->nclients = cfg->n_clients;
    for (u32 i=0;i<cfg->n_clients;i++){
        Client* c = &s->clients[i];
        c->id = 32 + i;
        c->xport = a_transport_new(s->cenvs[i], c->id, s, client_recv);
        client_next(s, c);
    }
    /* initial events */
    Ev t = { .t = 1000, .kind = EV_TICK };   /* first tick; then every 5ms */
    ev_push(s, &t);
    Ev ch = { .t = s->cfg.kill_interval ? 20000 : 60000, .kind = EV_CHAOS };
    ev_push(s, &ch);
    return s;
}

void a_sim_free(ASim* s){
    if (!s) return;
    for (u32 i=0;i<A_MAX_NODES;i++)
        if (s->up[i] && s->nodes[i]) a_node_close(s->nodes[i]);
    for (u32 i=0;i<s->cfg.n_nodes+1;i++){
        if (s->envs[i]) a_env_free(s->envs[i]);
    }
    for (u32 i=0;i<32;i++) if (s->cenvs[i]) a_env_free(s->cenvs[i]);
    for (u32 i=0;i<s->nclients;i++) a_transport_free(s->clients[i].xport);
    free(s->clients);
    a_check_free(s->chk);
    free(s->heap);
    free(s);
}

const ASimStats* a_sim_stats(ASim* s){ return &s->st; }
AChecker* a_sim_checker(ASim* s){ return s->chk; }
ANode** a_sim_nodes(ASim* s){ return s->nodes; }

u64 a_sim_checkpoint_hash(ASim* s){
    u64 h = 0xcbf29ce484222325ull;
    for (u32 i=0;i<s->cfg.n_nodes;i++){
        if (!s->up[i] || !s->nodes[i]) { h = a_hash_mix64(h ^ i); continue; }
        ADb* db = a_node_db(s->nodes[i]);
        u64 tx = a_db_latest_tx(db);
        h = a_hash_mix64(h ^ tx ^ (u64)i);
    }
    return h;
}

#include <execinfo.h>
#include <signal.h>
#include <unistd.h>
#include <sys/time.h>
static void sim_alarm(int sig){
    (void)sig;
    void* bt[24];
    int n = backtrace(bt, 24);
    backtrace_symbols_fd(bt, n, 2);
    const char* iv = getenv("SIMBT");
    int ms = iv ? atoi(iv) : 3000;
    if (ms <= 0) ms = 3000;
    struct itimerval it = {{0, ms*1000},{0, ms*1000}};
    setitimer(ITIMER_REAL, &it, NULL);
}

int a_sim_run(ASim* s){
    a_debug = !!getenv("SIMPROG");
    if (getenv("SIMBT")){
        struct sigaction sa = {0};
        sa.sa_handler = sim_alarm;
        sigaction(SIGALRM, &sa, NULL);
        const char* iv = getenv("SIMBT");
        int ms = iv ? atoi(iv) : 3000;
        if (ms <= 0) ms = 3000;
        struct itimerval it = {{0, ms*1000},{0, ms*1000}};
        setitimer(ITIMER_REAL, &it, NULL);
    }
    u64 tick = 0;
    while (s->hn){
        Ev e = ev_pop(s);
        s->now = e.t;
        s->st.events++;
        if (e.kind != EV_PKT && s->now > s->quit_at && e.kind != EV_RESTART && e.kind != EV_CLIENT){
            if (e.kind == EV_TIMEOUT || e.kind == EV_TICK) {
                if (s->now > s->quit_at + 1000000) break;   /* 1s drain */
            }
        }

        static struct timespec k_t0, k_t1;
        static u64 k_us[8] = {0};
        static u64 kinds[8] = {0};
        int want_k = a_debug && (s->st.events & 0xFFF) == 0;
        if (a_debug) clock_gettime(CLOCK_MONOTONIC, &k_t0);
        switch (e.kind){
            case EV_PKT: {
                if (e.dst < 32){
                    if (s->up[e.dst] && s->nodes[e.dst]){
                        s->envs[e.dst]->now_us = s->now + s->skew_us[e.dst];
                        if (a_debug){
                            struct timespec t0,t1;
                            clock_gettime(CLOCK_MONOTONIC, &t0);
                            a_node_input(s->nodes[e.dst], e.src, e.buf, e.len);
                            clock_gettime(CLOCK_MONOTONIC, &t1);
                            u64 us = (u64)(t1.tv_sec-t0.tv_sec)*1000000ull + ((u64)t1.tv_nsec-(u64)t0.tv_nsec)/1000;
                            static u64 pk_us = 0, pk_n = 0, pk_max = 0;
                            pk_us += us; pk_n++;
                            if (us > pk_max) pk_max = us;
                            if ((pk_n & 255) == 0){
                                fprintf(stderr, "[pkt] n=%llu avg=%llu max=%llu (dst=%u len=%u)\n",
                                    (unsigned long long)pk_n, (unsigned long long)(pk_us/pk_n),
                                    (unsigned long long)pk_max, e.dst, e.len);
                                pk_us = pk_max = 0;
                            }
                        } else {
                            a_node_input(s->nodes[e.dst], e.src, e.buf, e.len);
                        }
                    }
                } else {
                    Client* c = &s->clients[e.dst - 32];
                    s->cenvs[e.dst - 32]->now_us = s->now;
                    a_transport_input(c->xport, e.src, e.buf, e.len);
                }
                free(e.buf);
                break;
            }
            case EV_TICK: {
                if (a_debug && (tick & 1023)==0)
                    fprintf(stderr, "[tickhb] tick=%llu vtime=%.3f heap=%zu\n",
                        (unsigned long long)tick, (double)s->now/1e6, (size_t)s->hn);
                if ((tick & 63)==0 && !(getenv("NORETIRE"))) a_check_tick(s->chk);
                for (u32 i=0;i<s->cfg.n_nodes + (s->spare_up?1:0);i++){
                    if (!s->up[i] || !s->nodes[i]) continue;
                    s->envs[i]->now_us = s->now + s->skew_us[i];
                    a_node_tick(s->nodes[i]);
                    if (a_node_poisoned(s->nodes[i])){
                        /* fail-stop: local state diverged from the raft log
                         * (rotten page / io fault during apply). Crash the
                         * node; the restart cycle resyncs from a healthy
                         * peer instead of serving or snapshotting the hole. */
                        if (a_debug)
                            fprintf(stderr, "[poison] node %u failed-stop\n", i);
                        node_kill(s, i);
                        continue;
                    }
                    /* occasional db checkpoint to exercise rotation */
                    if ((tick & 1023) == 0 && (tick>>10) % (s->cfg.n_nodes+1) == i)
                        a_node_checkpoint(s->nodes[i]);
                }
                /* client xports retransmit */
                for (u32 i=0;i<s->nclients;i++){
                    s->cenvs[i]->now_us = s->now;
                    a_transport_tick(s->clients[i].xport, s->now);
                }
                Ev t2 = { .t = s->now + 5000, .kind = EV_TICK };
                ev_push(s, &t2);
                tick++;
                break;
            }
            case EV_CHAOS: {
                if (e.a == 0xFEED){
                    memset(s->part, 0, sizeof s->part);   /* heal: lifecycle end */
                } else if (e.a >= 0xBEEF){
                    lying_clear(s, e.a - 0xBEEF);        /* lying-clear: lifecycle end */
                } else if (s->cfg.scenario){
                    /* 0.0.2 A1: the scripted rejoin scenario owns the
                     * fault schedule; the random engine never runs */
                    if (s->now <= s->quit_at) scenario_step(s);
                } else if (s->now <= s->quit_at){
                    chaos_step(s);
                }
                break;
            }
            case EV_CLIENT: {
                Client* c = &s->clients[e.a];
                if (c->inflight) break;
                if (s->now > s->quit_at) break;
                client_fire(s, c);
                break;
            }
            case EV_TIMEOUT: {
                Client* c = &s->clients[e.a];
                if (e.dst){   /* quick resend after transport congestion */
                    if (c->inflight && s->now <= s->quit_at)
                        client_resend(s, c, 1);
                    break;
                }
                if (!c->inflight || s->now < c->start_t + s->cfg.op_timeout_us) break;
                if (c->retries < 24 && s->now <= s->quit_at){
                    s->st.client_timeouts++;
                    client_retry(s, c);
                } else {
                    s->st.client_timeouts++;
                    c->inflight = 0;
                    if (c->rec && (c->op==CL_OP_PUT || c->op==CL_OP_DEL))
                        a_check_update(s->chk, c->rec, s->quit_at + 1, 2, 0);  /* maybe-happened */
                    else if (c->rec)
                        a_check_update(s->chk, c->rec, s->quit_at + 1, -2, 0); /* unresolved read: skip */
                    if (a_debug && c->op==CL_OP_PUT)
                        fprintf(stderr, "[giveup] cid=%u req=%llu k=%llu v=%llu rec=%d\n",
                            c->id, (unsigned long long)c->req_id, (unsigned long long)c->k,
                            (unsigned long long)c->v, c->rec!=NULL);
                    client_next(s, c);
                }
                break;
            }
            case EV_RESTART: {
                node_open_at(s, e.a);
                break;
            }
            case EV_QUIT: break;
        }
        if (a_debug){
            clock_gettime(CLOCK_MONOTONIC, &k_t1);
            u64 ev_us = (u64)(k_t1.tv_sec-k_t0.tv_sec)*1000000ull + ((u64)k_t1.tv_nsec - (u64)k_t0.tv_nsec)/1000;
            if (ev_us > 100000){
                extern void a_wal_bt(void);
                fprintf(stderr, "[slowevt] kind=%u dst=%u a=%u vtime=%llu took %llu us\n",
                    e.kind, e.dst, e.a, (unsigned long long)s->now, (unsigned long long)ev_us);
                a_wal_bt();
            }
            k_us[e.kind & 7] += ev_us;
            kinds[e.kind & 7]++;
            if (want_k){
                static time_t kw = 0;
                time_t kwn = time(NULL);
                long kdt = kw ? (long)(kwn - kw) : 0;
                kw = kwn;
                fprintf(stderr, "[k] wall=%ldms vtime=%.3f PKT n=%llu/%lluus TICK n=%llu/%lluus CHAOS n=%llu/%lluus CLI n=%llu/%lluus TO n=%llu/%lluus RST n=%llu/%lluus heap=%zu\n",
                    kdt, (double)s->now/1e6,
                    (unsigned long long)kinds[0], (unsigned long long)k_us[0],
                    (unsigned long long)kinds[1], (unsigned long long)k_us[1],
                    (unsigned long long)kinds[2], (unsigned long long)k_us[2],
                    (unsigned long long)kinds[3], (unsigned long long)k_us[3],
                    (unsigned long long)kinds[4], (unsigned long long)k_us[4],
                    (unsigned long long)kinds[5], (unsigned long long)k_us[5],
                    (size_t)s->hn);
                memset(kinds, 0, sizeof kinds);
                memset(k_us, 0, sizeof kinds);
            }
        }
        if (s->hn && s->heap[0].t > s->quit_at + 2000000ull) break;
    }
    if (a_debug){
        struct timespec pe;
        clock_gettime(CLOCK_MONOTONIC, &pe);
        static int ponce = 0;
        if (!ponce){
            ponce = 1;
            fprintf(stderr, "[phase] main loop done at vtime=%.3f wall_start_unknown\n", (double)s->now/1e6);
        }
    }

    /* finalize any in-flight client ops */
    for (u32 i=0;i<s->nclients;i++){
        Client* c = &s->clients[i];
        if (c->inflight && c->rec){
            if (c->op==CL_OP_PUT || c->op==CL_OP_DEL)
                a_check_update(s->chk, c->rec, s->quit_at + 1, 2, 0);   /* maybe-happened */
            else
                a_check_update(s->chk, c->rec, s->quit_at + 1, -2, 0);
            if (a_debug && c->op==CL_OP_PUT)
                fprintf(stderr, "[giveupF] cid=%u req=%llu k=%llu v=%llu\n",
                    c->id, (unsigned long long)c->req_id, (unsigned long long)c->k,
                    (unsigned long long)c->v);
        }
    }

    /* converge: give live members a chance to catch up (bounded drain) */
    {
        u64 give_up = s->quit_at + 5000000ull;
        for (int it=0; it<4000 && s->hn; it++){
            u64 maxc = 0;
            for (u32 g=0; g<s->cfg.n_groups; g++)
                for (u32 i=0;i<s->cfg.n_nodes;i++)
                    if (s->up[i] && s->nodes[i]){
                        u64 c = a_node_group_commit(s->nodes[i], g);
                        if (c > maxc) maxc = c;
                    }
            int all_caught = (s->now >= give_up);
            if (!all_caught){
                all_caught = 1;
                for (u32 g=0; g<s->cfg.n_groups && all_caught; g++)
                    for (u32 i=0;i<s->cfg.n_nodes && all_caught; i++){
                        if (!s->up[i] || !s->nodes[i]) continue;
                        if (a_node_group_commit(s->nodes[i], g) < maxc) all_caught = 0;
                    }
            }
            if (all_caught) break;
            Ev e = ev_pop(s);
            s->now = e.t;
            s->st.events++;
            if (e.kind == EV_PKT && e.dst < A_MAX_NODES){
                if (s->up[e.dst] && s->nodes[e.dst]){
                    s->envs[e.dst]->now_us = s->now + s->skew_us[e.dst];
                    a_node_input(s->nodes[e.dst], e.src, e.buf, e.len);
                }
                free(e.buf);
            } else if (e.kind == EV_PKT){
                if (e.dst >= 32 && e.dst < 32 + s->nclients){
                    s->cenvs[e.dst-32]->now_us = s->now;
                    a_transport_input(s->clients[e.dst-32].xport, e.src, e.buf, e.len);
                }
                free(e.buf);
            } else if (e.kind == EV_TICK){
                for (u32 i=0;i<s->cfg.n_nodes + (s->spare_up?1:0);i++){
                    if (!s->up[i] || !s->nodes[i]) continue;
                    s->envs[i]->now_us = s->now + s->skew_us[i];
                    a_node_tick(s->nodes[i]);
                }
            } else if (e.kind == EV_RESTART){
                node_open_at(s, e.a);
            }
            if (!s->hn || s->heap[0].t > give_up) break;
        }
    }

    if (getenv("CHQDBG")){
        for (u32 i=0;i<s->cfg.n_nodes + (s->spare_up?1:0);i++){
            if (!s->nodes[i]){ fprintf(stderr, "[topo] node%u DOWN\n", i); continue; }
            for (u32 g=0; g<s->cfg.n_groups; g++){
                fprintf(stderr, "[topo] node%u g%u: up=%d term=%llu commit=%llu applied=%llu\n",
                    i, g, s->up[i],
                    (unsigned long long)a_node_group_term(s->nodes[i], g),
                    (unsigned long long)a_node_group_commit(s->nodes[i], g),
                    (unsigned long long)a_node_group_applied(s->nodes[i], g));
            }
        }
    }
    /* final-state check: only members caught up to the max commit index are
     * compared (a lagging follower legitimately holds an older prefix).
     * Acked writes must be visible on a quorum of caught-up members. */
    int rc = 0;
    {
        u32 maxc[A_MAX_GROUPS] = {0};
        for (u32 g=0; g<s->cfg.n_groups; g++)
            for (u32 i=0;i<s->cfg.n_nodes;i++)
                if (s->up[i] && s->nodes[i]){
                    u64 c = a_node_group_commit(s->nodes[i], g);
                    if (c > maxc[g]) maxc[g] = (u32)c;
                }
        int caught[A_MAX_NODES];
        for (u32 i=0;i<s->cfg.n_nodes;i++){
            caught[i] = 1;
            if (!s->up[i] || !s->nodes[i]) { caught[i] = 0; continue; }
            for (u32 g=0; g<s->cfg.n_groups; g++)
                if (a_node_group_commit(s->nodes[i], g) < maxc[g]) caught[i] = 0;
        }
        u32 ncaught = 0;
        for (u32 i=0;i<s->cfg.n_nodes;i++) ncaught += (u32)caught[i];
        s->st.caught_up = ncaught;
        for (u64 k=0;k<s->cfg.key_space;k+=1){
            int any_present = 0; u64 v_any = 0;
            u32 members_with = 0;
            for (u32 i=0;i<s->cfg.n_nodes;i++){
                if (!caught[i]) continue;
                ADb* db = a_node_db(s->nodes[i]);
                u64 v=0;
                int grc = a_db_get(db, k, &v, 0);
                if (grc!=A_OK && grc!=A_ERR_NOTFOUND){
                    /* unreadable page (bit rot): NOT evidence of absence —
                     * treating it as absent fabricated phantom "lost writes" */
                    continue;
                }
                int present = (grc==A_OK);
                if (present){
                    if (any_present && v != v_any){
                        s->chk->silent_corruptions++;
                        if (getenv("CHQDBG")){
                            fprintf(stderr, "[diverge] k=%llu v_any=%llu vs node%u=%llu commits:",
                                (unsigned long long)k, (unsigned long long)v_any, i, (unsigned long long)v);
                            for (u32 g=0; g<s->cfg.n_groups; g++)
                                fprintf(stderr, " g%u=%llu", g,
                                    (unsigned long long)a_node_group_commit(s->nodes[i], g));
                            fprintf(stderr, "\n");
                            /* where does each node hold this key? */
                            for (u32 ni=0; ni<s->cfg.n_nodes; ni++){
                                if (!s->nodes[ni] || !caught[ni]) continue;
                                u64 lb=0, lv=0; u32 sl=0;
                                int lr = a_debug_locate(a_node_db(s->nodes[ni]), k, &lb, &sl, &lv);
                                u64* sa = a_debug_slot_addr(a_node_db(s->nodes[ni]), k);
                                fprintf(stderr, "  [locate] node%u blk=%llu slot=%u lsn=%llu rc=%d addr=%p\n",
                                    ni, (unsigned long long)lb, sl,
                                    (unsigned long long)lv, lr, (void*)sa);
                                a_debug_snap_walk(a_node_db(s->nodes[ni]), k, snapwalk_cb, &ni);
                            }
                            /* version forensics: read the key as-of every
                             * interesting index on this node and the match node */
                            for (u32 ni=0; ni<s->cfg.n_nodes; ni++){
                                if (!s->nodes[ni] || !caught[ni]) continue;
                                ADb* adb = a_node_db(s->nodes[ni]);
                                fprintf(stderr, "  [asof] node%u:", ni);
                                u64 probes[] = {100, 1641, 1860, 2003, 2004, 2209};
                                for (u32 pi=0; pi<6; pi++){
                                    u64 vv=0;
                                    int pr = a_db_get(adb, k, &vv, (0ull<<56)|probes[pi]);
                                    fprintf(stderr, " i%u=%s%llu", (u32)probes[pi],
                                        pr==A_OK?"":"-", pr==A_OK?(unsigned long long)vv:0ull);
                                }
                                fprintf(stderr, "\n");
                            }
                        }
                    }
                    if (!any_present){ any_present = 1; v_any = v; }
                    members_with++;
                }
            }
            /* feed the OBSERVED end state to the checker: the linearization
             * search itself must terminate at this register value. The old
             * "last-acked-by-time defines the final value" heuristic was
             * wrong under retry-reordered acks (a later-log write can ack
             * earlier than a lower one). */
            a_check_final_set(s->chk, k, any_present, v_any);
        }
    }

    a_check_set_phantom(s->chk, s->st.lies > 0);
    a_check_run(s->chk);
    if (a_check_violations(s->chk)) rc = rc ? rc : 1;
    /* Lost acks: a lying-drive quorum can fabricate an ack the system can
     * never honor; when the cluster truncates the phantom commit the write
     * is gone. Under active lie windows that is the fault model's designed
     * cost (reported, not fatal); on an honest drive run every lost ack is
     * a real durability bug and fails the gate. */
    if (a_check_lost_acked(s->chk) && !a_check_phantom(s->chk)) rc = rc ? rc : 2;
    /* Replica-state divergence (caught-up members disagreeing on final
     * state) with zero client-observed violations: under lying drives this
     * is the phantom-commit containment gap for LIVE nodes (detection
     * exists at WAL replay; on-line Raft cannot see a divergent committed
     * prefix without a log-digest heartbeat — documented in DEBUGGING.md).
     * Lie-attributed divergence is reported; on honest drives it fails. */
    if (a_check_silent(s->chk) && !a_check_phantom(s->chk)) rc = rc ? rc : 3;
    return rc;
}

void a_sim_cfg_defaults(ASimCfg* c, u64 seed, u64 vduration_us){
    memset(c, 0, sizeof *c);
    c->seed = seed;
    c->n_nodes = 5;
    c->n_groups = 2;
    c->n_clients = 16;
    c->vduration_us = vduration_us;
    c->election_us = 500000;
    c->heartbeat_us = 150000;
    c->think_us = 100000;      /* 16 clients -> ~160 ops/s: a busy real cluster */
    c->op_timeout_us = 250000;
    c->key_space = 200;
    c->allow_scans = 1;
    c->pool_pages = 4096;   /* 4A: 1024 exhausted under txn/ledger MVCC churn -> a_db_apply fail -> poison-kill -> resync lost shadow-committed rows; zero loss measured at 2048, 4096 leaves wave-4 headroom */
    c->snap_threshold = 400;
    /* Fault intervals: brutal enough to exercise every recovery path every
     * few seconds, gentle enough that leadership windows actually commit —
     * the checker needs real committed history to be meaningful. */
    c->kill_interval = 1000000;              /* ~1 node kill / vsec */
    c->restart_min = 20000; c->restart_max = 100000;
    c->part_interval = 1500000; c->part_min = 50000; c->part_max = 200000;
    c->flip_interval = 400000;
    c->lie_interval = 600000; c->lie_min = 10000; c->lie_max = 40000;
    c->skew_interval = 300000;
    c->member_interval = 800000;
    c->pkt_drop_pct = 2; c->pkt_dup_pct = 1;
    c->net_latency_min_us = 100; c->net_latency_max_us = 600;
}

