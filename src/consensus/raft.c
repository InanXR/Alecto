/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* raft.c — the Multi-Raft core: one ARaft per group — elections, log
 * replication, joint-consensus membership, snapshot stream/install, and
 * the off-log ReadIndex/lease read path.
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): consensus over
 * storage, reached ONLY through the ARaftIO vtable — persist_meta,
 * persist_entries (flushing), persist_staged/persist_commit (group-persist),
 * apply, snapshot_build/install/read, send, log_reset, poison. cluster.c
 * is the sole binder (WALs, meta file, db, transport); the net layers
 * reach consensus through the node's client path, never from here.
 *
 * ELECTION INVARIANTS:
 *   - at most one leader per term: a vote is persisted BEFORE it is
 *     granted (h_vote_req fail-stops on the persist), one vote per term;
 *   - a follower inside its leader-contact window (leader_seen_us +
 *     election_us) and a leader inside its quorum-confirmed window
 *     (quorum_seen_us + election_us, alpha-consensus-01) DENY a
 *     challenger's higher term without adopting it — the lease proof's
 *     teeth (raft dissertation §3.6.2);
 *   - election timeouts spread over [T, 4T) so split votes are rare and
 *     self-healing; learners never campaign.
 *
 * COMMIT INVARIANTS:
 *   - a leader commits only entries of ITS OWN term, and only after the
 *     term-establishing no-op (§5.4.2) — before that no-op commits,
 *     term_ready blocks client-ready reads (the B1 stale-world law);
 *   - the leader counts ITSELF via its in-memory log, so commit may not
 *     pass an entry the leader has not made durable: ONE barrier flush
 *     per quorum-confirmed advance covers every staged entry at or below
 *     it (the group-persist law, advance_commit);
 *   - a follower advances commit only over the prefix VERIFIED against
 *     the current leader (match_leader, clamped in h_append_req) — the
 *     deposed-leader's stale suffix can never be applied as committed;
 *   - joint consensus demands BOTH majorities (votes, matches, read
 *     rounds, and the deny anchor alike).
 *
 * LEASE INVARIANTS (A1): the lease never crosses a term (fresh term ->
 *     zeroed), never survives a backward clock step or a timer fire
 *     beyond scheduling slop (the fail-safe law), and its TTL is
 *     clamped below the followers' earliest possible election window
 *     minus the skew/observation margin (resolve_lease_ttl).
 *
 * THE FAIL-STOP LAW (B12): any persist, apply, or timer fault poisons
 * the node LOUDLY and stops bookkeeping from lying — a node that cannot
 * persist, apply, or tick is DEAD, not slow (persist_fail_stop). The
 * pre-fix silent swallows are the recorded wedges: the NOMEM follower
 * that transport-acked forever, the apply whose ops never landed, the
 * zombie timer. Recovery (wipe + resync + snapshot reinstall) lives in
 * cluster.c; this file only refuses loudly.
 *
 * SNAPSHOT/COMPACTION ORDER (B12): the snapshot file is durable FIRST,
 * the raft meta naming it SECOND, the WAL rotate + tail re-persist
 * LAST — every crash point inside apply_committed's compaction recovers
 * (the full window walk is documented at the compaction site).
 *
 * The log itself is paged (alpha-consensus-02): 64-entry pages plus a
 * doubling pointer table — no contiguous whole-log realloc, no two live
 * copies (the VA-cap fail-stop the old array reproduced).
 */
#include "raft.h"
#include <stdlib.h>
#include <stdio.h>

/* majority of a config set — both halves of a joint config compute
 * their own quorum independently */
u32 a_raft_quorum_of(const ARaftMember* m){ return m->n/2 + 1; }

static int member_has(const ARaftMember* m, u32 id){
    for (u32 i=0;i<m->n;i++) if (m->ids[i]==id) return 1;
    return 0;
}
int a_raft_in_config(ARaft* r, u32 id){
    return member_has(&r->cfgs.a, id) || (r->cfgs.joint && member_has(&r->cfgs.b, id));
}
static int is_voter(ARaft* r){
    /* learners (not in any config set) never campaign */
    return a_raft_in_config(r, r->cfg.self_id);
}

u64 a_raft_first_index(ARaft* r){ return r->snap_idx + 1; }
extern int a_debug;

u64 a_raft_last_index(ARaft* r){ return r->snap_idx + r->log_n; }
int  a_raft_is_leader(ARaft* r){ return r->state==RAFT_LEADER; }
static int votes_quorum(ARaft* r, const ARaftMember* m);
static void become_leader(ARaft* r);
u64  a_raft_term(ARaft* r){ return r->current_term; }
u64  a_raft_commit_index(ARaft* r){ return r->commit_index; }
u64  a_raft_applied_index(ARaft* r){ return r->last_applied; }

/* alpha-consensus-02: paged log access (see the ARaft fields) */
static ARaftEnt* log_pos(ARaft* r, u64 pos){
    return &r->log_pages[pos / A_LOG_PAGE][pos % A_LOG_PAGE];
}
/* Log addressing: positions are 0-based after the snapshot base —
 * position = index - snap_idx - 1. log_at returns NULL for any index
 * outside (snap_idx, last_index]; every caller must tolerate that NULL
 * (the window moves under compaction and truncation). */
static ARaftEnt* log_at(ARaft* r, u64 index){
    if (index <= r->snap_idx || index > a_raft_last_index(r)) return NULL;
    return log_pos(r, index - r->snap_idx - 1);
}
/* Term of the last log entry — snap_term when the log is empty. This is
 * the candidate's up-to-dateness claim the election compares (§5.4.1). */
static u64 last_term_of(ARaft* r){
    ARaftEnt* e = log_at(r, a_raft_last_index(r));
    return e ? e->term : r->snap_term;
}
/* A1 read path (defined with the proposals, used by the handlers) */
static int  ri_quorum(ARaft* r);
static void raft_clock_note(ARaft* r);
static void quorum_anchor_note(ARaft* r);   /* alpha-consensus-01 deny anchor */
/* 0.0.2 A1 (pre-vote): the campaign ladder (start_prevote -> start_election)
 * and the degenerate-quorum shortcut live below their first use */
static void start_election(ARaft* r);
static int  single_member_leader(ARaft* r);

static int log_push(ARaft* r, const ARaftEnt* e);
static int log_push(ARaft* r, const ARaftEnt* e){
    if (e->index <= r->snap_idx) return A_OK;   /* snapshot-covered: drop */
    if (e->index != a_raft_last_index(r) + 1) return A_ERR_IO;  /* gap: refuse (leader resyncs) */
    if (getenv("CHQDBG") && e->index <= r->snap_idx + (r->log_n ? 0 : 0) && r->snap_idx > 0 && e->index <= r->snap_idx)
        fprintf(stderr, "[badpush] node%u g%u: push index=%llu snap=%llu logn=%u\n",
            r->cfg.self_id, r->cfg.group, (unsigned long long)e->index,
            (unsigned long long)r->snap_idx, r->log_n);
    /* alpha-consensus-02: paged growth — one 64-entry page per step and
     * an 8-byte-per-slot pointer table for the rare doubling. The old
     * contiguous realloc doubled the WHOLE entry array (5032B/entry): at
     * a 64K-entry log the next doubling demanded a fresh 629MB
     * contiguous region (old + new live simultaneously), which the
     * battery VA cap fails as NOMEM — the reproduced fail-stop. The
     * page step is 322KB, needs no contiguity across pages, and never
     * holds two copies of the log. */
    if ((r->log_n % A_LOG_PAGE)==0){
        u32 pg = r->log_n / A_LOG_PAGE;
        if (pg == r->log_page_cap){
            u32 nc = r->log_page_cap ? r->log_page_cap*2 : 8;
            ARaftEnt** np = (ARaftEnt**)realloc(r->log_pages,
                                                nc*sizeof(ARaftEnt*));
            if (!np) return A_ERR_NOMEM;
            r->log_pages = np; r->log_page_cap = nc;
        }
        if (pg == r->log_pages_n){
            ARaftEnt* page = (ARaftEnt*)malloc(A_LOG_PAGE*sizeof(ARaftEnt));
            if (!page) return A_ERR_NOMEM;
            r->log_pages[pg] = page;
            r->log_pages_n++;
        }
    }
    *log_pos(r, r->log_n) = *e;
    r->log_n++;
    return A_OK;
}

static void log_pages_trim(ARaft* r, u32 live){
    /* release dead TRAILING pages (positions >= live*PAGE); the window's
     * live prefix keeps its pages. Truncation and compaction both land
     * here — the old array could not shrink at all. */
    if (live > r->log_pages_n) live = r->log_pages_n;
    for (u32 i = live; i < r->log_pages_n; i++) free(r->log_pages[i]);
    r->log_pages_n = live;
}

static void log_truncate_from(ARaft* r, u64 index){
    if (index <= r->snap_idx) return;
    u64 keep = index - r->snap_idx - 1;
    if (keep < r->log_n){
        if (getenv("CHQDBG"))
            fprintf(stderr, "[aptrunc] node%u g%u from=%llu logn=%u->%llu (commit=%llu applied=%llu)\n",
                r->cfg.self_id, r->cfg.group, (unsigned long long)index,
                r->log_n, (unsigned long long)keep,
                (unsigned long long)r->commit_index, (unsigned long long)r->last_applied);
        r->log_n = (u32)keep;
        log_pages_trim(r, (u32)((keep + A_LOG_PAGE - 1) / A_LOG_PAGE));
    }
}

static int persist_meta(ARaft* r){
    return r->io.persist_meta(r->io.ctx, r->current_term, r->voted_for, r->commit_index,
                              &r->cfgs, r->snap_idx, r->snap_term);
}

void a_raft_persist_meta(ARaft* r){ persist_meta(r); }

void a_raft_mark_resync(ARaft* r){ r->resync_needed = 1; }

static int persist_entries(ARaft* r, const ARaftEnt* e, u32 n){
    /* the FLUSHING form (followers, and rare leader-side entries): a
     * successful call makes every record appended before it durable, so
     * the highest entry it carried (and everything staged below it, in
     * WAL append order) is proven. */
    int rc = r->io.persist_entries(r->io.ctx, e, n);
    if (rc==A_OK && e[n-1].index > r->durable_upto)
        r->durable_upto = e[n-1].index;
    return rc;
}

/* B12 fail-stop law (v2.1.2): a persist failure must poison the node
 * LOUDLY — never a silent drop. The old h_append_req swallow let a
 * NOMEM follower transport-ack AppendRequests forever without ever
 * durably accepting one: the leader retransmitted the same 4-entry
 * batch every heartbeat, the cluster froze at a small commit gap for
 * 12,000+ pump rounds (10,548 instrumented PERSIST drops), and no
 * signal ever surfaced. A node that cannot persist is dead; the poison
 * machinery (resync_needed + the harness's poison-streak kill) turns
 * the silent wedge into a loud, recoverable node loss. */
static void persist_fail_stop(ARaft* r, int rc){
    if (rc == A_OK) return;
    if (getenv("CHQDBG"))
        fprintf(stderr, "[persistpoison] node%u g%u: persist rc=%d term=%llu last=%llu — fail-stop\n",
            r->cfg.self_id, r->cfg.group, rc,
            (unsigned long long)r->current_term,
            (unsigned long long)a_raft_last_index(r));
    if (r->io.poison) r->io.poison(r->io.ctx, r->cfg.group);
}

static void send_to(ARaft* r, u32 to, ARMsg* m){
    m->group = r->cfg.group;
    r->io.send(r->io.ctx, to, m);
}

/* ---------- timers ----------
 * Deadline model: one periodic tick per raft (heartbeat period); the tick
 * starts an election only when now >= election_deadline. Valid leader
 * contact pushes election_deadline out — that is what stops preemption. */
static void raft_timer_cb(void* self, u64 now);
static void schedule_timer(ARaft* r){
    /* v2.1.2 (bug-hunt engine-27): the tick chain is self-re-arming — a
     * silently dropped timer add (OOM) left this raft a zombie that never
     * campaigned or heartbeated again while its transport kept acking.
     * The add now reports failure and the raft fail-stops like a persist
     * fault (the B12 discipline): a node that cannot tick is dead. */
    r->timer_target = r->env->now_us + r->cfg.heartbeat_us;
    if (a_timers_add(r->timers, r->timer_target,
                     r, raft_timer_cb) != A_OK)
        persist_fail_stop(r, A_ERR_NOMEM);
}
static void push_election_deadline(ARaft* r){
    u64 base = r->cfg.election_us;
    /* v2.1.2 (bug-hunt engine-28): a zero election_us reached the modulo
     * below and killed the process with SIGFPE — a misconfigured or
     * zero-initialized AClusterCfg crashed the node at its first tick
     * instead of failing loudly (a_raft_init is void and copies cfg
     * verbatim, so the boundary guards live at first use). A node that
     * cannot compute an election deadline cannot hold elections: fail
     * stop, exactly like the engine-27 timer-add poison above it. */
    if (!base){ persist_fail_stop(r, A_ERR_CORRUPT); return; }
    /* wide spread: [T, 4T) — must exceed the timer resolution by a lot */
    r->election_deadline = r->env->now_us + base + a_rng_next(r->rng) % (3*base);
    if (getenv("TERMDBG"))
        fprintf(stderr, "[t=%llu node%u g%u] deadline -> %llu (draw=%llu)\n",
            (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group,
            (unsigned long long)r->election_deadline,
            (unsigned long long)(r->election_deadline - r->env->now_us));
}

static void advance_commit(ARaft* r);
static void apply_committed(ARaft* r);

/* ---------- membership mechanics ---------- */
/* Apply a committed ENT_CONFIG entry: phase 1 (cfg_old_n > 0) enters
 * joint with cfg[] = C_old ++ C_new; phase 2 collapses to C_new alone.
 * Wire/WAL-sourced bounds are re-verified here (engine-02 mirror). A
 * removed leader steps down once C_new is active. */
static void apply_config_entry(ARaft* r, const ARaftEnt* e){
    /* v2.1.2 (bug-hunt engine-02): the entry's config fields are wire
     * (and WAL-replay) controlled — the invariant is both halves fit
     * their 16-slot ARaftMember arrays: old_n <= A_MAX_NODES,
     * (cfg_n - old_n) <= A_MAX_NODES, cfg_n <= 2*A_MAX_NODES. The old
     * b-set fill (i = cfg_old_n .. cfg_n) had NO bound: a crafted
     * cfg_old_n smashed the stack-local cfg set on every applying
     * node. Refuse loudly; the mirrors live in a_rmsg_decode and
     * ent_decode. */
    if (e->cfg_old_n > A_MAX_NODES ||
        e->cfg_n < e->cfg_old_n ||
        e->cfg_n - e->cfg_old_n > A_MAX_NODES ||
        e->cfg_n > 2*A_MAX_NODES)
        { persist_fail_stop(r, A_ERR_CORRUPT); return; }
    if (e->cfg_old_n > 0){
        /* phase 1: enter joint. cfg[] = C_old ++ C_new */
        ARaftCfgSet nc;
        memset(&nc, 0, sizeof nc);
        nc.joint = 1;
        for (u32 i=0;i<e->cfg_old_n && i<A_MAX_NODES;i++) nc.a.ids[nc.a.n++] = e->cfg[i];
        for (u32 i=e->cfg_old_n;i<e->cfg_n;i++) nc.b.ids[nc.b.n++] = e->cfg[i];
        r->cfgs = nc;
    } else {
        /* phase 2: collapse to C_new */
        ARaftCfgSet nc;
        memset(&nc, 0, sizeof nc);
        for (u32 i=0;i<e->cfg_n && i<A_MAX_NODES;i++) nc.a.ids[nc.a.n++] = e->cfg[i];
        r->cfgs = nc;
    }
    persist_meta(r);
    /* removed leader steps down once C_new is active */
    if (r->cfgs.joint==0 && !member_has(&r->cfgs.a, r->cfg.self_id) && r->state==RAFT_LEADER)
        r->state = RAFT_FOLLOWER;
}

/* ---------- apply / commit ---------- */
/* Apply everything in (last_applied, commit_index], then compact past
 * snap_threshold. Apply refusals fail-stop (engine-16); the config
 * phase-2 driver and the compaction law live inside. */
static void apply_committed(ARaft* r){
    u64 dbg_n = 0, dbg_cfg = 0, dbg_norm = 0, dbg_ops = 0;
    while (r->last_applied < r->commit_index){
        ARaftEnt* e = log_at(r, r->last_applied + 1);
        if (!e){
            if (getenv("CHQDBG"))
                fprintf(stderr, "[applygap] node%u g%u: last_applied=%llu commit=%llu first=%llu last=%llu snap=%llu state=%d\n",
                    r->cfg.self_id, r->cfg.group,
                    (unsigned long long)r->last_applied, (unsigned long long)r->commit_index,
                    (unsigned long long)a_raft_first_index(r), (unsigned long long)a_raft_last_index(r),
                    (unsigned long long)r->snap_idx, (int)r->state);
            return;
        }
        if (getenv("SIMPROG")){
            static int dumped = 0;
            if (!dumped && e->index != r->last_applied + 1){
                dumped = 1;
                fprintf(stderr, "[scramble] node%u g%u: applying pos=%llu but e->index=%llu type=%d term=%llu; log window:",
                    r->cfg.self_id, r->cfg.group,
                    (unsigned long long)(r->last_applied+1), (unsigned long long)e->index,
                    (int)e->type, (unsigned long long)e->term);
                for (u64 i = a_raft_first_index(r); i <= a_raft_last_index(r) && i < a_raft_first_index(r)+40; i++){
                    ARaftEnt* x = log_at(r, i);
                    fprintf(stderr, " %llu:%d", (unsigned long long)x->index, (int)x->type);
                }
                fprintf(stderr, "\n");
            }
            dbg_n++;
            if (e->type==ENT_CONFIG) dbg_cfg++; else { dbg_norm++; dbg_ops += e->n_ops; }
            if ((dbg_n & 8191)==0)
                fprintf(stderr, "[applybatch] node%u g%u applied=%llu cfg=%llu norm=%llu ops=%llu last_applied=%llu commit=%llu first=%llu lastidx=%llu state=%d\n",
                    r->cfg.self_id, r->cfg.group,
                    (unsigned long long)dbg_n, (unsigned long long)dbg_cfg,
                    (unsigned long long)dbg_norm, (unsigned long long)dbg_ops,
                    (unsigned long long)r->last_applied, (unsigned long long)r->commit_index,
                    (unsigned long long)a_raft_first_index(r),
                    (unsigned long long)a_raft_last_index(r), r->state);
        }
        /* v2.1.2 (bug-hunt engine-16): the apply callback's return code
         * was discarded and last_applied advanced regardless — an entry
         * whose ops never landed in any db (apply_ent's capacity/IO
         * failures) was marked applied on every replica: silent,
         * cluster-wide loss of a COMMITTED transaction. The io contract
         * returns int; honor it with the same fail-stop as a persist
         * fault — a replica that cannot apply is dead (the apply_ent
         * poison path already flagged the node; this stops the
         * bookkeeping from lying about it). */
        int arc = r->io.apply(r->io.ctx, e);
        if (arc != A_OK){
            persist_fail_stop(r, arc);
            return;                     /* last_applied NOT advanced */
        }
        if (getenv("CHQDBG") && e->index != r->last_applied + 1){
            fprintf(stderr, "[appliedown] node%u g%u: %llu -> %llu (pos %llu) snap=%llu first=%llu last=%llu logn=%u window:",
                r->cfg.self_id, r->cfg.group,
                (unsigned long long)r->last_applied, (unsigned long long)e->index,
                (unsigned long long)(r->last_applied+1),
                (unsigned long long)r->snap_idx,
                (unsigned long long)a_raft_first_index(r), (unsigned long long)a_raft_last_index(r),
                r->log_n);
            for (u64 i = 0; i < 6 && i < r->log_n; i++)
                fprintf(stderr, " [%llu]=%llu", (unsigned long long)i,
                    (unsigned long long)log_pos(r, i)->index);
            fprintf(stderr, "\n");
        }
        r->last_applied = e->index;
        if (e->type == ENT_CONFIG){
            apply_config_entry(r, e);
            /* leader drives phase 2 right after phase 1 applies */
            if (r->state==RAFT_LEADER && e->cfg_old_n>0){
                ARaftEnt two; memset(&two, 0, sizeof two);
                two.type = ENT_CONFIG;
                two.cfg_n = 0;
                /* C_new = the b set */
                for (u32 i=0;i<r->cfgs.b.n;i++) two.cfg[two.cfg_n++] = r->cfgs.b.ids[i];
                two.cfg_old_n = 0;
                two.term = r->current_term;
                two.index = a_raft_last_index(r)+1;
                /* fail-stop: a lost phase-2 entry would strand the joint
                 * config forever (both majorities required for every
                 * later commit) with no signal */
                int prc = persist_entries(r, &two, 1);
                persist_fail_stop(r, prc);
                if (prc!=A_OK) return;
                prc = log_push(r, &two);
                persist_fail_stop(r, prc);
                if (prc!=A_OK) return;
            }
        }
    }
    /* compaction — 0.0.2 A4 (the policy dials, resolved at first use):
     * count = the trigger (entries accumulated past the snapshot base),
     * retain = the applied entries the log keeps past the new snapshot
     * point. Defaults: count falls back to the legacy snap_threshold;
     * retain defaults to 2x the count (the plan's bound). retain==1 is
     * the exact old behavior (compact everything applied). */
    {
        u64 count = r->cfg.snap_count ? r->cfg.snap_count : r->cfg.snap_threshold;
        u64 retain = r->cfg.snap_retain ? r->cfg.snap_retain
                                        : (count ? 2*count : 0);
        if (count && r->log_n > count &&
            r->last_applied >= a_raft_first_index(r)){
        /* Snapshot metadata must be (lastIncludedIndex, term of the entry
         * AT that index) — Raft's AppendEntries/InstallSnapshot boundary
         * checks compare snap_term against the LEADER'S true entry term.
         * Stamping current_term instead (election churn can run the term
         * far past the last committed entry) made every boundary check
         * mismatch: a healthy follower that compacted during a later term
         * failed prev-term at its own snapshot edge and the leader's next
         * entries tripped [snapmismatch] — fail-stopping and WIPING a
         * perfectly consistent node (seed 42: snap 11902:114 vs cluster
         * entry 11902:112, term only 2 ahead from election churn).
         *
         * 0.0.2 A4 — the retention dial: the snapshot point is
         * last_applied - (retain - 1): the log KEEPS the newest
         * `retain` applied entries (retain >= 1; retain==1 is the old
         * compact-everything point). No progress (point at or below the
         * existing base) skips the build entirely — the I/O dial's
         * other half. */
        u64 li = r->last_applied;
        if (retain >= 1 && li >= retain - 1 + r->snap_idx + 1){
            u64 point = li - (retain - 1);
            if (point > r->snap_idx){
                ARaftEnt* le = log_at(r, point);
                u64 lt = le ? le->term : r->snap_term;
                if (r->io.snapshot_build(r->io.ctx, point, lt)==A_OK && point){
            /* shift MUST be computed from the OLD first_index: snap_idx is
             * part of the address base (first = snap+1), so updating it
             * first made the shift always 0 — compaction never compacted. */
            u64 shift = (point+1) - a_raft_first_index(r);
            r->snap_idx = point; r->snap_term = lt;
            if (shift <= r->log_n){
                /* alpha-consensus-02: the paged shift — same O(n) entry
                 * volume the old memmove moved, but no contiguity
                 * assumption and the dead trailing pages release. */
                u32 n = r->log_n - (u32)shift;
                for (u32 p = 0; p < n; p++)
                    *log_pos(r, p) = *log_pos(r, p + shift);
                r->log_n = n;
                log_pages_trim(r, (n + A_LOG_PAGE - 1) / A_LOG_PAGE);
            }
            if (getenv("CHQDBG"))
                fprintf(stderr, "[compact] node%u g%u li=%llu shift=%llu logn=%u now [0]=%llu [1]=%llu\n",
                    r->cfg.self_id, r->cfg.group, (unsigned long long)li,
                    (unsigned long long)shift, r->log_n,
                    r->log_n > 0 ? (unsigned long long)log_pos(r,0)->index : 0ull,
                    r->log_n > 1 ? (unsigned long long)log_pos(r,1)->index : 0ull);
            /* THE COMPACTION ORDER (B12, v2.1.2): the snapshot file is
             * durable FIRST, the raft meta naming it SECOND, and only
             * then the WAL rotate + tail re-persist. The old order put
             * persist_meta last, holding open a multi-write window in
             * which a kill left the file naming the NEW snapshot with
             * the meta naming the OLD one (the mismatch-wipe class),
             * and the rotated WAL's tail loss on top. With meta second,
             * every crash point recovers: mid-file-write -> the OTHER
             * snapshot region survives intact; between file and meta ->
             * the region-ADOPT path (file newer, CRC-valid, applied
             * point); after meta -> meta and file agree and the OLD
             * segments still hold the full log. Only a kill INSIDE the
             * rotate+re-persist leaves the fresh segment short (a
             * WALHOLE the leader's resends cover) — the documented
             * residual. */
            persist_meta(r);
            /* The snapshot covers everything <= snap_idx: rotate the log WAL so
             * restart replay stays O(surviving tail) instead of O(all history)
             * (unrotated logs made every restart replay the whole raft history
             * — quadratic over a chaos run's kill/restart cycles). Re-persist
             * the surviving tail into the fresh segment.
             *
             * Fail-stop on both (B12): a rotate that silently fails leaves the
             * WAL growing unboundedly (the sim env's blocks are heap-resident
             * — the VA-cap walk), and a tail re-persist that silently breaks
             * shortens the durable log below the in-memory one. */
            if (r->io.log_reset){
                if (r->io.log_reset(r->io.ctx)!=A_OK){
                    persist_fail_stop(r, A_ERR_IO);
                    return;
                }
                for (u64 i = a_raft_first_index(r); i <= a_raft_last_index(r); i += 4){
                    ARaftEnt batch[4]; u32 bn = 0;
                    for (u64 j = i; j < i+4 && j <= a_raft_last_index(r); j++){
                        ARaftEnt* e = log_at(r, j);
                        if (e) batch[bn++] = *e;
                    }
                    if (bn){
                        int prc = persist_entries(r, batch, bn);
                        if (prc!=A_OK){ persist_fail_stop(r, prc); return; }
                    }
                }
            }
            }   /* build-if + the 0.0.2 A4 point guard */
            }   /* the 0.0.2 A4 retain-progress guard */
        }   /* the compaction trigger */
    }   /* the A4 policy-resolution scope */
    }
}

/* how many members of m have durably matched idx (the leader counts
 * itself through its own in-memory last index) */
static u32 count_matched(ARaft* r, const ARaftMember* m, u64 idx){
    u32 n=0;
    for (u32 i=0;i<m->n;i++){
        u32 id = m->ids[i];
        if (id == r->cfg.self_id) n += (a_raft_last_index(r) >= idx);
        else if (r->match_index[id] >= idx) n++;
    }
    return n;
}

/* The commit test: idx is committed iff its own entry is from the
 * CURRENT term (the §5.4.2 rule — a new leader cannot back-commit a
 * predecessor's entries until one of its own has replicated) and both
 * halves of a joint config have matched it. */
static int committed_by(ARaft* r, u64 idx){
    ARaftEnt* e = log_at(r, idx);
    if (!e) return 0;
    if (e->term != r->current_term) return 0;   /* only entries from current term */
    if (count_matched(r, &r->cfgs.a, idx) < a_raft_quorum_of(&r->cfgs.a)) return 0;
    if (r->cfgs.joint && count_matched(r, &r->cfgs.b, idx) < a_raft_quorum_of(&r->cfgs.b)) return 0;
    return 1;
}

/* Leader-only: walk the log top-down and move commit_index to the
 * highest current-term entry both majorities have matched. Before the
 * commit may pass a staged (unflushed) entry, the leader's own copy
 * must be durable — the barrier law in the loop. Advancing applies and
 * persists the commit hint immediately. */
static void advance_commit(ARaft* r){
    if (r->state != RAFT_LEADER) return;
    for (u64 idx = a_raft_last_index(r); idx > r->commit_index; idx--){
        if (committed_by(r, idx)){
            /* alpha (group-persist): the candidate may include entries
             * staged without a flush. The leader counts ITSELF in the
             * quorum via its in-memory log, so its own copy must be
             * durable before commit may pass it — ONE barrier flush
             * covers every staged entry at or below idx (WAL append
             * order). Single-node hits this on every propose (same
             * flush-per-commit as before); a pipelined burst pays ONE
             * flush per quorum-confirmed advance instead of one per
             * entry. */
            if (idx > r->durable_upto){
                if (r->io.persist_commit){
                    int frc = r->io.persist_commit(r->io.ctx);
                    if (frc!=A_OK){
                        persist_fail_stop(r, frc);
                        return;      /* commit stays put: nothing acked */
                    }
                    if (r->staged_top > r->durable_upto) r->durable_upto = r->staged_top;
                } else if (r->staged_top > r->durable_upto){
                    /* unhooked constructor (back-compat, see
                     * propose_entry): its own append path IS the
                     * durability contract — take the frontier. */
                    r->durable_upto = r->staged_top;
                }
            }
            r->commit_index = idx;
            apply_committed(r);
            persist_meta(r);   /* commit hint */
            return;
        }
    }
}

/* alpha-consensus-01: the leader's deny anchor (h_vote_req). An
 * arriving AppendRep accept is proof its sender was in contact with
 * THIS leader when it processed the message the accept answers: the
 * sender pushed its election deadline at that processing (t_push <=
 * t_accept), so it was inside its own leader-contact window at
 * t_accept and stays inside it until t_push + election_us. When a
 * quorum of members (self included) have each accepted within the last
 * election_us, the leader can PROVE that this quorum would refuse any
 * challenger right now — that proof re-arms quorum_seen_us, and the
 * deny window runs election_us past it. When the quorum evidence goes
 * stale (partition, stalled peers) the anchor stops advancing and the
 * leader stops denying within one election_us: the wedge fix's
 * liveness half. Joint configs demand the fresh quorum in both sets,
 * mirroring ri_quorum. Duplicate/retransmitted accepts of an old
 * message can refresh a dead sender's ack_us without a fresh push —
 * the error direction is a slightly longer deny (bounded by the next
 * genuine accept or the window itself), never a shorter one. */
static void quorum_anchor_note(ARaft* r){
    u64 now = r->env->now_us;
    u32 n = 0;
    for (u32 i=0;i<r->cfgs.a.n;i++){
        u32 id = r->cfgs.a.ids[i];
        if (id == r->cfg.self_id){ n++; continue; }
        if (r->ack_us[id] && now - r->ack_us[id] < r->cfg.election_us) n++;
    }
    if (n < a_raft_quorum_of(&r->cfgs.a)) return;
    if (r->cfgs.joint){
        u32 m = 0;
        for (u32 i=0;i<r->cfgs.b.n;i++){
            u32 id = r->cfgs.b.ids[i];
            if (id == r->cfg.self_id){ m++; continue; }
            if (r->ack_us[id] && now - r->ack_us[id] < r->cfg.election_us) m++;
        }
        if (m < a_raft_quorum_of(&r->cfgs.b)) return;
    }
    r->quorum_seen_us = now;
}

/* ---------- replication ---------- */
/* The per-peer pump: below the snapshot base, stream chunks of the
 * latest snapshot; above it, send an AppendReq packed by encoded size
 * (engine-07's law) with the boundary check on the entry before the
 * batch. next_index/snap_off carry this peer's position. */
static void send_append_or_snapshot_ex(ARaft* r, u32 to, int force){
    /* (force: the heartbeat fan-out retransmits the unacked frame so a
     * direct-raft harness with a lossy io.send still recovers; propose/
     * reply-driven sends skip while the frame is in flight) */
    u64 ni = r->next_index[to];
    if (ni <= r->snap_idx){
        /* 0.0.2 A6 (catch-up storm control): stream ADMISSION under the
         * cap. The census keys on the SEND-side marker snap_open[] —
         * snap_off[] alone is ack progress and admitted a whole storm
         * before any ack returned. A slot is held from the first chunk
         * send until EOF flips the stream to the log path (or the
         * follower-ahead abort, or a leader change resets it); a peer
         * waiting at the base holds nothing — its heartbeat retries the
         * admission until a slot frees. */
        u32 active = 0;
        for (u32 i=0;i<A_MAX_NODES;i++)
            if (i != to && r->snap_open[i] && r->next_index[i] <= r->snap_idx)
                active++;
        if (!r->snap_open[to] && active >= A_SNAP_XFER_CAP)
            return;               /* wait: the next heartbeat retries */
        /* voter priority: a LEARNER never takes a stream slot while a
         * CONFIG member waits below the base — a voter's catch-up gates
         * commits; a learner's gates only its own promotion */
        if (!r->snap_open[to] && !member_has(&r->cfgs.a, to)){
            for (u32 i=0;i<r->cfgs.a.n;i++){
                u32 id = r->cfgs.a.ids[i];
                if (id != r->cfg.self_id && id != to &&
                    !r->snap_open[id] && r->next_index[id] <= r->snap_idx)
                    return;       /* a voter is waiting: the learner yields */
            }
        }
        if (active + (r->snap_open[to] ? 0 : 1) > r->snap_stream_peak)
            r->snap_stream_peak = active + (r->snap_open[to] ? 0 : 1);
        /* follower needs the snapshot: stream chunks of the latest snapshot */
        u32 len = 0;
        u8 buf[1024];
        u64 off = r->snap_off[to];
        if (r->io.snapshot_read(r->io.ctx, off, buf, &len)==A_OK && len){
            ARMsg m; memset(&m,0,sizeof m);
            m.type = PM_SNAP_REQ; m.term = r->current_term;
            m.snap_last_idx = r->snap_idx; m.snap_last_term = r->snap_term;
            m.snap_off = off; m.snap_len = len;
            u32 cpy = len < sizeof m.snap_data ? len : (u32)sizeof m.snap_data;
            memcpy(m.snap_data, buf, cpy);
            m.snap_len = cpy;
            r->snap_chunks++;
            r->snap_open[to] = 1;   /* the send-side admission marker */
            send_to(r, to, &m);
        } else {
            /* EOF: peer has (or will get) the full snapshot; move to
             * entries — the stream releases its slot here */
            r->snap_open[to] = 0;
            r->next_index[to] = a_raft_first_index(r);
            r->sent_upto[to] = r->next_index[to] - 1;
        }
        return;
    }
    u64 last_idx = a_raft_last_index(r);
    if (ni > last_idx) ni = last_idx + 1;
    /* ONE entry frame in flight per peer: while a sent AppendReq has
     * not been answered, new entries wait for its reply (the transport
     * retransmits the frame; its ordered stream delivers it). Sending
     * an overlapping frame per AppendRep (or per propose while the
     * first frame is unacked) makes the follower re-persist and WAL-
     * flush a 1-new-entry suffix per frame — the SMR preload storm the
     * per-frame piggyback-ack fix exposed. Empty heartbeats (ni > last)
     * still flow unconditionally. */
    if (!force && ni <= last_idx && r->sent_upto[to] >= ni) return;
    u64 prev_idx = ni - 1;
    ARaftEnt* pe = log_at(r, prev_idx);
    u64 prev_term = pe ? pe->term : (prev_idx==r->snap_idx ? r->snap_term : 0);

    ARMsg m; memset(&m,0,sizeof m);
    m.type = PM_APPEND_REQ; m.term = r->current_term;
    m.prev_idx = prev_idx; m.prev_term = prev_term; m.commit = r->commit_index;
    u32 n=0;
    /* v2.1.2 (bug-hunt engine-07): the pack loop was count-bounded only
     * (n<4) — a batch of four 32-op entries encodes to
     * 41 + 4*(30 + 29*32) = 3873 bytes against A_MAX_PAYLOAD 3800, so
     * a_rmsg_encode refused the whole AppendReq, io_send's TOOBIG was
     * swallowed by send_to, and the leader rebuilt and re-failed the
     * identical deterministic batch on every heartbeat: the follower
     * behind it could never resync and the commit frontier stalled on
     * it. Pack by encoded size now — an entry that would not fit stays
     * for the next frame (first entry is unconditional: one entry
     * always fits, so the batch never stalls empty). Layout mirror of
     * a_rmsg_encode's PM_APPEND_REQ arm: header 1+4+8+8+8+8+4 = 41;
     * entry 18 + 29*n_ops + 8 + 4*cfg_n + 4 (+vlen bytes when set). */
    u32 used = 41;
    /* alpha (pack-16): the wire struct and decoder accept 16 entries and
     * the size bound still governs (engine-07's law); 1-op entries at
     * ~59 bytes pack ~55/frame, halving the follower-side WAL flush
     * count (one per frame's persist batch) against the same
     * A_MAX_PAYLOAD. 32-op entries still pack at 3-4 — the size bound
     * is the authority, the count cap only keeps the frame's entry
     * array within ARMsg.ents[16]. */
    for (u64 i=ni; i<=a_raft_last_index(r) && n<16; i++){
        ARaftEnt* e = log_at(r, i);
        if (!e) break;
        if (e->vlen && n) break;          /* var entry rides alone: the
                                           * frame carries one value slot */
        u32 ent = 30 + 29*(u32)e->n_ops + 4*e->cfg_n + e->vlen;
        if (n && used + ent > A_MAX_PAYLOAD) break;
        m.ents[n].term = e->term; m.ents[n].index = e->index;
        m.ents[n].type = e->type; m.ents[n].n_ops = e->n_ops;
        for (u8 o=0;o<e->n_ops;o++) m.ents[n].ops[o] = e->ops[o];
        m.ents[n].cfg_n = e->cfg_n; m.ents[n].cfg_old_n = e->cfg_old_n;
        for (u32 c=0;c<e->cfg_n;c++) m.ents[n].cfg[c] = e->cfg[c];
        m.ents[n].vlen = e->vlen;
        n++;
        used += ent;
        if (e->vlen){
            m.vlen = e->vlen;
            memcpy(m.vdata, e->vdata, e->vlen);
            break;                        /* nothing follows a value */
        }
    }
    m.n_ents = n;
    if (n) r->sent_upto[to] = m.ents[n - 1].index;
    send_to(r, to, &m);
}

static void send_append_or_snapshot(ARaft* r, u32 to){
    send_append_or_snapshot_ex(r, to, 0);
}

/* Heartbeat/fan-out: one send_append_or_snapshot per member of the
 * active config (a member in both joint sets is sent to exactly once).
 * 0.0.2 item 39: LEARNERS ride the same fan-out — the catch-up half of
 * the online add (replication without quorum rights; the promote gate
 * reads their match_index exactly like a voter's). */
static void leader_replicate_all_ex(ARaft* r, int force){
    u32 seen[A_MAX_NODES]; u32 ns=0;
    for (u32 i=0;i<r->cfgs.a.n;i++){
        u32 id = r->cfgs.a.ids[i];
        if (id!=r->cfg.self_id){ send_append_or_snapshot_ex(r, id, force); seen[ns++]=id; }
    }
    if (r->cfgs.joint)
        for (u32 i=0;i<r->cfgs.b.n;i++){
            u32 id = r->cfgs.b.ids[i];
            int dup=0; for (u32 j=0;j<ns;j++) if (seen[j]==id) dup=1;
            if (id!=r->cfg.self_id && !dup) send_append_or_snapshot_ex(r, id, force);
        }
    for (u32 i=0;i<r->learners.n;i++){
        u32 id = r->learners.ids[i];
        if (id!=r->cfg.self_id && !member_has(&r->cfgs.a, id))
            send_append_or_snapshot_ex(r, id, force);
    }
}
static void leader_replicate_all(ARaft* r){
    leader_replicate_all_ex(r, 0);
}

/* ---------- elections ---------- */
/* 0.0.2 amendment A1 (pre-vote): THE DISPOSABLE CAMPAIGN.
 *
 * The pre-amendment path was: deadline -> start_election (term++, the
 * vote PERSISTED, PM_VOTE_REQ out). A node isolated behind a partition
 * ran that on every election timeout with zero peers answering: its term
 * climbed without limit, no other node ever adopting it, and the
 * healed partition delivered a walking term-bomb — one PM_VOTE_REQ at
 * term N+30 unseated a healthy leader the moment any follower's
 * contact window had a gap, exactly the liveness hole the plan's
 * amendment row names ("Raft without PreVote + CheckQuorum does not
 * guarantee liveness").
 *
 * The pre-vote round is disposable by construction: nothing persists,
 * no receiver adopts the prospective term, no receiver changes state.
 * A quorum of PREVOTE grants (the SAME quorum rule — both config sets
 * under joint consensus, the same deny windows, the same up-to-dateness
 * bar, the same resync refusal as the real vote) is the only door into
 * start_election; a node that cannot prove it would win does not
 * campaign, so its term cannot inflate while it is unreachable — and a
 * rejoiner arrives at the cluster's real term and adopts the leader.
 *
 * Single-member groups (and the degenerate self-is-quorum configs) skip
 * straight to the real election inside start_election's B15 check —
 * the sequence of persists and sends is byte-identical with the
 * pre-amendment single-node path. */
static void start_prevote(ARaft* r){
    if (r->resync_needed){
        /* our durable state was wiped for divergence: we hold no data and
         * no log. Campaigning now could elect an empty replica that serves
         * false reads. Wait for a leader snapshot to reinstall the group.
         * (Same guard the real election carries — the pre-vote gate must
         * be at least as strict: an amnesiac kingmaker's term inflation is
         * the same wedge with a different hat.) */
        push_election_deadline(r);
        return;
    }
    if (!is_voter(r)) return;             /* learners never campaign */
    if (single_member_leader(r)){
        /* the degenerate quorum-of-self: no peers exist to probe, and
         * start_election's B15 self-quorum check elects in place — the
         * exact pre-amendment sequence (deadline -> campaign -> leader),
         * persist-for-persist byte-identical. */
        start_election(r);
        return;
    }
    if (r->state != RAFT_PRE_CANDIDATE){
        r->state = RAFT_PRE_CANDIDATE;
        r->pre_term = r->current_term + 1;
        if (getenv("TERMDBG"))
            fprintf(stderr, "[t=%llu node%u g%u] PRE-VOTE round at prospective term=%llu (my term=%llu)\n",
                (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group,
                (unsigned long long)r->pre_term, (unsigned long long)r->current_term);
    }
    /* fresh tally per round: the self vote carries, stale grants from an
     * earlier round of the same prospective term are idempotent (the
     * sender would grant again) and grants from any other term era are
     * rejected by the term match in h_prevote_rep. */
    memset(r->votes, 0, sizeof r->votes);
    r->votes[r->cfg.self_id/32] |= 1u << (r->cfg.self_id%32);
    r->prevote_rounds++;
    r->pre_open_us = r->env->now_us;   /* the freshness epoch: grants
                                        * arriving past this + election_us
                                        * are dead letters (h_prevote_rep) */
    push_election_deadline(r);   /* the retry cadence: a round that cannot
                                  * reach its quorum re-runs at the next
                                  * spread deadline, term still flat */
    ARMsg m; memset(&m,0,sizeof m);
    m.type = PM_PREVOTE_REQ;
    m.term = r->pre_term;        /* the PROSPECTIVE term — the receiver
                                  * never adopts it */
    m.last_idx = a_raft_last_index(r);
    m.last_term = last_term_of(r);
    for (u32 i=0;i<r->cfgs.a.n;i++)
        if (r->cfgs.a.ids[i] != r->cfg.self_id) send_to(r, r->cfgs.a.ids[i], &m);
    if (r->cfgs.joint)
        for (u32 i=0;i<r->cfgs.b.n;i++)
            if (r->cfgs.b.ids[i] != r->cfg.self_id && !member_has(&r->cfgs.a, r->cfgs.b.ids[i]))
                send_to(r, r->cfgs.b.ids[i], &m);
}

/* Term bump + vote solicitation of both config sets. A resync-marked
 * node refuses to campaign (the guard below) — an empty replica must
 * never win. The B15 single-node self-quorum check fires here too.
 * 0.0.2 A1: the ONLY entry is a pre-vote quorum (plus the single-member
 * shortcut above) — this function is where the term actually bumps and
 * the campaign counter (the storm gate's numerator) moves. */
static void start_election(ARaft* r){
    if (r->resync_needed){
        /* our durable state was wiped for divergence: we hold no data and
         * no log. Campaigning now could elect an empty replica that serves
         * false reads. Wait for a leader snapshot to reinstall the group. */
        push_election_deadline(r);
        schedule_timer(r);
        return;
    }
    if (getenv("TERMDBG"))
        fprintf(stderr, "[t=%llu node%u g%u] ELECTION term=%llu\n",
            (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group,
            (unsigned long long)r->current_term+1);
    push_election_deadline(r);
    r->state = RAFT_CANDIDATE;
    r->current_term++;
    r->campaigns++;               /* 0.0.2 A1: the real term bump — the
                                   * storm gate's numerator. Pre-vote
                                   * rounds never reach this line; an
                                   * isolated node's campaign counter
                                   * must therefore be flat across a
                                   * partition (the rejoin gate's law) */
    r->voted_for = r->cfg.self_id;
    r->leader_hint = UINT32_MAX;
    memset(r->votes, 0, sizeof r->votes);
    r->votes[r->cfg.self_id/32] |= 1u << (r->cfg.self_id%32);
    persist_meta(r);
    /* B15 (v2.1.2): single-node election deadlock — a lone node has no
     * peers, no reply ever arrives, and its own vote (which IS quorum)
     * was only ever counted in the reply handler. The daemon defaults to
     * nodes=1 and could never elect: term climbed to 354 with sent=0.
     * Check quorum here too. */
    if (votes_quorum(r, &r->cfgs.a) &&
        (!r->cfgs.joint || votes_quorum(r, &r->cfgs.b)))
        { become_leader(r); return; }
    ARMsg m; memset(&m,0,sizeof m);
    m.type = PM_VOTE_REQ; m.term = r->current_term;
    m.last_idx = a_raft_last_index(r);
    m.last_term = last_term_of(r);
    /* appeal to both configs */
    for (u32 i=0;i<r->cfgs.a.n;i++)
        if (r->cfgs.a.ids[i] != r->cfg.self_id) send_to(r, r->cfgs.a.ids[i], &m);
    if (r->cfgs.joint)
        for (u32 i=0;i<r->cfgs.b.n;i++)
            if (r->cfgs.b.ids[i] != r->cfg.self_id && !member_has(&r->cfgs.a, r->cfgs.b.ids[i]))
                send_to(r, r->cfgs.b.ids[i], &m);
}

/* vote tally over the member set — self counts without a reply (B15) */
static int votes_quorum(ARaft* r, const ARaftMember* m){
    u32 n=0;
    for (u32 i=0;i<m->n;i++)
        if (m->ids[i]==r->cfg.self_id || (r->votes[m->ids[i]/32] >> (m->ids[i]%32)) & 1) n++;
    return n >= a_raft_quorum_of(m);
}

static void become_leader(ARaft* r){
    /* Election won: arm the deny anchor from the winning quorum's
     * contact windows, reset the A1 read/lease state (a fresh term
     * proves nothing), reset per-peer next/match, persist the
     * commit-establishing no-op, then drive single-node commit (B15)
     * and fan out. */
    if (getenv("TERMDBG"))
        fprintf(stderr, "[t=%llu node%u g%u] LEADER term=%llu\n",
            (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group,
            (unsigned long long)r->current_term);
    if (getenv("ARAFT_DEBUG"))
        fprintf(stderr, "[node%u g%u t%llu] BECOME LEADER term=%llu\n",
            r->cfg.self_id, r->cfg.group, (unsigned long long)r->env->now_us,
            (unsigned long long)r->current_term);
    r->state = RAFT_LEADER;
    r->leader_hint = r->cfg.self_id;
    r->elections_won++;
    r->transfer_to = 0;    /* 0.0.2 A2: a fresh leader holds no handoff */
    /* alpha-consensus-01: the quorum-anchored deny's first evidence — the
     * election win itself. Every granting voter pushed its election
     * deadline when it processed this node's RequestVote (the grant is
     * the contact), so the winning quorum is provably inside its
     * contact windows at this instant; the next fresh accept batch
     * re-arms the anchor from live AppendRep traffic. */
    r->quorum_seen_us = r->env->now_us;
    memset(r->ack_us, 0, sizeof r->ack_us);
    /* A1: a fresh term proves nothing — any read round and any lease from
     * the old term died with it. The new term's first confirm round
     * re-establishes both. */
    r->ri_index = 0;
    r->ri_confirmed = 0;
    r->lease_until = 0;
    for (u32 i=0;i<A_MAX_NODES;i++){
        r->next_index[i] = a_raft_last_index(r)+1;
        r->match_index[i] = 0;
        r->sent_upto[i] = 0;
        r->snap_off[i] = 0;
        r->snap_open[i] = 0;   /* 0.0.2 A6: every stream slot dies with
                                * the leadership */
    }
    /* commit-establishing no-op from the current term (§5.4.2) */
    ARaftEnt e; memset(&e,0,sizeof e);
    e.type = ENT_NORMAL; e.n_ops = 0;
    e.term = r->current_term; e.index = a_raft_last_index(r)+1;
    r->term_ready_idx = e.index;   /* client-ready once commit reaches it */
    {
        int prc = persist_entries(r, &e, 1);
        int lrc = prc==A_OK ? log_push(r, &e) : prc;
        if (lrc!=A_OK){
            /* fail-stop (B12): the no-op both establishes commit for this
             * term and unblocks term_ready_idx. A leader that cannot
             * persist it silently skipped it — commit could never
             * establish, client-ready never fired, every coordinator
             * pass stayed not-ready forever: a whole-term wedge with no
             * signal. Step down and poison loudly instead. */
            persist_fail_stop(r, lrc);
            r->state = RAFT_FOLLOWER;
            return;
        }
    }
    /* B15 (v2.1.2): single-node commit deadlock — advance_commit was
     * only reachable from h_append_rep, a FOLLOWER's ack. A lone leader
     * satisfies the self-match in count_matched and never recomputes
     * commit: single-node Alecto could elect but never commit. */
    advance_commit(r);
    leader_replicate_all(r);
}

/* TimeoutNow (0.0.2 A2): the successor's election trigger. Only the
 * CURRENT leader's word counts (a stale transfer message from a deposed
 * leader is ignored, m->term < current), and the receiver must be a
 * voting member with data (resync refusal). The election is REAL — the
 * handoff is the pre-approval; the old leader's deny carries the
 * transfer exception and grants. */
static void h_timeout_now(ARaft* r, u32 src, const ARMsg* m){
    if (r->state == RAFT_LEADER) return;          /* a stale handoff to
                                                  * ourselves: ignore */
    if (m->term < r->current_term) return;        /* deposed leader's ghost */
    if (!is_voter(r) || r->resync_needed) return; /* learners/blank never
                                                   * take a seat by decree */
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->voted_for = UINT32_MAX;
        r->state = RAFT_FOLLOWER;
        r->match_leader = r->commit_index;
        persist_meta(r);
    }
    if (getenv("TERMDBG"))
        fprintf(stderr, "[t=%llu node%u g%u] TIMEOUT_NOW from %u: immediate election at term=%llu\n",
            (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group, src,
            (unsigned long long)r->current_term + 1);
    start_election(r);
}

/* ---------- message handlers ---------- */
/* RequestVote: the deny window above, then term adoption, then the
 * up-to-dateness check (last term first, length as tiebreak) and the
 * durable-vote-before-grant law. */
static void h_vote_req(ARaft* r, u32 src, const ARMsg* m){
    /* A1 (alpha wave-1) lease-proof companion + raft dissertation
     * §3.6.2 (disruptive servers), WAVE-2 (alpha-consensus-01): a node
     * that is a follower still inside its leader-contact window
     * (leader_seen_us + election_us — the same contact that pushes its
     * election deadline), or a LEADER inside its QUORUM-CONFIRMED window
     * (quorum_seen_us + election_us), DENIES a higher-term RequestVote
     * WITHOUT adopting the challenger's claimed term. The lease proof at
     * the read-round confirm ("every acking follower pushed its election
     * deadline ..., so no election can start before accept +
     * election_us") holds only if every barrier-acking voter also
     * refuses to ELECT a challenger until that contact window expires —
     * the old instant grant on any higher term let a partitioned stale
     * challenger win within one message round, inside the old leader's
     * lease window, and commit divergent state mid-window.
     *
     * THE WEDGE AND THE ANCHOR (why the leader half is NOT plain
     * self-observed leadership): the lease agent's candidate — removing
     * the leader from the deny outright — is BLOCKED by the seed-2 gate
     * (reproduced: ALECTO_LEASE_READS=0, 1 violation, a fast-path read
     * served off a diverged branch; the removal's step-down churn walks
     * the schedule into the B12 phantom-fork window). The lease proof
     * needs the leader's vote blocked during the lease window — in a
     * 3-node group the challenger quorum {C, L} is only refused by L
     * itself, so a leader that stops denying mid-lease re-opens exactly
     * the hole the deny closed. But a leader that has NOT heard a quorum
     * accept for election_us has no follower windows left to lean on
     * either: every member of its last confirming quorum pushed a
     * deadline at or before the accept this anchor was set from, so all
     * of their contact windows expire no later than quorum_seen_us +
     * election_us. Past that point the deny would be self-observed
     * leadership with zero quorum evidence — the wedge: a partitioned or
     * disk-stalled leader denied its own replacement forever while the
     * heartbeat-starved follower could neither hear it nor beat it. So
     * the leader's deny window is anchored on its last QUORUM-CONFIRMED
     * contact — the election win itself, then every accept that
     * completes a fresh quorum count — and a leader that cannot PROVE
     * recent quorum contact stops denying and lets the cluster replace
     * it. Liveness bound: a leader that loses its quorum stops denying
     * within one election_us of the last confirmed contact; a leader
     * that keeps its quorum keeps denying, which is the lease proof's
     * teeth.
     *
     * The follower-deny half is untouched: a follower's window is its
     * own pushed deadline, anchored on leader CONTACT, not the
     * boot-randomized deadline (a fresh cluster elects at its first
     * timeout, selftest raft_basic; the anchor is weaker than the pushed
     * deadline nowhere). A candidate's term is a claim, not a fact: this
     * node adopts it when a real new leader's AppendReq (or a vote
     * reply) carries it, which is also how term discovery always worked
     * for deposed leaders. */
    if (m->term > r->current_term &&
        ((r->state == RAFT_LEADER && r->quorum_seen_us &&
          r->env->now_us < r->quorum_seen_us + r->cfg.election_us) ||
         (r->state != RAFT_LEADER && r->leader_seen_us &&
          r->env->now_us < r->leader_seen_us + r->cfg.election_us))){
        /* 0.0.2 A2 (the transfer exception): the deny exists to stop a
         * CHALLENGER from unseating a healthy leader — but a successor
         * the leader itself chose is not a challenger. The old leader
         * GRANTS the handoff vote and adopts the term; every other
         * source keeps the full deny. */
        if (r->state == RAFT_LEADER && r->transfer_to == src){
            if (getenv("TERMDBG"))
                fprintf(stderr, "[t=%llu node%u g%u] TRANSFER vote granted to %u (term=%llu)\n",
                    (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group, src,
                    (unsigned long long)m->term);
            /* fall through to the grant path below */
        } else {
        if (getenv("TERMDBG"))
            fprintf(stderr, "[t=%llu node%u g%u] VOTE-DENY from %u term=%llu (mine=%llu state=%d deadline=%llu)\n",
                (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group, src,
                (unsigned long long)m->term, (unsigned long long)r->current_term,
                r->state, (unsigned long long)r->election_deadline);
        ARMsg rep; memset(&rep,0,sizeof rep);
        rep.type = PM_VOTE_REP; rep.term = r->current_term; rep.granted = 0;
        send_to(r, src, &rep);
        return;
        }
    }
    int grant = 0;
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->voted_for = UINT32_MAX;
        r->state = RAFT_FOLLOWER;
        r->match_leader = r->commit_index;   /* new term: the old leader's
                                              * verified match is void */
        push_election_deadline(r);
        persist_meta(r);
    }
    if (m->term == r->current_term){
        u64 my_last = a_raft_last_index(r);
        u64 my_lt = last_term_of(r);
        int log_ok = (m->last_term > my_lt) || (m->last_term==my_lt && m->last_idx >= my_last);
        if ((r->voted_for==UINT32_MAX || r->voted_for==src) && log_ok && !r->resync_needed)
            grant = 1;
        if (getenv("VOTEDBG"))
            fprintf(stderr, "[t=%llu node%u g%u] VOTE from %u term=%llu: cand(%llu,%llu) mine(%llu,%llu) %s voted_for=%u\n",
                (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group, src,
                (unsigned long long)m->term,
                (unsigned long long)m->last_term, (unsigned long long)m->last_idx,
                (unsigned long long)my_lt, (unsigned long long)my_last,
                grant?"GRANT":"reject", r->voted_for);
    }
    if (grant){
        r->voted_for = src;
        push_election_deadline(r);
        if (persist_meta(r)!=A_OK){
            /* fail-stop (B12): the durable vote is load-bearing (the
             * grant is only safe because it is on disk first — a lost
             * persist here means a crash can double-vote and split the
             * term). Withhold the grant and poison loudly; silently
             * granting on a failed persist wedged elections under
             * storage pressure with no signal. */
            persist_fail_stop(r, A_ERR_IO);
            return;
        }
    }
    ARMsg rep; memset(&rep,0,sizeof rep);
    rep.type = PM_VOTE_REP; rep.term = r->current_term; rep.granted = (u32)grant;
    send_to(r, src, &rep);
}

/* VoteReply: adopt a newer term, tally grants, and win on quorum. */
static void h_vote_rep(ARaft* r, u32 src, const ARMsg* m){
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->state = RAFT_FOLLOWER; r->voted_for = UINT32_MAX;
        r->match_leader = r->commit_index;   /* new term: void old match */
        persist_meta(r);
        return;
    }
    if (m->term != r->current_term || r->state != RAFT_CANDIDATE) return;
    if (m->granted) r->votes[src/32] |= 1u << (src%32);
    if (votes_quorum(r, &r->cfgs.a) && (!r->cfgs.joint || votes_quorum(r, &r->cfgs.b)))
        become_leader(r);
}

/* ---------- 0.0.2 amendment A1 (pre-vote): the probe handlers -----------
 * THE GRANT RULE IS THE REAL VOTE'S RULE, EXACTLY — the deny windows,
 * the up-to-dateness bar, the resync refusal — because pre-vote exists
 * to keep the real election honest, and a pre-vote the deny windows do
 * not gate would launder a real election straight through them (the
 * quorum that "would win" would then include voters whose leader
 * contact the deny was written to protect — the lease proof's leg
 * again). The one asymmetry is the SIDE EFFECT: none. No persist, no
 * term adoption, no state change on either end of the round.
 *
 * WHY THE DENY WINDOWS BELONG ON A STATELESS PROBE: the round is only
 * disposable if a grant means the same thing a real grant would mean.
 * A follower inside its leader-contact window grants nothing to anyone
 * — probe or not — so a pre-vote quorum is a quorum that could REALLY
 * win under the deny as it stands, and the candidate that converts
 * will not churn a term against a wall of real-vote denials. */
static void h_prevote_req(ARaft* r, u32 src, const ARMsg* m){
    /* The §3.6.2 deny, verbatim from h_vote_req: a follower inside its
     * leader-contact window, or a leader inside its quorum-confirmed
     * window, refuses to help ANY challenger — the probe is no exception
     * (see the block above). The reply carries OUR term so a
     * far-behind prober can still discover a much higher one. */
    if (m->term > r->current_term &&
        ((r->state == RAFT_LEADER && r->quorum_seen_us &&
          r->env->now_us < r->quorum_seen_us + r->cfg.election_us) ||
         (r->state != RAFT_LEADER && r->leader_seen_us &&
          r->env->now_us < r->leader_seen_us + r->cfg.election_us))){
        if (getenv("TERMDBG"))
            fprintf(stderr, "[t=%llu node%u g%u] PRE-VOTE-DENY from %u prospective=%llu (mine=%llu state=%d)\n",
                (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group, src,
                (unsigned long long)m->term, (unsigned long long)r->current_term, r->state);
        ARMsg rep; memset(&rep,0,sizeof rep);
        rep.type = PM_PREVOTE_REP; rep.term = r->current_term; rep.granted = 0;
        send_to(r, src, &rep);
        return;
    }
    int grant = 0;
    /* the up-to-dateness bar and the resync refusal, verbatim h_vote_req */
    if (m->term > r->current_term){
        u64 my_last = a_raft_last_index(r);
        u64 my_lt = last_term_of(r);
        int log_ok = (m->last_term > my_lt) || (m->last_term==my_lt && m->last_idx >= my_last);
        if (log_ok && !r->resync_needed)
            grant = 1;
        if (getenv("VOTEDBG"))
            fprintf(stderr, "[t=%llu node%u g%u] PRE-VOTE from %u prospective=%llu: cand(%llu,%llu) mine(%llu,%llu) %s\n",
                (unsigned long long)r->env->now_us, r->cfg.self_id, r->cfg.group, src,
                (unsigned long long)m->term,
                (unsigned long long)m->last_term, (unsigned long long)m->last_idx,
                (unsigned long long)my_lt, (unsigned long long)my_last,
                grant?"GRANT":"reject");
    }
    /* NO persist, NO term adoption, NO state change: the reply is the
     * whole transaction. A denied prober learns our term (rep.term) and
     * re-evaluates at its own deadline. */
    ARMsg rep; memset(&rep,0,sizeof rep);
    rep.type = PM_PREVOTE_REP; rep.term = r->current_term; rep.granted = (u32)grant;
    send_to(r, src, &rep);
}

/* PreVoteReply: term discovery first (a responder ahead of us is real
 * cluster state — adopt and stand down, exactly like h_vote_rep), then
 * the tally; a quorum opens the REAL election, which does the persist
 * and the term bump with the durability law intact. */
static void h_prevote_rep(ARaft* r, u32 src, const ARMsg* m){
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->state = RAFT_FOLLOWER; r->voted_for = UINT32_MAX;
        r->match_leader = r->commit_index;   /* new term: void old match */
        persist_meta(r);
        return;
    }
    if (r->state != RAFT_PRE_CANDIDATE) return;
    if (m->term != r->current_term) return;  /* stale era: this round is
                                              * over (we adopted, or the
                                              * reply predates our term) */
    /* THE FRESHNESS BOUND (0.0.2 A1, the seed-7 forensic): a grant is
     * evidence about the round's PRESENT. A reply that spent many
     * seconds crawling through a congested stream certifies a world
     * that has since moved — deny windows opened, logs advanced — and
     * the rejoin gate caught exactly that: a 65-second-stale grant
     * completing a round whose requests went out a full minute
     * earlier, electing a long-behind rejoiner over a healthy leader.
     * Past one election window from THIS round's opening the reply is
     * a dead letter; the retry round re-solicited it, and the
     * responder re-evaluated against the current windows and logs. */
    if (r->pre_open_us &&
        r->env->now_us - r->pre_open_us >= r->cfg.election_us)
        return;
    if (m->granted) r->votes[src/32] |= 1u << (src%32);
    if (votes_quorum(r, &r->cfgs.a) && (!r->cfgs.joint || votes_quorum(r, &r->cfgs.b)))
        start_election(r);   /* the real campaign: term++, vote persisted
                             * BEFORE it is granted (the election
                             * invariants' law), full RequestVote round */
}

/* AppendEntries on the follower side: term adoption/rejection, then the
 * prev boundary check (rejects carry the conflict hint the leader walks
 * down from), then the append itself — snapshot-covered indices verify
 * the boundary, conflicts truncate, duplicates skip, every successful
 * batch persists BEFORE the in-memory push, and the accepted watermark
 * (match_leader) gates how far the leader's commit may pull us. */
static void h_append_req(ARaft* r, u32 src, const ARMsg* m){
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->voted_for = UINT32_MAX;
        r->match_leader = r->commit_index;   /* new term: void old match */
        persist_meta(r);
    }
    if (m->term < r->current_term){
        ARMsg rep; memset(&rep,0,sizeof rep);
        rep.type = PM_APPEND_REP; rep.term = r->current_term; rep.reject = 1; rep.match = 0;
        send_to(r, src, &rep);
        return;
    }
    /* valid leader contact */
    int wasnt_follower = (r->state != RAFT_FOLLOWER);
    r->state = RAFT_FOLLOWER;
    r->leader_hint = src;
    r->leader_seen_us = r->env->now_us;   /* A1: the vote-deny window's
                                           * anchor — leader contact, not
                                           * the boot-randomized deadline
                                           * (a fresh cluster must elect
                                           * at the first timeout) */
    push_election_deadline(r);
    if (wasnt_follower) persist_meta(r);

    /* consistency check on prev */
    int ok;
    if (m->prev_idx == 0) ok = 1;
    else if (m->prev_idx == r->snap_idx) ok = (m->prev_term == r->snap_term);
    else if (m->prev_idx < r->snap_idx) ok = 1;
    else {
        ARaftEnt* pe = log_at(r, m->prev_idx);
        ok = pe && pe->term == m->prev_term;
    }
    if (!ok){
        /* Conflict hint: the leader must make PROGRESS on next_index every
         * reject. Replying with our own last index was a no-op whenever the
         * divergent tail ran ahead of the leader's next_index, locking both
         * into a resend/reject ping-pong at network speed. Hint instead:
         *  - log shorter than prev  -> our last index
         *  - term conflict at prev  -> last index BEFORE the conflicting
         *                              term block in our log (leader walks
         *                              its own log down from there)
         */
        u64 hint = 0;
        ARaftEnt* pe = log_at(r, m->prev_idx);
        if (!pe){
            hint = a_raft_last_index(r);
        } else {
            u64 ci = m->prev_idx;
            while (ci > a_raft_first_index(r)){
                ARaftEnt* e2 = log_at(r, ci-1);
                if (!e2 || e2->term != pe->term) break;
                ci--;
            }
            hint = ci - 1;
        }
        ARMsg rep; memset(&rep,0,sizeof rep);
        rep.type = PM_APPEND_REP; rep.term = r->current_term; rep.reject = 1;
        rep.match = hint;
        if (a_debug){
            static u64 nrej = 0;
            if ((++nrej & 255)==0)
                fprintf(stderr, "[aerej] to=%u g%u from=%u prev=%llu:%llu hint=%llu mylast=%llu term=%llu\n",
                    r->cfg.self_id, r->cfg.group, src,
                    (unsigned long long)m->prev_idx, (unsigned long long)m->prev_term,
                    (unsigned long long)hint,
                    (unsigned long long)a_raft_last_index(r),
                    (unsigned long long)r->current_term);
        }
        send_to(r, src, &rep);
        return;
    }
    /* append entries (truncate conflicts) */
    u32 appended = 0;
    ARaftEnt batch[16]; u32 bn = 0;  /* alpha (pack-16): matches the frame */
    for (u32 i=0;i<m->n_ents;i++){
        const ARMsgEnt* me = &m->ents[i];
        if (me->index <= r->snap_idx){
            /* covered by the local snapshot — verify the boundary: the
             * cluster's entry AT snap_idx must carry snap_term. A snapshot
             * whose lineage diverged (a phantom commit snapshotted by an
             * isolated "quorum") fails here, is fail-stopped, and gets
             * wiped+resynced on restart. */
            if (me->index == r->snap_idx && me->term != r->snap_term){
                if (getenv("CHQDBG"))
                    fprintf(stderr, "[snapmismatch] node%u g%u: local snap=%llu:%llu vs cluster entry %llu:%llu — phantom snapshot\n",
                        r->cfg.self_id, r->cfg.group,
                        (unsigned long long)r->snap_idx, (unsigned long long)r->snap_term,
                        (unsigned long long)me->index, (unsigned long long)me->term);
                if (r->io.poison) r->io.poison(r->io.ctx, r->cfg.group);
                return;
            }
            continue;
        }
        ARaftEnt local; memset(&local, 0, sizeof local);
        local.term = me->term; local.index = me->index; local.type = me->type;
        local.n_ops = me->n_ops;
        for (u8 o=0;o<local.n_ops;o++) local.ops[o] = me->ops[o];
        local.cfg_n = me->cfg_n; local.cfg_old_n = me->cfg_old_n;
        for (u32 c=0;c<me->cfg_n;c++) local.cfg[c] = me->cfg[c];
        local.vlen = me->vlen;
        if (me->vlen) memcpy(local.vdata, m->vdata, me->vlen);
        ARaftEnt* ex = log_at(r, local.index);
        if (ex && ex->term == local.term) continue;    /* duplicate */
        if (ex){
            if (local.index <= r->commit_index){
                /* The cluster is replacing entries this node had APPLIED:
                 * only a phantom commit (quorum counted a lying ack, or a
                 * discarded membership epoch shrank the config) can explain
                 * it. The db already holds writes the cluster will never
                 * confirm. Fail-stop; the restart's replay-conflict reset
                 * wipes the group and the leader resyncs it. */
                if (getenv("CHQDBG"))
                    fprintf(stderr, "[badtrunc] node%u g%u: truncating APPLIED %llu (commit=%llu) — fail-stop\n",
                        r->cfg.self_id, r->cfg.group, (unsigned long long)local.index,
                        (unsigned long long)r->commit_index);
                if (r->io.poison) r->io.poison(r->io.ctx, r->cfg.group);
                return;
            }
            log_truncate_from(r, local.index); appended=0; bn=0; }  /* conflict */
        batch[bn++] = local; appended++;
        /* apply batch when full or last */
        if (bn==16 || i==m->n_ents-1){
            int prc = persist_entries(r, batch, bn);
            if (prc!=A_OK){
                /* THE B12 WEDGE, now fail-stop: this used to return
                 * silently — no reply, no poison — so a NOMEM follower
                 * transport-acked forever while the leader retransmitted
                 * the same batch and the cluster froze at a 4-entry
                 * commit gap for 12,000 pump rounds. Poison loudly; the
                 * node is lost and resynced, never wedged. No reply is
                 * sent: the leader sees the node die via the harness/
                 * transport and recovers it. */
                persist_fail_stop(r, prc);
                return;
            }
            for (u32 j=0;j<bn;j++){
                int lrc = log_push(r, &batch[j]);
                if (lrc!=A_OK){
                    /* durable but not in-memory: apply_committed would
                     * spin at the gap forever (applygap) — same silent
                     * wedge family. Fail-stop. */
                    persist_fail_stop(r, lrc);
                    return;
                }
            }
            bn = 0;
        }
    }
    u64 last = m->n_ents ? m->ents[m->n_ents-1].index : m->prev_idx;
    if (a_debug && appended){
        static u64 nacc = 0;
        if ((++nacc & 1023)==0)
            fprintf(stderr, "[aeacc] to=%u g%u from=%u prev=%llu:%llu n=%u e0=%llu:%llu elast=%llu mylast=%llu term=%llu\n",
                r->cfg.self_id, r->cfg.group, src,
                (unsigned long long)m->prev_idx, (unsigned long long)m->prev_term,
                m->n_ents, (unsigned long long)m->ents[0].index, (unsigned long long)m->ents[0].term,
                (unsigned long long)last, (unsigned long long)a_raft_last_index(r),
                (unsigned long long)r->current_term);
    }
    ARMsg rep; memset(&rep,0,sizeof rep);
    rep.type = PM_APPEND_REP; rep.term = r->current_term; rep.match = last; rep.reject = 0;
    send_to(r, src, &rep);
    /* the accepted batch (and its prev) is verified against THIS leader */
    if (last > r->match_leader) r->match_leader = last;
    if (m->commit > r->commit_index){
        /* B1 (v2.1.2): the leader's commit may only advance our commit over
         * the prefix VERIFIED against it (match_leader) — never over our own
         * log tail, which can hold a deposed leader's stale uncommitted
         * suffix. Clamping to last_index applied that suffix as committed:
         * a content fork at equal commit index that no watermark or
         * truncation guard can see (the entries match by index). */
        u64 lim = r->match_leader < a_raft_last_index(r)
                  ? r->match_leader : a_raft_last_index(r);
        u64 nc = m->commit < lim ? m->commit : lim;
        if (nc > r->commit_index){
            if (a_debug && nc - r->commit_index > 200)
                fprintf(stderr, "[commitjump] node%u g%u from=%llu to=%llu mylast=%llu\n",
                    r->cfg.self_id, r->cfg.group,
                    (unsigned long long)r->commit_index, (unsigned long long)nc,
                    (unsigned long long)a_raft_last_index(r));
            r->commit_index = nc; apply_committed(r);
        }
    }
}

/* AppendRep on the leader: rejects back next_index off (with the
 * snapshot fallback at the floor), accepts raise match_index, feed the
 * deny anchor, complete any in-flight read round, then advance commit
 * and pump this peer again while it has backlog. */
static void h_append_rep(ARaft* r, u32 src, const ARMsg* m){
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->state = RAFT_FOLLOWER; r->voted_for = UINT32_MAX;
        r->match_leader = r->commit_index;   /* new term: void old match */
        persist_meta(r);
        return;
    }
    if (m->term != r->current_term || r->state != RAFT_LEADER) return;
    if (m->reject){
        /* Backoff MUST make progress: hint = min(follower_hint, ni-1), and
         * if we are already at the log floor, fall back to the snapshot path
         * so a divergent follower gets resynchronized instead of a loop. */
        u64 ni = r->next_index[src];
        u64 hint = m->match + 1 < ni ? m->match + 1 : ni - 1;
        if (hint < a_raft_first_index(r)){
            hint = a_raft_first_index(r);
            if (hint >= ni)
                hint = ni > r->snap_idx ? r->snap_idx : 0;   /* force snapshot resync */
        }
        if (a_debug){
            static u64 nrr = 0;
            if ((++nrr & 255)==0)
                fprintf(stderr, "[aerr] leader=%u g%u from=%u match=%llu ni=%llu->%llu mylast=%llu term=%llu\n",
                    r->cfg.self_id, r->cfg.group, src,
                    (unsigned long long)m->match,
                    (unsigned long long)r->next_index[src], (unsigned long long)hint,
                    (unsigned long long)a_raft_last_index(r),
                    (unsigned long long)r->current_term);
        }
        r->next_index[src] = hint;
        r->sent_upto[src] = hint > 0 ? hint - 1 : 0;  /* retry from hint */
        send_append_or_snapshot(r, src);
    } else {
        if (m->match > r->match_index[src]) r->match_index[src] = m->match;
        if (m->match + 1 > r->next_index[src]) r->next_index[src] = m->match + 1;
        /* the acked frame is answered: the next send starts here (never
         * lower sent_upto on a duplicate/stale reply — a newer frame may
         * already be in flight) */
        if (r->next_index[src] > r->sent_upto[src])
            r->sent_upto[src] = r->next_index[src] - 1;
        /* alpha-consensus-01: the accept is the deny anchor's evidence
         * (see quorum_anchor_note); a fresh quorum of accepts re-arms the
         * leader's own vote-deny window. */
        r->ack_us[src] = r->env->now_us;
        quorum_anchor_note(r);
        /* A1 (alpha wave-1): the read round's barrier confirmation. An
         * accept with match >= ri_index can only be a reply to a message
         * that carried the barrier entry — a message this leader sent at
         * or after the round began (the index was allocated at begin) —
         * and a term-T accept certifies the follower had not moved past
         * term T when it processed it. On this wire the AppendRep payload
         * is term/match/reject only (no round id to echo), so the barrier
         * index IS the round identity: retransmitted or duplicated accepts
         * of it are idempotent, and stale replies to pre-round messages
         * carry match < ri_index and cannot confirm anything. */
        if (r->ri_index && m->match >= r->ri_index){
            r->ri_acked[src/32] |= 1u << (src%32);
            if (!r->ri_confirmed && ri_quorum(r)){
                r->ri_confirmed = 1;
                /* the round doubles as the lease renewal: every acking
                 * follower pushed its election deadline while processing
                 * the barrier AppendReq at this term, so no election can
                 * complete before (accept time + election_us) — enforced
                 * by the h_vote_req deny: a voter inside its pushed
                 * window neither grants nor adopts a challenger's claimed
                 * term. The enforcing voters include the LEADER itself
                 * (alpha-consensus-01): this confirm's completing accept
                 * just re-armed quorum_seen_us, so the leader denies
                 * until (confirm time + election_us) — and since every
                 * barrier accept arrived at or after the barrier's
                 * propose time, the whole acking quorum {leader +
                 * followers} denies past ri_begin_t + election_us >
                 * lease_until. A challenger quorum must intersect that
                 * set, so no election completes inside the lease window
                 * in any group size. Basing the lease on the barrier's
                 * PROPOSE time (<= every accept time) keeps it
                 * conservative. */
                if (r->lease_ttl){
                    u64 until = r->ri_begin_t + r->lease_ttl;
                    if (r->lease_until < until) r->lease_until = until;
                }
                if (getenv("A_RIDBG"))
                    fprintf(stderr, "[ri] node%u g%u round confirmed barrier=%llu at t=%llu (lease_until=%llu)\n",
                        r->cfg.self_id, r->cfg.group,
                        (unsigned long long)r->ri_index,
                        (unsigned long long)r->env->now_us,
                        (unsigned long long)r->lease_until);
            }
        }
        advance_commit(r);
        if (r->next_index[src] <= a_raft_last_index(r)) send_append_or_snapshot(r, src);
    }
}

/* InstallSnapshot chunk on the follower: reject stale snapshots with the
 * abort marker, assemble chunks strictly at the acked offset (a dropped
 * chunk makes the leader resend from OUR true offset), and only a fully
 * assembled + installed snapshot may move snap_idx and clear
 * resync_needed — reinstated members vote again. */
static void h_snap_req(ARaft* r, u32 src, const ARMsg* m){
    if (m->term < r->current_term) return;
    if (m->term > r->current_term){
        r->current_term = m->term;
        r->state = RAFT_FOLLOWER; r->voted_for = UINT32_MAX;
        r->match_leader = r->commit_index;   /* new term: void old match */
        persist_meta(r);
    }
    r->state = RAFT_FOLLOWER; r->leader_hint = src;
    if (m->snap_last_idx < r->commit_index){
        /* stale snapshot: we are AHEAD of it. Silently dropping made the
         * leader re-stream chunk 0 forever (window-clogging livelock).
         * Reply with an abort marker so the leader falls back to entries. */
        ARMsg rep; memset(&rep,0,sizeof rep);
        rep.type = PM_SNAP_REP; rep.term = r->current_term;
        rep.snap_off = ~(u64)0;   /* abort */
        send_to(r, src, &rep);
        return;
    }
    /* cluster accumulates chunks; A_OK only when the full snapshot is assembled */
    u64 next_off = m->snap_off + m->snap_len;
    int rc = r->io.snapshot_install(r->io.ctx, m, &next_off);
    if (getenv("CHQDBG") && rc==A_OK)
        fprintf(stderr, "[snapinstall] node%u g%u: snap=%llu:%llu mycommit=%llu myapplied=%llu\n",
            r->cfg.self_id, r->cfg.group,
            (unsigned long long)m->snap_last_idx, (unsigned long long)m->snap_last_term,
            (unsigned long long)r->commit_index, (unsigned long long)r->last_applied);
    if (rc == A_OK){
        r->snap_idx = m->snap_last_idx;
        r->snap_term = m->snap_last_term;
        r->log_n = 0;
        log_pages_trim(r, 0);   /* the installed snapshot replaces the log */
        r->resync_needed = 0;   /* group data reinstated: full member again */
        r->match_leader = m->snap_last_idx;   /* snapshot = verified state */
        if (r->commit_index < m->snap_last_idx) r->commit_index = m->snap_last_idx;
        if (r->last_applied < m->snap_last_idx) r->last_applied = m->snap_last_idx;
        persist_meta(r);
    }
    /* ack the ASSEMBLED offset, never a blind advance: acking past a dropped
     * chunk (send-BUSY skips) wedged followers that could never complete the
     * snapshot — with kills every second the cluster eventually lost every
     * catch-up path and stopped committing. */
    ARMsg rep; memset(&rep,0,sizeof rep);
    rep.type = PM_SNAP_REP; rep.term = r->current_term;
    rep.snap_off = next_off;
    send_to(r, src, &rep);
}

/* SnapshotAck on the leader: advance this peer's stream offset (the
 * abort marker flips it back to entry replication), then stream the
 * next chunk — the receiver paces the whole install. */
static void h_snap_rep(ARaft* r, u32 src, const ARMsg* m){
    if (m->term != r->current_term || r->state != RAFT_LEADER) return;
    if (m->snap_off == ~(u64)0){
        /* follower is ahead of our snapshot: switch to entry replication
         * (and release the stream slot — the abort path) */
        r->snap_off[src] = 0;
        r->snap_open[src] = 0;
        r->next_index[src] = a_raft_first_index(r);
        r->sent_upto[src] = r->next_index[src] - 1;
        send_append_or_snapshot(r, src);
        return;
    }
    r->snap_off[src] = m->snap_off;
    send_append_or_snapshot(r, src);
}

/* Dispatch one decoded message. The clock is noted first — the lease
 * fail-safe observes at every message boundary, not just ticks. */
void a_raft_handle(ARaft* r, u32 src, const ARMsg* m){
    raft_clock_note(r);   /* A1: lease fail-safe — clock-step detection */
    if (getenv("ARAFT_DEBUG"))
        fprintf(stderr, "[node%u g%u t%llu] recv %s from %u term=%llu state=%d prev=%llu n=%u first=%llu:%llu\n",
            r->cfg.self_id, r->cfg.group, (unsigned long long)r->env->now_us,
            m->type==PM_VOTE_REQ?"VOTE_REQ":m->type==PM_VOTE_REP?"VOTE_REP":
            m->type==PM_APPEND_REQ?"APP_REQ":m->type==PM_APPEND_REP?"APP_REP":"?",
            src, (unsigned long long)m->term, r->state,
            (unsigned long long)m->prev_idx, m->n_ents,
            m->n_ents?(unsigned long long)m->ents[0].index:0ull,
            m->n_ents?(unsigned long long)m->ents[0].term:0ull);
    switch (m->type){
        case PM_VOTE_REQ:   h_vote_req(r, src, m);   break;
        case PM_VOTE_REP:   h_vote_rep(r, src, m);   break;
        case PM_PREVOTE_REQ: h_prevote_req(r, src, m); break;   /* 0.0.2 A1 */
        case PM_PREVOTE_REP: h_prevote_rep(r, src, m); break;   /* 0.0.2 A1 */
        case PM_TIMEOUT_NOW: h_timeout_now(r, src, m); break;   /* 0.0.2 A2 */
        case PM_APPEND_REQ: h_append_req(r, src, m); break;
        case PM_APPEND_REP:  h_append_rep(r, src, m); break;
        case PM_SNAP_REQ:   h_snap_req(r, src, m);   break;
        case PM_SNAP_REP:   h_snap_rep(r, src, m);   break;
        default: break;
    }
}

/* ---------- proposals / membership ---------- */
/* The one propose path for every leader-originated entry: durable
 * (staged or flushing per the io contract), in-memory push, replicate,
 * then advance (the B15 single-node self-match driver). Every failure
 * fail-stops and steps the leader down — a leader that cannot persist
 * its own entry is dead. */
static int propose_entry(ARaft* r, ARaftEnt* e){
    /* alpha (group-persist): the STAGED append — no flush here. The
     * barrier lands in advance_commit before commit may pass the entry;
     * a leader crash before that flush loses only never-acked entries
     * (a legal gap). The old per-propose flush turned every client op
     * into its own fdatasync: on the spinning-disk m3 leg (and the
     * Part-E replicated-write bench) the flush tails, not the pipeline,
     * set the latency budget.
     *
     * io-contract back-compat: a constructor that predates the staged
     * hooks (direct-raft harnesses like test_cluster_vals wire only
     * persist_entries) keeps the FLUSHING form — every entry durable at
     * propose, byte-identical with the old behavior. */
    int prc;
    if (r->io.persist_staged){
        prc = r->io.persist_staged(r->io.ctx, e, 1);
        if (prc==A_OK && e->index > r->staged_top) r->staged_top = e->index;
    } else {
        prc = persist_entries(r, e, 1);
    }
    if (prc!=A_OK){
        /* fail-stop (B12): returning the error alone left a leader that
         * could not persist alive and accepting — every client submit
         * failing, every flight TTL-aborting, the leader wedged in
         * place with no signal. Poison loudly and step down. */
        persist_fail_stop(r, prc);
        r->state = RAFT_FOLLOWER;
        return A_ERR_IO;
    }
    int rc = log_push(r, e);
    if (rc!=A_OK){
        persist_fail_stop(r, rc);
        r->state = RAFT_FOLLOWER;
        return A_ERR_IO;
    }
    leader_replicate_all(r);
    advance_commit(r);   /* B15: single-node self-match is quorum */
    return rc==A_OK ? A_OK : rc;
}

int a_raft_propose(ARaft* r, const AWalOp* ops, u32 n_ops){
    if (r->state != RAFT_LEADER) return A_ERR_BUSY;
    if (r->transfer_to) return A_ERR_BUSY;   /* 0.0.2 A2: the drain —
                                              * client entries refuse
                                              * while the handoff is in
                                              * flight; in-flight entries
                                              * keep committing and the
                                              * clients' redirects land
                                              * at the successor */
    ARaftEnt e; memset(&e,0,sizeof e);
    e.type = ENT_NORMAL;
    e.n_ops = (u8)n_ops;
    for (u32 i=0;i<n_ops;i++) e.ops[i] = ops[i];
    e.term = r->current_term; e.index = a_raft_last_index(r)+1;
    if (getenv("CHQDBG")){
        static u64 kw; static int kw_init;
        if (!kw_init){ const char* ks = getenv("KWATCH"); kw = ks ? strtoull(ks,NULL,10) : (u64)-1; kw_init = 1; }
        for (u32 i=0;i<n_ops;i++)
            if (ops[i].k==kw && ops[i].op!=AWAL_NOOP)
                fprintf(stderr, "[k90prop] node%u g%u idx=%llu term=%llu op=%u v=%llu cli=%u req=%llu\n",
                    r->cfg.self_id, r->cfg.group,
                    (unsigned long long)e.index, (unsigned long long)e.term,
                    ops[i].op, (unsigned long long)ops[i].v,
                    ops[i].client, (unsigned long long)ops[i].req);
    }
    return propose_entry(r, &e);
}

int a_raft_propose_v(ARaft* r, const AWalOp* ops, u32 n_ops,
                     const void* v, u32 vlen){
    if (r->state != RAFT_LEADER) return A_ERR_BUSY;
    if (r->transfer_to) return A_ERR_BUSY;   /* 0.0.2 A2: the drain */
    if (!v || !vlen || vlen > A_MAX_VLEN || n_ops != 1) return A_ERR_TOOBIG;
    ARaftEnt e; memset(&e,0,sizeof e);
    e.type = ENT_NORMAL;
    e.n_ops = 1;
    e.ops[0] = ops[0];
    e.term = r->current_term; e.index = a_raft_last_index(r)+1;
    e.vlen = vlen;
    memcpy(e.vdata, v, vlen);
    return propose_entry(r, &e);
}

/* ---------- A1 (alpha wave-1): the off-log read path ------------------
 * ReadIndex (one confirm round per read BATCH) + the leader lease. The
 * full protocol contract is documented at the enum in include/raft.h;
 * the load-bearing invariants live here:
 *   1. A round is opened only by a term-established leader (commit >=
 *      term_ready_idx): before that the applied db is the stale durable
 *      world (the B1 v2.1.2 law) and the log-path read is used instead
 *      (its own commit establishes the term and serves the read).
 *   2. The barrier entry is proposed through the same fail-stop propose
 *      path as every other entry (B12): a leader that cannot persist it
 *      is dead, not slow.
 *   3. Quorum for the round is the same joint-consensus quorum that
 *      commits entries (both majorities when joint).
 *   4. Reads serve only after commit_index AND last_applied have reached
 *      the barrier index — from the fully applied state at the
 *      confirmed point.
 *   5. The lease never crosses a term or a clock step: a fresh term
 *      resets it, a backward clock observation or a timer fire beyond
 *      A_RAFT_CLOCK_SLOP_US breaks it on the spot (fail-safe law), and
 *      the TTL is clamped below the followers' earliest possible
 *      election window minus the skew/observation margin. */

static int ri_quorum(ARaft* r){
    u32 n = 0;
    for (u32 i=0;i<r->cfgs.a.n;i++){
        u32 id = r->cfgs.a.ids[i];
        if ((r->ri_acked[id/32] >> (id%32)) & 1) n++;
    }
    if (n < a_raft_quorum_of(&r->cfgs.a)) return 0;
    if (r->cfgs.joint){
        u32 m = 0;
        for (u32 i=0;i<r->cfgs.b.n;i++){
            u32 id = r->cfgs.b.ids[i];
            if ((r->ri_acked[id/32] >> (id%32)) & 1) m++;
        }
        if (m < a_raft_quorum_of(&r->cfgs.b)) return 0;
    }
    return 1;
}

static int single_member_leader(ARaft* r){
    /* the degenerate quorum-of-self: this node is the only voter, so no
     * competing candidate exists and any term change arrives as a
     * message that steps the raft down synchronously BEFORE the next
     * read can check leadership. Joint configs always take the round. */
    return !r->cfgs.joint && r->cfgs.a.n==1 &&
           r->cfgs.a.ids[0]==r->cfg.self_id;
}

static int term_ready(ARaft* r){
    return r->state==RAFT_LEADER &&
           r->commit_index >= r->term_ready_idx &&
           r->last_applied >= r->term_ready_idx;
}

static void raft_clock_note(ARaft* r){
    /* FAIL-SAFE LAW (lease): the leader's clock stepping backward makes
     * the lease's remaining window unprovable — the lease reads as
     * longer than real time has granted. Break it; the next read
     * re-opens a confirm round (ReadIndex is clock-free). Forward steps
     * only shorten the real window and are safe. */
    u64 now = r->env->now_us;
    if (r->clock_last && now < r->clock_last){
        if (r->lease_until){
            if (getenv("A_RIDBG"))
                fprintf(stderr, "[ri] node%u g%u clock backward %llu -> %llu: lease broken\n",
                    r->cfg.self_id, r->cfg.group,
                    (unsigned long long)r->clock_last, (unsigned long long)now);
            r->lease_until = 0;
        }
    }
    r->clock_last = now;
}

/* THE A1 CHAOS-GATE VERDICT (the 13-seed battery — 1..12 + 31337 — both
 * modes, scope note 5): the seed-2 (3 violations) and seed-7 (11) lease-
 * leg failures were FORENSICALLY EXONERATED — not stale reads. All 14
 * were checker fold artifacts, three roots in check.c's retained-write
 * machinery: (1) the possibly-final filter dropped any acked write
 * superseded by a later acked write — unsound while the successor can
 * be a lying-drive phantom the lost-ack demotion later excuses (the
 * demote machinery lost the evidence it needed); (2) the baseline's
 * in-place update mutated a record that was also a live candidate
 * (aliasing); (3) the psyn slot refill aliased its own sources (the
 * previous fold's slots ARE this fold's candidates). The reads
 * themselves returned the post-truncation durable cluster state every
 * time (the phantom lineage's [badtrunc] replacement proves the
 * "acked" probe writes were never durable; no reader anywhere observed
 * them). With the fold fixed, the lease leg passes at ZERO across the
 * battery, and the engine default is ON (election_us - margin). The
 * h_vote_req deny (§3.6.2) closes the one real hole the forensic found
 * in the lease proof: mid-lease instant vote grants. ReadIndex alone
 * stays the always-correct fallback; a lease it cannot prove unexpired
 * never serves. */
static int a1_lease_default_on(void){ return 1; }

static u64 resolve_lease_ttl(u64 req, u64 election_us, u64 max_skew_us){
    u64 ttl;
    if (req == 1) return 0;                     /* explicit OFF */
    if (req == 0) ttl = a1_lease_default_on() ? election_us : 0;
    else          ttl = req;
    /* 0.0.2 item 42 (THE SKEW BOUND LAW): the margin now carries the
     * declared skew bound — a follower skewed +S challenges S earlier
     * in real time, so the provable window shrinks by exactly S. When
     * the declared skew meets the election window the clamp resolves
     * to zero and the lease turns itself off: the fallback is
     * arithmetic, not a toggle. */
    u64 margin = A_RAFT_LEASE_MARGIN_US + max_skew_us;
    if (election_us <= margin) return 0;
    u64 cap = election_us - margin;
    return ttl <= cap ? ttl : cap;
}

int a_raft_read_lease_valid(ARaft* r){
    raft_clock_note(r);
    if (!r->lease_ttl || !r->lease_until) return 0;
    if (!term_ready(r)) return 0;
    return r->env->now_us < r->lease_until;
}

int a_raft_read_begin(ARaft* r){
    raft_clock_note(r);
    if (r->state != RAFT_LEADER || r->resync_needed)
        return A_RAFT_READ_FALLBACK;
    if (!term_ready(r))
        return A_RAFT_READ_FALLBACK;
    if (r->ri_index)
        return A_RAFT_READ_ROUND;      /* join the in-flight batch */
    if (a_raft_read_lease_valid(r))
        return A_RAFT_READ_SERVE;      /* lease proven unexpired */
    if (single_member_leader(r))
        return A_RAFT_READ_SERVE;      /* the confirm round degenerates:
                                         * quorum-of-self is a local check */
    /* open the round: the barrier entry's freshly-allocated index is the
     * round id (see h_append_rep). */
    ARaftEnt e; memset(&e,0,sizeof e);
    e.type = ENT_NORMAL; e.n_ops = 0;  /* the become_leader no-op shape:
                                         * applies as a pure barrier */
    e.term = r->current_term;
    e.index = a_raft_last_index(r) + 1;
    int prc = propose_entry(r, &e);    /* persist + replicate + commit
                                        * (fail-stop inside: a leader that
                                        * cannot persist the barrier is
                                        * dead, not slow) */
    if (prc != A_OK) return A_RAFT_READ_FALLBACK;
    /* alpha (the read path's latency law): flush the barrier EAGERLY.
     * The round's serial path is otherwise two flushes back to back —
     * the follower's durability flush for its accept, then the leader's
     * own-copy flush before commit may pass the barrier — and on slow
     * storage each costs a flush tail. Flushing here runs the leader's
     * half IN PARALLEL with the follower's (the replicate above already
     * sent the frame), so the round waits on one flush, not two. Write
     * traffic keeps the staged path (throughput); only the
     * latency-critical barrier pays the eager flush. */
    if (r->io.persist_commit && e.index > r->durable_upto){
        if (r->io.persist_commit(r->io.ctx)!=A_OK) return A_RAFT_READ_FALLBACK;
        r->durable_upto = e.index;
        if (r->staged_top < r->durable_upto) r->staged_top = r->durable_upto;
    }
    r->ri_index = e.index;
    r->ri_term = e.term;
    r->ri_begin_t = r->env->now_us;
    r->ri_confirmed = 0;
    memset(r->ri_acked, 0, sizeof r->ri_acked);
    r->ri_acked[r->cfg.self_id/32] |= 1u << (r->cfg.self_id%32);
    r->ri_rounds++;
    if (getenv("A_RIDBG"))
        fprintf(stderr, "[ri] node%u g%u round opened barrier=%llu (t=%llu)\n",
            r->cfg.self_id, r->cfg.group, (unsigned long long)r->ri_index,
            (unsigned long long)r->ri_begin_t);
    return A_RAFT_READ_ROUND;
}

int a_raft_read_confirm(ARaft* r, u64* read_index){
    if (!r->ri_index) return -1;
    if (r->state != RAFT_LEADER || r->ri_term != r->current_term) return -1;
    if (!r->ri_confirmed) return 0;
    /* the mission's law: the reply (match) was >= the barrier, and the
     * round is servable only once commit has ADVANCED to that point —
     * serve from the applied state at the confirmed index. */
    if (r->commit_index < r->ri_index || r->last_applied < r->ri_index)
        return 0;
    *read_index = r->ri_index;
    return 1;
}

void a_raft_read_close(ARaft* r){
    r->ri_index = 0;
    r->ri_confirmed = 0;
}

/* ============ 0.0.2 item 39: membership 2.0 ==========================
 * THE SINGLE-SERVER CHANGE ALGORITHM (Ongaro §4.2.2-4.2.3, the
 * dissertation's own recommendation for the exposed API): one config
 * entry carrying C_new ALONE (cfg_old_n = 0) — no joint consensus, no
 * two-phase window. THE SAFETY ARGUMENT: any two majorities of
 * configurations that differ by ONE SERVER intersect (the common
 * server cannot vote in both terms' elections), so a single-server
 * change can never split-brain an election or a commit — the joint
 * machinery the alpha carried for every change is only REQUIRED for
 * multi-server changes, which this API has never exposed. It remains
 * in apply_config_entry purely to REPLAY historical joint entries in
 * old WALs (the format is unchanged: an entry with cfg_old_n > 0
 * still enters the joint state on apply, and the phase-2 driver in
 * apply_committed still collapses it).
 *
 * THE CATCH-UP LAW (§4.2.3's operational half — what the joint window
 * used to buy, bought cheaper): a voter must not enter the quorum
 * COLD. a_raft_add_learner streams entries/snapshots to the joining
 * node with NO quorum counting it (learners never vote, never
 * campaign, never match-count); a_raft_promote_learner refuses until
 * the learner trails the log head by at most A_LEARNER_PROMOTE_LAG,
 * and the promote is the single-server entry below. Under load the
 * old direct-add froze commits for the whole catch-up (a 3->4 add
 * needs the new voter's ack for every entry from the moment the
 * config entry commits); the learner path commits THROUGH the
 * catch-up and the promote is a no-stall event. */

int a_raft_add_learner(ARaft* r, u32 node_id){
    if (r->state != RAFT_LEADER) return A_ERR_BUSY;
    if (a_raft_in_config(r, node_id)) return A_OK;   /* already a voter */
    if (node_id >= A_MAX_NODES) return A_ERR_IO;
    if (!member_has(&r->learners, node_id)){
        if (r->learners.n >= A_MAX_NODES) return A_ERR_TOOBIG;
        r->learners.ids[r->learners.n++] = node_id;
        /* cold-start the replication state exactly like a fresh leader
         * would: next_index at the log head (the reject backoff and the
         * snapshot path resync from there), match zero */
        r->next_index[node_id] = a_raft_last_index(r)+1;
        r->match_index[node_id] = 0;
        r->sent_upto[node_id] = 0;
        r->snap_off[node_id] = 0;
    }
    return A_OK;
}

int a_raft_learner_caught_up(ARaft* r, u32 node_id){
    if (!member_has(&r->learners, node_id)) return 0;
    return a_raft_last_index(r) <= r->match_index[node_id] + A_LEARNER_PROMOTE_LAG;
}

int a_raft_promote_learner(ARaft* r, u32 node_id){
    if (r->state != RAFT_LEADER) return A_ERR_BUSY;
    if (!member_has(&r->learners, node_id)) return A_ERR_IO;
    if (!a_raft_learner_caught_up(r, node_id)) return A_ERR_BUSY;
    int rc = a_raft_change_member(r, node_id, 1);
    if (rc == A_OK){
        /* the promoted voter leaves the learner list: config membership
         * now drives its replication (leader_replicate_all's dedup would
         * cover the overlap, but the clean state is one list) */
        u32 w=0;
        for (u32 i=0;i<r->learners.n;i++)
            if (r->learners.ids[i]!=node_id) r->learners.ids[w++]=r->learners.ids[i];
        r->learners.n = w;
    }
    return rc;
}

/* THE membership change (0.0.2 item 39: the single-server form). The
 * leader proposes ONE entry carrying C_new alone; add and remove ride
 * it; the fail-stop propose discipline is unchanged. */
int a_raft_change_member(ARaft* r, u32 node_id, int add){
    if (r->state != RAFT_LEADER) return A_ERR_BUSY;
    if (r->cfgs.joint) return A_ERR_BUSY;
    ARaftMember neu = r->cfgs.a;
    if (add){
        if (member_has(&neu, node_id)) return A_OK;
        if (neu.n >= A_MAX_NODES) return A_ERR_TOOBIG;
        neu.ids[neu.n++] = node_id;
    } else {
        if (!member_has(&neu, node_id)) return A_OK;
        u32 w=0;
        for (u32 i=0;i<neu.n;i++) if (neu.ids[i]!=node_id) neu.ids[w++] = neu.ids[i];
        neu.n = w;
    }
    ARaftEnt e; memset(&e,0,sizeof e);
    e.type = ENT_CONFIG;
    /* THE SINGLE-SERVER ENTRY: C_new alone, cfg_old_n = 0 — the apply
     * path's collapse arm (apply_config_entry's phase-2 branch) handles
     * it identically to a historical joint collapse: one entry, no
     * joint window, both majorities never required. */
    e.cfg_old_n = 0;
    u32 c=0;
    for (u32 i=0;i<neu.n;i++) e.cfg[c++] = neu.ids[i];
    e.cfg_n = c;
    e.term = r->current_term; e.index = a_raft_last_index(r)+1;
    {
        int prc = persist_entries(r, &e, 1);
        if (prc!=A_OK){
            persist_fail_stop(r, prc);
            r->state = RAFT_FOLLOWER;
            return A_ERR_IO;
        }
        int rc = log_push(r, &e);
        if (rc!=A_OK){
            persist_fail_stop(r, rc);
            r->state = RAFT_FOLLOWER;
            return A_ERR_IO;
        }
        leader_replicate_all(r);
        advance_commit(r);   /* B15: config change commits on self-match */
        return A_OK;
    }
}

/* ---------- 0.0.2 A2: leadership transfer (the planned handoff) ------
 * The graceful-drain fast path: instead of waiting out an election
 * timeout on shutdown/maintenance, the leader CHOOSES its successor,
 * drains client proposals, and hands the term over in one round trip
 * — the successor's election is pre-approved (the deny exception) and
 * fires the moment it is caught up. Liveness over ceremony: a transfer
 * that cannot complete inside one election window aborts and the
 * leader resumes serving. */
static void maybe_fire_transfer(ARaft* r){
    if (!r->transfer_to || r->state != RAFT_LEADER) return;
    if (r->match_index[r->transfer_to] >= a_raft_last_index(r)){
        ARMsg m; memset(&m,0,sizeof m);
        m.type = PM_TIMEOUT_NOW; m.term = r->current_term;
        send_to(r, r->transfer_to, &m);
        /* transfer_to stays set: the vote-deny exception must hold until
         * the successor's higher term arrives (or the deadline aborts) */
    } else {
        /* accelerate the catch-up: the successor must be at the log head
         * before the handoff fires — an election it would lose (or win
         * stale) is not a transfer */
        send_append_or_snapshot(r, r->transfer_to);
    }
}

int a_raft_transfer_leadership(ARaft* r, u32 to){
    if (r->state != RAFT_LEADER) return A_ERR_BUSY;
    if (r->transfer_to) return A_ERR_BUSY;          /* one at a time */
    if (to == r->cfg.self_id || !a_raft_in_config(r, to)) return A_ERR_IO;
    if (!member_has(&r->cfgs.a, to) && !(r->cfgs.joint && member_has(&r->cfgs.b, to)))
        return A_ERR_IO;
    r->transfer_to = to;
    r->transfer_deadline = r->env->now_us + r->cfg.election_us;
    maybe_fire_transfer(r);
    return A_OK;
}

/* ---------- timer driver ---------- */
/* The self-re-arming periodic tick: leaders heartbeat + drive commit,
 * voters campaign at their deadline, learners stay quiet. The lease
 * fail-safe below breaks the lease when the observed fire time exceeds
 * the scheduled target by more than scheduling slop. */
static void raft_timer_cb(void* self, u64 now){
    ARaft* r = (ARaft*)self;
    if (getenv("TICKDBG") && r->cfg.group==0)
        fprintf(stderr, "[t=%llu node%u g%u TICK state=%d deadline=%llu\n",
            (unsigned long long)now, r->cfg.self_id, r->cfg.group, r->state,
            (unsigned long long)r->election_deadline);
    /* A1 FAIL-SAFE LAW (lease): the tick chain schedules its own fire
     * time; a fire observed far beyond it means the clock stepped
     * forward by more than scheduling slop — the lease window computed
     * on the old clock reading is unprovable. Break the lease; the next
     * read re-opens a confirm round. (Backward steps are caught by
     * raft_clock_note at every message/tick observation.) */
    raft_clock_note(r);
    if (r->lease_until && r->timer_target &&
        now > r->timer_target + A_RAFT_CLOCK_SLOP_US){
        if (getenv("A_RIDBG"))
            fprintf(stderr, "[ri] node%u g%u timer fire %llu beyond target+slop %llu: lease broken\n",
                r->cfg.self_id, r->cfg.group,
                (unsigned long long)now,
                (unsigned long long)(r->timer_target + A_RAFT_CLOCK_SLOP_US));
        r->lease_until = 0;
    }
    if (r->state == RAFT_LEADER){
        /* 0.0.2 A1 (CHECK-QUORUM): a leader that cannot re-prove a
         * quorum within one election_us stops denying challengers (the
         * alpha-consensus-01 anchor's passive half — the deny windows
         * in h_vote_req/h_prevote_req expire with it), and a leader in
         * TOTAL darkness — no raft accept from ANY other member for
         * TWO election windows — steps down on its own.
         *
         * THE EVIDENCE BOUND (the rejoin-gate forensic, seed 1): the
         * naive Ongaro form (step down when the quorum ANCHOR is one
         * election_us stale) misfires on this transport, because the
         * anchor's evidence is per-member raft accepts, and the
         * per-pair streams go into congestion crawls between HEALTHY
         * peers (cwnd pinned at 4 by RTO decreases under the 2% drop
         * schedule; accept gaps of 0.5-1.3s measured with the windows
         * otherwise flowing) — anchor staleness alone fired twice on
         * a healthy cluster, and each deposition fed the election
         * into the same crawl: a 26-second leaderless vacuum on a
         * 4-of-5-live group. The A/B (stepdown disabled, pre-vote
         * alone) held every seat and committed through both partition
         * phases. So the ACTIVE half demands evidence that no
         * congestion trace showed: TOTAL darkness — every member's
         * last accept older than 2x election_us. A single live
         * accept stream proves the leader is reachable and its
         * heartbeats are flowing; deposing it then is pure churn. A
         * real partition (the phase-B leader bomb) goes fully dark at
         * once — the rule fires within one second of it, the healthy
         * majority replaces the leader, and the rejoiner's flat term
         * lets it follow the replacement home. The lease is provably
         * already dead at that point (the confirm that grants a lease
         * re-arms the same evidence), but it is broken explicitly —
         * the fail-safe law never depends on a proof nobody re-checks.
         * Single-member groups are exempt: their leader IS the quorum
         * (the B15 self-election law) and never steps down. */
        if (!single_member_leader(r) && r->quorum_seen_us){
            int any_fresh = 0;
            for (u32 i=0;i<r->cfgs.a.n && !any_fresh;i++){
                u32 id = r->cfgs.a.ids[i];
                if (id != r->cfg.self_id && r->ack_us[id] &&
                    now - r->ack_us[id] < 2*r->cfg.election_us)
                    any_fresh = 1;
            }
            if (r->cfgs.joint && !any_fresh){
                for (u32 i=0;i<r->cfgs.b.n && !any_fresh;i++){
                    u32 id = r->cfgs.b.ids[i];
                    if (id != r->cfg.self_id && r->ack_us[id] &&
                        now - r->ack_us[id] < 2*r->cfg.election_us)
                        any_fresh = 1;
                }
            }
            if (!any_fresh && now >= r->quorum_seen_us + 2*r->cfg.election_us){
                if (getenv("TERMDBG")){
                    fprintf(stderr, "[t=%llu node%u g%u] CHECK-QUORUM stepdown (total darkness; anchor=%llu)\n",
                        (unsigned long long)now, r->cfg.self_id, r->cfg.group,
                        (unsigned long long)r->quorum_seen_us);
                    for (u32 i=0;i<r->cfgs.a.n;i++){
                        u32 id = r->cfgs.a.ids[i];
                        fprintf(stderr, "    member %u: ack_age=%lld us\n", id,
                            id==r->cfg.self_id ? -1ll :
                            (r->ack_us[id] ? (long long)(now - r->ack_us[id]) : -1ll));
                    }
                }
                r->state = RAFT_FOLLOWER;
                r->leader_hint = UINT32_MAX;
                r->lease_until = 0;      /* fail-safe: already provably dead,
                                     * broken explicitly */
                r->ri_index = 0;         /* the in-flight read round dies with
                                     * the leadership (pump drains via -1) */
                r->ri_confirmed = 0;
                push_election_deadline(r);
                /* no persist: term, vote, commit hint, config, snapshot —
                 * none moved. State lives in memory; the next higher-term
                 * message would have stepped us down the same way. */
            }
        }
    }
    if (r->state == RAFT_LEADER){
        leader_replicate_all_ex(r, 1);   /* the heartbeat retransmit */
        advance_commit(r);   /* B15: the lone-leader commit driver */
        /* 0.0.2 A2: drive the pending transfer (catch-up acceleration
         * + the fired handoff), and abort a transfer that outlives its
         * window — a successor that cannot reach the log head in one
         * election_us is not getting the seat; the leader resumes */
        if (r->transfer_to){
            if (now >= r->transfer_deadline){
                r->transfer_to = 0;   /* abort: resume serving clients */
            } else {
                maybe_fire_transfer(r);
            }
        }
    } else if (now >= r->election_deadline && is_voter(r)){
        /* 0.0.2 A1: the pre-vote ladder. FOLLOWER at its deadline opens
         * a disposable round; a CANDIDATE whose real election split-
         * voted (or whose quorum died mid-round) does NOT bump its term
         * again the old way — it re-enters through the pre-vote gate,
         * so a persistent minority can never inflate the term by
         * retrying (the split-vote storm the pre-amendment code
         * re-created on every divided cluster); a PRE_CANDIDATE whose
         * round expired re-sends it (fresh tally, same prospective
         * term — term stays flat for the whole retry loop). */
        start_prevote(r);
    } else if (now >= r->election_deadline){
        push_election_deadline(r);   /* learner: stay quiet */
    }
    schedule_timer(r);
}

void a_raft_tick(ARaft* r, u64 now){
    a_timers_run_due(r->timers, now);
}

/* ---------- lifecycle ---------- */
/* Fresh raft from recovered state. The RNG seed folds (self_id, group,
 * term) so every node's election spreads differ deterministically — the
 * sim's bit-identical replays depend on the draws below never changing.
 * Callers hand off timers afterwards (cluster.c shares one node heap). */
void a_raft_init(ARaft* r, AEnv* env, const ARaftCfg* cfg, ARaftIO io,
                 u64 term, u32 voted_for, u64 commit_hint, u64 snap_idx, u64 snap_term,
                 const ARaftCfgSet* cfgs){
    memset(r, 0, sizeof *r);
    r->env = env; r->cfg = *cfg; r->io = io;
    r->rng = (ARng*)calloc(1,sizeof(ARng));
    *r->rng = a_rng_seed(0xA7ec7000ull ^ ((u64)cfg->self_id*0x9e3779b1ull) ^ ((u64)cfg->group*0x85ebca6bull) ^ term, cfg->group+1);
    r->timers = a_timers_new();
    r->timers_owned = 1;
    r->current_term = term;
    r->voted_for = voted_for;
    r->commit_index = commit_hint;
    r->last_applied = commit_hint;
    r->match_leader = commit_hint;   /* durable prefix: verified at open */
    if (getenv("CHQDBG"))
        fprintf(stderr, "[applyinit] node%u g%u: last_applied=%llu commit=%llu snap=%llu\n",
            r->cfg.self_id, r->cfg.group,
            (unsigned long long)r->last_applied, (unsigned long long)r->commit_index,
            (unsigned long long)r->snap_idx);
    r->snap_idx = snap_idx;
    r->snap_term = snap_term;
    r->cfgs = *cfgs;
    r->state = RAFT_FOLLOWER;
    r->leader_hint = UINT32_MAX;
    /* A1: resolve the lease TTL once (cfg semantics documented in
     * include/raft.h: 0 = engine default, 1 = off, N = that TTL; the
     * clamp keeps every granted lease inside the followers' earliest
     * possible election window minus the skew/observation margin). */
    r->lease_ttl = resolve_lease_ttl(cfg->lease_ttl_us, cfg->election_us,
                               cfg->max_skew_us);   /* 0.0.2 item 42: the
                                                      * declared skew bound rides
                                                      * the clamp */
}

int a_raft_load_entry(ARaft* r, const ARaftEnt* e){
    if (e->index <= r->snap_idx) return A_OK;
    /* Reconstruct exactly as the live follower would. The WAL is append-only,
     * so after a conflict truncate+re-append it holds e.g. [1..127][117..120]...
     * Blind log_push made index 117 land at position 128, scrambling the log;
     * apply_committed then wandered forever (last_applied oscillating). */
    u64 last = a_raft_last_index(r);
    if (e->index <= last){
        ARaftEnt* ex = log_at(r, e->index);
        if (ex && ex->term == e->term) return A_OK;  /* same entry: duplicate */
        if (getenv("CHQDBG"))
            fprintf(stderr, "[replayconflict] node%u g%u: idx=%llu oldterm=%llu newterm=%llu hint=%llu commit=%llu\n",
                r->cfg.self_id, r->cfg.group, (unsigned long long)e->index,
                ex ? (unsigned long long)ex->term : 0ull, (unsigned long long)e->term,
                (unsigned long long)r->commit_index, (unsigned long long)0);
        if (e->index <= r->commit_index){
            /* Divergence INSIDE the applied prefix: this node "committed" a
             * suffix the cluster discarded — only possible when its quorum
             * counted an ack that lied about durability. Its db already holds
             * writes the cluster will never confirm, and the commit hint is
             * a phantom. The durable state cannot be trusted: abort the
             * replay; the caller resets the group and the leader resyncs it
             * via snapshot. */
            return A_ERR_DIVERGED;
        }
        log_truncate_from(r, e->index);             /* divergent uncommitted suffix */
    } else if (e->index > last + 1){
        /* WAL hole: a committed block was never durably flushed (crash tore
         * the tail) — entries after the hole reference entries inside it and
         * cannot be trusted to be contiguous. Below the applied prefix the
         * node claimed commits it cannot reproduce (phantom): reset. Above
         * it the loss is a normal torn tail: stop replaying; the leader
         * resends from our last durable entry. */
        if (e->index <= r->commit_index) return A_ERR_DIVERGED;
        return A_ERR_WALHOLE;
    }
    log_push(r, e);
    if (e->index <= r->commit_index){
        /* re-apply config state from committed prefix */
        if (r->io.apply(r->io.ctx, e)!=A_OK) return A_OK;   /* poisoned node */
        r->last_applied = e->index;
        if (e->type == ENT_CONFIG) apply_config_entry(r, e);
    }
    return A_OK;
}

void a_raft_start(ARaft* r){
    push_election_deadline(r);   /* randomized first timeout, not zero */
    schedule_timer(r);
}

void a_raft_free(ARaft* r){
    if (!r) return;
    if (r->timers_owned) a_timers_free(r->timers);
    free(r->rng);
    if (r->log_pages){
        for (u32 i = 0; i < r->log_pages_n; i++) free(r->log_pages[i]);
        free(r->log_pages);
    }
}
