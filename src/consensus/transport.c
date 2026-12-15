/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* transport.c — reliable ordered per-peer streams over the unreliable
 * datagram env: the seq/ack/hold/retransmit machinery under every raft
 * and client message.
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): this is the
 * consensus layer's own delivery fabric — proto.c frames ride these
 * streams between nodes; cluster.c feeds them (io_send) and drains them
 * (route_msg). The env (src/storage/env.c) is a lossy datagram plane:
 * drops, reordering, and node restarts are the normal case the laws
 * below absorb.
 *
 * BINDING LAWS:
 *   sequencing  — every application frame (raft, client) is a sequenced
 *                 DATA frame with a per-peer u32 seq assigned only once
 *                 the encoded bytes exist (engine-05); the receiver
 *                 holds out-of-order frames in a 64-slot reorder buffer
 *                 keyed by seq and delivers strictly in order;
 *                 duplicates are dropped by seq. PM_ACK is the only
 *                 bare (unsequenced) frame: a cumulative receive counter.
 *   retransmit  — the sender keeps the exact frame BYTES in its window
 *                 until cumulatively acked; an unacked frame retransmits
 *                 verbatim (same seq) at RTO backoff, with the linear
 *                 phase capped at 8 RTOs so a long partition heals
 *                 within one interval of its end (alpha-consensus-02).
 *   epoch       — every frame carries the sender's instance id, rerolled
 *                 at every restart AND at the 2^32 seq wrap (engine-06);
 *                 a fresh epoch re-baselines the receiver's stream
 *                 exactly like a restart would.
 *   window      — one TXBuf slot per seq mod A_SND_WND; sends beyond
 *                 cwnd refuse A_ERR_BUSY (the caller retries) and acks
 *                 grow cwnd, first-RTO halves it.
 *
 * INVARIANT: the transport is single-threaded (like the node that owns
 * it) — the send path relies on nothing moving between the seq preview
 * and its commit (see a_transport_send).
 */
#include "transport.h"
#include <stdio.h>
#include <stdlib.h>
#include "probe.h"
#include "crc32c.h"
#include "noise.h"
#include <stdlib.h>

/* Per-peer: one reliable ordered stream. All application frames (raft,
 * client) are sequenced frames; PM_ACK is a bare cumulative ack. Retransmits
 * replay the original frame bytes verbatim (same seq — dedup handles it). */

typedef struct TXBuf { u8* data; u32 len; u64 first_sent; u32 attempts; u8 bulk; } TXBuf;

typedef struct Peer {
    int used;
    u32 id;
    u32 next_send_seq;
    u32 ack;                 /* frames < ack known received by peer */
    TXBuf tx[A_SND_WND];
    u32 inflight;
    u32 inflight_bulk;       /* 0.0.2 item 38 (the A1 rejoin forensic):
                              * the client-class share of the window —
                              * see the reservation law at send */
    u32 cwnd, ssthresh;
    u64 rto_us;
    /* receive */
    u32 expect_seq;
    u32 ack_pending;         /* ack owed to this peer (coalesced per tick) */
    u32 peer_epoch;          /* sender instance id: restart detection */
    u32 rx_unsynced;         /* epoch known, but data-stream baseline not yet seen */
    /* 0.0.2 w-sec item 65: the per-peer Noise session. ns: 0 = none,
     * 1 = handshake in flight, 2 = live. The handshake rides this
     * stream's own seq machinery as PM_NOISE_HS frames (exactly-once,
     * in order, retransmitted by the TX window like any data frame);
     * the cached last-sent HS bytes make duplicate HS inputs idempotent
     * (the responder replays its reply verbatim). nrx = the receive
     * cipher; the send cipher lives in nhs.tx post-Split. Inert (ns
     * == 0, zeroed) unless the transport is armed. */
    int nz_ns;
    ANoise nz_hs;
    ANoiseCipher nz_rx;
    u8  nz_pin[32];          /* the peer's pinned static public key */
    int nz_pinned;
    u8  nz_last_hs[256];     /* last HS message sent (the dup reply) */
    u32 nz_last_hs_len;
    u64 nz_hs_sent_us;
    u8* hold[64]; u32 hold_len[64]; u32 hold_seq[64];
} Peer;

struct ATransport {
    AEnv* env;
    u32 self_id;
    u32 epoch;               /* instance id: changes every restart */
    Peer peers[A_MAX_PEERS];
    void* recv_ctx; AXRecvFn recv_fn;
    u8 obuf[A_HDR + A_MAX_PAYLOAD];
    u64 stat_retx, stat_sent, stat_acked, stat_drop;
    /* item 65: armed at opt-in; the static key is the node identity */
    int noise;
    u8  nstatic[32];
    u64 st_nseal, st_nopen, st_ndrop, st_nhs;
};

static Peer* peer_get(ATransport* x, u32 id){
    for (int i=0;i<A_MAX_PEERS;i++)
        if (x->peers[i].used && x->peers[i].id==id) return &x->peers[i];
    return NULL;
}

/* 0.0.2 w-sec item 65: the Noise session driver (bodies below the
 * send path; the send gate and deliver path call them). */
static void noise_drive(ATransport* x, Peer* p, u32 dst);
static void noise_hs_input(ATransport* x, Peer* p, const u8* msg, u32 len);
/* find-or-create the peer slot. Fresh receive state: every hold_seq
 * sentinel is 0xFFFFFFFF (a seq no u32 frame can carry), the cwnd/ssthresh
 * seeds are the small-flow defaults, RTO 80ms. NULL when the table is full. */
static Peer* peer_open(ATransport* x, u32 id){
    Peer* p = peer_get(x, id);
    if (p) return p;
    for (int i=0;i<A_MAX_PEERS;i++){
        if (!x->peers[i].used){
            p = &x->peers[i];
            memset(p, 0, sizeof *p);
            for (int s=0;s<64;s++) p->hold_seq[s] = 0xFFFFFFFF;
            p->used = 1; p->id = id;
            p->cwnd = 16; p->ssthresh = 64; p->rto_us = 80000;
            return p;
        }
    }
    return NULL;
}

ATransport* a_transport_new(AEnv* env, u32 self_id, void* recv_ctx, AXRecvFn recv_fn){
    ATransport* x = (ATransport*)calloc(1,sizeof(ATransport));
    if (!x) return NULL;
    x->env = env; x->self_id = self_id; x->recv_ctx = recv_ctx; x->recv_fn = recv_fn;
    x->epoch = (u32)(a_rng_next(&env->rng) >> 32) | 1u;   /* nonzero instance id */
    return x;
}
void a_transport_free(ATransport* x){
    if (!x) return;
    for (int i=0;i<A_MAX_PEERS;i++){
        Peer* p = &x->peers[i];
        for (int s=0;s<A_SND_WND;s++) free(p->tx[s].data);
        for (int s=0;s<64;s++) free(p->hold[s]);
    }
    free(x);
}

/* Build and send ONE bare frame (encode into the shared obuf, one env
 * send). Control-plane only — sequenced application data must go through
 * a_transport_send so it lands in the retransmit window. */
static int wire_send(ATransport* x, u32 dst, u32 stream, u16 mtype, u32 seq, u32 ack,
                     const u8* payload, u32 len){
    AFrame f = { .src = x->self_id, .dst = dst, .stream = stream, .seq = seq,
                 .ack = ack, .mtype = mtype, .epoch = x->epoch,
                 .payload = (u8*)payload, .plen = len };
    u32 n = a_frame_encode(x->obuf, sizeof x->obuf, &f);
    if (!n) return A_ERR_TOOBIG;
    return x->env->send(x->env, dst, x->obuf, n);
}

int a_transport_send(ATransport* x, u32 dst, u32 stream, u16 mtype, const u8* payload, u32 len){
    Peer* p = peer_open(x, dst);
    if (!p) return A_ERR_BUSY;
    /* 0.0.2 w-sec item 65: an armed transport seals every DATA-class
     * payload. Frames before the session exists refuse A_ERR_BUSY and
     * kick the handshake (the caller retries — the same law the
     * reservation path already teaches; raft/client paths retry on
     * BUSY today). PM_NOISE_HS itself is the exception (it IS the
     * handshake); PM_ACK stays bare (a public cumulative counter). */
    u8 ct[A_MAX_PAYLOAD + A_NOISE_TAG];
    if (x->noise){
        if (mtype != PM_NOISE_HS && mtype != PM_ACK){
            if (p->nz_ns != 2){
                noise_drive(x, p, dst);
                return A_ERR_BUSY;
            }
            if (len > A_MAX_PAYLOAD - A_NOISE_TAG) return A_ERR_TOOBIG;
            if (a_noise_seal(&p->nz_hs.tx, NULL, 0, payload, len, ct)
                != A_OK)
                return A_ERR_BUSY;    /* nonce space exhausted: refuse */
            x->st_nseal++;
            payload = ct;
            len = (u32)(len + A_NOISE_TAG);
        }
    }
    /* 0.0.2 item 38 + A1 (THE RESERVATION LAW, the rejoin-gate forensic):
     * the per-pair window carries BOTH classes — raft control (votes,
     * pre-votes, heartbeats, accepts) and client bulk (reqs/replies) —
     * and under load the bulk flood pinned cwnd at 4 while raft frames
     * starved: heartbeat delivery gaps past election_us expired every
     * deny window, follower accepts went dark past the quorum anchor,
     * and blind voters granted fresh pre-votes that unseated a healthy
     * leader (seed 7: the g1 leader's OWN quorum anchor starved while
     * its streams flowed — it granted the challenge that replaced it).
     * Control traffic is tiny and periodic; bulk is big and endless.
     * The law: raft frames hold a RESERVED share of every window —
     * at least half, and never fewer than two slots — that bulk frames
     * may not take, while bulk keeps the classic cwnd admission over
     * the WHOLE window (bulk + raft < cwnd). When bulk is idle, raft
     * uses the full window (replication catch-up batches unchanged);
     * when bulk floods, the heartbeats, accepts, and votes that the
     * consensus invariants lean on still move. The hard slot bound
     * (total < A_SND_WND) keeps the seq%window slot-reuse safe under
     * every mix. */
    if (p->inflight >= A_SND_WND) return A_ERR_BUSY;
    u32 reserve = p->cwnd/2 > 2 ? p->cwnd/2 : 2;
    u32 raft_inflight = p->inflight - p->inflight_bulk;
    int bulk = (mtype==PM_CLIENT_REQ || mtype==PM_CLIENT_RSP ||
                mtype==PM_CLIENT_REQ_V);
    if (bulk){
        if (p->inflight >= p->cwnd){
            if (getenv("SIMPROG"))
                fprintf(stderr, "[wndfull] self=%u dst=%u inflight=%u cwnd=%u seq=%u ack=%u t=%llu\n",
                    x->self_id, dst, p->inflight, p->cwnd, p->next_send_seq, p->ack,
                    (unsigned long long)x->env->now_us);
            return A_ERR_BUSY;
        }
    } else {
        if (raft_inflight >= reserve && p->inflight >= p->cwnd)
            return A_ERR_BUSY;
    }
    /* v2.1.2 engine-05 (docs/bug-hunt/engine-05.md): the sequence number
     * used to be taken BEFORE the two fallible steps — frame encode and
     * the tx-slot malloc. Both error paths returned with the seq burned
     * and NO TXBuf recorded for it: the receiver's expect_seq stalled at
     * the gap forever (every later frame held, never delivered), no
     * retransmit could ever fill the hole (the retransmit loop walks
     * recorded TXBufs only), and the malloc-fail path had ALSO already
     * freed the old occupant of the window slot — destroying an un-acked
     * frame's retransmit bytes too. One ENOMEM/TOOBIG under the harness
     * VA cap wedged the one-way stream permanently. Build the frame
     * FIRST; the commit below takes the seq only once the bytes exist. */
    /* epoch MUST be stamped: data frames with epoch 0 could never trigger
     * restart-resync on the receiver (fresh peer state is also epoch 0), so
     * after any node restart the receiver held every frame against
     * expect_seq=0 forever — the cluster-wide client freeze. */
    if (!p->next_send_seq){
        /* v2.1.2 (bug-hunt engine-06): the per-peer stream is a plain u32.
         * At the 2^32 wrap every fresh frame's small seq classified as a
         * duplicate below the receiver's near-2^32 expect_seq — a permanent
         * stream freeze — and near the wrap the far-ahead window itself
         * wrapped, mis-holding frames and freeing still-needed hold[] slots
         * across the collision. The epoch the receiver ALREADY resyncs on
         * (restart detection) is bumped at the wrap: the peer re-baselines
         * its receive side exactly as for a restart, the tx window drains
         * through its in-space acks first, and the stream continues on the
         * fresh epoch + zeroed sequence space. ~12h at 100k frames/s per
         * pair; the epoch rollover makes it a non-event. */
        x->epoch = (u32)(a_rng_next(&x->env->rng) >> 32) | 1u;
    }
    /* THE PIGGYBACK ACK IS OUR RECEIVE PROGRESS (p->expect_seq), NOT
     * p->ack: p->ack is the peer's last-reported progress on OUR send
     * stream. Echoing it back made the receiver apply it to ITS send
     * stream (peer_cumack) — a cross-stream ack that freed TXBufs the
     * peer had never received once the two directions' counters
     * diverged (the asymmetric-partition wedge: one direction's
     * progress value freed the other direction's window at the hole,
     * expect_seq stuck below the freed range forever — the gauntlet
     * 3.0 partition-heal "no leader" / C-2's no-restart transport
     * wedge). The ack field's contract is the cumulative RECEIVE
     * counter, exactly what PM_ACK's wire_send carries. */
    AFrame f = { .src = x->self_id, .dst = dst, .stream = stream,
                 .seq = p->next_send_seq,
                 .ack = p->expect_seq, .mtype = mtype, .epoch = x->epoch,
                 .payload = (u8*)payload, .plen = len };
    u8 tmp[A_HDR + A_MAX_PAYLOAD];
    u32 n = a_frame_encode(tmp, sizeof tmp, &f);
    if (!n) return A_ERR_TOOBIG;
    u8* dup = (u8*)malloc(n);
    if (!dup) return A_ERR_NOMEM;
    memcpy(dup, tmp, n);
    /* commit: single-threaded transport — nothing moved above, so the
     * previewed seq IS the seq we take here */
    u32 seq = p->next_send_seq++;
    TXBuf* b = &p->tx[seq % A_SND_WND];
    if (b->data){ free(b->data); if (p->inflight) p->inflight--;
                  if (b->bulk && p->inflight_bulk) p->inflight_bulk--; }
    b->data = dup;
    b->len = n; b->first_sent = x->env->now_us; b->attempts = 1;
    b->bulk = (u8)bulk;
    p->inflight++;
    if (bulk) p->inflight_bulk++;
    if (x->env->send(x->env, dst, b->data, b->len)==A_OK) x->stat_sent++;
    else x->stat_drop++;
    return A_OK;
}

/* Advance the cumulative ack: free every window slot below `ack` (the
 * retransmit bytes die here — delivery is now the receiver's word).
 * An ack beyond next_send_seq is a lie or epoch skew and moves nothing.
 * Each new ack grows cwnd (exponential under ssthresh, linear above). */
static void peer_cumack(ATransport* x, Peer* p, u32 ack){
    if (ack <= p->ack) return;
    if (ack > p->next_send_seq) return;   /* ack for a stream we never sent: lie or epoch skew */
    while (p->ack < ack){
        TXBuf* b = &p->tx[p->ack % A_SND_WND];
        if (b->data){
            free(b->data); b->data = NULL;
            if (p->inflight) p->inflight--;
            if (b->bulk && p->inflight_bulk) p->inflight_bulk--;
            x->stat_acked++;
        }
        p->ack++;
    }
    if (p->cwnd < p->ssthresh) p->cwnd <<= 1; else p->cwnd += 1;
    if (p->cwnd > A_SND_WND) p->cwnd = A_SND_WND;
    if (p->cwnd < 4) p->cwnd = 4;
}

/* Deliver held frames in seq order for as long as the next expected slot
 * is occupied; the delivered frame memory frees here. This is the ONLY
 * place receive-side ordering becomes visible to the node. */
static void deliver_ordered(ATransport* x, Peer* p){
    for (;;){
        u32 slot = p->expect_seq % 64;
        if (p->hold_seq[slot] == p->expect_seq && p->hold[slot]){
            u8* data = p->hold[slot]; u32 len = p->hold_len[slot];
            AFrame f;
            if (a_frame_decode(data, len, &f)==A_OK){
                if (x->noise && f.mtype == PM_NOISE_HS){
                    /* item 65: the handshake is transport-internal —
                     * consumed here, never handed to the node. */
                    x->st_nhs++;
                    noise_hs_input(x, p, f.payload, f.plen);
                } else if (x->noise && p->nz_ns == 2 &&
                           f.mtype != PM_ACK){
                    /* item 65: open the sealed payload. A tag refusal
                     * after a CRC-valid frame is a crafted forgery or
                     * a nonce desync — fail-closed: the frame is
                     * dropped, counted, and the stream advances (the
                     * app-level CRCs catch the hole downstream; the
                     * self-test at boot rules out the broken-build
                     * arm). */
                    u8 pt[A_MAX_PAYLOAD];
                    size_t plen;
                    if (a_noise_open(&p->nz_rx, NULL, 0, pt, sizeof pt,
                                     &plen, f.payload, f.plen) == A_OK){
                        x->st_nopen++;
                        x->recv_fn(x->recv_ctx, p->id, f.stream, f.mtype,
                                   pt, (u32)plen);
                    } else {
                        x->st_ndrop++;
                    }
                } else {
                    x->recv_fn(x->recv_ctx, p->id, f.stream, f.mtype,
                               f.payload, f.plen);
                }
            }
            free(data);
            p->hold[slot] = NULL; p->hold_seq[slot] = 0xFFFFFFFF;
            p->expect_seq++;
        } else break;
    }
}

/* Ingress: decode, apply the epoch law below, process any ack the frame
 * piggybacks, then hold-or-deliver the sequenced payload. A decode
 * failure or foreign dst silently drops (the sender's RTO retransmits). */
void a_transport_input(ATransport* x, u32 src, const u8* buf, u32 len){
    AFrame f;
    if (a_frame_decode(buf, len, &f)!=A_OK) return;
    if (f.dst != x->self_id) return;
    Peer* p = peer_open(x, src);
    if (!p) return;

    /* sender restarted (fresh epoch + sequence space): resync the RECEIVE
     * side. A DATA frame's seq is the sender's own stream position, so
     * adopting f.seq syncs fresh local state (a restarted instance) to a
     * long-running peer's continuous stream. A PM_ACK's seq is the acker's
     * RECEIVE counter — a number from OUR send stream's space, meaningless
     * as a baseline for the peer's data stream. Adopting it was the
     * epoch-resync wedge: after a restart, every peer frame numbered below
     * the adopted counter was dup-dropped, the re-acks it produced were
     * rejected by peer_cumack's next_send_seq guard, inflight pinned at
     * cwnd (A_ERR_BUSY) and the tx window stayed frozen against that peer
     * until the peer restarted AGAIN — one restart per pair froze the
     * whole cluster's client traffic under churn. So on a PM_ACK we adopt
     * the epoch but mark the receive side unsynced; the peer's first data
     * frame (which does carry its real stream position) sets the baseline.
     *
     * The SEND side is NOT reset. Dropping the outstanding frames here cut
     * a permanent gap into our stream (frames between the restarted peer's
     * first-received seq and next_send_seq were freed and never
     * retransmitted, while the fresh peer waited for them forever), and
     * p->ack = next_send_seq lied about delivery. Keeping the window intact
     * is safe and self-repairing: peer_cumack's ack > next_send_seq guard
     * ignores any foreign-space ack, our retransmits carry the same
     * continuous numbering the restarted peer just synced to, and the
     * window drains through its (real, in-space) acks. */
    if (f.epoch != p->peer_epoch){
        /* item 65: a RESTARTED peer re-keys — drop the session; the
         * next send drive re-handshakes over the fresh epoch's stream
         * (new ephemerals, new keys; the static pin still identifies).
         * FIRST contact (peer_epoch == 0) is not a restart: the
         * initiator's in-flight handshake state survives the epoch
         * adoption, or the responder's first reply would wipe it. */
        if (p->peer_epoch != 0) p->nz_ns = 0;
        p->peer_epoch = f.epoch;
        for (int i=0;i<64;i++){ free(p->hold[i]); p->hold[i]=NULL; p->hold_seq[i]=0xFFFFFFFF; }
        if (f.mtype != PM_ACK){
            p->expect_seq = f.seq;   /* sync to the sender's stream position */
            p->rx_unsynced = 0;
        } else {
            p->expect_seq = 0;       /* placeholder until the first data frame */
            p->rx_unsynced = 1;
        }
    } else if (p->rx_unsynced && f.mtype != PM_ACK){
        /* first data frame after a PM_ACK-only epoch discovery: THIS seq,
         * not the PM_ACK's acker counter, is the peer's stream baseline */
        p->expect_seq = f.seq;
        p->rx_unsynced = 0;
        for (int i=0;i<64;i++){ free(p->hold[i]); p->hold[i]=NULL; p->hold_seq[i]=0xFFFFFFFF; }
    }

    if (f.ack > p->ack) peer_cumack(x, p, f.ack);

    if (f.mtype == PM_ACK) return;

    /* sequenced application frame */
    if (f.seq < p->expect_seq){
        wire_send(x, src, f.stream, PM_ACK, p->expect_seq, p->expect_seq, NULL, 0);
        return;   /* duplicate: re-ack immediately */
    }
    if (f.seq >= p->expect_seq + 64){
        if (a_debug && src >= 32){
            static u64 fa=0;
            if ((++fa & 63)==0)
                fprintf(stderr, "[farahead] self=%u src=%u seq=%u expect=%u fepoch=%u pepoch=%u\n",
                    x->self_id, src, f.seq, p->expect_seq, f.epoch, p->peer_epoch);
        }
        wire_send(x, src, f.stream, PM_ACK, p->expect_seq, p->expect_seq, NULL, 0);
        return;   /* far ahead: ack immediately so sender resets */
    }
    u32 slot = f.seq % 64;
    if (p->hold_seq[slot]==f.seq && p->hold[slot]) return;   /* duplicate */
    if (f.seq != p->expect_seq && a_debug && src >= 32){
        static u64 hh=0;
        if ((++hh & 63)==0)
            fprintf(stderr, "[heldfr] self=%u src=%u seq=%u expect=%u fepoch=%u pepoch=%u\n",
                x->self_id, src, f.seq, p->expect_seq, f.epoch, p->peer_epoch);
    }
    free(p->hold[slot]);
    p->hold[slot] = (u8*)malloc(len);
    if (!p->hold[slot]){
        /* B12 (v2.1.2): under the harness VA cap this malloc fails and the
         * unchecked memcpy segfaulted the whole battery run (seed 3:
         * rc=139 in a_transport_input). Drop the frame instead — the
         * sender's RTO retransmits it. */
        return;
    }
    memcpy(p->hold[slot], buf, len);
    p->hold_len[slot] = len; p->hold_seq[slot] = f.seq;
    deliver_ordered(x, p);
    /* ack = RECEIVE progress (frames we have in order); coalesced — one
     * PM_ACK per peer per tick (senders retransmit on RTO regardless) */
    p->ack_pending = 1;
}

/* ================= 0.0.2 w-sec item 65: the Noise driver ================= */

/* one handshake step: write the next HS message for our turn into
 * last_hs and send it as a sequenced PM_NOISE_HS frame. */
static int noise_send_hs(ATransport* x, Peer* p, u32 dst,
                         const u8* payload, size_t plen){
    if (plen > sizeof p->nz_last_hs) return A_ERR_TOOBIG;
    memcpy(p->nz_last_hs, payload, plen);
    p->nz_last_hs_len = (u32)plen;
    p->nz_hs_sent_us = x->env->now_us;
    return a_transport_send(x, dst, 0, PM_NOISE_HS, p->nz_last_hs,
                            p->nz_last_hs_len);
}

/* start or continue the handshake when a data send found no session.
 * Initiator election: the pin holder with the LOWER id starts; a one-
 * sided pin makes that side the initiator. A peer that cannot start
 * (not pinned, or we are the higher id and they hold the pin) simply
 * waits — its HS1 arrives as a sequenced frame. */
static void noise_drive(ATransport* x, Peer* p, u32 dst){
    u8 hs[256];
    size_t olen;
    u8 ek[32];

    if (p->nz_ns == 1){
        /* in flight: re-offer HS1 on RTO-ish cadence (the seq
         * machinery retransmits the frame itself; this path only
         * matters if the peer's stream reset under an epoch change) */
        if (x->env->now_us - p->nz_hs_sent_us > 8 * p->rto_us){
            if (p->nz_last_hs_len &&
                a_transport_send(x, dst, 0, PM_NOISE_HS, p->nz_last_hs,
                                 p->nz_last_hs_len) == A_OK)
                p->nz_hs_sent_us = x->env->now_us;
        }
        return;
    }
    if (p->nz_ns == 2) return;
    if (!p->nz_pinned) return;                    /* responder waits */
    if (x->self_id > dst) return;                 /* the lower id initiates */

    if (a_noise_init(&p->nz_hs, A_NOISE_IK, A_NOISE_INITIATOR,
                     x->nstatic, p->nz_pin) != A_OK) return;
    if (a_noise_prologue(&p->nz_hs, NULL, 0) != A_OK) return;
    for (int i = 0; i < 32; i++)
        ek[i] = (u8)(a_rng_next(&x->env->rng) >> 24);   /* fresh ephemeral */
    if (a_noise_ephemeral(&p->nz_hs, ek) != A_OK) return;
    if (a_noise_write(&p->nz_hs, NULL, 0, hs, sizeof hs, &olen) != A_OK)
        return;
    p->nz_ns = 1;
    (void)noise_send_hs(x, p, dst, hs, olen);
}

/* a sequenced PM_NOISE_HS frame reached delivery: run the state
 * machine. Responder: first HS1 initializes IK and replies HS2 (the
 * session goes live — Split ran on the reply's write). Initiator: the
 * HS2 reply completes the session. Duplicates replay the cached
 * reply instead of re-deriving (the second read would fail). Any
 * failure leaves nz_ns below 2 — data keeps refusing (fail-closed). */
static void noise_hs_input(ATransport* x, Peer* p, const u8* msg, u32 len){
    u8 pl[64];
    size_t plen;
    int rc;

    if (!x->noise) return;                        /* unarmed: ignore */

    if (p->nz_ns == 0){
        /* responder path (or an initiator that lost state to an epoch
         * flip): initialize from the inbound HS1 */
        u8 ek[32];
        if (a_noise_init(&p->nz_hs, A_NOISE_IK, A_NOISE_RESPONDER,
                         x->nstatic, NULL) != A_OK) return;
        if (a_noise_prologue(&p->nz_hs, NULL, 0) != A_OK) return;
        for (int i = 0; i < 32; i++)
            ek[i] = (u8)(a_rng_next(&x->env->rng) >> 24);
        if (a_noise_ephemeral(&p->nz_hs, ek) != A_OK) return;
        rc = a_noise_read(&p->nz_hs, msg, len, pl, sizeof pl, &plen);
        if (rc != A_OK) return;                   /* fail-closed: no session */
        u8 out[256];
        size_t olen;
        if (a_noise_write(&p->nz_hs, NULL, 0, out, sizeof out, &olen)
            != A_OK) return;
        p->nz_rx = p->nz_hs.rx;
        p->nz_ns = 2;
        (void)noise_send_hs(x, p, p->id, out, olen);
        return;
    }
    if (p->nz_ns == 1){
        /* initiator: the HS2 reply completes the handshake */
        rc = a_noise_read(&p->nz_hs, msg, len, pl, sizeof pl, &plen);
        if (rc != A_OK){
            /* a duplicate/stray HS1 while we wait: re-offer ours */
            if (p->nz_last_hs_len)
                (void)a_transport_send(x, p->id, 0, PM_NOISE_HS,
                                       p->nz_last_hs, p->nz_last_hs_len);
            return;
        }
        if (!a_noise_done(&p->nz_hs)) return;     /* incomplete: keep waiting */
        p->nz_rx = p->nz_hs.rx;
        p->nz_ns = 2;
        return;
    }
    /* ns == 2: duplicate HS delivery (a retransmit raced the reply) —
     * replay the cached reply so the peer's stream can complete */
    if (p->nz_last_hs_len)
        (void)a_transport_send(x, p->id, 0, PM_NOISE_HS,
                               p->nz_last_hs, p->nz_last_hs_len);
}

int a_transport_arm_noise(ATransport* x, const u8 own_static_sk[32]){
    if (!x || !own_static_sk) return A_ERR_CORRUPT;
    memcpy(x->nstatic, own_static_sk, 32);
    x->noise = 1;
    return A_OK;
}

int a_transport_pin_noise(ATransport* x, u32 peer_id, const u8 peer_static_pk[32]){
    if (!x || !peer_static_pk) return A_ERR_CORRUPT;
    Peer* p = peer_open(x, peer_id);
    if (!p) return A_ERR_BUSY;
    memcpy(p->nz_pin, peer_static_pk, 32);
    p->nz_pinned = 1;
    return A_OK;
}

int a_transport_noise_ready(ATransport* x, u32 peer_id){
    Peer* p = peer_get(x, peer_id);
    return (p && p->nz_ns == 2) ? 1 : 0;
}

u64 a_transport_stat_nseal(ATransport* x){ return x->st_nseal; }
u64 a_transport_stat_nopen(ATransport* x){ return x->st_nopen; }
u64 a_transport_stat_ndrop(ATransport* x){ return x->st_ndrop; }
u64 a_transport_stat_nhs(ATransport* x){ return x->st_nhs; }

/* Per-tick housekeeping for every live peer: flush one coalesced ack
 * (acks ride ticks, not frames — senders retransmit on RTO regardless),
 * then rescan the window for retransmit deadlines (the capped backoff
 * law in the loop below). */
void a_transport_tick(ATransport* x, u64 now){
    static u64 jw = 0;
    for (int i=0;i<A_MAX_PEERS;i++){
        Peer* p = &x->peers[i];
        if (!p->used) continue;
        if (a_debug && p->inflight >= p->cwnd && ((++jw & 63)==0)){
            fprintf(stderr, "[jammed] self=%u peer=%u inflight=%u cwnd=%u ack=%u next_seq=%u expect=%u t=%llu\n",
                x->self_id, p->id, p->inflight, p->cwnd, p->ack, p->next_send_seq,
                p->expect_seq, (unsigned long long)now);
        }
        if (p->ack_pending){
            p->ack_pending = 0;
            wire_send(x, p->id, 0, PM_ACK, p->expect_seq, p->expect_seq, NULL, 0);
        }
        for (u32 s = p->ack; s < p->next_send_seq; s++){
            TXBuf* b = &p->tx[s % A_SND_WND];
            if (!b->data) continue;
            /* alpha-consensus-02 (the catch-up leg's channel jam): the
             * old deadline was first_sent + attempts * rto_us with
             * attempts unbounded — a partition of T seconds ran the
             * per-frame retransmit interval up to T (linear growth),
             * so after a long partition the channel healed at one
             * frame per interval-seconds: the 20K-lag catch-up leg
             * timed out with the leader's window holding five stale
             * frames whose next retransmit was 14+ seconds out, while
             * the starved follower (term-churning against the A1
             * vote-deny) could neither hear the leader nor replace it.
             * Cap the linear phase at 8 RTOs (640ms at the default
             * 80ms): a partitioned peer still backs off, but the
             * interval never exceeds ~8x RTO and the channel heals
             * within one interval of the partition ending. */
            u32 backoff = b->attempts < 8 ? b->attempts : 8;
            u64 deadline = b->first_sent + (u64)backoff * p->rto_us;
            if (now >= deadline){
                if (b->attempts == 1){        /* multiplicative decrease on first RTO */
                    p->ssthresh = p->cwnd/2;
                    if (p->ssthresh < 4) p->ssthresh = 4;
                    p->cwnd = p->ssthresh;
                }
                b->attempts++;
                b->first_sent = now;
                x->env->send(x->env, p->id, b->data, b->len);
                x->stat_retx++;
            }
        }
    }
}

/* Earliest retransmit deadline across all peers (0 = nothing pending).
 * The sim's event loop uses this to sleep exactly until a frame could
 * fire instead of polling — a correctness-neutral latency optimization. */
u64 a_transport_next_timeout(ATransport* x){
    u64 best = 0;
    for (int i=0;i<A_MAX_PEERS;i++){
        Peer* p = &x->peers[i];
        if (!p->used) continue;
        for (u32 s = p->ack; s < p->next_send_seq; s++){
            TXBuf* b = &p->tx[s % A_SND_WND];
            if (!b->data) continue;
            u32 backoff = b->attempts < 8 ? b->attempts : 8;
            u64 t = b->first_sent + (u64)backoff * p->rto_us;
            if (best==0 || t<best) best = t;
        }
    }
    return best;
}

u64 a_transport_stat_retx(ATransport* x){ return x->stat_retx; }
u64 a_transport_stat_sent(ATransport* x){ return x->stat_sent; }
u64 a_transport_stat_acked(ATransport* x){ return x->stat_acked; }
/* 0.0.2 item 38: live peer-stream slots — the one-connection-per-pair
 * proof's counter (see transport.h). */
u32 a_transport_stat_peers(ATransport* x){
    u32 n = 0;
    for (int i=0;i<A_MAX_PEERS;i++)
        if (x->peers[i].used) n++;
    return n;
}
