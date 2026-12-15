/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_PROTO_H
#define A_PROTO_H
#include "alecto.h"
#include "wal.h"

/* Binary wire framing for every datagram (node<->node and client<->node).
 * Layout (little-endian):
 *   u32 magic 'AFRM' | u16 ver | u16 mtype | u32 plen | u32 crc32c(payload)
 *   u32 src_id | u32 dst_id | u32 stream | u32 seq | u32 ack | payload...
 * All integer fields LE; CRC32C over payload only. */

enum {
    /* transport-level */
    PM_DATA = 1,       /* reliable payload frame (seq) */
    PM_ACK,            /* pure ack (ack = cumulative) */
    /* raft */
    PM_VOTE_REQ, PM_VOTE_REP,
    PM_APPEND_REQ, PM_APPEND_REP,
    PM_SNAP_REQ, PM_SNAP_REP,
    /* client */
    PM_CLIENT_REQ, PM_CLIENT_RSP,
    PM_CLIENT_REQ_V,      /* variable-width client op (length-prefixed value) */
    /* 0.0.2 amendment A1 (pre-vote): the pre-election probe. Appended,
     * never renumbered (the stable-wire law). PREVOTE_REQ carries the
     * PROSPECTIVE term (sender's current_term + 1) in the VOTE_REQ field
     * positions — last_idx/last_term identical; PREVOTE_REP carries the
     * RESPONDER's current_term in the VOTE_REP term position. Neither
     * type ever persists, adopts a term, or changes anyone's state: the
     * whole round is disposable, which is what makes term inflation
     * impossible (the liveness amendment's wire half). */
    PM_PREVOTE_REQ, PM_PREVOTE_REP,
    /* 0.0.2 A2 (leadership transfer): the handoff trigger — the leader
     * sends it to the caught-up successor, which starts a REAL election
     * at once (the transfer IS the pre-approval — no pre-vote round;
     * the old leader's vote-deny carries the exception that grants
     * it). Appended after the pre-vote pair, never renumbered. The
     * payload is empty — the frame's group addressing does the work. */
    PM_TIMEOUT_NOW,
    /* 0.0.2 w-sec (item 65): the Noise handshake carrier. Sequenced
     * like every application frame (the seq/ack/retransmit machinery
     * delivers the handshake exactly once, in order — free idempotency
     * for replays); intercepted INSIDE the transport, never delivered
     * to the node's recv_fn. Payload = the raw Noise handshake message
     * (e + enc(static) + enc(payload) per the pattern). Appended,
     * never renumbered. */
    PM_NOISE_HS,
};
#define A_FRAME_MAGIC A_MAGIC('A','F','R','M')
#define A_PROTO_VER 1

#define A_HDR 40
/* payload capacity: sized for ONE variable-width entry after framing
 * (append fields 40 + entry 26 + one op 29 + u32 vlen + A_MAX_VLEN bytes
 * = 3683). Both transports carry whole datagrams far larger than this
 * (real: loopback UDP6, 64 KB datagrams; sim: malloc'd FIFO), and the
 * header's per-transport-instance epoch makes a peer that RESTARTS (fresh
 * sequence space) detected and resynced instead of being read as
 * duplicates. The old 1300 cap assumed a ~1400-byte MTU that neither
 * transport has — it silently dropped every bigger AppendRequest. */
#define A_MAX_PAYLOAD 3800
/* max variable-width op payload: fits one WAL page after entry framing
 * (26 + 29 + 4 + vlen <= A_PAGE_SIZE) and one frame at A_MAX_PAYLOAD */
#define A_MAX_VLEN 3584

typedef struct AFrame {
    u32 src, dst, stream, seq, ack, epoch;
    u16 mtype;
    u8* payload; u32 plen;
} AFrame;

/* encode returns total length, or 0 on overflow */
u32 a_frame_encode(u8* buf, u32 buflen, const AFrame* f);
/* decode returns payload offset (A_HDR) and fills f; A_ERR_CORRUPT if bad */
int a_frame_decode(const u8* buf, u32 len, AFrame* f);

/* raft message payload codec ------------------------------------
 * APPEND payload: u64 term,prev_idx,prev_term,commit | u32 n_ents | entries...
 * entry: u64 term,index | u8 type | u8 n_ops*? | ops[n]{u8 op,u64 k,u64 v} (17B packed)
 *        | u32 cfg_n,cfg_old_n, cfg[] | u32 vlen | vlen bytes
 *        (vlen>0: the entry is variable-width — exactly one op, value in
 *         the message's single value slot; pre-v2.1 records end right
 *         after cfg[], which the decoder recognizes by exhaustion)
 * vote: u64 term,last_idx,last_term | u32 granted
 * rep: u64 term,match | u32 reject | u64 commit_seen
 * client req: u32 client_id | u64 req_id | u8 op | u64 k | u64 v | u8 has_q | query text...
 * client req v: u32 client_id | u64 req_id | u8 op | u64 k | u64 v
 *              | u32 vlen | vlen bytes (the variable-width value) */

typedef struct ARMsgEnt {
    u64 term, index; u8 type; u8 n_ops; AWalOp ops[A_MAX_OPS];
    u32 cfg_n, cfg_old_n; u32 cfg[2*A_MAX_NODES];
    u32 vlen;                    /* >0: this entry owns the message's value slot */
} ARMsgEnt;
typedef struct ARMsg {
    u8  type; u8  op;
    u32 group, granted, reject, n_ents, client_id;
    u64 term, prev_idx, prev_term, commit, last_idx, last_term, match, req_id, k, v;
    u64 snap_off, snap_len, snap_last_idx, snap_last_term; u8 snap_done;
    u16 qlen; char qtext[128];
    u32 vlen; u8 vdata[A_MAX_VLEN];  /* single value slot: a PM_CLIENT_REQ_V
                                      * payload, or the ONE variable-width
                                      * entry of a PM_APPEND_REQ (frame math
                                      * admits at most one per message) */
    /* alpha (pack-16, the flush-count law): the append frame carries up
     * to 16 entries — small 1-op entries pack ~55/frame within
     * A_MAX_PAYLOAD, halving the follower-side WAL flushes (one per
     * frame's persist batch) and the leader-side commit-advance flushes
     * against slow-storage tails. The size bound remains the authority
     * (32-op entries still pack at 3-4); the count cap only bounds the
     * struct. Wire note: peers of older alphas (ents[8] cap) reject a
     * 9+ entry frame as corrupt — single-version deployments only. */
    ARMsgEnt ents[16];
    u8 snap_data[1024];
} ARMsg;

u32 a_rmsg_encode(u8* buf, u32 buflen, const ARMsg* m);
int a_rmsg_decode(const u8* buf, u32 len, ARMsg* m);
#endif
