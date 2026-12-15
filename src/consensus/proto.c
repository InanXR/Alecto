/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* proto.c — the consensus wire codec: the datagram frame (AFrame) and the
 * raft/client message payloads it carries (ARMsg).
 *
 * PLACE IN THE DAG (util <- storage <- consensus <- net): consensus is
 * the replication layer over storage; this file is its byte format — the
 * one encoding every node-to-node frame shares. transport.c sequences and
 * retransmits these frames verbatim; cluster.c routes their decoded
 * payloads into the per-group rafts. Bytes here ARE the cluster's
 * compatibility contract: a node may be any mix of versions, so every
 * field is fixed-layout little-endian with no padding and no
 * alignment assumptions — the sim's bit-identical replays depend on it.
 *
 * BINDING LAWS:
 *   frame law    — every datagram is magic | ver | mtype | plen |
 *                  crc32c(payload) | src | dst | stream | seq | ack |
 *                  epoch; the decoder checks magic, caps plen at
 *                  A_MAX_PAYLOAD, bounds the widened length sum
 *                  (engine-01), and only then CRCs: no payload byte is
 *                  trusted before the frame is proven whole.
 *   symmetry     — every bound the decoder enforces (plen, qtext, vlen,
 *                  the config-half fits, the one-value-slot rule) is
 *                  mirrored by the encoder: the encoder refuses what
 *                  the decoder would reject (engine-48, engine-02). A
 *                  producer that slips past one side only is a
 *                  cluster-wide corruption vector, not a local bug.
 *   value slots  — ARMsg carries ONE vdata buffer: a variable-width
 *                  entry rides a message alone (encode and decode agree,
 *                  as does send_append_or_snapshot's pack loop).
 *
 * INVARIANTS:
 *   - a_frame_decode never reads outside [buf, buf+len) for any input.
 *   - decoded payload and value bytes ALIAS the caller's buffer (zero
 *     copy): the frame's fields live only as long as the datagram does.
 *   - a_rmsg_decode zeroes the message FIRST, so a refusal leaves a
 *     well-defined zeroed message, never a half-filled one.
 */
#include "proto.h"
#include "crc32c.h"
#include <string.h>

/* Frame the payload. plen > A_MAX_PAYLOAD or a too-small buffer refuses
 * with 0 (no bytes are partially written). Returns the total frame size. */
u32 a_frame_encode(u8* buf, u32 buflen, const AFrame* f){
    u32 total = A_HDR + f->plen;
    if (buflen < total || f->plen > A_MAX_PAYLOAD) return 0;
    a_put_le32(buf+0, A_FRAME_MAGIC);
    a_put_le16(buf+4, A_PROTO_VER);
    a_put_le16(buf+6, f->mtype);
    a_put_le32(buf+8, f->plen);
    a_put_le32(buf+12, a_crc32c(f->payload, f->plen));
    a_put_le32(buf+16, f->src);
    a_put_le32(buf+20, f->dst);
    a_put_le32(buf+24, f->stream);
    a_put_le32(buf+28, f->seq);
    a_put_le32(buf+32, f->ack);
    a_put_le32(buf+36, f->epoch);
    if (f->plen) memcpy(buf+A_HDR, f->payload, f->plen);
    return total;
}

/* Decode a whole datagram. Returns A_OK with f->payload ALIASING buf
 * (the caller's buffer must outlive the frame's use), A_ERR_CORRUPT for
 * any malformation — including a CRC mismatch, which is the last check
 * so a torn frame is never partially interpreted. */
int a_frame_decode(const u8* buf, u32 len, AFrame* f){
    if (len < A_HDR) return A_ERR_CORRUPT;
    if (a_get_le32(buf) != A_FRAME_MAGIC) return A_ERR_CORRUPT;
    f->mtype = a_get_le16(buf+6);
    f->plen  = a_get_le32(buf+8);
    /* v2.1.2 (bug-hunt engine-01): the u32 addition A_HDR + plen wraps
     * for plen in [0xFFFFFFF8, 0xFFFFFFFF] — the bounds check passed,
     * then the CRC read ~4GiB from the datagram buffer: one forged
     * frame OOB-read any node. Widen to u64 AND enforce the protocol
     * cap the decoder never checked. */
    if (f->plen > A_MAX_PAYLOAD) return A_ERR_CORRUPT;
    if ((u64)A_HDR + (u64)f->plen > (u64)len) return A_ERR_CORRUPT;
    f->payload = (u8*)buf + A_HDR;
    if (a_get_le32(buf+12) != a_crc32c(f->payload, f->plen)) return A_ERR_CORRUPT;
    f->src = a_get_le32(buf+16);
    f->dst = a_get_le32(buf+20);
    f->stream = a_get_le32(buf+24);
    f->seq = a_get_le32(buf+28);
    f->ack = a_get_le32(buf+32);
    f->epoch = a_get_le32(buf+36);
    return A_OK;
}

/* ---- raft/client message payload codec ----
 * Encode/decode the payload byte-stream that rides inside frames. The
 * shape is one u8 type tag then a per-type field list — the mirror
 * order both directions rely on. */

/* Returns the encoded length, or 0 on refusal (oversized field, missing
 * buffer room, unknown type). Callers treat 0 as the error sentinel:
 * io_send refuses the send and the caller fail-stops or retries. */
u32 a_rmsg_encode(u8* buf, u32 buflen, const ARMsg* m){
    u8* p = buf; u8* end = buf + buflen;
    #define PUT8(v)  { if (p+1>end) return 0; *p++ = (u8)(v); }
    #define PUT16(v) { if (p+2>end) return 0; a_put_le16(p,(u16)(v)); p+=2; }
    #define PUT32(v) { if (p+4>end) return 0; a_put_le32(p,(u32)(v)); p+=4; }
    #define PUT64(v) { if (p+8>end) return 0; a_put_le64(p,(u64)(v)); p+=8; }
    PUT8(m->type);
    switch (m->type){
        case PM_VOTE_REQ:
            PUT32(m->group); PUT64(m->term); PUT64(m->last_idx); PUT64(m->last_term);
            break;
        case PM_VOTE_REP:
            PUT32(m->group); PUT64(m->term); PUT32(m->granted);
            break;
        case PM_PREVOTE_REQ:   /* 0.0.2 A1: byte-identical to PM_VOTE_REQ
                                * (term = the prospective term); the type
                                * tag is the only difference on the wire */
            PUT32(m->group); PUT64(m->term); PUT64(m->last_idx); PUT64(m->last_term);
            break;
        case PM_PREVOTE_REP:   /* 0.0.2 A1: byte-identical to PM_VOTE_REP
                                * (term = the responder's current_term) */
            PUT32(m->group); PUT64(m->term); PUT32(m->granted);
            break;
        case PM_TIMEOUT_NOW:   /* 0.0.2 A2: group + the leader's term
                                * (the staleness gate: a deposed
                                * leader's ghost handoff must die) */
            PUT32(m->group); PUT64(m->term);
            break;
        case PM_APPEND_REQ:
            PUT32(m->group); PUT64(m->term); PUT64(m->prev_idx); PUT64(m->prev_term);
            PUT64(m->commit); PUT32(m->n_ents);
            {
                int val_packed = 0;   /* one value slot per message: frame
                                       * math admits at most one var entry */
                for (u32 i=0;i<m->n_ents;i++){
                    PUT64(m->ents[i].term); PUT64(m->ents[i].index);
                    PUT8(m->ents[i].type); PUT8(m->ents[i].n_ops);
                    for (u8 o=0;o<m->ents[i].n_ops;o++){
                        PUT8(m->ents[i].ops[o].op); PUT64(m->ents[i].ops[o].k); PUT64(m->ents[i].ops[o].v);
                        PUT32(m->ents[i].ops[o].client); PUT64(m->ents[i].ops[o].req);
                    }
                    PUT32(m->ents[i].cfg_n); PUT32(m->ents[i].cfg_old_n);
                    for (u32 c=0;c<m->ents[i].cfg_n;c++) PUT32(m->ents[i].cfg[c]);
                    PUT32(m->ents[i].vlen);
                    if (m->ents[i].vlen){
                        if (m->ents[i].vlen > A_MAX_VLEN || val_packed) return 0;
                        if (p + m->ents[i].vlen > end) return 0;
                        memcpy(p, m->vdata, m->ents[i].vlen);
                        p += m->ents[i].vlen;
                        val_packed = 1;
                    }
                }
            }
            break;
        case PM_APPEND_REP:
            PUT32(m->group); PUT64(m->term); PUT64(m->match); PUT32(m->reject);
            break;
        case PM_SNAP_REQ:
            PUT32(m->group); PUT64(m->term); PUT64(m->snap_last_idx); PUT64(m->snap_last_term);
            PUT64(m->snap_off); PUT32(m->snap_len); PUT8(m->snap_done);
            if (m->snap_len > sizeof m->snap_data) return 0;
            if (p + m->snap_len > end) return 0;
            memcpy(p, m->snap_data, m->snap_len); p += m->snap_len;
            break;
        case PM_SNAP_REP:
            PUT32(m->group); PUT64(m->term); PUT64(m->snap_off);
            break;
        case PM_CLIENT_REQ:
            PUT32(m->client_id); PUT64(m->req_id); PUT8(m->op); PUT64(m->k); PUT64(m->v);
            PUT16((u16)m->qlen);
            /* v2.1.2 (bug-hunt engine-48): the encoder validated qlen
             * against the OUTPUT buffer only — a producer setting it
             * above sizeof qtext (128) made the memcpy below read up to
             * 64 KiB past the ARMsg into a valid, CRC'd frame (an OOB
             * read that travels to peers and into raft-replicated
             * storage). The decoder side has always bounded it
             * (proto.c:188); the encoder now refuses what the decoder
             * would reject. In-tree producers clamp; this closes the
             * public a_transport_send/a_rmsg_encode path. */
            if (m->qlen > sizeof m->qtext) return 0;
            if (p + m->qlen > end) return 0;
            memcpy(p, m->qtext, m->qlen); p += m->qlen;
            break;
        case PM_CLIENT_REQ_V:
            PUT32(m->client_id); PUT64(m->req_id); PUT8(m->op); PUT64(m->k); PUT64(m->v);
            PUT32(m->vlen);
            if (m->vlen > A_MAX_VLEN) return 0;
            if (p + m->vlen > end) return 0;
            memcpy(p, m->vdata, m->vlen); p += m->vlen;
            break;
        case PM_CLIENT_RSP:
            PUT32(m->client_id); PUT64(m->req_id); PUT8(m->op); PUT64(m->k); PUT64(m->v); PUT32(m->granted);
            break;
        default: return 0;
    }
    #undef PUT8
    #undef PUT32
    #undef PUT64
    return (u32)(p - buf);
}

/* Decode one payload. m is zeroed first (see the invariants above); the
 * GET macros bounds-check and early-return A_ERR_CORRUPT, so any refusal
 * leaves a zeroed message. A_OK means every wire bound held. */
int a_rmsg_decode(const u8* buf, u32 len, ARMsg* m){
    const u8* p = buf; const u8* end = buf+len;
    memset(m, 0, sizeof *m);
    /* GNU statement expressions: each GET bounds-checks and early-returns
     * from the decoder on overflow — the semantics 104 tested call sites
     * rely on. Scoped pragma instead of a risky mechanical rewrite of a
     * wire-correct function. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
    #define NEED(n) ({ if (p+(n) > end) return A_ERR_CORRUPT; 0; })
    #define GET8()  ({ NEED(1); *p++; })
    #define GET16() ({ NEED(2); u16 _v = a_get_le16(p); p+=2; _v; })
    #define GET32() ({ NEED(4); u32 _v = a_get_le32(p); p+=4; _v; })
    #define GET64() ({ NEED(8); u64 _v = a_get_le64(p); p+=8; _v; })
    if (len < 1) return A_ERR_CORRUPT;
    m->type = GET8();
    switch (m->type){
        case PM_VOTE_REQ:
            m->group=GET32(); m->term=GET64(); m->last_idx=GET64(); m->last_term=GET64();
            break;
        case PM_VOTE_REP:
            m->group=GET32(); m->term=GET64(); m->granted=GET32();
            break;
        case PM_PREVOTE_REQ:   /* 0.0.2 A1: the VOTE_REQ shape (mirror) */
            m->group=GET32(); m->term=GET64(); m->last_idx=GET64(); m->last_term=GET64();
            break;
        case PM_PREVOTE_REP:   /* 0.0.2 A1: the VOTE_REP shape (mirror) */
            m->group=GET32(); m->term=GET64(); m->granted=GET32();
            break;
        case PM_TIMEOUT_NOW:   /* 0.0.2 A2: the mirror */
            m->group=GET32(); m->term=GET64();
            break;
        case PM_APPEND_REQ:
            m->group=GET32(); m->term=GET64(); m->prev_idx=GET64(); m->prev_term=GET64();
            m->commit=GET64(); m->n_ents=GET32();
            if (m->n_ents > 16) return A_ERR_CORRUPT;
            {
                int val_packed = 0;
                for (u32 i=0;i<m->n_ents;i++){
                    m->ents[i].term=GET64(); m->ents[i].index=GET64();
                    m->ents[i].type=GET8(); m->ents[i].n_ops=GET8();
                    if (m->ents[i].n_ops > A_MAX_OPS) return A_ERR_CORRUPT;
                    for (u8 o=0;o<m->ents[i].n_ops;o++){
                        m->ents[i].ops[o].op=GET8();
                        m->ents[i].ops[o].k=GET64();
                        m->ents[i].ops[o].v=GET64();
                        m->ents[i].ops[o].client=GET32();
                        m->ents[i].ops[o].req=GET64();
                    }
                    m->ents[i].cfg_n=GET32(); m->ents[i].cfg_old_n=GET32();
                    /* v2.1.2 (bug-hunt engine-02): cfg_old_n is a raw
                     * wire u32 — unbounded it overflows nc.b.ids in
                     * apply_config_entry (the b-set fill starts at
                     * cfg_old_n). The full invariant: both halves fit
                     * their 16-slot arrays. */
                    if (m->ents[i].cfg_n > 2*A_MAX_NODES) return A_ERR_CORRUPT;
                    if (m->ents[i].cfg_old_n > A_MAX_NODES) return A_ERR_CORRUPT;
                    for (u32 c=0;c<m->ents[i].cfg_n;c++) m->ents[i].cfg[c]=GET32();
                    m->ents[i].vlen=GET32();
                    if (m->ents[i].vlen){
                        if (m->ents[i].vlen > A_MAX_VLEN || val_packed) return A_ERR_CORRUPT;
                        if (p + m->ents[i].vlen > end) return A_ERR_CORRUPT;
                        memcpy(m->vdata, p, m->ents[i].vlen);
                        p += m->ents[i].vlen;
                        val_packed = 1;
                    }
                }
            }
            break;
        case PM_APPEND_REP:
            m->group=GET32(); m->term=GET64(); m->match=GET64(); m->reject=GET32();
            break;
        case PM_SNAP_REQ:
            m->group=GET32(); m->term=GET64(); m->snap_last_idx=GET64(); m->snap_last_term=GET64();
            m->snap_off=GET64(); m->snap_len=GET32(); m->snap_done=GET8();
            if (m->snap_len > sizeof m->snap_data || p+m->snap_len > end) return A_ERR_CORRUPT;
            memcpy(m->snap_data, p, m->snap_len); p += m->snap_len;
            break;
        case PM_SNAP_REP:
            m->group=GET32(); m->term=GET64(); m->snap_off=GET64();
            break;
        case PM_CLIENT_REQ:
            m->client_id=GET32(); m->req_id=GET64(); m->op=GET8();
            m->k=GET64(); m->v=GET64(); m->qlen=GET16();
            if (m->qlen > sizeof m->qtext || p+m->qlen > end) return A_ERR_CORRUPT;
            memcpy(m->qtext, p, m->qlen); p += m->qlen;
            break;
        case PM_CLIENT_REQ_V:
            m->client_id=GET32(); m->req_id=GET64(); m->op=GET8();
            m->k=GET64(); m->v=GET64(); m->vlen=GET32();
            if (m->vlen > A_MAX_VLEN || p+m->vlen > end) return A_ERR_CORRUPT;
            memcpy(m->vdata, p, m->vlen); p += m->vlen;
            break;
        case PM_CLIENT_RSP:
            m->client_id=GET32(); m->req_id=GET64(); m->op=GET8(); m->k=GET64(); m->v=GET64(); m->granted=GET32();
            break;
        default: return A_ERR_CORRUPT;
    }
    return A_OK;
}
#pragma GCC diagnostic pop
