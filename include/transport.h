/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_XPORT_H
#define A_XPORT_H
#include "alecto.h"
#include "env.h"
#include "proto.h"

/* Custom reliable transport over raw UDP datagrams (env->send). Zero TCP.
 * Per-peer streams: sequence numbers + cumulative acks, selective
 * retransmission on RTO, hold-back reordering buffer, duplicate suppression,
 * and AIMD congestion control (cwnd in frames). Survives the chaos engine's
 * drops, duplicates and reordering; partitions are injected below this layer. */

/* nodes (A_MAX_NODES) + sim clients (ids 32..) + margin: a node's xport
 * talks to every peer and every client; 16 slots starved raft when clients
 * connected first (votes could not even be sent). */
#define A_MAX_PEERS 64
#define A_SND_WND   512

typedef struct ATransport ATransport;
typedef void (*AXRecvFn)(void* ctx, u32 src, u32 stream, u16 mtype, const u8* payload, u32 len);

ATransport* a_transport_new(AEnv* env, u32 self_id, void* recv_ctx, AXRecvFn recv_fn);
void a_transport_free(ATransport*);

/* queue a payload reliably; returns A_OK (buffered) or error */
int  a_transport_send(ATransport*, u32 dst, u32 stream, u16 mtype, const u8* payload, u32 len);
/* call when a raw datagram arrives from the network (sim or real loop) */
void a_transport_input(ATransport*, u32 src, const u8* buf, u32 len);
/* drive retransmits + timeouts; call with current (virtual) time */
void a_transport_tick(ATransport*, u64 now);
u64  a_transport_next_timeout(ATransport*);
/* stats */
u64  a_transport_stat_retx(ATransport*);
u64  a_transport_stat_sent(ATransport*);
u64  a_transport_stat_acked(ATransport*);
/* 0.0.2 item 38 (the multiplexing gate's instrument): live peer-stream
 * slots this transport holds. The gate: a 64-group cluster on 3 nodes
 * must show TWO per node (one stream per remote PEER, every group
 * multiplexed over it) — never one per (peer, group). */
u32  a_transport_stat_peers(ATransport*);

/* ============ 0.0.2 w-sec (item 65): Noise-encrypted transport ============
 * OPT-IN, default OFF — an unarmed transport is byte-identical to the
 * pre-item tree (every existing battery untouched). Armed + pinned, it
 * becomes Noise_ik_25519_ChaChaPoly_SHA256 end to end: every DATA-class
 * payload (raft, client) is sealed under per-direction session keys,
 * the handshake rides the sequenced stream as PM_NOISE_HS frames, and
 * a wrong-pinned-key peer fails closed (no session, no payload flow).
 *
 * Static keys are the zero-dep SPIFFE equivalent: the operator pins
 * each peer's X25519 public key at config time; identity = key
 * possession. The initiator election is deterministic (the pinned
 * holder with the lower id starts; a one-sided pin makes that side the
 * initiator), so both nodes converge on one handshake per pair.
 *
 * AAD note: sealed payloads authenticate with an empty AD — the
 * transport's own laws already bind position (per-direction nonce
 * counters are positional: a frame delivered out of its original
 * stream order fails its tag by construction) and the frame CRC32C
 * remains the torn-wire tripwire in front of the AEAD. */
int  a_transport_arm_noise(ATransport*, const u8 own_static_sk[32]);
int  a_transport_pin_noise(ATransport*, u32 peer_id, const u8 peer_static_pk[32]);
int  a_transport_noise_ready(ATransport*, u32 peer_id); /* session live? */
u64  a_transport_stat_nseal(ATransport*);  /* frames sealed */
u64  a_transport_stat_nopen(ATransport*);   /* frames opened */
u64  a_transport_stat_ndrop(ATransport*);   /* tag refusals (fail-closed) */
u64  a_transport_stat_nhs(ATransport*);     /* handshake messages moved */
#endif
