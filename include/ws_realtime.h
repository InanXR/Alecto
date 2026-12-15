/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_WS_REALTIME_H
#define A_WS_REALTIME_H
#include "alecto.h"
#include "env.h"
#include "cdc.h"

/* RFC 6455 WebSocket realtime engine over the http server's accepted
 * connections (Upgrade handshake handled here). Three primitives:
 *   1. Live queries — backed by DBSP incremental views via the CDC
 *      subscribe hook: per-subscriber row deltas after RLS filtering.
 *   2. Broadcast — pub/sub rooms routed over the node's UDP transport.
 *   3. Presence — CRDT OR-Set membership synced cluster-wide.
 *
 * Frame codec is a pure state machine (fuzzer food); masking, fragmentation
 * and control frames (ping/pong/close) per RFC 6455. Server-side only. */

typedef struct ARealtimeFrame {
    u8  opcode;           /* 0x1 text, 0x2 bin, 0x8 close, 0x9 ping, 0xA pong */
    u8  fin;
    u8* payload;          /* malloc'd */
    u32 payload_len;
} ARealtimeFrame;

typedef struct ARealtimeParser ARealtimeParser;
ARealtimeParser* a_realtime_parser_new(void);

/* 0.0.2 item 56: the scale battery's observable — the live conn count */
typedef struct ARealtimeServer ARealtimeServer;
u32      a_realtime_conn_count(ARealtimeServer*);
void       a_realtime_parser_free(ARealtimeParser*);
/* feed bytes: 1 = complete frame in *out (caller owns payload), 0 = more,
 * negative = protocol error (close 1002 semantics). Handles client->server
 * masking requirements (unmasked client frame = error) and continuation. */
int  a_realtime_parse(ARealtimeParser*, const u8* buf, u32 n, ARealtimeFrame* out);
void a_realtime_parser_reset(ARealtimeParser*);

u32  a_realtime_frame(u8 opcode, const void* payload, u32 len, u8* buf, u32 cap);
u32  a_realtime_close_frame(u16 code, const char* reason, u8* buf, u32 cap);

/* ---- handshake ---- */
/* RFC 6455 §4.2.2: verify client Sec-WebSocket-Key, build the accept
 * response (SHA-1 is REQUIRED by the RFC — implemented locally in
 * ws_realtime.c, isolated to this handshake; never used for security). */
int  a_realtime_handshake_response(const char* ws_key, char* accept_out /* 29 bytes */);

/* ---- server ---- */
typedef struct ARealtimeServer ARealtimeServer;
typedef struct ARealtimeConn  ARealtimeConn;

ARealtimeServer* a_realtime_attach(AHttpServer* http, ACdc* cdc, ANode* node);
void       a_realtime_server_free(ARealtimeServer*);

/* live query subscribe: SQL shape -> DBSP view -> deltas after RLS;
 * returns subscription id or negative. Reconnects resume from the last
 * delivered (branch_id, hlc) via the sync protocol's cursor semantics. */
int  a_realtime_subscribe(ARealtimeServer*, ARealtimeConn*, const char* sql, u32 len,
                    u64* sub_id_out);
int  a_realtime_unsubscribe(ARealtimeServer*, ARealtimeConn*, u64 sub_id);

/* broadcast rooms: join/leave/publish (payload < 64 KB, delivery
 * best-effort per room, ordered per sender); presence: OR-Set keyed by
 * (tenant, user, ephemeral_id) with tombstone eviction on disconnect. */
int  a_realtime_room_join(ARealtimeServer*, ARealtimeConn*, const char* room);
int  a_realtime_room_publish(ARealtimeServer*, const char* room, const void* p, u32 n);
int  a_realtime_presence_up(ARealtimeServer*, ARealtimeConn*, u64 tenant, u64 user, u64 eph);
int  a_realtime_presence_down(ARealtimeServer*, ARealtimeConn*);
/* presence snapshot: iterate live (tenant,user,eph) for a room */
typedef int (*ARealtimePresenceFn)(void*, u64 tenant, u64 user, u64 eph);
int  a_realtime_presence_list(ARealtimeServer*, const char* room, ARealtimePresenceFn, void*);

#endif
